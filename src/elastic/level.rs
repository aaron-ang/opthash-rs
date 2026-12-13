//! Level descriptors, their arena counters, and the boxed slice of them.

use core::mem::{self, MaybeUninit};

use alloc::boxed::Box;

use crate::ReserveFraction;
use crate::capacity;
use crate::exact::probe;
use crate::raw::arena::{self, ArenaSlots, SlotEntry};
use crate::raw::iter::OccupiedIndices;

use super::metadata::{self, SummaryBin};
use super::schedule::SENTINEL_LEVEL;

const _: () = assert!(MAX_LEVELS < SENTINEL_LEVEL as usize);

/// Descriptor for one sub-array `A_i`: metadata and cached pointers into
/// [`ElasticTable::arena`](super::ElasticTable::arena), which holds its ctrl
/// bytes and [`SlotEntry`] data. Owns no allocation.
#[repr(align(64))]
pub(crate) struct Level<T> {
    /// Cached `arena.as_ptr() + ctrl_offset`, stamped at construction.
    pub(super) ctrl_ptr: *mut u8,
    /// Cached `arena.as_ptr() + data_offset`, stamped at construction.
    pub(super) data_ptr: *mut MaybeUninit<T>,
    /// Exact logical slot count. Bounded by the arena layout, so the
    /// level's [`LevelCounters`] fit in `u32` too.
    pub(super) capacity: u32,
    /// [`probe::elastic_index_shift`] of the level's capacity.
    index_shift: u32,
    /// Leading probes of this level the lookup schedule covers: the
    /// smallest power of two that reaches every probe a placement of this
    /// epoch took in the level, up to its capacity. Zero for a level that
    /// took none.
    pub(super) scheduled_probes: u32,
    /// Case 2's threshold: half the reserve of `capacity`
    /// ([`ReserveFraction::floor_half_reserved`]).
    pub(super) half_reserve: u32,
    /// [`probe::elastic_level_run`] of this level, beside the fields a
    /// vacancy search reads with it.
    pub(super) sequence_run: (u64, u64),
    /// This level's bit in a stored route summary.
    summary_bit: SummaryBin,
}

/// A level's live and tombstone counts, stored in the arena directly ahead of
/// the level's control bytes so a walk that holds those reaches the counts
/// without the descriptor.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub(super) struct LevelCounters {
    // Low half of the value `remove_one` moves on a little-endian target;
    // elsewhere only its speed differs.
    pub(super) tombstones: u32,
    pub(super) len: u32,
}

impl LevelCounters {
    /// Counts one live entry turned into a tombstone.
    ///
    /// The two counts move as one 64-bit subtraction, tombstones in the low
    /// half. The entry was live, so `len` is not zero and `tombstones` is
    /// below the level's slots: neither half carries into the other.
    /// Callers assert the tombstone bound.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) fn remove_one(&mut self) {
        debug_assert_ne!(self.len, 0, "a level removed an entry it does not count");
        let both = u64::from(self.tombstones) | u64::from(self.len) << 32;
        let both = both.wrapping_sub(u64::from(u32::MAX));
        self.tombstones = both as u32;
        self.len = (both >> 32) as u32;
    }
}

/// The counters of the level whose control bytes start at `control`.
///
/// # Safety
///
/// `control` is the control pointer of a level stamped by
/// `geometry::build_elastic_levels`.
#[inline]
pub(super) unsafe fn level_counters(control: *mut u8) -> *mut LevelCounters {
    // SAFETY: the caller's contract; the counters sit in the same arena.
    #[allow(clippy::cast_ptr_alignment)]
    unsafe {
        control.sub(size_of::<LevelCounters>()).cast()
    }
}

/// A level's bit in a stored route summary.
const fn summary_bit(level: usize) -> SummaryBin {
    2 << metadata::summary_level(level)
}

/// Control-section bytes the counters of `levels` levels take at most,
/// padding included.
pub(super) const fn counter_bytes(levels: usize) -> usize {
    levels * (size_of::<LevelCounters>() + align_of::<LevelCounters>() - 1)
}

// SAFETY: the raw pointers address slots this descriptor's table owns
// exclusively, like `Box<[T]>`; no shared interior state outlives the borrow.
unsafe impl<T: Send> Send for Level<T> {}
// SAFETY: as above; `&Level` only permits reads of `T` through the pointers.
unsafe impl<T: Sync> Sync for Level<T> {}

// A level fills one cache line, so an insert reads its whole descriptor from
// one line and indexes the levels by shift.
const _: () = assert!(mem::size_of::<Level<SlotEntry<u64, u64>>>() == 64);

// SAFETY: descriptors are only stamped at offsets carved from an arena
// that `elastic_arena_layout` sized for every level's `capacity` ctrl bytes
// and slots besides its counters, whose ctrl bytes
// `try_allocate_with_ctrl_zeroed` starts EMPTY, and are dropped or
// re-stamped before that arena is freed.
unsafe impl<T> ArenaSlots<T> for Level<T> {
    #[inline]
    fn ctrl_ptr(&self) -> *mut u8 {
        self.ctrl_ptr
    }
    #[inline]
    fn data_ptr(&self) -> *mut MaybeUninit<T> {
        self.data_ptr
    }
    #[inline]
    fn capacity(&self) -> usize {
        self.capacity as usize
    }
}

impl<T> Level<T> {
    /// Stamps a fresh descriptor at the given arena pointers.
    pub(super) fn new_at(
        level: usize,
        cap_u32: u32,
        reserve_fraction: ReserveFraction,
        index_shift: u32,
        ctrl_ptr: *mut u8,
        data_ptr: *mut MaybeUninit<T>,
    ) -> Self {
        Self {
            ctrl_ptr,
            data_ptr,
            capacity: cap_u32,
            index_shift,
            scheduled_probes: 0,
            // At most the capacity, which fits.
            #[allow(clippy::cast_possible_truncation)]
            half_reserve: reserve_fraction.floor_half_reserved(cap_u32 as usize) as u32,
            sequence_run: probe::elastic_level_run(level, index_shift),
            summary_bit: summary_bit(level),
        }
    }

    #[inline]
    pub(super) fn counters(&self) -> &LevelCounters {
        // SAFETY: every level's control bytes follow its counters in the
        // arena, aligned for them, and the table that owns the arena is
        // borrowed for as long as the level.
        unsafe { &*level_counters(self.ctrl_ptr) }
    }

    #[inline]
    pub(super) fn counters_mut(&mut self) -> &mut LevelCounters {
        // SAFETY: as in `counters`, and `&mut self` borrows the level alone.
        unsafe { &mut *level_counters(self.ctrl_ptr) }
    }

    #[inline]
    pub(super) fn tombstones(&self) -> u32 {
        self.counters().tombstones
    }

    /// Live entries of the level.
    #[inline]
    pub(super) fn live(&self) -> u32 {
        let live = self.counters().len;
        debug_assert!(live <= self.capacity, "a live count fell below zero");
        live
    }

    #[inline]
    pub(super) fn index_shift(&self) -> u32 {
        self.index_shift
    }

    /// This level's bit in a stored route summary, one above its
    /// [`summary_level`](metadata::summary_level): clear once the level holds a key of the summary's
    /// bin.
    #[inline]
    pub(super) fn summary_bit(&self) -> SummaryBin {
        self.summary_bit
    }

    /// Slots minus the `live` entries (includes tombstones, reusable on insert).
    #[inline]
    pub(super) fn free_slots(&self, live: u32) -> usize {
        (self.capacity - live) as usize
    }

    /// Case 2's test on the active pair's current level, which holds `live`
    /// entries: at most half its reserve is left, so new keys go to the next level.
    #[inline]
    pub(super) fn low(&self, live: u32) -> bool {
        self.capacity - live <= self.half_reserve
    }

    /// Whether the level, holding `live` entries, takes a new key: more than
    /// half its reserve is free. A trace without deletes never fills a level
    /// past that, since case 2 leaves the current level there and the next
    /// level's batch ends at or below it. Under deletes the level counts as full
    /// there, so every search of a level runs over a free fraction above
    /// half its reserve.
    #[inline]
    pub(super) fn has_room(&self, live: u32) -> bool {
        !self.low(live)
    }

    /// Tombstones exceed [`capacity::tombstone_cleanup_threshold`], so the
    /// table owes a same-size cleanup epoch: at its next delete maintenance,
    /// or at the insert after one that reuses a tombstone of this level.
    #[inline]
    pub(super) fn needs_cleanup(&self) -> bool {
        self.tombstones() as usize > capacity::tombstone_cleanup_threshold(self.capacity as usize)
    }

    /// Marks `slot`, whose live entry was moved out, a counted tombstone.
    ///
    /// # Safety
    ///
    /// `slot` is in bounds.
    #[inline]
    pub(super) unsafe fn entomb(&mut self, slot: usize) {
        // SAFETY: the caller's contract.
        unsafe { self.mark_tombstone(slot) };
        self.counters_mut().remove_one();
        debug_assert!(
            self.tombstones() <= self.capacity,
            "a level counts more tombstones than it has slots"
        );
    }

    /// Moves every live entry out through `visit` and resets the level to
    /// empty. Each moved slot becomes a counted tombstone before `visit`
    /// runs, and controls return to `EMPTY` only after the last entry, so a
    /// panic inside `visit` leaves the level as a run of removals would: the
    /// entries not yet visited stay live and counted, and no `EMPTY` slot
    /// appears ahead of one on its probe route.
    pub(super) fn drain_reset(&mut self, mut visit: impl FnMut(T)) {
        let mut scan = OccupiedIndices::new();
        while let Some(slot) = scan.step(self) {
            // SAFETY: `step` yields occupied in-bounds slots; the value is
            // moved out before the slot is marked.
            let entry = unsafe { self.take(slot) };
            // SAFETY: `slot` is in bounds, as above.
            unsafe { self.entomb(slot) };
            visit(entry);
        }
        self.clear_all_controls();
        self.counters_mut().tombstones = 0;
    }
}

/// Boxed slice of levels for one `(K, V)` parameterization.
pub(super) type LevelSlice<K, V> = Box<[Level<SlotEntry<K, V>>]>;

/// Most levels, and most batch quotas, any Elastic geometry can have: a table
/// holds at most `MAX_ELASTIC_SLOTS = 2^32` slots and the paper uses
/// `ceil(log2(n))` levels with one quota each.
pub(super) const MAX_LEVELS: usize = u32::BITS as usize;

/// Drops every level's live values, backing [`arena::ArenaDropGuard`]'s
/// panic-safe rollback in `resize`/`clone`.
impl<K, V> arena::RegionSet for LevelSlice<K, V> {
    fn drop_all_values(&mut self) {
        arena::drop_values(self);
    }
}
