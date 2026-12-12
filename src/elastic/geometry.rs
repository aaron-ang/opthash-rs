//! Level geometry and the arena that holds a table's levels and metadata.

use core::mem::{self, MaybeUninit};

use alloc::vec::Vec;
use allocator_api2::alloc::{Allocator, Layout};

use super::level::{self, GENERAL_REDUCTION, Level, LevelCounters, LevelSlice, MAX_LEVELS};
use super::metadata::{FILTER_SLOTS_PER_WORD, NO_LEVELS_OCCUPIED, SUMMARY_BINS, TailWord};
use crate::ReserveFraction;
use crate::capacity;
use crate::error::TryReserveError;
use crate::exact::geometry::PaperConfig;
use crate::exact::probe;
use crate::membership::MembershipRegion;
use crate::raw::arena::{self, Arena, SlotEntry};
use crate::raw::config::INITIAL_CAPACITY;

/// Largest table: slot positions and schedule bounds are stored as `u32`.
pub(super) const MAX_ELASTIC_SLOTS: u64 = 1 << u32::BITS;

/// A fresh arena, its level descriptors, and the metadata tail they share.
pub(super) type ElasticArenaBuild<K, V> = (Arena, LevelSlice<K, V>, MembershipRegion);

pub(super) struct ElasticArenaLayout {
    pub(super) layout: Layout,
    pub(super) data_base_off: usize,
    pub(super) membership: MembershipRegion,
}

pub(super) fn elastic_arena_layout<K, V>(
    total_slots: usize,
    levels: usize,
) -> Result<ElasticArenaLayout, TryReserveError> {
    let ctrl_bytes = total_slots
        .checked_add(level::counter_bytes(levels))
        .ok_or(TryReserveError::CapacityOverflow)?;
    let (base_layout, data_base_off) = arena::layout_for_extents::<K, V>(ctrl_bytes, ctrl_bytes)?;
    let (layout, membership) =
        MembershipRegion::extend::<TailWord>(base_layout, total_slots, FILTER_SLOTS_PER_WORD)?;
    Ok(ElasticArenaLayout {
        layout,
        data_base_off,
        membership,
    })
}

/// A geometry's level lengths or batch quotas, held on the stack so building
/// or resizing a table allocates only what the table keeps.
#[derive(Clone, Copy)]
pub(super) struct PlanBuffer {
    items: [usize; MAX_LEVELS],
    pub(super) len: usize,
}

impl PlanBuffer {
    pub(super) const EMPTY: Self = Self {
        items: [0; MAX_LEVELS],
        len: 0,
    };

    pub(super) fn from_iter(items: impl ExactSizeIterator<Item = usize>) -> Self {
        let mut buffer = Self::EMPTY;
        assert!(
            items.len() <= MAX_LEVELS,
            "Elastic plan exceeds {MAX_LEVELS} levels"
        );
        for item in items {
            buffer.items[buffer.len] = item;
            buffer.len += 1;
        }
        buffer
    }
}

impl core::ops::Deref for PlanBuffer {
    type Target = [usize];

    fn deref(&self) -> &[usize] {
        &self.items[..self.len]
    }
}

/// Capacity shape and batch schedule for one elastic table allocation.
pub(super) struct ElasticGeometry {
    pub(super) total_slots: usize,
    pub(super) max_insertions: usize,
    pub(super) level_capacities: PlanBuffer,
    pub(super) batch_plan: PlanBuffer,
}

impl ElasticGeometry {
    /// The geometry of a zero-capacity table.
    pub(super) const EMPTY: Self = Self {
        total_slots: 0,
        max_insertions: 0,
        level_capacities: PlanBuffer::EMPTY,
        batch_plan: PlanBuffer::EMPTY,
    };

    pub(super) fn for_insert_budget(
        requested_insertions: usize,
        reserve_fraction: ReserveFraction,
    ) -> Option<Self> {
        let total_slots = if requested_insertions == 0 {
            0
        } else {
            capacity::capacity_for(INITIAL_CAPACITY, requested_insertions, reserve_fraction)?
        };
        Self::for_slots(total_slots, reserve_fraction)
    }

    /// `None` when `total_slots` exceeds `MAX_ELASTIC_SLOTS`.
    pub(super) fn for_slots(total_slots: usize, reserve_fraction: ReserveFraction) -> Option<Self> {
        if !u64::try_from(total_slots).is_ok_and(|slots| slots <= MAX_ELASTIC_SLOTS) {
            return None;
        }
        if total_slots == 0 {
            return Some(Self::EMPTY);
        }

        // Public construction rounds positive maps up to INITIAL_CAPACITY, so
        // one slot is only an internal bootstrap shape outside the paper's
        // n >= 2 domain.
        if total_slots == 1 {
            let single = PlanBuffer::from_iter(core::iter::once(1));
            return Some(Self {
                total_slots: 1,
                max_insertions: 1,
                level_capacities: single,
                batch_plan: single,
            });
        }

        let config = PaperConfig::new(total_slots, reserve_fraction.exponent())
            .expect("validated Elastic library geometry");
        let plan = config.elastic_plan();
        Some(Self {
            total_slots,
            max_insertions: config.max_insertions(),
            level_capacities: PlanBuffer::from_iter(plan.level_lengths()),
            batch_plan: PlanBuffer::from_iter(plan.batch_quotas()),
        })
    }
}

/// Stamps level descriptors with arena-relative `(ctrl_ptr, data_ptr)`.
/// Split out so the alloc-then-deallocate-on-error wrapper stays shallow.
fn build_elastic_levels<K, V>(
    arena_base: *mut u8,
    data_base_off: usize,
    level_capacities: &[usize],
    reserve_fraction: ReserveFraction,
) -> Result<LevelSlice<K, V>, TryReserveError> {
    let mut cursor = arena::LayoutCursor::<SlotEntry<K, V>>::new(arena_base, data_base_off)?;
    let mut levels: Vec<Level<SlotEntry<K, V>>> = Vec::new();
    levels
        .try_reserve_exact(level_capacities.len())
        .map_err(|_| TryReserveError::AllocError)?;
    let all_shift = level_capacities
        .iter()
        .all(|&cap| probe::elastic_index_shift(cap).is_some());
    for (level, &cap) in level_capacities.iter().enumerate() {
        let cap_u32 = u32::try_from(cap).map_err(|_| TryReserveError::CapacityOverflow)?;
        let index_shift = match probe::elastic_index_shift(cap) {
            Some(shift) if all_shift => shift,
            _ => GENERAL_REDUCTION,
        };
        cursor.reserve_ctrl_header::<LevelCounters>()?;
        // SAFETY: the arena was allocated for the layout these caps sum to,
        // with room for every level's counters.
        let (ctrl_ptr, data_ptr) = unsafe { cursor.reserve(cap_u32)? };
        levels.push(Level::new_at(
            level,
            cap_u32,
            reserve_fraction,
            index_shift,
            ctrl_ptr,
            data_ptr,
        ));
    }
    Ok(levels.into_boxed_slice().into())
}

fn total_ctrl(level_capacities: &[usize]) -> Option<usize> {
    level_capacities
        .iter()
        .try_fold(0_usize, |total, &capacity| total.checked_add(capacity))
}

#[allow(clippy::cast_ptr_alignment)]
pub(super) fn try_alloc_elastic_arena<K, V, A: Allocator + Clone>(
    level_capacities: &[usize],
    reserve_fraction: ReserveFraction,
    alloc: &A,
) -> Result<ElasticArenaBuild<K, V>, TryReserveError> {
    let total_ctrl = total_ctrl(level_capacities).ok_or(TryReserveError::CapacityOverflow)?;
    let arena_layout = elastic_arena_layout::<K, V>(total_ctrl, level_capacities.len())?;
    // Zeroed counters read as an empty level.
    let arena = Arena::try_allocate_with_ctrl_zeroed(
        arena_layout.layout,
        total_ctrl + level::counter_bytes(level_capacities.len()),
        alloc,
    )?;
    let membership = arena_layout.membership;
    // The arena zeroes control bytes only; an empty filter must read as
    // "nothing recorded".
    // SAFETY: `membership` was laid out by `elastic_arena_layout` for this arena.
    unsafe { reset_metadata(membership, arena.as_ptr()) };

    // `Arena` has no `Drop`: deallocate explicitly if level construction fails.
    match build_elastic_levels::<K, V>(
        arena.as_ptr(),
        arena_layout.data_base_off,
        level_capacities,
        reserve_fraction,
    ) {
        Ok(levels) => Ok((arena, levels, membership)),
        Err(e) => {
            arena.deallocate(alloc);
            Err(e)
        }
    }
}

/// The word a table without a metadata tail reads: it records no key, so
/// the filter rejects every lookup without testing for the missing tail.
static NO_METADATA: TailWord = TailWord {
    level_bins: [NO_LEVELS_OCCUPIED; SUMMARY_BINS],
    membership: 0,
};

/// [`NO_METADATA`] as the two machine words it occupies: the equal
/// level bins, then the membership lane.
const NO_METADATA_WORDS: [u64; 2] = {
    assert!(
        size_of::<TailWord>() == size_of::<[u64; 2]>()
            && mem::offset_of!(TailWord, membership) == size_of::<u64>()
    );
    let bin = NO_LEVELS_OCCUPIED as u64;
    [bin * 0x0101_0101_0101_0101, 0]
};

/// Writes [`NO_METADATA`] over every word of `membership`'s tail, as plain
/// machine words so the fill is a wide store loop.
///
/// # Safety
///
/// `membership` was laid out for the arena at `base`.
pub(super) unsafe fn reset_metadata(membership: MembershipRegion, base: *mut u8) {
    if membership.words != 0 {
        // SAFETY: the caller's arena holds the region's words.
        let words = unsafe { membership.ptr::<TailWord>(base) };
        // SAFETY: as above, nothing else borrows the words, and a metadata
        // word is two machine words, by the assertion beside the pattern.
        // The tail may be uninitialized, which `MaybeUninit` allows.
        let tail = unsafe {
            core::slice::from_raw_parts_mut(words.cast::<MaybeUninit<[u64; 2]>>(), membership.words)
        };
        // Rebuilt from its elements: the fill then stores a value it holds
        // in registers, which is what makes the loop a wide one.
        tail.fill(MaybeUninit::new([
            NO_METADATA_WORDS[0],
            NO_METADATA_WORDS[1],
        ]));
    }
}

/// First metadata word of `membership`'s tail inside `arena`, or
/// [`NO_METADATA`] when it has none. Only a tail with words is written to.
pub(super) fn metadata_words(arena: &Arena, membership: MembershipRegion) -> *mut TailWord {
    if membership.words == 0 {
        return (&raw const NO_METADATA).cast_mut();
    }
    // SAFETY: `membership` was laid out together with `arena`.
    unsafe { membership.ptr::<TailWord>(arena.as_ptr()) }
}

/// Reports the failed allocation for `level_capacities`, or a placeholder
/// layout when the geometry itself does not fit.
#[cold]
pub(super) fn handle_elastic_alloc_error<K, V>(level_capacities: &[usize]) -> ! {
    let layout = total_ctrl(level_capacities)
        .and_then(|total_ctrl| {
            elastic_arena_layout::<K, V>(total_ctrl, level_capacities.len())
                .ok()
                .map(|layout| layout.layout)
        })
        .unwrap_or_else(Layout::new::<u8>);
    allocator_api2::alloc::handle_alloc_error(layout)
}
