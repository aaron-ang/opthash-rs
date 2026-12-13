//! Funnel's flat storage, its arena layout, scans, and the generation a resize or drain detaches.

use core::fmt;
use core::mem;
use core::mem::MaybeUninit;

use allocator_api2::alloc::{Allocator, Layout};

use super::bucket::CTRL_PADDING;
use super::filter::{FilterTail, FilterUnit};
use super::shape::FunnelShape;
use crate::error::TryReserveError;
use crate::exact::probe::FunnelPrf;
use crate::membership::MembershipRegion;
use crate::raw::arena::{self, Arena, ArenaSlots, SlotEntry};
use crate::raw::config::GROUP_SIZE;
use crate::raw::control;
use crate::raw::iter::OccupiedIndices;

/// Pointerless scan progress through Funnel's flat storage.
#[derive(Clone, Debug)]
pub struct FunnelScan {
    pub(super) mode: FunnelScanMode,
}

impl FunnelScan {
    /// A scan of a table with `shape` that holds `entries` entries. Dense
    /// scans avoid lane extraction for nearly every slot. Only sparse tables
    /// amortize masks over enough empty controls; the mode is chosen once so
    /// draining cannot switch it midway through a group.
    #[inline]
    pub(super) fn new(shape: &FunnelShape, entries: usize) -> Self {
        let mode = if entries <= shape.slots / 4 {
            FunnelScanMode::Sparse(OccupiedIndices::new())
        } else if !shape.beta.is_multiple_of(GROUP_SIZE) && shape.primary_offset != 0 {
            FunnelScanMode::Dense(DenseScan {
                next: 0,
                lane_end: shape.beta,
                lanes: shape.beta,
                padding: shape.bucket_stride() - shape.beta,
                padded_end: shape.primary_offset,
            })
        } else {
            FunnelScanMode::Dense(DenseScan::flat(0, shape.slots))
        };
        Self { mode }
    }
}

/// A slot-by-slot scan over the lanes that can hold entries. Below
/// `padded_end` a bucket holds its `lanes` lanes and then `padding` lanes,
/// so the scan runs to `lane_end`, the end of the current bucket's lanes, and
/// then steps past the padding to the next bucket; from `padded_end` on it
/// runs to the end of the slots.
#[derive(Clone, Debug)]
pub(super) struct DenseScan {
    pub(super) next: usize,
    pub(super) lane_end: usize,
    pub(super) lanes: usize,
    pub(super) padding: usize,
    pub(super) padded_end: usize,
}

impl DenseScan {
    /// A scan of the slots from `next` to `slots` with no padded buckets.
    #[inline]
    fn flat(next: usize, slots: usize) -> Self {
        Self {
            next,
            lane_end: slots,
            lanes: 0,
            padding: 0,
            padded_end: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum FunnelScanMode {
    Dense(DenseScan),
    Sparse(OccupiedIndices),
}

/// Advances `scan` to the next occupied slot of `storage`, which holds
/// `slots` slots.
#[inline]
pub(super) fn scan_storage<K, V>(
    storage: &FlatStorage<SlotEntry<K, V>>,
    slots: usize,
    scan: &mut FunnelScan,
) -> Option<(*mut SlotEntry<K, V>, usize)> {
    match &mut scan.mode {
        FunnelScanMode::Dense(dense) => loop {
            while dense.next < dense.lane_end {
                let slot = dense.next;
                dense.next += 1;
                // SAFETY: `lane_end` is at most `slots`, the storage
                // capacity.
                unsafe {
                    if control::is_occupied(storage.control_at(slot)) {
                        return Some((storage.slot_ptr(slot), slot));
                    }
                }
            }
            let bucket_end = dense.lane_end + dense.padding;
            if bucket_end < dense.padded_end {
                dense.next = bucket_end;
                dense.lane_end = bucket_end + dense.lanes;
            } else if dense.lane_end < slots {
                dense.next = dense.padded_end;
                dense.lane_end = slots;
            } else {
                return None;
            }
        },
        FunnelScanMode::Sparse(cursor) => {
            let slot = cursor.step(storage)?;
            // SAFETY: `step` yields in-bounds slots.
            Some((unsafe { storage.slot_ptr(slot) }, slot))
        }
    }
}

/// Moves the next occupied entry of `storage`, which holds `slots` slots, out
/// and marks its slot a tombstone. Counters are left alone.
///
/// # Safety
///
/// `scan` was made for `storage` and has stepped only it, with no insertion
/// or resize since.
#[inline]
pub(super) unsafe fn take_next_in_storage<K, V>(
    storage: &mut FlatStorage<SlotEntry<K, V>>,
    slots: usize,
    scan: &mut FunnelScan,
) -> Option<SlotEntry<K, V>> {
    let (ptr, slot) = scan_storage(storage, slots, scan)?;
    // SAFETY: a scan of this storage yields an occupied slot; the entry is
    // read out once and the tombstone keeps the slot from being read or
    // dropped again.
    let entry = unsafe { ptr.read() };
    // SAFETY: a scan of this storage yields in-bounds slots.
    unsafe { storage.mark_tombstone(slot) };
    Some(entry)
}

/// Moves every remaining occupied entry of `storage`, which holds `slots`
/// slots, out through `f`, marking each slot a tombstone. Counters are left
/// alone.
///
/// # Safety
///
/// As for [`take_next_in_storage`].
#[inline]
pub(super) unsafe fn take_fold_in_storage<K, V, B>(
    storage: &mut FlatStorage<SlotEntry<K, V>>,
    slots: usize,
    scan: &mut FunnelScan,
    init: B,
    mut f: impl FnMut(B, (K, V)) -> B,
) -> B {
    if let FunnelScanMode::Dense(_) = scan.mode {
        let mut acc = init;
        // SAFETY: the caller's contract.
        while let Some(entry) = unsafe { take_next_in_storage(storage, slots, scan) } {
            acc = f(acc, (entry.key, entry.value));
        }
        return acc;
    }
    // The scan is exhausted up front, so it yields nothing more even if
    // `f` unwinds partway.
    let exhausted = FunnelScanMode::Dense(DenseScan::flat(slots, slots));
    let FunnelScanMode::Sparse(cursor) = mem::replace(&mut scan.mode, exhausted) else {
        unreachable!("a dense scan returned above");
    };
    cursor.fold(storage, init, |acc, region, slot| {
        // SAFETY: the caller's scan belongs to this storage, so `slot` is
        // occupied and in bounds; the entry is read out once and the
        // tombstone keeps the slot from being read or dropped again.
        let entry = unsafe {
            let entry = region.take(slot);
            region.mark_tombstone(slot);
            entry
        };
        f(acc, (entry.key, entry.value))
    })
}

pub(crate) struct FlatStorage<T> {
    ctrl_ptr: *mut u8,
    data_ptr: *mut MaybeUninit<T>,
    capacity: usize,
}

// SAFETY: the raw pointers address slots owned solely by this descriptor's
// table, so sending or sharing it is sending or sharing the `T` values.
unsafe impl<T: Send> Send for FlatStorage<T> {}
// SAFETY: as for `Send`; `&FlatStorage` only exposes `&T` through the slots.
unsafe impl<T: Sync> Sync for FlatStorage<T> {}

// SAFETY: storage is only stamped at offsets carved from an arena laid out by
// `funnel_layout` with `capacity` ctrl bytes plus the shape's tail and
// `capacity` slots, whose ctrl bytes `try_allocate_with_ctrl_zeroed` starts
// EMPTY, and is re-stamped before that arena is freed. The tail past the
// slots, at least a group, holds `CTRL_PADDING` and is never stamped, and a
// bucket's padding lanes hold the same byte, which is not occupied.
unsafe impl<T> ArenaSlots<T> for FlatStorage<T> {
    const PADDED_TAIL: bool = true;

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
        self.capacity
    }
}

impl<T> arena::RegionSet for FlatStorage<T> {
    fn drop_all_values(&mut self) {
        arena::drop_values(core::slice::from_mut(self));
    }
}

/// Where each region of one Funnel epoch's arena lives.
pub(super) struct FunnelLayout {
    pub(super) layout: Layout,
    data_offset: usize,
    control_bytes: usize,
    membership: MembershipRegion,
}

/// An arena with the storage laid out in it and the filter tail.
type FunnelStorageBuild<K, V> = (Arena, FlatStorage<SlotEntry<K, V>>, FilterTail);

pub(super) fn try_allocate_storage<K, V, A: Allocator>(
    geometry: &FunnelShape,
    alloc: &A,
) -> Result<FunnelStorageBuild<K, V>, TryReserveError> {
    let n = geometry.slots;
    let shape = funnel_layout::<K, V>(geometry)?;
    let arena = Arena::try_allocate_with_ctrl_zeroed(shape.layout, shape.control_bytes, alloc)?;
    // The arena zeroes control bytes only; an empty filter must read as
    // "nothing recorded".
    // SAFETY: `shape.membership` was laid out for this arena by `funnel_layout`.
    unsafe { shape.membership.clear::<FilterUnit>(arena.as_ptr()) };
    // SAFETY: the arena holds `geometry.slots` control bytes and no entry.
    unsafe { geometry.reset_ordinary_controls(arena.as_ptr()) };
    // SAFETY: the arena holds `geometry.ctrl_tail()` control bytes past the
    // slots, which no slot owns.
    unsafe {
        arena
            .as_ptr()
            .add(n)
            .write_bytes(CTRL_PADDING, geometry.ctrl_tail());
    }
    let storage = FlatStorage {
        ctrl_ptr: arena.as_ptr(),
        // SAFETY: `data_offset` is the data section's offset within this
        // arena's layout, and is zero for the dangling empty arena.
        data_ptr: unsafe {
            arena
                .as_ptr()
                .add(shape.data_offset)
                .cast::<MaybeUninit<SlotEntry<K, V>>>()
        },
        capacity: n,
    };
    // SAFETY: as above.
    let membership = unsafe { FilterTail::new(shape.membership, arena.as_ptr()) };
    Ok((arena, storage, membership))
}

/// Layout of an arena for `shape`: a control byte per slot and the
/// [tail](FunnelShape::ctrl_tail) past them, an entry per slot, and a filter
/// unit per entry.
pub(super) fn funnel_layout<K, V>(shape: &FunnelShape) -> Result<FunnelLayout, TryReserveError> {
    let control_bytes = shape
        .slots
        .checked_add(shape.ctrl_tail())
        .ok_or(TryReserveError::CapacityOverflow)?;
    let (base_layout, data_offset) = arena::layout_for_extents::<K, V>(control_bytes, shape.slots)?;
    let (layout, membership) = MembershipRegion::extend_words::<FilterUnit>(base_layout, shape.n)?;
    Ok(FunnelLayout {
        layout,
        data_offset,
        control_bytes,
        membership,
    })
}

/// The fields a resize replaces, and a drain detaches, as a unit. Dropping
/// one frees its level shapes but not its arena: whoever holds one hands the
/// arena back to a table or frees it.
pub struct FunnelGeneration<K, V> {
    pub(super) shape: FunnelShape,
    pub(super) storage: FlatStorage<SlotEntry<K, V>>,
    pub(super) len: usize,
    pub(super) arena: Arena,
    pub(super) exceptional_placement: bool,
    pub(super) prf: FunnelPrf,
    pub(super) membership: FilterTail,
    pub(super) stale_membership: usize,
}

// SAFETY: a generation holds the fields of a table that the table's `Send`
// and `Sync` reasoning covers, and owns its arena and entries the same way.
unsafe impl<K: Send, V: Send> Send for FunnelGeneration<K, V> {}
// SAFETY: as above; `&FunnelGeneration` only reads.
unsafe impl<K: Sync, V: Sync> Sync for FunnelGeneration<K, V> {}

impl<K, V> FunnelGeneration<K, V> {
    /// An empty generation for `shape` under `prf`, in a fresh arena.
    pub(super) fn try_allocate<A: Allocator>(
        mut shape: FunnelShape,
        prf: FunnelPrf,
        alloc: &A,
    ) -> Result<Self, TryReserveError> {
        shape.use_prf(prf);
        let (arena, storage, membership) = try_allocate_storage(&shape, alloc)?;
        Ok(Self {
            shape,
            storage,
            len: 0,
            arena,
            exceptional_placement: false,
            prf,
            membership,
            stale_membership: 0,
        })
    }
}

impl<K, V> fmt::Debug for FunnelGeneration<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunnelGeneration").finish_non_exhaustive()
    }
}
