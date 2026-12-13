//! Scans over levels and the generation a resize or drain detaches.

use core::fmt;

use alloc::boxed::Box;
use allocator_api2::alloc::Allocator;

use crate::ReserveFraction;
use crate::error::TryReserveError;
use crate::membership::{self, MembershipRegion};
use crate::raw::arena::{Arena, ArenaSlots, SlotEntry};
use crate::raw::iter::OccupiedIndices;

use super::geometry::{self, ElasticGeometry};
use super::level::{Level, LevelSlice};
use super::live_count::Uncounted;
use super::metadata::{MetadataPlace, TailWord};
use super::schedule::{ProbeSchedule, ProbeScheduleRoom};
use super::scheduler::{self, BatchScheduler};
use super::settled;

/// `(slot pointer, location)` yielded by the scan cursor: the pointer is read
/// by iterators, the `(level, slot)` location backs removal.
pub(super) type ElasticScanItem<K, V> = (*mut SlotEntry<K, V>, (usize, usize));

/// Track a pointerless scan across elastic levels.
#[derive(Clone, Debug)]
pub struct ElasticScan {
    pub(super) level_idx: usize,
    pub(super) slots: OccupiedIndices,
}

/// Advances `scan` to the next occupied slot of `levels`.
#[inline]
pub(super) fn scan_levels<K, V>(
    levels: &LevelSlice<K, V>,
    scan: &mut ElasticScan,
) -> Option<ElasticScanItem<K, V>> {
    while let Some(level) = levels.get(scan.level_idx) {
        if let Some(slot_idx) = scan.slots.step(level) {
            // SAFETY: `step` yields in-bounds slots.
            let slot = unsafe { level.slot_ptr(slot_idx) };
            return Some((slot, (scan.level_idx, slot_idx)));
        }
        scan.level_idx += 1;
        scan.slots = OccupiedIndices::new();
    }
    None
}

/// Moves the next occupied entry of `levels` out and marks its slot a
/// tombstone. Level counters are left alone.
///
/// # Safety
///
/// `scan` was made for `levels` and has stepped only them, with no insertion
/// or resize since.
#[inline]
pub(super) unsafe fn take_next_in_levels<K, V>(
    levels: &mut LevelSlice<K, V>,
    scan: &mut ElasticScan,
) -> Option<SlotEntry<K, V>> {
    let (slot, (level_idx, slot_idx)) = scan_levels(levels, scan)?;
    // SAFETY: a scan of these levels yields an occupied slot; the entry is
    // read out once and the tombstone keeps the slot from being read or
    // dropped again.
    let entry = unsafe { slot.read() };
    // SAFETY: a scan of these levels yields in-bounds slots.
    unsafe { levels[level_idx].mark_tombstone(slot_idx) };
    Some(entry)
}

/// The fields a resize replaces, and a drain detaches, as a unit. Dropping
/// one frees its level descriptors and schedule but not its arena: whoever
/// holds one hands the arena back to a table or frees it.
pub struct ElasticGeneration<K, V> {
    pub(super) levels: LevelSlice<K, V>,
    pub(super) placed: usize,
    pub(super) uncounted: Uncounted,
    pub(super) total_slots: usize,
    pub(super) max_insertions: usize,
    pub(super) scheduler: BatchScheduler,
    pub(super) arena: Arena,
    pub(super) probe_schedule: ProbeSchedule,
    pub(super) membership: MembershipRegion,
    pub(super) metadata_scale: u64,
    pub(super) metadata_words: *mut TailWord,
}

// SAFETY: a generation holds the fields of a table that the table's `Send`
// and `Sync` reasoning covers, and owns its arena and entries the same way.
unsafe impl<K: Send, V: Send> Send for ElasticGeneration<K, V> {}
// SAFETY: as above; `&ElasticGeneration` only reads.
unsafe impl<K: Sync, V: Sync> Sync for ElasticGeneration<K, V> {}

impl<K, V> fmt::Debug for ElasticGeneration<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElasticGeneration").finish_non_exhaustive()
    }
}

impl<K, V> ElasticGeneration<K, V> {
    /// The generation of a zero-capacity table: no levels and an arena that
    /// owns no allocation.
    pub(super) fn empty() -> Self {
        Self::assemble(
            Arena::empty(),
            LevelSlice::from(Box::<[Level<SlotEntry<K, V>>]>::default()),
            MembershipRegion::EMPTY,
            ProbeScheduleRoom::for_levels(0),
            Box::default(),
            &ElasticGeometry::EMPTY,
        )
    }

    /// An empty generation laid out for `geometry`.
    pub(super) fn try_for<A: Allocator + Clone>(
        geometry: &ElasticGeometry,
        reserve_fraction: ReserveFraction,
        alloc: &A,
    ) -> Result<Self, TryReserveError> {
        let schedule_room = ProbeScheduleRoom::try_for_levels(geometry.level_capacities.len())?;
        let batch_ends = scheduler::try_batch_ends(&geometry.batch_plan)?;
        // The arena last: nothing frees it on an early return.
        let (arena, levels, membership) =
            geometry::try_alloc_elastic_arena(&geometry.level_capacities, reserve_fraction, alloc)?;
        Ok(Self::assemble(
            arena,
            levels,
            membership,
            schedule_room,
            batch_ends,
            geometry,
        ))
    }

    /// The generation of `geometry` over fresh, empty `levels`.
    fn assemble(
        arena: Arena,
        levels: LevelSlice<K, V>,
        membership: MembershipRegion,
        schedule_room: ProbeScheduleRoom,
        batch_ends: Box<[usize]>,
        geometry: &ElasticGeometry,
    ) -> Self {
        let settled_limit = settled::settled_limit(
            &levels,
            geometry.batch_plan.len(),
            membership,
            geometry.max_insertions,
        );
        let probe_schedule = schedule_room.schedule(&levels);
        Self {
            levels,
            placed: 0,
            uncounted: Uncounted::default(),
            total_slots: geometry.total_slots,
            max_insertions: geometry.max_insertions,
            scheduler: BatchScheduler::new(
                batch_ends,
                settled_limit,
                membership::refresh_deletes(geometry.max_insertions),
            ),
            metadata_scale: MetadataPlace::scale(membership.words),
            metadata_words: geometry::metadata_words(&arena, membership),
            arena,
            probe_schedule,
            membership,
        }
    }
}
