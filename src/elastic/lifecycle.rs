//! Construction, resize, batch entry, and the reset after a clear.

use core::hash::{BuildHasher, Hash};
use core::ptr;

use allocator_api2::alloc::Allocator;

use crate::ReserveFraction;
use crate::epoch::{EpochState, EpochTransition};
use crate::error::{TryBuildError, TryReserveError};
use crate::exact::probe;
use crate::membership;
use crate::raw::rebuild;

use super::ElasticTable;
use super::geometry::{self, ElasticGeometry};
use super::level::Level;
use super::live_count::Uncounted;
use super::metadata::MetadataPlace;
use super::schedule::ProbeScheduleRoom;
use super::scheduler::BatchScheduler;
use super::settled;
use super::storage::ElasticGeneration;

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Allocates an empty table for `geometry`. Every constructor ends here.
    fn try_from_geometry(
        geometry: &ElasticGeometry,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryReserveError> {
        let schedule_room = ProbeScheduleRoom::try_for_levels(geometry.level_capacities.len())?;
        let (arena, levels, membership) = geometry::try_alloc_elastic_arena(
            &geometry.level_capacities,
            reserve_fraction,
            &alloc,
        )?;

        let settled_limit = settled::settled_limit(
            &levels,
            geometry.batch_plan.len,
            membership,
            geometry.max_insertions,
        );
        let probe_schedule = schedule_room.schedule(&levels);
        Ok(Self {
            levels,
            placed: 0,
            total_slots: geometry.total_slots,
            max_insertions: geometry.max_insertions,
            reserve_fraction,
            scheduler: BatchScheduler::new(
                &geometry.batch_plan,
                settled_limit,
                membership::refresh_deletes(geometry.max_insertions),
            ),
            hash_builder,
            alloc,
            metadata_scale: MetadataPlace::scale(membership.words),
            metadata_words: geometry::metadata_words(&arena, membership),
            arena,
            epoch: EpochState::initial(),
            probe_high_water: super::empty_high_water(settled_limit),
            scheduled_levels: 0,
            uncounted: Uncounted::default(),
            probe_schedule,
            settled_level: ptr::null_mut(),
            settled_fallback: ptr::null_mut(),
            fold_multiplier: probe::ELASTIC_FOLD_MULTIPLIER,
            membership,
        })
    }

    /// Full constructor using an exact dyadic reserve.
    #[must_use]
    pub fn with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Self {
        let geometry = ElasticGeometry::for_insert_budget(capacity, reserve_fraction)
            .expect("capacity overflow");
        Self::try_from_geometry(&geometry, reserve_fraction, hash_builder, alloc).unwrap_or_else(
            |_| geometry::handle_elastic_alloc_error::<K, V>(&geometry.level_capacities),
        )
    }

    /// Fallible full constructor using an exact dyadic reserve.
    pub(super) fn try_with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryBuildError> {
        let geometry = ElasticGeometry::for_insert_budget(capacity, reserve_fraction)
            .ok_or(TryBuildError::Reserve(TryReserveError::CapacityOverflow))?;
        Self::try_from_geometry(&geometry, reserve_fraction, hash_builder, alloc)
            .map_err(Into::into)
    }

    /// Resets placement, lookup, and filter state once every level is empty.
    pub(super) fn reset_after_clear(&mut self) {
        self.scheduler.reset();
        self.probe_high_water = super::empty_high_water(self.scheduler.settled_limit);
        self.scheduled_levels = 0;
        for level in &mut self.levels {
            level.scheduled_probes = 0;
        }
        self.probe_schedule.rewind(0);
        self.clear_membership();
    }

    /// Moves the scheduler to the batch of the live count, first cleaning up
    /// a level past its tombstone threshold. Runs when the cached batch no
    /// longer covers the live count, which an insert that reused a tombstone
    /// in such a level forces.
    #[cold]
    #[inline(never)]
    pub(super) fn enter_batch(&mut self) {
        if self.levels.iter().any(Level::needs_cleanup) {
            self.resize_with_transition(self.total_slots, EpochTransition::TombstoneCleanup);
        }
        self.scheduler.sync(self.live());
    }

    pub(super) fn resize_with_transition(
        &mut self,
        new_capacity: usize,
        transition: EpochTransition,
    ) {
        let geometry = ElasticGeometry::for_slots(new_capacity, self.reserve_fraction)
            .expect("capacity overflow");
        if self.try_resize_to(&geometry, transition).is_err() {
            geometry::handle_elastic_alloc_error::<K, V>(&geometry.level_capacities);
        }
    }

    /// Moves every entry into fresh levels for `geometry`. Each key is hashed
    /// in place before its entry is copied, and the old levels are freed only
    /// after the last copy, so `Err` or a panicking hasher leaves the table
    /// intact.
    pub(super) fn try_resize_to(
        &mut self,
        geometry: &ElasticGeometry,
        transition: EpochTransition,
    ) -> Result<(), TryReserveError> {
        let schedule_room = ProbeScheduleRoom::try_for_levels(geometry.level_capacities.len())?;
        let (arena, levels, membership) = geometry::try_alloc_elastic_arena(
            &geometry.level_capacities,
            self.reserve_fraction,
            &self.alloc,
        )?;
        let settled_limit = settled::settled_limit(
            &levels,
            geometry.batch_plan.len,
            membership,
            geometry.max_insertions,
        );
        let probe_schedule = schedule_room.schedule(&levels);
        let used_exceptional_placement = rebuild::rebuild(
            self,
            ElasticGeneration {
                levels,
                placed: 0,
                uncounted: Uncounted::default(),
                total_slots: geometry.total_slots,
                max_insertions: geometry.max_insertions,
                scheduler: BatchScheduler::new(
                    &geometry.batch_plan,
                    settled_limit,
                    membership::refresh_deletes(geometry.max_insertions),
                ),
                metadata_scale: MetadataPlace::scale(membership.words),
                metadata_words: geometry::metadata_words(&arena, membership),
                arena,
                probe_high_water: super::empty_high_water(settled_limit),
                scheduled_levels: 0,
                probe_schedule,
                membership,
            },
        );
        self.epoch.start_epoch(
            transition,
            transition == EpochTransition::PlacementRecovery || used_exceptional_placement,
        );
        Ok(())
    }

    /// Test constructor taking a raw slot count; public constructors take an
    /// insertion budget and inflate it via `capacity_for`.
    #[cfg(test)]
    pub(super) fn try_with_slots_and_reserve_fraction_and_hasher_in(
        slots: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryReserveError> {
        let geometry = ElasticGeometry::for_slots(slots, reserve_fraction)
            .ok_or(TryReserveError::CapacityOverflow)?;
        Self::try_from_geometry(&geometry, reserve_fraction, hash_builder, alloc)
    }
}
