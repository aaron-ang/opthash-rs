//! Construction, resize, batch entry, and the reset after a clear.

use core::hash::{BuildHasher, Hash};
use core::ptr;

use allocator_api2::alloc::Allocator;

use crate::ReserveFraction;
use crate::epoch::{EpochState, EpochTransition};
use crate::error::{TryBuildError, TryReserveError};
use crate::exact::probe;
use crate::raw::rebuild;

use super::ElasticTable;
use super::geometry::{self, ElasticGeometry};
use super::level::Level;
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
        let generation = ElasticGeneration::try_for(geometry, reserve_fraction, &alloc)?;
        Ok(Self::from_generation(
            generation,
            reserve_fraction,
            EpochState::initial(),
            hash_builder,
            alloc,
        ))
    }

    /// The table that holds `generation`, with the settled gate closed.
    pub(super) fn from_generation(
        generation: ElasticGeneration<K, V>,
        reserve_fraction: ReserveFraction,
        epoch: EpochState,
        hash_builder: S,
        alloc: A,
    ) -> Self {
        Self {
            arena: generation.arena,
            settled_level: ptr::null_mut(),
            fold_multiplier: probe::ELASTIC_FOLD_MULTIPLIER,
            probe_schedule: generation.probe_schedule,
            settled_fallback: ptr::null_mut(),
            membership: generation.membership,
            metadata_scale: generation.metadata_scale,
            metadata_words: generation.metadata_words,
            placed: generation.placed,
            scheduler: generation.scheduler,
            levels: generation.levels,
            total_slots: generation.total_slots,
            max_insertions: generation.max_insertions,
            epoch,
            reserve_fraction,
            probe_high_water: generation.probe_high_water,
            scheduled_levels: generation.scheduled_levels,
            uncounted: generation.uncounted,
            hash_builder,
            alloc,
        }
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
        self.clean_up_tombstones();
        self.scheduler.sync(self.live());
    }

    /// Runs a same-size cleanup epoch when a level passed its tombstone
    /// threshold, and reports whether it ran.
    pub(super) fn clean_up_tombstones(&mut self) -> bool {
        let due = self.levels.iter().any(Level::needs_cleanup);
        if due {
            self.resize_with_transition(self.total_slots, EpochTransition::TombstoneCleanup);
        }
        due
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
        let generation = ElasticGeneration::try_for(geometry, self.reserve_fraction, &self.alloc)?;
        let used_exceptional_placement = rebuild::rebuild(self, generation);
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
