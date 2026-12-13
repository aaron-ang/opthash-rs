//! Construction, resize, and the reset after a clear.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use super::head::{HEAD_ENTRIES, HeadLevel};
use super::shape::FunnelShape;
use super::storage::FunnelGeneration;
use super::{FunnelTable, head, storage};
use crate::ReserveFraction;
use crate::epoch::{EpochState, EpochTransition};
use crate::error::{TryBuildError, TryReserveError};
use crate::exact::probe::{self, FunnelPrf};
use crate::raw::arena::ArenaSlots;
use crate::raw::rebuild;

/// Initial probe seed.
pub(super) const FUNNEL_PROBE_SEED: u64 = probe::WYHASH_DEFAULT_SECRET[3];
/// Added to the probe seed by each placement-recovery rebuild, which also
/// draws the fold multiplier afresh; see [`FunnelPrf::reseeded`].
pub(super) const FUNNEL_RESEED_STEP: u64 = probe::WYHASH_DEFAULT_SECRET[0];

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    pub(super) fn try_from_shape(
        shape: FunnelShape,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryReserveError> {
        let (arena, storage, membership) = storage::try_allocate_storage(&shape, &alloc)?;
        let mut table = Self {
            head: [HeadLevel::UNWRITTEN; HEAD_ENTRIES],
            entries_base: 0,
            head_left: 0,
            head_lanes: shape.head_lanes(),
            shape,
            storage,
            reserve_fraction,
            hash_builder,
            alloc,
            arena,
            epoch: EpochState::initial(),
            exceptional_placement: false,
            walk_unmatched: false,
            prf: FunnelPrf::new(FUNNEL_PROBE_SEED),
            membership,
            stale_membership: 0,
            refreshed_deletes: 0,
            settle_left: 1,
            settle_armed: 1,
        };
        head::write_head_levels(&mut table.head, &table.shape, &table.storage);
        table.set_entries(0);
        table.set_exceptional_placement(false);
        Ok(table)
    }

    pub(super) fn try_with_insert_budget(
        capacity: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryBuildError> {
        if reserve_fraction.exponent() < 3 {
            return Err(TryBuildError::FunnelExponentBelowMinimum {
                reserve_exponent: reserve_fraction.exponent(),
                minimum: 3,
            });
        }
        let shape = FunnelShape::for_insert_budget(capacity, reserve_fraction)?;
        Self::try_from_shape(shape, reserve_fraction, hash_builder, alloc).map_err(Into::into)
    }

    /// Resets controls, counters, and the filter once no slot holds a value.
    pub(super) fn reset_after_clear(&mut self) {
        self.storage.clear_all_controls();
        // SAFETY: the storage holds `shape.slots` control bytes, and every
        // entry was dropped.
        unsafe { self.shape.reset_ordinary_controls(self.storage.ctrl_ptr()) };
        self.settle_counts();
        self.refreshed_deletes = 0;
        self.set_exceptional_placement(false);
        // Before the counts, which arm the next settle from the filter's
        // stale count.
        self.clear_membership();
        self.set_entries(0);
    }

    pub(super) fn resize_with_transition(&mut self, slots: usize, transition: EpochTransition) {
        let shape = FunnelShape::from_slots(slots, self.reserve_fraction)
            .expect("compatible Funnel resize geometry");
        let (padded, n) = (shape.slots, shape.n);
        if self.try_resize_to(shape, transition).is_err() {
            let layout =
                storage::funnel_layout::<K, V>(padded, n).expect("constructed Funnel layout");
            allocator_api2::alloc::handle_alloc_error(layout.layout)
        }
    }

    /// Moves every entry into fresh storage for `shape`. A placement-recovery
    /// rebuild also redraws the probe seed. Each key is hashed in place
    /// before its entry is copied, and the old storage is freed only after
    /// the last copy, so `Err` or a panicking hasher leaves the table as the
    /// last finished rebuild left it.
    ///
    /// An entry the rebuild places outside its walk without sharing its
    /// hash with an entry of that walk is one a fresh draw may place, so the
    /// table redraws: at the same size once, then growing with each further
    /// draw. A shrink's redraw grows no larger than the slots the table had
    /// before it. Such a redraw is best-effort: if it would grow past that
    /// bound or its shape or allocation fails, the committed rebuild stands,
    /// and lookups reach the displaced entry outside its walk.
    pub(super) fn try_resize_to(
        &mut self,
        shape: FunnelShape,
        mut transition: EpochTransition,
    ) -> Result<(), TryReserveError> {
        let mut redraw = transition == EpochTransition::PlacementRecovery;
        let shrink_bound = (shape.n < self.shape.n).then_some(self.shape.n);
        let prf = if redraw {
            self.prf.reseeded(FUNNEL_RESEED_STEP)
        } else {
            self.prf
        };
        let mut generation = FunnelGeneration::try_allocate(shape, prf, &self.alloc)?;
        loop {
            let displaced = rebuild::rebuild(self, generation)?;
            self.refreshed_deletes = 0;
            self.epoch.start_epoch(transition, redraw || displaced);
            if !displaced || self.displaced_share_hashes() {
                return Ok(());
            }
            let slots = if redraw {
                self.next_growth_slots(self.entries())
            } else {
                Some(self.shape.n)
            };
            let next = slots
                .filter(|&slots| shrink_bound.is_none_or(|bound| slots <= bound))
                .and_then(|slots| FunnelShape::from_slots(slots, self.reserve_fraction).ok())
                .and_then(|shape| {
                    let prf = self.prf.reseeded(FUNNEL_RESEED_STEP);
                    FunnelGeneration::try_allocate(shape, prf, &self.alloc).ok()
                });
            let Some(next) = next else {
                return Ok(());
            };
            generation = next;
            redraw = true;
            transition = EpochTransition::PlacementRecovery;
        }
    }
}
