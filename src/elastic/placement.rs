//! The paper's insertion cases and the vacancy search they run.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use crate::exact::probe::{self, PreparedElasticProbe};
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::control;

use super::ElasticTable;
use super::level::{GENERAL_REDUCTION, Level};
use super::route::LEVEL_PROBE_LIMIT;
use super::scheduler::BatchTarget;

/// The paper's constant `c` in the per-level probe budget
/// `c * min(log2(1/eps)^2, log2(1/delta))`; the paper only asks that it be
/// sufficiently large.
pub(super) const ELASTIC_PROBE_BUDGET_C: u32 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactPlacement {
    pub(super) level: usize,
    pub(super) slot: usize,
    /// One-based probe of `level` that reached the slot.
    pub(super) paper_probe: u64,
}

impl ExactPlacement {
    /// Paper position of the chosen slot, `elastic_phi(level + 1, probe)`;
    /// the lookup schedule is extended to cover it.
    pub(super) fn phi(self) -> u128 {
        let paper_level = u32::try_from(self.level + 1).expect("Elastic level count fits u32");
        probe::elastic_phi_bounded(paper_level, self.paper_probe)
            .map(u128::from)
            .expect("bounded Elastic query coordinate")
    }
}

/// One of the paper's insertion cases, resolved against a table's levels.
pub(super) struct PlacementCase<'a, K, V> {
    /// The level to search first.
    pub(super) level: usize,
    pub(super) region: &'a Level<SlotEntry<K, V>>,
    /// Probes of `level` to search.
    pub(super) budget: u64,
    /// The level to search when the budget finds no slot.
    pub(super) fallback: Option<usize>,
    /// `level` has no free slot by its counts, so no search of it finds one.
    full: bool,
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Retries placement on every other batch target, shallowest first.
    /// Batches follow the live count, so after deletes the active pair can be
    /// one that earlier batches filled while other levels have room again.
    /// A trace without deletes gets here only when a key's probes in its
    /// active pair all land on occupied slots.
    pub(super) fn choose_slot_on_other_targets(
        &self,
        probe: PreparedElasticProbe,
        target: BatchTarget,
    ) -> Option<ExactPlacement> {
        let has_room = |level: usize| {
            self.levels
                .get(level)
                .is_some_and(|l| l.free_slots(self.live_in(l)) > 0)
        };
        let pairs = self.levels.len().saturating_sub(1);
        core::iter::once(BatchTarget::Bootstrap)
            .chain((0..pairs).map(BatchTarget::LevelPair))
            .filter(|&candidate| candidate != target)
            .filter(|&candidate| match candidate {
                BatchTarget::Bootstrap => has_room(0),
                BatchTarget::LevelPair(current) => has_room(current) || has_room(current + 1),
            })
            .find_map(|candidate| self.choose_slot::<false>(probe, candidate))
    }

    /// [`Self::choose_slot_with`] searching the key's own probes.
    pub(super) fn choose_slot<const SKIP_FULL: bool>(
        &self,
        probe: PreparedElasticProbe,
        target: BatchTarget,
    ) -> Option<ExactPlacement> {
        self.choose_slot_with::<SKIP_FULL>(target, |level, budget| {
            self.first_vacancy(probe, level, budget)
        })
    }

    /// The paper's insertion case for `target`. A case that sets its level
    /// no probe bound searches it with the largest budget.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn placement_case(&self, target: BatchTarget) -> Option<PlacementCase<'_, K, V>> {
        // The paper's insertion cases, in order: Batch 0 fills level 0; then,
        // for the active pair, Case 2 (current nearly full) places in `next`,
        // Case 3 (next nearly full) in `current`, and Case 1 gives `current`
        // a bounded probe budget before falling back to `next`.
        Some(match target {
            BatchTarget::Bootstrap => PlacementCase {
                level: 0,
                region: self.levels.first()?,
                budget: u64::MAX,
                fallback: None,
                full: false,
            },
            BatchTarget::LevelPair(current) => {
                let next = current.checked_add(1)?;
                let [current_level, next_level] = self.levels.get(current..=next)? else {
                    return None;
                };
                let free_next = next_level.free_slots(self.live_in(next_level));
                let current_low = current_level.low(self.live_in(current_level));
                let next_low = free_next.saturating_mul(4) <= next_level.capacity();

                if current_low {
                    PlacementCase {
                        level: next,
                        region: next_level,
                        budget: u64::MAX,
                        fallback: None,
                        full: free_next == 0,
                    }
                } else if next_low {
                    PlacementCase {
                        level: current,
                        region: current_level,
                        budget: u64::MAX,
                        fallback: None,
                        full: false,
                    }
                } else {
                    // Not low, so the level has a free slot.
                    let budget = probe::elastic_level_probe_budget(
                        current_level.capacity - self.live_in(current_level),
                        current_level.capacity,
                        self.reserve_fraction.exponent(),
                        ELASTIC_PROBE_BUDGET_C,
                    );
                    PlacementCase {
                        level: current,
                        region: current_level,
                        budget,
                        fallback: Some(next),
                        full: false,
                    }
                }
            }
        })
    }

    /// Chooses `target`'s slot for a new key. `first_vacancy(level, budget)`
    /// yields the first free slot among `level`'s first `budget` probes and
    /// the one-based probe that reached it. `SKIP_FULL` answers for a level
    /// the case counts as full without searching it.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn choose_slot_with<const SKIP_FULL: bool>(
        &self,
        target: BatchTarget,
        first_vacancy: impl Fn(usize, u64) -> Option<(usize, u64)>,
    ) -> Option<ExactPlacement> {
        let PlacementCase {
            mut level,
            mut budget,
            mut fallback,
            full,
            ..
        } = self.placement_case(target)?;
        if SKIP_FULL && full {
            return None;
        }
        // One search site serves every case, so the search inlines once.
        let (slot, paper_probe) = loop {
            let limit = *LEVEL_PROBE_LIMIT.get(level)?;
            if let Some(found) = first_vacancy(level, budget.min(limit)) {
                break found;
            }
            level = fallback.take()?;
            budget = u64::MAX;
        };
        // Every vacancy search stops within `LEVEL_PROBE_LIMIT`, whose probes
        // all sit at positions up to `QUERY_POSITION_CAP`.
        Some(ExactPlacement {
            level,
            slot,
            paper_probe,
        })
    }

    /// The first free slot among `level`'s first `budget` probes, in probe
    /// order, with the one-based probe that reached it.
    fn first_vacancy(
        &self,
        probe: PreparedElasticProbe,
        level: usize,
        budget: u64,
    ) -> Option<(usize, u64)> {
        let region = self.levels.get(level)?;
        if region.index_shift() == GENERAL_REDUCTION {
            return self.first_vacancy_general(probe, level, budget);
        }
        // SAFETY: the level reduces by shift.
        unsafe { self.first_shifted_vacancy(probe, level, region, budget) }
    }

    /// [`Self::first_vacancy`] for a level that reduces by shift.
    ///
    /// # Safety
    ///
    /// `region` must be this table's `level`, and must not be marked
    /// [`GENERAL_REDUCTION`].
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) unsafe fn first_shifted_vacancy(
        &self,
        probe: PreparedElasticProbe,
        level: usize,
        region: &Level<SlotEntry<K, V>>,
        budget: u64,
    ) -> Option<(usize, u64)> {
        debug_assert!(core::ptr::eq(region, &raw const self.levels[level]));
        let index_shift = region.index_shift();
        debug_assert!(index_shift < u64::BITS);
        // SAFETY: a shift other than `GENERAL_REDUCTION` is
        // `probe::elastic_index_shift` of the capacity, below the word width.
        unsafe { core::hint::assert_unchecked(index_shift < u64::BITS) };
        let sequence = probe.sequence(self.fold_multiplier);
        let (mut word, word_step) = sequence.run_words(region.sequence_run);
        let mut remaining = budget;
        while remaining != 0 {
            let slot = probe::shifted_elastic_index(word, index_shift);
            // SAFETY: the caller's shift maps the index into the level's
            // capacity.
            let control = unsafe { region.control_at(slot) };
            if control::is_free(control) {
                return Some((slot, budget - remaining + 1));
            }
            word = word.wrapping_add(word_step);
            remaining -= 1;
        }
        None
    }

    /// [`Self::first_vacancy`] for a table whose levels need the general
    /// range reduction.
    #[inline(never)]
    pub(super) fn first_vacancy_general(
        &self,
        probe: PreparedElasticProbe,
        level: usize,
        budget: u64,
    ) -> Option<(usize, u64)> {
        (0..budget).find_map(|logical_index| {
            self.vacancy(level, probe, logical_index)
                .map(|slot| (slot, logical_index + 1))
        })
    }

    fn vacancy(
        &self,
        level: usize,
        probe: PreparedElasticProbe,
        logical_index: u64,
    ) -> Option<usize> {
        let slot = self.route_prepared(level, probe, logical_index)?;
        // SAFETY: `route_prepared` maps into the level's capacity.
        control::is_free(unsafe { self.levels[level].control_at(slot) }).then_some(slot)
    }
}
