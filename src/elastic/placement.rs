//! The paper's insertion cases and the vacancy search they run.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use crate::exact::probe::{self, PreparedElasticProbe};
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::control;

use super::ElasticTable;
use super::level::Level;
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

#[cfg(test)]
impl ExactPlacement {
    /// Paper position of the chosen slot, `elastic_phi(level + 1, probe)`.
    pub(super) fn phi(self) -> u128 {
        probe::elastic_phi(self.level as u128 + 1, u128::from(self.paper_probe))
            .expect("an Elastic placement has a query position")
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
    /// A trace without deletes gets here only when the bootstrap level has
    /// no room, or when case 2 finds none in the next level.
    pub(super) fn choose_slot_on_other_targets(
        &self,
        probe: PreparedElasticProbe,
        target: BatchTarget,
    ) -> Option<(ExactPlacement, &Level<SlotEntry<K, V>>)> {
        let has_room = |level: usize| self.levels.get(level).is_some_and(|l| l.has_room(l.live()));
        let pairs = self.levels.len().saturating_sub(1);
        core::iter::once(BatchTarget::Bootstrap)
            .chain((0..pairs).map(BatchTarget::LevelPair))
            .filter(|&candidate| candidate != target)
            .filter(|&candidate| match candidate {
                BatchTarget::Bootstrap => has_room(0),
                BatchTarget::LevelPair(current) => has_room(current) || has_room(current + 1),
            })
            .find_map(|candidate| self.choose_slot(probe, candidate))
    }

    /// [`Self::choose_slot_with`] searching the key's own probes.
    pub(super) fn choose_slot(
        &self,
        probe: PreparedElasticProbe,
        target: BatchTarget,
    ) -> Option<(ExactPlacement, &Level<SlotEntry<K, V>>)> {
        self.choose_slot_with(target, |region, budget| {
            self.first_vacancy(probe, region, budget)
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
            },
            BatchTarget::LevelPair(current) => {
                let next = current.checked_add(1)?;
                let [current_level, next_level] = self.levels.get(current..=next)? else {
                    return None;
                };
                let free_next = next_level.free_slots(next_level.live());
                let current_low = current_level.low(current_level.live());
                let next_low = free_next.saturating_mul(4) <= next_level.capacity();

                if current_low {
                    PlacementCase {
                        level: next,
                        region: next_level,
                        budget: u64::MAX,
                        fallback: None,
                    }
                } else if next_low {
                    PlacementCase {
                        level: current,
                        region: current_level,
                        budget: u64::MAX,
                        fallback: None,
                    }
                } else {
                    // Not low, so the level has a free slot.
                    let budget = probe::elastic_level_probe_budget(
                        current_level.capacity - current_level.live(),
                        current_level.capacity,
                        self.reserve_fraction.exponent(),
                        ELASTIC_PROBE_BUDGET_C,
                    );
                    PlacementCase {
                        level: current,
                        region: current_level,
                        budget,
                        fallback: Some(next),
                    }
                }
            }
        })
    }

    /// Chooses `target`'s slot for a new key, with the level it is in.
    /// `first_vacancy(level, budget)` yields the first free slot among
    /// `level`'s first `budget` probes and the one-based probe that reached
    /// it. A level without [`Level::has_room`] is not searched, and one with
    /// it has a free slot, which its probes reach within its capacity since
    /// they are a permutation of its slots. A budget past the capacity so
    /// searches the same probes as the capacity.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn choose_slot_with(
        &self,
        target: BatchTarget,
        first_vacancy: impl Fn(&Level<SlotEntry<K, V>>, u64) -> Option<(usize, u64)>,
    ) -> Option<(ExactPlacement, &Level<SlotEntry<K, V>>)> {
        let PlacementCase {
            mut level,
            mut region,
            mut budget,
            mut fallback,
        } = self.placement_case(target)?;
        // One search site serves every case, so the search inlines once.
        let (slot, paper_probe) = loop {
            if region.has_room(region.live())
                && let Some(found) = first_vacancy(region, budget)
            {
                break found;
            }
            level = fallback.take()?;
            region = self.levels.get(level)?;
            budget = u64::MAX;
        };
        let placement = ExactPlacement {
            level,
            slot,
            paper_probe,
        };
        Some((placement, region))
    }

    /// The first free slot among `region`'s first `budget` probes, in probe
    /// order, with the one-based probe that reached it.
    pub(super) fn first_vacancy(
        &self,
        probe: PreparedElasticProbe,
        region: &Level<SlotEntry<K, V>>,
        budget: u64,
    ) -> Option<(usize, u64)> {
        let index_shift = region.index_shift();
        debug_assert!(index_shift < u64::BITS);
        // SAFETY: the shift is `probe::elastic_index_shift` of the
        // capacity, below the word width.
        unsafe { core::hint::assert_unchecked(index_shift < u64::BITS) };
        let sequence = probe.sequence(self.fold_multiplier);
        let (mut word, word_step) = sequence.run_words(region.sequence_run);
        let mut remaining = budget;
        while remaining != 0 {
            let slot = probe::shifted_elastic_index(word, index_shift);
            // SAFETY: the level's shift maps the index into its capacity.
            let control = unsafe { region.control_at(slot) };
            if control::is_free(control) {
                return Some((slot, budget - remaining + 1));
            }
            word = word.wrapping_add(word_step);
            remaining -= 1;
        }
        None
    }
}
