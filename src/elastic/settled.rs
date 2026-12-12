//! The settled-insert gate: the plan it opens on and its vacancy search.

use core::hash::{BuildHasher, Hash};
use core::mem::MaybeUninit;
use core::ptr;

use allocator_api2::alloc::Allocator;

use crate::exact::probe::{self, PreparedElasticProbe};
use crate::membership::MembershipRegion;
use crate::raw::arena::SlotEntry;
use crate::raw::control;

use super::ElasticTable;
use super::level::{self, GENERAL_REDUCTION, Level, SETTLED_PROBE};
use super::metadata::SummaryBin;
use super::placement::PlacementCase;
use super::route::LEVEL_PROBE_LIMIT;
use super::scheduler::BatchTarget;

/// A free slot of a level, with the level's words a write of it reads.
pub(super) struct SettledSlot<K, V> {
    pub(super) level: *mut Level<SlotEntry<K, V>>,
    pub(super) control_bytes: *mut u8,
    pub(super) data: *mut MaybeUninit<SlotEntry<K, V>>,
    /// [`Level::summary_bit`] of `level`.
    pub(super) summary_bit: SummaryBin,
    pub(super) slot: usize,
    /// The slot's control byte.
    pub(super) control: u8,
}

/// [`BatchScheduler`](super::scheduler::BatchScheduler)'s settled limit for a table of `levels` that takes
/// `max_insertions` entries over `batches` batches and records its keys in
/// `membership`: zero unless level zero reduces by shift, every batch's
/// level pair lies inside `levels`, and the filter has a word to record in.
pub(super) fn settled_limit<T>(
    levels: &[Level<T>],
    batches: usize,
    membership: MembershipRegion,
    max_insertions: usize,
) -> usize {
    match levels.first() {
        Some(level)
            if level.index_shift() != GENERAL_REDUCTION
                && batches <= levels.len()
                && membership.words != 0 =>
        {
            max_insertions
        }
        _ => 0,
    }
}

/// The level and probe budget the paper's insertion case gives a table's next
/// new key, and how long they stay its choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SettledPlan {
    pub(super) level: usize,
    /// Probes of `level` to search, none past its scheduled ones. Not zero.
    pub(super) budget: u16,
    /// Probes of the level after `level` to search when those find no free
    /// slot, none past its scheduled ones and not zero: `Some` where the
    /// insertion case falls back to that level and `budget` is the whole of
    /// the case's own, so the search of `level` it ends is the case's.
    pub(super) fallback: Option<u16>,
    /// Exclusive bound on the placed count of the inserts the plan holds
    /// for, while each of them is a settled one.
    pub(super) end: usize,
}

/// The first free slot among the probes `settled` counts of `level`, in
/// probe order.
///
/// # Safety
///
/// `level` is a level of a table that is not marked
/// [`GENERAL_REDUCTION`], and `settled` is a [`settled_word`](level::settled_word) of it.
#[allow(clippy::inline_always)]
#[inline(always)]
pub(super) unsafe fn first_settled_vacancy<K, V>(
    sequence: probe::ElasticProbeSequence,
    level: *mut Level<SlotEntry<K, V>>,
    settled: u32,
) -> Option<SettledSlot<K, V>> {
    // SAFETY: the caller's contract.
    let (index_shift, control, data, run) = unsafe {
        (
            (*level).search.index_shift,
            (*level).ctrl_ptr,
            (*level).data_ptr,
            (*level).sequence_run,
        )
    };
    debug_assert!(index_shift < u64::BITS);
    // SAFETY: a shift other than `GENERAL_REDUCTION` is
    // `probe::elastic_index_shift` of the capacity, below the word width.
    unsafe { core::hint::assert_unchecked(index_shift < u64::BITS) };
    let (mut word, word_step) = sequence.run_words(run);
    let mut countdown = settled;
    loop {
        let slot = probe::shifted_elastic_index(word, index_shift);
        // SAFETY: the level's shift maps the index into its capacity.
        let byte = unsafe { control.add(slot).read() };
        if control::is_free(byte) {
            return Some(SettledSlot {
                level,
                control_bytes: control,
                data,
                summary_bit: level::settled_summary_bit(countdown),
                slot,
                control: byte,
            });
        }
        word = word.wrapping_add(word_step);
        let spent;
        (countdown, spent) = countdown.overflowing_sub(SETTLED_PROBE);
        if spent {
            return None;
        }
    }
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// [`Self::settled_level_slot`] with the level by index, for a table
    /// whose gate is closed too: the slot a settled insert would write once
    /// the gate reopened.
    #[cfg(test)]
    pub(super) fn settled_slot(&self, probe: PreparedElasticProbe) -> Option<(usize, usize, u8)> {
        let plan = self.settled_plan()?;
        let searches = [
            Some((plan.level, plan.budget)),
            plan.fallback.map(|budget| (plan.level + 1, budget)),
        ];
        searches.into_iter().flatten().find_map(|(index, budget)| {
            let level = &self.levels[index];
            // SAFETY: a plan's levels are those of a table that settles,
            // whose levels reduce by shift.
            let found = unsafe {
                first_settled_vacancy(
                    probe.sequence(self.fold_multiplier),
                    ptr::from_ref(level).cast_mut(),
                    level::settled_word(level.summary_bit(), budget),
                )
            }?;
            Some((index, found.slot, found.control))
        })
    }

    /// The plan the settled gate opens on, when the cached batch covers the
    /// live count, that count is below the settled limit, and the paper's
    /// insertion case for the batch has a scheduled probe to search in a
    /// level with a free slot.
    ///
    /// The case and its budget follow the fill of the batch's levels, which
    /// a settled insert raises in one of the plan's levels. The plan ends
    /// where that fill changes either: where the level a budgeted case
    /// searches comes down to half its reserve or to a free fraction with
    /// another budget, where the level it falls back to comes down to a
    /// quarter free, or where the level another case searches is full.
    /// Counting every insert against both levels ends it no later.
    pub(super) fn settled_plan(&self) -> Option<SettledPlan> {
        let end = self
            .scheduler
            .reopened_end(self.placed, self.stale_membership())?;
        let target = self.scheduler.cached_target();
        let (case, budget, fallback) = self.settled_case(target)?;
        let region = case.region;
        let free = region.capacity - self.live_in(region);
        let holds_for = match target {
            // The level a case searches without a bound stays the case's
            // while the other level of its pair keeps its fill.
            BatchTarget::LevelPair(current) if case.level == current => {
                // Not low, so above half the reserve.
                let until_low = free - region.half_reserve;
                if case.fallback.is_none() {
                    until_low
                } else {
                    until_low.min(probe::elastic_level_budget_run(
                        free,
                        region.capacity,
                        self.reserve_fraction.exponent(),
                    ))
                }
            }
            // Until the level is full.
            _ => free,
        };
        let holds_for = if fallback.is_some() {
            let next = &self.levels[case.level + 1];
            // Not a quarter free or less, the case's test of this level.
            holds_for.min(next.capacity - self.live_in(next) - next.capacity / 4)
        } else {
            holds_for
        };
        let end = end.min(self.placed.saturating_add(holds_for as usize));
        (self.placed < end).then_some(SettledPlan {
            level: case.level,
            budget,
            fallback,
            end,
        })
    }

    /// The paper's insertion case for `target` with the budget a settled
    /// search gives it, the case's own within the level's scheduled probes,
    /// and [`SettledPlan::fallback`]: `None` for a table whose levels do
    /// not reduce by shift, and where no probe is left to search.
    #[inline]
    pub(super) fn settled_case(
        &self,
        target: BatchTarget,
    ) -> Option<(PlacementCase<'_, K, V>, u16, Option<u16>)> {
        let case = self.placement_case(target)?;
        if case.region.index_shift() == GENERAL_REDUCTION {
            return None;
        }
        let budget = case.region.scheduled_probes;
        let budget = u16::try_from(case.budget).map_or(budget, |own| own.min(budget));
        if budget == 0 {
            return None;
        }
        let fallback = case.fallback.and_then(|next| {
            // What the general search gives the case's level.
            let own = case.budget.min(*LEVEL_PROBE_LIMIT.get(case.level)?);
            let scheduled = self.levels.get(next)?.scheduled_probes;
            (u64::from(budget) == own && scheduled != 0).then_some(scheduled)
        });
        Some((case, budget, fallback))
    }

    /// What an open gate holds of a plan with these searches: each level
    /// and its [`settled_word`](level::settled_word), the fallback's null and zero without one.
    pub(super) fn plan_words(
        &self,
        level: usize,
        budget: u16,
        fallback: Option<u16>,
    ) -> [(*const Level<SlotEntry<K, V>>, u32); 2] {
        let words = |index: usize, budget| {
            let level = &self.levels[index];
            (
                ptr::from_ref(level),
                level::settled_word(level.summary_bit(), budget),
            )
        };
        [
            words(level, budget),
            fallback.map_or((ptr::null(), 0), |budget| words(level + 1, budget)),
        ]
    }

    /// [`Self::plan_words`] of the plan the gate last opened on.
    ///
    /// # Safety
    ///
    /// The gate opened since the levels were last replaced.
    pub(super) unsafe fn open_words(&self) -> [(*const Level<SlotEntry<K, V>>, u32); 2] {
        let (level, fallback) = (self.settled_level, self.settled_fallback);
        // SAFETY: the caller's contract: the gate's levels are levels.
        unsafe {
            [
                (level.cast_const(), (*level).search.settled),
                if fallback.is_null() {
                    (ptr::null(), 0)
                } else {
                    (fallback.cast_const(), (*fallback).search.settled)
                },
            ]
        }
    }

    /// Reopens the gate a general insert closed, which stood open to `end`
    /// before it: on the plan it stood open on while the insertion case
    /// still names that plan's levels and budgets, and on a fresh plan
    /// otherwise.
    ///
    /// The insert raised the placed count and one level's fill by one, which
    /// the plan's bound counts against each of its levels.
    pub(super) fn keep_settled(&mut self, end: usize) {
        let removed = self.stale_membership();
        if self.placed < end && self.scheduler.covers(self.placed - removed) {
            let kept = self
                .settled_case(self.scheduler.cached_target())
                .is_some_and(|(case, budget, fallback)| {
                    // SAFETY: the gate stood open before the insert, which
                    // took `place_new_entry` and so kept the levels.
                    self.plan_words(case.level, budget, fallback) == unsafe { self.open_words() }
                });
            if kept {
                self.scheduler.settled_end = end;
                return;
            }
        }
        self.reopen_settled();
    }

    /// Opens the settled gate on [`Self::settled_plan`], and reports whether
    /// there is one.
    #[cold]
    #[inline(never)]
    pub(super) fn reopen_settled(&mut self) -> bool {
        let Some(plan) = self.settled_plan() else {
            return false;
        };
        self.count_settled();
        // Both levels by address before either write, so the writes reload
        // nothing of the table.
        let level = self.levels.level_ptr(plan.level);
        let fallback = match plan.fallback {
            Some(_) => self.levels.level_ptr(plan.level + 1),
            None => ptr::null_mut(),
        };
        // SAFETY: `level_ptr` checked each index, so the pointers are to
        // levels, which `&mut self` borrows alone.
        unsafe {
            (*level).search.settled = level::settled_word((*level).summary_bit(), plan.budget);
            if let Some(budget) = plan.fallback {
                (*fallback).search.settled = level::settled_word((*fallback).summary_bit(), budget);
            }
        }
        self.settled_level = level;
        self.settled_fallback = fallback;
        debug_assert_eq!(
            // SAFETY: the gate's levels were set just above.
            unsafe { self.open_words() },
            self.plan_words(plan.level, plan.budget, plan.fallback),
        );
        self.scheduler.settled_end = plan.end;
        true
    }

    /// The level and free slot [`Self::choose_slot`] gives a
    /// new key, with the level's words a write needs, when the plan the
    /// settled gate opened on finds a free slot among its probes. `None`
    /// leaves the insert to [`Self::insert_for_vacant_entry_prepared`].
    ///
    /// # Safety
    ///
    /// The settled gate is open: [`BatchScheduler::settles`](super::scheduler::BatchScheduler::settles) holds.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) unsafe fn settled_level_slot(
        &self,
        probe: PreparedElasticProbe,
    ) -> Option<SettledSlot<K, V>> {
        debug_assert!(self.scheduler.settles(self.placed));
        debug_assert_eq!(
            self.settled_plan()
                .map(|plan| self.plan_words(plan.level, plan.budget, plan.fallback)),
            // SAFETY: the gate is open.
            Some(unsafe { self.open_words() }),
            "the open gate's plan is the table's"
        );
        debug_assert!(self.metadata_scale != 0);
        // SAFETY: the scheduler settles only below the limit it was built
        // with, which `settled_limit` derives from the levels and the
        // filter built beside it: zero without a filter word, and a tail
        // with a word has a nonzero scale. A clone takes
        // the scheduler and builds a filter of the same capacity, and a
        // rebuild swaps both together.
        unsafe { core::hint::assert_unchecked(self.metadata_scale != 0) };
        let sequence = probe.sequence(self.fold_multiplier);
        let level = self.settled_level;
        // SAFETY: the gate is open, so `settled_level` and a
        // `settled_fallback` that is not null are the levels of the plan it
        // opened on, with that plan's countdowns: every path that replaces
        // the levels, changes a level's fill other than by a settled
        // insert, or changes a level's scheduled probes closes the gate. A
        // plan's levels reduce by shift.
        unsafe { first_settled_vacancy(sequence, level, (*level).search.settled) }
    }

    /// The first free slot `probe` reaches in the settled plan's fallback
    /// level, for a key [`Self::settled_level_slot`] found no slot for;
    /// `None` without such a level too.
    ///
    /// # Safety
    ///
    /// As for [`Self::settled_level_slot`].
    pub(super) unsafe fn settled_fallback_slot(
        &self,
        probe: PreparedElasticProbe,
    ) -> Option<SettledSlot<K, V>> {
        let fallback = self.settled_fallback;
        if fallback.is_null() {
            return None;
        }
        let sequence = probe.sequence(self.fold_multiplier);
        // SAFETY: as in `settled_level_slot`.
        unsafe { first_settled_vacancy(sequence, fallback, (*fallback).search.settled) }
    }
}
