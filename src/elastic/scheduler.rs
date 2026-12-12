//! Paper batches and the settled-insert gate over the live count.

use core::mem;

use alloc::boxed::Box;

use super::level::Level;

/// Schedule paper batches and allocation-epoch boundaries.
///
/// The active batch is a function of the live count alone: batch `i` covers
/// positions in `[batch_ends[i-1], batch_ends[i])`, the prefix-sum test the
/// scalar oracle applies, so under deletion it tracks occupancy rather than
/// an insert tally.
///
/// It also counts removals, in the word next to the gate a removal closes:
/// `repr(C)` keeps the two adjacent, so a removal writes both together. It
/// also keeps the gate first, next to the placed count an insert reads with
/// it.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct BatchScheduler {
    /// Exclusive bound of the cached batch's settled inserts, on the table's
    /// placed count: the lower of `batch_end` and `settled_limit` plus the
    /// removals the placed count still holds, or less where the
    /// [`SettledPlan`](super::settled::SettledPlan) it opened on ends sooner, or zero since a removal or
    /// a re-sync. Every path that lowers the table's live count or changes
    /// those removals, and every insert that is not a settled one, closes it
    /// through [`Self::note_removal`] or [`Self::close`], or re-syncs the
    /// batch, and only the table raises it, to a plan's end and no further
    /// than [`Self::reopened_end`], so a placed count under this bound is a
    /// live count inside the cached batch that only settled inserts reached
    /// since the gate opened.
    pub(super) settled_end: usize,
    /// Removals the table's filter still tolerates, counted down from
    /// [`membership::refresh_deletes`](crate::membership::refresh_deletes) less one, so the removal that
    /// spends the last one takes it negative as a signed count: maintenance
    /// is due then, and the test is its sign bit. A scan's removals may take
    /// it further down before the scan can settle.
    deletes_left: usize,
    /// Live count below which [`ElasticTable::settled_level_slot`](super::ElasticTable::settled_level_slot) can place: the
    /// table's insertion limit, or zero where [`settled_limit()`](super::settled::settled_limit) rules a
    /// settled insert out.
    pub(super) settled_limit: usize,
    /// `batch_ends[current_batch_index - 1]`, or zero for the first batch.
    batch_start: usize,
    /// `batch_ends[current_batch_index]`, or `usize::MAX` for an empty plan.
    pub(super) batch_end: usize,
    /// Cumulative quota through each batch: the exclusive `len` bound at
    /// which the batch ends. Zero-quota batches repeat the previous end.
    pub(super) batch_ends: Box<[usize]>,
    pub(super) current_batch_index: usize,
}

const _: () = assert!(
    mem::offset_of!(BatchScheduler, settled_end) == 0
        && mem::offset_of!(BatchScheduler, deletes_left) == size_of::<usize>()
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BatchTarget {
    Bootstrap,
    LevelPair(usize),
}

impl BatchScheduler {
    pub(crate) fn new(batch_plan: &[usize], settled_limit: usize, delete_budget: usize) -> Self {
        let mut total = 0_usize;
        let batch_ends = batch_plan
            .iter()
            .map(|&quota| {
                total = total.saturating_add(quota);
                total
            })
            .collect::<Box<[usize]>>();
        let mut scheduler = Self {
            batch_ends,
            current_batch_index: 0,
            batch_start: 0,
            batch_end: usize::MAX,
            settled_limit,
            deletes_left: Self::countdown_start(delete_budget),
            settled_end: 0,
        };
        scheduler.reset();
        scheduler
    }

    /// The cached batch is current for the live entries of a table at
    /// `placed`, and their count is below the settled limit. One compare,
    /// which [`Self::note_removal`] keeps sound for a live count that falls
    /// back under the cached batch.
    #[inline]
    pub(super) fn settles(&self, placed: usize) -> bool {
        placed < self.settled_end
    }

    /// Records a removal: counts it and closes the settled gate, whatever
    /// the live count, with no test of where the count fell.
    #[inline]
    pub(super) fn note_removal(&mut self) {
        self.deletes_left = self.deletes_left.wrapping_sub(1);
        self.settled_end = 0;
    }

    /// Closes the settled gate for a change of the placed count that is not
    /// a counted removal.
    #[inline]
    pub(super) fn close(&mut self) {
        self.settled_end = 0;
    }

    /// Starts the removal countdown over from `budget`. The removals a
    /// placed count holds change with it, so the gate closes.
    #[inline]
    pub(super) fn rearm(&mut self, budget: usize) {
        self.deletes_left = Self::countdown_start(budget);
        self.close();
    }

    /// Removals reached the budget the countdown started from.
    #[inline]
    pub(super) fn maintenance_is_due(&self) -> bool {
        self.deletes_left.cast_signed() < 0
    }

    /// One more removal makes [`Self::maintenance_is_due`].
    #[inline]
    pub(super) fn next_removal_is_due(&self) -> bool {
        self.deletes_left.wrapping_sub(1).cast_signed() < 0
    }

    /// Removals counted since the countdown started from `budget`.
    #[inline]
    pub(super) fn removed(&self, budget: usize) -> usize {
        Self::countdown_start(budget).wrapping_sub(self.deletes_left)
    }

    /// Where a countdown of `budget` removals starts: one under the budget,
    /// so the last of them leaves it negative. A table with no budget holds
    /// no key to remove.
    #[inline]
    fn countdown_start(budget: usize) -> usize {
        budget.wrapping_sub(1)
    }

    /// Reopens a closed gate while the cached batch still covers the live
    /// entries of a table at `placed`, `removed` of which have left, and
    /// reports whether that table settles.
    #[cfg(test)]
    fn reopen(&mut self, placed: usize, removed: usize) -> bool {
        if let Some(end) = self.reopened_end(placed, removed) {
            self.settled_end = end;
        }
        self.settles(placed)
    }

    /// The highest bound the gate may reopen to: `None` while the cached
    /// batch does not cover the live entries.
    #[inline]
    pub(super) fn reopened_end(&self, placed: usize, removed: usize) -> Option<usize> {
        self.covers(placed - removed)
            .then(|| self.batch_end.min(self.settled_limit) + removed)
    }

    /// Counts an insert into one of `level`'s tombstones. In a level past
    /// its cleanup threshold it also leaves no live count covered or
    /// settled, so the next insert re-syncs off the settled path.
    #[cold]
    #[inline(never)]
    pub(super) fn reuse_tombstone<T>(&mut self, level: &mut Level<T>) {
        // The threshold is at least half the level, a cheaper test.
        if level.tombstones() > level.capacity / 2 && level.needs_cleanup() {
            self.batch_end = 0;
            self.settled_end = 0;
        }
        level.counters_mut().tombstones -= 1;
    }

    /// [`Self::reopen`] on a copy: whether an insert into that table
    /// settles.
    #[cfg(test)]
    pub(super) fn would_settle(&self, placed: usize, removed: usize) -> bool {
        self.clone().reopen(placed, removed)
    }

    /// [`Self::target`] on a copy, for assertions through a shared borrow.
    #[cfg(test)]
    pub(super) fn target_at(&self, len: usize) -> BatchTarget {
        self.clone().target(len)
    }

    /// Distinguish bootstrap placement from the level pair for later batches,
    /// for a table holding `len` live entries. Re-syncs the cached batch when
    /// `len` has left its window; the common case is two compares.
    #[inline]
    pub(super) fn target(&mut self, len: usize) -> BatchTarget {
        if !self.covers(len) {
            self.sync(len);
        }
        self.cached_target()
    }

    /// The cached batch is the one a table holding `len` live entries is in.
    #[inline]
    pub(super) fn covers(&self, len: usize) -> bool {
        len < self.batch_end && len >= self.batch_start
    }

    /// The target of the cached batch, which may trail `len` until the next
    /// [`Self::target`] re-syncs it.
    #[inline]
    pub(super) fn cached_target(&self) -> BatchTarget {
        if self.current_batch_index == 0 {
            BatchTarget::Bootstrap
        } else {
            BatchTarget::LevelPair(self.current_batch_index - 1)
        }
    }

    /// Move the cached window to the batch covering `len`. Zero-quota batches
    /// are never selected because their window is empty. Beyond the last end,
    /// the last batch stays active.
    #[cold]
    #[inline(never)]
    pub(super) fn sync(&mut self, len: usize) {
        let ends = &self.batch_ends;
        if ends.is_empty() {
            return;
        }
        let index = ends.partition_point(|&end| end <= len).min(ends.len() - 1);
        self.current_batch_index = index;
        self.batch_start = if index == 0 { 0 } else { ends[index - 1] };
        self.batch_end = ends[index];
        self.settled_end = 0;
    }

    /// Reset batch progress after resize or clear.
    #[inline]
    pub(crate) fn reset(&mut self) {
        self.sync(0);
    }
}
