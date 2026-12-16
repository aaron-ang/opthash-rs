//! Paper batches over the live count and the removal countdown.

use core::mem;

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::level::Level;
use crate::error::TryReserveError;

/// Schedule paper batches and allocation-epoch boundaries.
///
/// The active batch is a function of the live count alone: batch `i` covers
/// `[batch_ends[i-1], batch_ends[i])`, the scalar oracle's prefix-sum test,
/// so under deletion it tracks occupancy rather than an insert tally.
///
/// `repr(C)` keeps the removal countdown first, beside the table's live
/// count, which a removal moves with it, and the batch window next, which
/// an insert tests that count against.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct BatchScheduler {
    /// Removals the table's filter still tolerates, counted down from
    /// [`membership::refresh_deletes`](crate::membership::refresh_deletes) less one, so the removal that
    /// spends the last one takes it negative as a signed count: maintenance
    /// is due then, and the test is its sign bit. A scan's removals may take
    /// it further down before the scan can settle.
    deletes_left: usize,
    /// `batch_ends[current_batch_index - 1]`, or zero for the first batch.
    batch_start: usize,
    /// `batch_ends[current_batch_index]` less `batch_start`, or zero for an
    /// empty plan, which covers no live count. A width rather than an end,
    /// so the window test is one unsigned compare.
    batch_width: usize,
    /// Cumulative quota through each batch: the exclusive `len` bound at
    /// which the batch ends. Zero-quota batches repeat the previous end.
    pub(super) batch_ends: Box<[usize]>,
    pub(super) current_batch_index: usize,
}

const _: () = assert!(mem::offset_of!(BatchScheduler, deletes_left) == 0);

/// [`BatchScheduler::batch_ends`] of `batch_plan`'s quotas, or `Err` where
/// the allocator gives no room for them.
pub(super) fn try_batch_ends(batch_plan: &[usize]) -> Result<Box<[usize]>, TryReserveError> {
    let mut batch_ends = Vec::new();
    batch_ends
        .try_reserve_exact(batch_plan.len())
        .map_err(|_| TryReserveError::AllocError)?;
    let mut total = 0_usize;
    batch_ends.extend(batch_plan.iter().map(|&quota| {
        total = total.saturating_add(quota);
        total
    }));
    Ok(batch_ends.into_boxed_slice())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BatchTarget {
    Bootstrap,
    LevelPair(usize),
}

impl BatchScheduler {
    /// The scheduler of the batches whose ends [`try_batch_ends`] gave.
    pub(crate) fn new(batch_ends: Box<[usize]>, delete_budget: usize) -> Self {
        let mut scheduler = Self {
            batch_ends,
            current_batch_index: 0,
            batch_start: 0,
            batch_width: 0,
            deletes_left: Self::countdown_start(delete_budget),
        };
        scheduler.reset();
        scheduler
    }

    /// Counts a removal.
    #[inline]
    pub(super) fn note_removal(&mut self) {
        self.deletes_left = self.deletes_left.wrapping_sub(1);
    }

    /// Starts the removal countdown over from `budget`.
    #[inline]
    pub(super) fn rearm(&mut self, budget: usize) {
        self.deletes_left = Self::countdown_start(budget);
    }

    /// Removals reached the budget the countdown started from
    /// ([`membership::refresh_deletes`](crate::membership::refresh_deletes)),
    /// so the deletes since the last maintenance pay for a pass over the live
    /// entries.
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

    /// Counts an insert into one of `level`'s tombstones. In a level past
    /// its cleanup threshold it also leaves no live count covered, so the
    /// next insert re-syncs the batch, cleaning up first.
    #[cold]
    #[inline(never)]
    pub(super) fn reuse_tombstone<T>(&mut self, level: &mut Level<T>) {
        // The threshold is at least half the level, a cheaper test.
        if level.tombstones() > level.capacity / 2 && level.needs_cleanup() {
            self.batch_width = 0;
        }
        level.counters_mut().tombstones -= 1;
    }

    /// [`Self::target`] on a copy, for assertions through a shared borrow.
    #[cfg(test)]
    pub(super) fn target_at(&self, len: usize) -> BatchTarget {
        self.clone().target(len)
    }

    /// The batch target for a table holding `len` live entries, re-syncing
    /// the cached batch when `len` has left its window.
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
        len.wrapping_sub(self.batch_start) < self.batch_width
    }

    /// `batch_ends[current_batch_index]`.
    #[cfg(test)]
    pub(super) fn batch_end(&self) -> usize {
        self.batch_start + self.batch_width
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
        self.batch_width = ends[index] - self.batch_start;
    }

    /// Reset batch progress after resize or clear.
    #[inline]
    pub(crate) fn reset(&mut self) {
        self.sync(0);
    }
}
