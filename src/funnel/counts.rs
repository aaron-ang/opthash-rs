//! The entry count and the delete countdown.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use super::FunnelTable;
use crate::membership;

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    #[inline]
    pub(super) fn entries(&self) -> usize {
        self.len
    }

    /// [`Self::settle_left`] as the counts were last settled: the deletes
    /// that keep [`Self::stale_membership`] at or below the threshold of
    /// [`Self::refresh_stale_membership`], and one more. Every write to the
    /// stale count or the shape settles the counts before it and arms the
    /// countdown after it, so this is the value the countdown started from.
    #[inline]
    fn settle_armed(&self) -> usize {
        membership::refresh_deletes(self.shape.max_insertions).saturating_sub(self.stale_membership)
            + 1
    }

    /// Deletes since the counts were last settled, which the stale-filter,
    /// tombstone and epoch counts have yet to see.
    #[inline]
    pub(super) fn uncounted_deletes(&self) -> usize {
        self.settle_armed() - self.settle_left
    }

    /// The bound on the tombstones, with the uncounted deletes in it.
    #[cfg(test)]
    pub(super) fn tombstone_bound(&self) -> usize {
        self.tombstones.wrapping_add(self.uncounted_deletes())
    }

    #[cfg(test)]
    pub(super) fn stale_membership(&self) -> usize {
        self.stale_membership + self.uncounted_deletes()
    }

    /// Counts one delete. `true` once the counts need settling.
    #[inline]
    pub(super) fn count_delete(&mut self) -> bool {
        self.len -= 1;
        // Never below zero: every caller settles at zero, which leaves at
        // least one.
        debug_assert_ne!(self.settle_left, 0);
        self.settle_left -= 1;
        self.settle_left == 0
    }

    /// Moves the uncounted deletes into the counts they belong to, then
    /// arms the countdown.
    pub(super) fn settle_counts(&mut self) {
        let deletes = self.uncounted_deletes();
        if deletes != 0 {
            self.stale_membership = self.stale_membership.saturating_add(deletes);
            self.tombstones = self.tombstones.wrapping_add(deletes);
            self.epoch.note_deletes(deletes);
        }
        self.arm_settle();
    }

    /// Arms the countdown from the stale count and the shape, once the
    /// deletes before are counted.
    pub(super) fn arm_settle(&mut self) {
        self.settle_left = self.settle_armed();
    }
}
