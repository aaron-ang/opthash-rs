//! The entry count, the head's placements left, and the delete countdown.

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
        self.entries_base - self.head_left - self.uncounted_deletes()
    }

    /// Deletes since the counts were last settled, which the entry,
    /// stale-filter and epoch counts have yet to see.
    #[inline]
    pub(super) fn uncounted_deletes(&self) -> usize {
        self.settle_armed.wrapping_sub(self.settle_left)
    }

    /// The bound on the tombstones, with the uncounted deletes in it.
    #[cfg(test)]
    pub(super) fn tombstone_bound(&self) -> usize {
        self.refreshed_deletes.wrapping_add(self.stale_membership())
    }

    #[cfg(test)]
    pub(super) fn stale_membership(&self) -> usize {
        self.stale_membership + self.uncounted_deletes()
    }

    /// Counts one delete. `true` once the counters need settling.
    #[inline]
    pub(super) fn count_delete(&mut self) -> bool {
        // Never below zero: every caller settles at zero, which leaves at
        // least one.
        debug_assert_ne!(self.settle_left, 0);
        self.settle_left -= 1;
        self.settle_left == 0
    }

    /// Sets the entry count, and with it [`Self::head_left`]. Also restores
    /// that word after a change to the shape, moves the uncounted deletes
    /// into the counts they belong to, and sets [`Self::settle_left`] to the
    /// deletes that cannot yet reach the threshold of
    /// [`Self::refresh_stale_membership`].
    pub(super) fn set_entries(&mut self, entries: usize) {
        let deletes = self.uncounted_deletes();
        if deletes != 0 {
            self.stale_membership = self.stale_membership.saturating_add(deletes);
            self.epoch.note_deletes(deletes);
        }
        self.head_left = self.shape.head_insertions().saturating_sub(entries);
        self.entries_base = entries + self.head_left;
        let left = membership::refresh_deletes(self.shape.max_insertions)
            .saturating_sub(self.stale_membership);
        self.settle_left = left + 1;
        self.settle_armed = left + 1;
    }

    /// [`Self::set_entries`] at the count the table has.
    pub(super) fn settle_counts(&mut self) {
        self.set_entries(self.entries());
    }
}
