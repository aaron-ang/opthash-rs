//! Per-level live counts whose settled inserts are counted late.
//!
//! A settled insert raises the table's placed count and leaves the live
//! count of the level it wrote as stored. [`Uncounted`] holds the placed
//! count the stored live counts cover, so the difference is the settled
//! level's uncounted inserts. A [`LiveCount`] gives no value without it.

use core::hash::{BuildHasher, Hash};
use core::ptr;

use allocator_api2::alloc::Allocator;

use super::ElasticTable;
use super::level::Level;
use crate::raw::arena::SlotEntry;

/// A level's live entries as stored: the settled level's lacks the settled
/// inserts since the last [`Uncounted::count_into`].
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub(super) struct LiveCount(u32);

impl LiveCount {
    /// Counts one live entry turned into a tombstone, which raises
    /// `tombstones` by one. The stored count of the settled level may pass
    /// below zero here, and comes back with its uncounted inserts.
    ///
    /// The two counts are the halves of one 64-bit value, tombstones low,
    /// which a target with registers that wide moves by one subtraction;
    /// the live count is the high half, where passing below zero borrows
    /// from nothing.
    ///
    /// The entry was live, so `tombstones` is below the level's slots and
    /// cannot carry into the live count. The callers assert that bound,
    /// which takes the level.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) fn entomb_one(&mut self, tombstones: &mut u32) {
        let both = u64::from(*tombstones) | u64::from(self.0) << 32;
        let both = both.wrapping_sub(u64::from(u32::MAX));
        *tombstones = both as u32;
        self.0 = (both >> 32) as u32;
    }
}

/// The placed count every stored [`LiveCount`] covers.
#[derive(Clone, Copy, Default)]
pub(super) struct Uncounted {
    covered: usize,
}

impl Uncounted {
    /// Stored counts that cover a table at `placed`.
    #[inline]
    pub(super) fn none_at(placed: usize) -> Self {
        Self { covered: placed }
    }

    /// The settled inserts of a table at `placed` that no stored count
    /// holds, all of them into the settled level.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) fn pending(self, placed: usize) -> u32 {
        // A level holds fewer than `u32::MAX` slots.
        (placed - self.covered) as u32
    }

    /// The live entries of the level `stored` counts, in a table at
    /// `placed`. `settled` tells the settled level from the others.
    #[inline]
    pub(super) fn live(self, placed: usize, stored: LiveCount, settled: bool) -> u32 {
        if settled {
            stored.0.wrapping_add(self.pending(placed))
        } else {
            stored.0
        }
    }

    /// Moves the uncounted inserts of a table at `placed` into the settled
    /// level's stored count.
    #[inline]
    pub(super) fn count_into(&mut self, placed: usize, settled: &mut LiveCount) {
        settled.0 = settled.0.wrapping_add(self.pending(placed));
        self.covered = placed;
    }

    /// Counts an insert that raises the placed count by one into `stored`.
    #[inline]
    pub(super) fn count_one(&mut self, stored: &mut LiveCount) {
        stored.0 = stored.0.wrapping_add(1);
        self.covered += 1;
    }

    /// Follows a placed count that fell by one with a stored count.
    #[inline]
    pub(super) fn uncover_one(&mut self) {
        self.covered -= 1;
    }
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Live entries.
    #[inline]
    pub(super) fn live(&self) -> usize {
        self.placed - self.stale_membership()
    }

    /// Live entries of `level`, one of this table's.
    #[inline]
    pub(super) fn live_in(&self, level: &Level<SlotEntry<K, V>>) -> u32 {
        let settled = ptr::eq(level, self.settled_level);
        let live = self
            .uncounted
            .live(self.placed, level.counters().len, settled);
        debug_assert!(live <= level.capacity, "a live count fell below zero");
        live
    }

    /// Moves the settled inserts into `settled_level`'s stored live count,
    /// ahead of a change to the placed count or to the settled level that
    /// is not a settled insert.
    pub(super) fn count_settled(&mut self) {
        if self.uncounted.pending(self.placed) != 0 {
            // SAFETY: an insert goes uncounted only into the settled level
            // of an open gate, which `reopen_settled` set to one of the
            // levels. A generation swap moves the uncounted inserts with
            // their levels and leaves the pointer on them.
            let counters = unsafe { (*self.settled_level).counters_mut() };
            self.uncounted.count_into(self.placed, &mut counters.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LiveCount;

    #[test]
    fn entombing_moves_each_count_by_one_at_every_edge() {
        let edges = [0, 1, 2, u32::MAX / 2, u32::MAX - 1, u32::MAX];
        for live in edges {
            for tombstones in edges {
                if tombstones == u32::MAX {
                    continue;
                }
                let mut count = LiveCount(live);
                let mut entombed = tombstones;
                count.entomb_one(&mut entombed);
                assert_eq!(count.0, live.wrapping_sub(1));
                assert_eq!(entombed, tombstones + 1);
            }
        }
    }
}
