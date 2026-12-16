//! Removals, the delete countdown, and delete maintenance.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;
use equivalent::Equivalent;

use crate::map;
use crate::membership;
use crate::raw::control;
use crate::raw::hint;

use super::ElasticTable;
use super::level;
use super::route::PreparedElasticRoute;

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Starts the delete countdown over.
    pub(super) fn rearm_deletes(&mut self) {
        self.scheduler
            .rearm(membership::refresh_deletes(self.max_insertions));
    }

    #[inline]
    pub(super) fn live(&self) -> usize {
        self.len
    }

    /// Counts a removal in the live count and the delete countdown.
    #[inline]
    pub(super) fn note_removal(&mut self) {
        self.len -= 1;
        self.scheduler.note_removal();
    }

    /// Deletes since the filter was last recorded from the live entries.
    /// They are also the deletes the epoch has not counted yet.
    pub(super) fn stale_membership(&self) -> usize {
        self.scheduler
            .removed(membership::refresh_deletes(self.max_insertions))
    }

    /// [`map::TableBackend::take`] with the removed pair handed through
    /// `project`. The removal that makes delete maintenance due leaves
    /// before anything is written and ends in one call that returns the
    /// answer itself, so the removal keeps nothing across it.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn take_as<Q, R>(
        &mut self,
        key: &Q,
        hash: u64,
        project: impl Fn(K, V) -> R,
    ) -> Option<R>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        let prepared = PreparedElasticRoute::new(hash);
        let filter = self.route_filter(prepared);
        if !filter.maybe_present {
            // A removal mostly names a key the table holds.
            hint::cold_path();
            return None;
        }
        let read = filter.read;
        let key_fingerprint = control::control_fingerprint_low(hash);
        let walked = self.walk_schedule(
            key,
            prepared,
            key_fingerprint,
            filter,
            |_, slot, entry, control| (slot, entry, control),
        );
        let (slot, entry, control) = walked?;
        if self.scheduler.next_removal_is_due() {
            return self.take_by_location(key, hash, key_fingerprint, project);
        }
        self.note_removal();
        // SAFETY: the walk hands on an occupied slot of one of this table's
        // levels, which `&mut self` borrows alone. The tombstone below keeps
        // the entry from being read again.
        let removed = unsafe { entry.read() };
        // SAFETY: `control` is that level's control bytes, which the table
        // owns and may write, and `slot` indexes them. The sentinel's are
        // never handed on: they match no fingerprint.
        unsafe { control.cast_mut().add(slot).write(control::CTRL_TOMBSTONE) };
        // SAFETY: `control` is the control bytes of one of this table's
        // levels, which its counters precede, and `&mut self` borrows them
        // alone.
        unsafe { (*level::level_counters(control.cast_mut())).remove_one() };
        debug_assert!(
            self.levels
                .iter()
                .all(|level| level.tombstones() <= level.capacity),
            "a level counts more tombstones than it has slots"
        );
        // SAFETY: the filter read the key's lane with the key present, and
        // nothing has recorded a key since.
        unsafe { self.forget_membership(read) };
        Some(project(removed.key, removed.value))
    }

    /// [`Self::take_as`] by location, for the removal that makes delete
    /// maintenance due, which walks to its key again.
    #[cold]
    #[inline(never)]
    fn take_by_location<Q, R>(
        &mut self,
        key: &Q,
        hash: u64,
        key_fingerprint: u8,
        project: impl Fn(K, V) -> R,
    ) -> Option<R>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        let prepared = PreparedElasticRoute::new(hash);
        let location = self.find_by_exact_schedule(
            key,
            prepared,
            |_| key_fingerprint,
            |level, slot, _| (level, slot),
        )?;
        let (key, value) = map::TableBackend::remove(self, location);
        Some(project(key, value))
    }

    /// Same-size cleanup when a level passed its tombstone threshold;
    /// otherwise a filter refresh. The cleanup rebuilds the filter too, so
    /// the two never stack.
    ///
    /// A single removal runs this only once [`BatchScheduler::maintenance_is_due`](super::scheduler::BatchScheduler::maintenance_is_due), so
    /// removals alone rebuild at most once per capacity's worth of deletes.
    /// Tombstones cost a removal nothing and a present key's lookup nothing;
    /// the insert that reuses one in a level past its threshold asks for the
    /// cleanup through [`BatchScheduler::reuse_tombstone`](super::scheduler::BatchScheduler::reuse_tombstone).
    #[cold]
    #[inline(never)]
    pub(super) fn maintain_after_deletes(&mut self) {
        if !self.clean_up_tombstones() {
            self.refresh_membership();
        }
    }
}
