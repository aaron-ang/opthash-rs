//! Removals, the delete countdown, and delete maintenance.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;
use equivalent::Equivalent;

use crate::epoch::EpochTransition;
use crate::map;
use crate::membership;
use crate::raw::control;

use super::ElasticTable;
use super::level::{self, Level};
use super::live_count::Uncounted;
use super::lookup::{self, ScheduleSearch};
use super::route::PreparedElasticRoute;

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Starts the delete countdown over at the same live count. The placed
    /// count moves with it, so the settled gate closes.
    pub(super) fn rearm_deletes(&mut self) {
        self.count_settled();
        self.placed = self.live();
        self.uncounted = Uncounted::none_at(self.placed);
        self.scheduler
            .rearm(membership::refresh_deletes(self.max_insertions));
    }

    /// Departed keys reached [`membership::refresh_deletes`], so the deletes
    /// since the last maintenance pay for a pass over the live entries.
    #[inline]
    pub(super) fn maintenance_is_due(&self) -> bool {
        self.scheduler.maintenance_is_due()
    }

    /// Deletes since the filter was last recorded from the live entries.
    /// They are also the deletes the epoch has not counted yet.
    pub(super) fn stale_membership(&self) -> usize {
        self.scheduler
            .removed(membership::refresh_deletes(self.max_insertions))
    }

    /// [`map::TableBackend::take`] with the removed pair handed through
    /// `project`. Both ways off the common path leave before anything is
    /// written and end in one call that returns the answer itself, so the
    /// removal keeps nothing across it.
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
            lookup::unlikely_path();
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
        let (slot, entry, control) = match walked {
            ScheduleSearch::Hit(hit) if !self.scheduler.next_removal_is_due() => hit,
            ScheduleSearch::Absent => return None,
            ScheduleSearch::Hit(_) | ScheduleSearch::Unresolved => {
                return self.take_off_schedule(key, hash, key_fingerprint, project);
            }
        };
        self.scheduler.note_removal();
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

    /// [`Self::take_as`] by location: for a key the walk left unresolved,
    /// and for the removal that makes delete maintenance due, which walks
    /// to its key again.
    #[cold]
    #[inline(never)]
    fn take_off_schedule<Q, R>(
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
        let location = if self.walk_ends_unresolved() {
            let filter = self.route_filter(prepared);
            self.find_unresolved(key, prepared, key_fingerprint, filter, |level, slot, _| {
                (level, slot)
            })?
        } else {
            self.find_by_exact_schedule(
                key,
                prepared,
                |_| key_fingerprint,
                |level, slot, _| (level, slot),
            )?
        };
        let (key, value) = map::TableBackend::remove(self, location);
        Some(project(key, value))
    }

    /// Same-size cleanup when a level passed its tombstone threshold;
    /// otherwise a filter refresh. The cleanup rebuilds the filter too, so
    /// the two never stack.
    ///
    /// A single removal runs this only once [`Self::maintenance_is_due`], so
    /// removals alone rebuild at most once per capacity's worth of deletes.
    /// Tombstones cost a removal nothing and a present key's lookup nothing;
    /// the insert that reuses one in a level past its threshold asks for the
    /// cleanup through [`BatchScheduler::reuse_tombstone`](super::scheduler::BatchScheduler::reuse_tombstone).
    #[cold]
    #[inline(never)]
    pub(super) fn maintain_after_deletes(&mut self) {
        if self.levels.iter().any(Level::needs_cleanup) {
            self.resize_with_transition(self.total_slots, EpochTransition::TombstoneCleanup);
        } else {
            self.refresh_membership();
        }
    }
}
