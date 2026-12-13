//! Inserts of absent keys: the paper's insertion case and the entry write.

use core::hash::{BuildHasher, Hash};
use core::mem::MaybeUninit;

use allocator_api2::alloc::Allocator;

use crate::epoch::EpochTransition;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::config::INITIAL_CAPACITY;
use crate::raw::control::{self, CTRL_EMPTY, CTRL_TOMBSTONE};

use super::ElasticTable;
use super::level;
use super::metadata::LaneRead;
use super::placement::ExactPlacement;
use super::route::PreparedElasticRoute;
use super::scheduler::BatchTarget;

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Inserts an absent key, whose filter read is `read`, where the paper's
    /// insertion case for the batch of the live count places it. Returns the
    /// chosen slot so the caller can borrow into it without re-probing.
    #[inline]
    pub(super) fn insert_new(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        read: LaneRead,
    ) -> (usize, usize) {
        let mut read = read;
        // The batches end at or below the insertion limit, so a live count
        // the cached batch covers is below it.
        if !self.scheduler.covers(self.live()) {
            read = self.enter_insert_batch(prepared);
        }
        debug_assert!(self.live() < self.max_insertions);
        let target = self.scheduler.cached_target();
        let placement = match self.choose_slot(prepared.probe, target) {
            Some(placement) => placement,
            None => self.place_on_other_target(prepared, target),
        };
        self.place_new_entry::<true>(key, value, key_fingerprint, placement, read)
    }

    /// Grows a table at its insertion limit, then moves the scheduler to the
    /// batch of the live count. Returns the key's filter read again, since
    /// either may rebuild the filter.
    #[cold]
    #[inline(never)]
    fn enter_insert_batch(&mut self, prepared: PreparedElasticRoute) -> LaneRead {
        if self.live() >= self.max_insertions {
            let new_cap = if self.total_slots == 0 {
                INITIAL_CAPACITY
            } else {
                self.total_slots.saturating_mul(2)
            };
            self.resize_with_transition(new_cap, EpochTransition::Growth);
        }
        if !self.scheduler.covers(self.live()) {
            self.enter_batch();
        }
        self.route_filter(prepared).recording()
    }

    /// [`Self::place_unique`](crate::raw::rebuild::Rebuildable::place_unique)
    /// of a key the cached batch's target has no slot for. Kept out of line,
    /// and deriving the key's route again, so the rebuild's loop holds a
    /// single target attempt and nothing for this one.
    #[cold]
    #[inline(never)]
    pub(super) fn place_unique_off_target(&mut self, entry: SlotEntry<K, V>, key_hash: u64) {
        let prepared = PreparedElasticRoute::new(key_hash);
        let key_fingerprint = control::control_fingerprint_low(key_hash);
        let target = self.scheduler.cached_target();
        let placement = self.place_on_other_target(prepared, target);
        let read = self.route_filter(prepared).recording();
        self.place_new_entry::<false>(entry.key, entry.value, key_fingerprint, placement, read);
    }

    /// [`Self::choose_slot_on_other_targets`] of a key `target` has no slot
    /// for, below the insertion limit. The levels' halves of their reserves
    /// add up to no more than the table's reserve, so some level then has
    /// [`Level::has_room`](super::level::Level::has_room). Bootstrap reaches
    /// level zero and the pair that ends at a deeper level reaches it or a
    /// shallower one with room, and a search runs through a level's slots.
    /// Kept out of line so an insert inlines a single target attempt.
    #[cold]
    #[inline(never)]
    fn place_on_other_target(
        &self,
        prepared: PreparedElasticRoute,
        target: BatchTarget,
    ) -> ExactPlacement {
        self.choose_slot_on_other_targets(prepared.probe, target)
            .expect("a level with room takes the key on some target")
    }

    /// Writes a new entry where `placement` puts it and records it over the
    /// key's filter read `read`. `EXTEND` rebuilds the schedule over a probe
    /// past its level's scheduled ones; a table rebuild leaves that to its
    /// end.
    #[inline]
    pub(super) fn place_new_entry<const EXTEND: bool>(
        &mut self,
        key: K,
        value: V,
        key_fingerprint: u8,
        placement: ExactPlacement,
        read: LaneRead,
    ) -> (usize, usize) {
        let ExactPlacement {
            level: level_idx,
            slot,
            paper_probe,
        } = placement;
        if paper_probe > u64::from(self.levels[level_idx].scheduled_probes) {
            self.schedule_placement::<EXTEND>(placement);
        }
        let level = &self.levels[level_idx];
        let (control_bytes, data, summary_bit) =
            (level.ctrl_ptr, level.data_ptr, level.summary_bit());
        // SAFETY: the placement is a slot of the level.
        let control = unsafe { level.control_at(slot) };
        debug_assert!(control::is_free(control));
        // SAFETY: `read` is the key's, as the filter reads it now.
        unsafe { self.record_membership_over(summary_bit, read) };
        // SAFETY: the placement is a free slot of the level these pointers
        // are of, whose counters sit ahead of its control bytes, and
        // `&mut self` borrows the arena alone. `key_fingerprint` is an
        // occupied control byte.
        unsafe {
            data.add(slot)
                .write(MaybeUninit::new(SlotEntry { value, key }));
            control_bytes.add(slot).write(key_fingerprint);
            (*level::level_counters(control_bytes)).len += 1;
        }
        self.len += 1;
        // A free slot that is not empty is a tombstone, which differs from
        // an empty one in this bit. Last, so the call sits after every
        // store of the common path.
        const { assert!(CTRL_EMPTY & CTRL_TOMBSTONE == 0) };
        if control & CTRL_TOMBSTONE != 0 {
            self.scheduler.reuse_tombstone(&mut self.levels[level_idx]);
        }
        (level_idx, slot)
    }

    /// Extends the schedule over `placement`'s probe: its level's scheduled
    /// probes double until they reach it, up to the level's capacity.
    /// `EXTEND` as in [`Self::place_new_entry`].
    #[cold]
    #[inline(never)]
    fn schedule_placement<const EXTEND: bool>(&mut self, placement: ExactPlacement) {
        let region = &mut self.levels[placement.level];
        // The probe is one of the level's, so its power of two fits a `u32`.
        let probes = placement.paper_probe.next_power_of_two();
        region.scheduled_probes = u32::try_from(probes)
            .expect("a level's probes fit u32")
            .min(region.capacity);
        if EXTEND {
            self.probe_schedule.rebuild(&self.levels);
        }
    }
}
