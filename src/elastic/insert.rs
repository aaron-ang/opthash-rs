//! Inserts of absent keys: the general path and the entry write.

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
use super::settled::SettledSlot;

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// [`TableBackend::insert_for_vacant`](crate::map::TableBackend::insert_for_vacant) of a prepared key: a settled
    /// insert, reopening the gate for it where it may open, or else the
    /// general one. Returns the chosen slot so the caller can borrow into it
    /// without re-probing.
    #[inline]
    pub(super) fn insert_absent(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> (usize, usize) {
        if self.scheduler.settles(self.placed) || self.reopen_settled() {
            // SAFETY: the gate is open.
            let found = unsafe {
                self.settled_level_slot(prepared.probe)
                    .or_else(|| self.settled_fallback_slot(prepared.probe))
            };
            if let Some(found) = found {
                // SAFETY: the settled search returns one of this table's levels.
                let level = unsafe { found.level.offset_from_unsigned(self.levels.as_ptr()) };
                let slot = found.slot;
                let read = self.route_filter(prepared).recording();
                // SAFETY: the settled search returns a free slot of that
                // level with the level's words.
                unsafe {
                    self.write_new_entry_at::<false>(key, value, key_fingerprint, found, read);
                }
                return (level, slot);
            }
        }
        self.insert_for_vacant_entry_prepared(key, value, prepared, key_fingerprint)
    }

    pub(super) fn insert_for_vacant_entry_prepared(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> (usize, usize) {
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
        let target = self.scheduler.cached_target();
        // The write closes the gate; the next insert finds it open again
        // where it may be.
        if let Some(placement) = self.choose_slot(prepared.probe, target) {
            let open_to = self.scheduler.settled_end;
            let location =
                self.place_new_entry::<true>(key, value, prepared, key_fingerprint, placement);
            self.keep_settled(open_to);
            location
        } else {
            let location =
                self.place_after_target_failure(key, value, prepared, key_fingerprint, target);
            self.reopen_settled();
            location
        }
    }

    /// [`TableBackend::insert`](crate::map::TableBackend::insert) of an
    /// absent key without a settled slot, kept out of line.
    #[inline(never)]
    pub(super) fn insert_slow(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> Option<V> {
        self.insert_absent(key, value, prepared, key_fingerprint);
        None
    }

    /// [`TableBackend::insert`](crate::map::TableBackend::insert) of an absent key the open gate's
    /// [`Self::settled_level_slot`] found no slot for: into the plan's
    /// fallback level, or else the general insert.
    ///
    /// # Safety
    ///
    /// As for [`Self::settled_level_slot`].
    #[inline(never)]
    pub(super) unsafe fn insert_unsettled(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) {
        // SAFETY: the caller's contract.
        if let Some(found) = unsafe { self.settled_fallback_slot(prepared.probe) } {
            let read = self.route_filter(prepared).recording();
            // SAFETY: the settled search returns one of this table's levels
            // with its words, and a free slot of it with its control byte.
            unsafe { self.write_new_entry_at::<false>(key, value, key_fingerprint, found, read) };
            return;
        }
        self.insert_for_vacant_entry_prepared(key, value, prepared, key_fingerprint);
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
        self.place_new_entry::<false>(entry.key, entry.value, prepared, key_fingerprint, placement);
    }

    /// Places a key whose active batch target has no slot on another
    /// target. Kept out of line so the common path inlines as a single
    /// target attempt.
    #[cold]
    #[inline(never)]
    fn place_after_target_failure(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        target: BatchTarget,
    ) -> (usize, usize) {
        let placement = self.place_on_other_target(prepared, target);
        self.place_new_entry::<true>(key, value, prepared, key_fingerprint, placement)
    }

    /// [`Self::choose_slot_on_other_targets`] of a key `target` has no slot
    /// for, below the insertion limit. The levels' halves of their reserves
    /// add up to no more than the table's reserve, so some level then has
    /// [`Level::has_room`](super::level::Level::has_room). Bootstrap reaches
    /// level zero and the pair that ends at a deeper level reaches it or a
    /// shallower one with room, and a search runs through a level's slots.
    fn place_on_other_target(
        &self,
        prepared: PreparedElasticRoute,
        target: BatchTarget,
    ) -> ExactPlacement {
        self.choose_slot_on_other_targets(prepared.probe, target)
            .expect("a level with room takes the key on some target")
    }

    /// Write a new entry and update placement and batch metadata. `EXTEND`
    /// rebuilds the schedule over a probe past its level's scheduled ones;
    /// a table rebuild leaves that to its end.
    #[inline]
    pub(super) fn place_new_entry<const EXTEND: bool>(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        placement: ExactPlacement,
    ) -> (usize, usize) {
        if placement.paper_probe > u64::from(self.levels[placement.level].scheduled_probes) {
            self.schedule_placement::<EXTEND>(placement);
        }
        self.write_new_entry(
            key,
            value,
            prepared,
            key_fingerprint,
            placement.level,
            placement.slot,
        )
    }

    /// Writes a new entry into the free slot `slot_idx` of `level_idx`.
    #[inline]
    fn write_new_entry(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        level_idx: usize,
        slot_idx: usize,
    ) -> (usize, usize) {
        debug_assert!(level_idx < self.levels.len());
        let level = self.levels.level_ptr(level_idx);
        // SAFETY: callers pass a slot of the level.
        let control = unsafe { self.levels[level_idx].control_at(slot_idx) };
        let read = self.route_filter(prepared).recording();
        // SAFETY: `level_ptr` checked the index, so the pointer is to a level.
        let found = unsafe {
            SettledSlot {
                level,
                control_bytes: (*level).ctrl_ptr,
                data: (*level).data_ptr,
                summary_bit: (*level).summary_bit(),
                slot: slot_idx,
                control,
            }
        };
        // SAFETY: callers pass a free slot of the level they found it in.
        unsafe { self.write_new_entry_at::<false>(key, value, key_fingerprint, found, read) };
        // Not a settled insert: it may change the fill or the scheduled
        // probes the settled plan was made for.
        self.scheduler.close();
        (level_idx, slot_idx)
    }

    /// [`Self::write_new_entry`] for a level by address, which leaves the
    /// settled gate as it is.
    ///
    /// # Safety
    ///
    /// `found` names one of this table's levels, derived from their
    /// pointer, with that level's pointers and summary bit, a free slot of
    /// it and the slot's control byte. `read` is the key's, as
    /// [`Self::route_filter`] reads it now.
    ///
    /// `SETTLED` leaves the insert out of the level's stored live count,
    /// for a slot of `settled_level` alone.
    #[allow(clippy::needless_pass_by_value)]
    #[inline]
    pub(super) unsafe fn write_new_entry_at<const SETTLED: bool>(
        &mut self,
        key: K,
        value: V,
        key_fingerprint: u8,
        found: SettledSlot<K, V>,
        read: LaneRead,
    ) {
        let SettledSlot {
            level,
            control_bytes,
            data,
            summary_bit,
            slot,
            control,
        } = found;
        // SAFETY: the caller's contract.
        unsafe { self.record_membership_over(summary_bit, read) };
        debug_assert!(control::is_free(control));
        // SAFETY: the caller's contract: the slot is a free one of the
        // level these pointers are of, whose counters sit ahead of its
        // control bytes, and `&mut self` borrows the arena alone.
        // `key_fingerprint` is an occupied control byte.
        unsafe {
            debug_assert_eq!(control, *control_bytes.add(slot));
            data.add(slot)
                .write(MaybeUninit::new(SlotEntry { value, key }));
            control_bytes.add(slot).write(key_fingerprint);
            if !SETTLED {
                self.uncounted
                    .count_one(&mut (*level::level_counters(control_bytes)).len);
            }
        }
        self.placed += 1;
        // A free slot that is not empty is a tombstone, which differs from
        // an empty one in this bit. Last, so the call sits after every
        // store of the common path.
        const { assert!(CTRL_EMPTY & CTRL_TOMBSTONE == 0) };
        if control & CTRL_TOMBSTONE != 0 {
            // SAFETY: the caller's contract.
            self.scheduler.reuse_tombstone(unsafe { &mut *level });
        }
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
