//! Inserts of absent keys: the general path, recovery, and the entry write.

use core::hash::{BuildHasher, Hash};
use core::mem::MaybeUninit;

use allocator_api2::alloc::Allocator;

use crate::epoch::EpochTransition;
use crate::exact::probe;
use crate::map;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::config::INITIAL_CAPACITY;
use crate::raw::control::{self, CTRL_EMPTY, CTRL_TOMBSTONE};

use super::level::{self, MAX_LEVELS};
use super::metadata::LaneRead;
use super::placement::ExactPlacement;
use super::route::{PreparedElasticRoute, QUERY_POSITION_CAP, QUERY_PROBE_LIMIT};
use super::scheduler::BatchTarget;
use super::settled::SettledSlot;
use super::{EXCEPTIONAL_PLACEMENT_FLAG, ElasticTable, HIGH_WATER_FLAGS, WALK_UNRESOLVED_FLAG};

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Post-lookup insert for a key known to be absent. Returns the chosen
    /// slot so the caller can borrow into it without re-probing.
    #[inline]
    pub(super) fn insert_for_vacant_entry(
        &mut self,
        key: K,
        value: V,
        key_hash: u64,
    ) -> (usize, usize) {
        let prepared = PreparedElasticRoute::new(key_hash);
        let key_fingerprint = control::control_fingerprint_low(key_hash);
        self.insert_absent(key, value, prepared, key_fingerprint)
    }

    /// [`Self::insert_for_vacant_entry`] of a prepared key: a settled
    /// insert, reopening the gate for it where it may open, or else the
    /// general one.
    fn insert_absent(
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
        if let Some(placement) = self.choose_slot::<true>(prepared.probe, target) {
            let open_to = self.scheduler.settled_end;
            let location = self.place_new_entry(key, value, prepared, key_fingerprint, placement);
            self.keep_settled(open_to);
            location
        } else {
            let location =
                self.place_after_target_failure(key, value, prepared, key_fingerprint, target);
            self.reopen_settled();
            location
        }
    }

    /// [`map::TableBackend::insert`] off its common path: a key the walk
    /// left unresolved, or an absent key without a settled slot. It tells
    /// the two apart itself, so its callers pass the same arguments and
    /// share one call.
    #[inline(never)]
    pub(super) fn insert_slow(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> Option<V> {
        let filter = self.route_filter(prepared);
        if filter.maybe_present && self.walk_ends_unresolved() {
            let level_mask = filter.expanded_level_mask();
            let found = self.find_by_general_schedule(
                &key,
                prepared,
                level_mask,
                key_fingerprint,
                |level, slot, _| (level, slot),
            );
            if let Some(location) = found {
                return Some(map::TableBackend::replace_value(self, location, value));
            }
        }
        self.insert_absent(key, value, prepared, key_fingerprint);
        None
    }

    /// [`map::TableBackend::insert`] of an absent key the open gate's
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

    /// [`Self::place_unique`](crate::raw::rebuild::Rebuildable::place_unique) of a key the cached batch's target has no
    /// slot for. Kept out of line, and deriving the key's route again, so
    /// the rebuild's loop holds a single target attempt and nothing for
    /// this one.
    #[cold]
    #[inline(never)]
    pub(super) fn place_unique_off_target(
        &mut self,
        entry: SlotEntry<K, V>,
        key_hash: u64,
    ) -> bool {
        let prepared = PreparedElasticRoute::new(key_hash);
        let key_fingerprint = control::control_fingerprint_low(key_hash);
        let target = self.scheduler.cached_target();
        if let Some(placement) = self.choose_slot_on_other_targets(prepared.probe, target) {
            self.place_new_entry(entry.key, entry.value, prepared, key_fingerprint, placement);
            false
        } else {
            self.place_exceptional_entry(entry.key, entry.value, prepared, key_fingerprint);
            true
        }
    }

    /// Places a key whose active batch target has no slot: another target,
    /// then [`Self::place_after_recovery`]. Kept out of line
    /// so the common path inlines as a single target attempt.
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
        if let Some(placement) = self.choose_slot_on_other_targets(prepared.probe, target) {
            return self.place_new_entry(key, value, prepared, key_fingerprint, placement);
        }
        // An epoch that already placed outside its probe routes failed its
        // own rebuild; another would cost O(n) per insert without helping.
        if self.probe_high_water & EXCEPTIONAL_PLACEMENT_FLAG != 0 {
            self.epoch.note_placement_recovery();
            return self.place_exceptional_entry(key, value, prepared, key_fingerprint);
        }
        self.place_after_recovery(key, value, prepared, key_fingerprint)
    }

    /// Places a key no target has a slot for: a same-size rebuild, which
    /// moves the entries, then every target again, then exceptional
    /// placement. Out of line, so the failure that another target absorbs
    /// carries none of it.
    #[cold]
    #[inline(never)]
    fn place_after_recovery(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> (usize, usize) {
        self.resize_with_transition(self.total_slots, EpochTransition::PlacementRecovery);
        let target = self.scheduler.target(self.live());
        let placement = self
            .choose_slot::<false>(prepared.probe, target)
            .or_else(|| self.choose_slot_on_other_targets(prepared.probe, target));
        if let Some(placement) = placement {
            self.place_new_entry(key, value, prepared, key_fingerprint, placement)
        } else {
            self.place_exceptional_entry(key, value, prepared, key_fingerprint)
        }
    }

    /// Write a new entry and update placement and batch metadata.
    #[inline]
    pub(super) fn place_new_entry(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        placement: ExactPlacement,
    ) -> (usize, usize) {
        if placement.paper_probe > u64::from(self.levels[placement.level].scheduled_probes) {
            self.schedule_placement(placement);
        }
        // SAFETY: a placement names a slot of its level.
        let prev_ctrl = unsafe { self.levels[placement.level].control_at(placement.slot) };
        self.write_new_entry(
            key,
            value,
            prepared,
            key_fingerprint,
            placement.level,
            placement.slot,
            prev_ctrl,
        )
    }

    #[cold]
    pub(super) fn place_exceptional_entry(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> (usize, usize) {
        let (level, slot) = self
            .first_free_slot()
            .expect("Elastic insertion limit must leave a free slot");
        self.probe_high_water |= EXCEPTIONAL_PLACEMENT_FLAG | WALK_UNRESOLVED_FLAG;
        // SAFETY: the scan found `slot` within `level`.
        let prev_ctrl = unsafe { self.levels[level].control_at(slot) };
        self.write_new_entry(
            key,
            value,
            prepared,
            key_fingerprint,
            level,
            slot,
            prev_ctrl,
        )
    }

    fn first_free_slot(&self) -> Option<(usize, usize)> {
        self.levels
            .iter()
            .enumerate()
            .find_map(|(level_index, level)| {
                (0..level.capacity())
                    // SAFETY: `slot` ranges over the level's capacity.
                    .find(|&slot| control::is_free(unsafe { level.control_at(slot) }))
                    .map(|slot| (level_index, slot))
            })
    }

    /// Writes a new entry into the free slot `slot_idx` of `level_idx`.
    /// `prev_ctrl` is the control byte the caller found the slot free by.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn write_new_entry(
        &mut self,
        key: K,
        value: V,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        level_idx: usize,
        slot_idx: usize,
        prev_ctrl: u8,
    ) -> (usize, usize) {
        debug_assert!(level_idx < self.levels.len());
        let level = self.levels.level_ptr(level_idx);
        let read = self.route_filter(prepared).recording();
        // SAFETY: `level_ptr` checked the index, so the pointer is to a level.
        let found = unsafe {
            SettledSlot {
                level,
                control_bytes: (*level).ctrl_ptr,
                data: (*level).data_ptr,
                summary_bit: (*level).summary_bit(),
                slot: slot_idx,
                control: prev_ctrl,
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

    /// Extends the schedule to cover a placement outside the scheduled levels
    /// or past the probes its own level already holds.
    #[cold]
    #[inline(never)]
    fn schedule_placement(&mut self, placement: ExactPlacement) {
        let levels = u32::try_from(placement.level + 1).expect("Elastic level count fits u32");
        self.scheduled_levels = self.scheduled_levels.max(levels);
        self.extend_probe_schedule(placement.phi());
    }

    /// Brings every level up to `level` into the schedule, with its routes
    /// up to the high water reached so far.
    #[cfg(test)]
    pub(super) fn schedule_levels_through(&mut self, level: usize) {
        self.scheduled_levels = u32::try_from(level + 1).expect("Elastic level count fits u32");
        self.extend_probe_schedule(u128::from(self.probe_high_water & !HIGH_WATER_FLAGS));
    }

    /// Schedules every route of the scheduled levels up to `high_water`,
    /// or up to the high water reached so far where that is above it.
    pub(super) fn extend_probe_schedule(&mut self, high_water: u128) {
        assert!(
            high_water <= QUERY_POSITION_CAP,
            "Elastic query-position convention exhausted"
        );
        let prior_high_water = u64::from(self.probe_high_water & !HIGH_WATER_FLAGS);
        let high_water = u64::try_from(high_water)
            .expect("Elastic query cap fits u64")
            .max(prior_high_water);
        // A level's positions grow with its probe, so each level offers its
        // next unscheduled probe and the lowest position among them is the
        // next route in position order. A level with no probe left at or
        // below the high-water mark offers `u64::MAX`, above every position
        // it could offer: a coordinate the bounded encoder rejects lies past
        // the cap too.
        let position = |level: usize, paper_probe: u64| {
            let paper_level = u32::try_from(level + 1).expect("Elastic level count fits u32");
            probe::elastic_phi_bounded(paper_level, paper_probe)
                .filter(|&phi| phi <= high_water)
                .unwrap_or(u64::MAX)
        };
        // Level zero's first probe is the direct slot, which every lookup
        // reads before it walks the schedule.
        let is_route =
            |level: usize, logical_probe_index: u64| level != 0 || logical_probe_index != 0;
        let levels = &self.levels[..self.scheduled_levels as usize];
        let mut probes = [0; MAX_LEVELS];
        let mut next = [u64::MAX; MAX_LEVELS];
        // The probes of a level new to the schedule lie among the positions
        // it already holds up to the prior high water.
        let mut inside = 0;
        for (level, region) in levels.iter().enumerate() {
            probes[level] = u64::from(region.scheduled_probes);
            next[level] = position(level, probes[level] + 1);
            if next[level] <= prior_high_water {
                inside += (probes[level]..QUERY_PROBE_LIMIT)
                    .take_while(|&probe| position(level, probe + 1) <= prior_high_water)
                    .filter(|&probe| is_route(level, probe))
                    .count();
            }
        }
        let routes = core::iter::from_fn(|| {
            loop {
                let (level, &phi) = next[..levels.len()]
                    .iter()
                    .enumerate()
                    .min_by_key(|&(_, &phi)| phi)
                    .filter(|&(_, &phi)| phi != u64::MAX)?;
                let logical_probe_index = probes[level];
                probes[level] += 1;
                next[level] = position(level, probes[level] + 1);
                if is_route(level, logical_probe_index) {
                    assert!(
                        logical_probe_index < QUERY_PROBE_LIMIT,
                        "Elastic query-probe convention exhausted"
                    );
                    return Some((level, logical_probe_index, phi));
                }
            }
        });
        self.probe_schedule.extend(levels, inside, routes);
        for (region, probes) in self.levels[..self.scheduled_levels as usize]
            .iter_mut()
            .zip(probes)
        {
            region.scheduled_probes = u16::try_from(probes).expect("Elastic probe count fits u16");
        }
        self.probe_high_water = (self.probe_high_water & HIGH_WATER_FLAGS)
            | u32::try_from(high_water).expect("Elastic query cap fits u32");
    }
}
