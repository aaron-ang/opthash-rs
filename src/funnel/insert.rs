//! Inserts of absent keys: the general path, growth, recovery, and the entry write.

use core::hash::{BuildHasher, Hash};
use core::mem;

use allocator_api2::alloc::Allocator;

use super::filter::{FilterUnit, MembershipSlot, WideLevelBin};
use super::lookup::FoundLane;
use super::placement::VacantLane;
use super::shape::FunnelShape;
use super::{FunnelTable, filter};
use crate::epoch::EpochTransition;
use crate::map;
use crate::raw::arena::SlotEntry;
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::hint;

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Every insert of a key the filter recorded: the duplicate search,
    /// then the placement of an absent one. `levels` is the key's filter
    /// unit. Out of line so the common insert makes
    /// no call.
    ///
    /// The search is a lookup's. Whatever it does not settle is the last
    /// thing this function does and another function's work, so an insert
    /// that replaces a value keeps nothing across a call.
    #[inline(never)]
    pub(super) fn insert_general(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        levels: WideLevelBin,
    ) -> Option<V> {
        if self.wide_bucket {
            // Laid out after the narrow-bucket insert.
            hint::cold_path();
            return self.insert_general_wide(key, value, hash, levels);
        }
        self.insert_general_in::<false>(key, value, hash, levels)
    }

    /// [`Self::insert_general`] in a shape whose buckets are wider than a
    /// narrow group. Out of line, so the narrow-bucket insert keeps no frame
    /// for it.
    #[inline(never)]
    fn insert_general_wide(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        levels: WideLevelBin,
    ) -> Option<V> {
        self.insert_general_in::<true>(key, value, hash, levels)
    }

    /// [`Self::insert_general`] in a shape that is `WIDE_BUCKET` or not.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn insert_general_in<const WIDE_BUCKET: bool>(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        levels: WideLevelBin,
    ) -> Option<V> {
        match self.first_match_as(&key, self.prf.prepare(hash), levels, WIDE_BUCKET) {
            Ok(found) => {
                let mut entry = found.entry;
                // SAFETY: a `Found` names an initialized entry of this
                // table, which `&mut self` makes this call's alone.
                let stored = unsafe { &mut entry.as_mut().value };
                Some(mem::replace(stored, value))
            }
            Err(last) if self.unmatched_is_absent(last) => {
                self.insert_absent(key, value, hash);
                None
            }
            Err(_) => self.insert_past_head(key, value, hash),
        }
    }

    /// The rest of [`Self::insert_general`] for a key the first-match scan
    /// could not settle: the walk past the head finds it, or the placement
    /// walk places it.
    #[inline(never)]
    fn insert_past_head(&mut self, key: K, value: V, hash: u64) -> Option<V> {
        if let Some(lane) = self.find_past_head::<K, FoundLane>(&key, hash) {
            let slot = self.slot_of(lane);
            return Some(map::TableBackend::replace_value(self, slot, value));
        }
        self.insert_absent(key, value, hash);
        None
    }

    /// The common placement of a key the caller has proven absent: the
    /// first free slot of its walk in the levels of the head, in a shape of
    /// narrow buckets under the insertion limit. Returns that slot, or hands
    /// the pair back for [`Self::insert_absent`]. Calls nothing, so its
    /// caller keeps nothing across a call for it. `membership` is the key's
    /// filter location and `unit` the filter unit there, with no write to
    /// the table since it was read.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn try_insert_absent_in_head(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        membership: MembershipSlot,
        unit: FilterUnit,
    ) -> Result<usize, (K, V)> {
        // A forced exhaustion is the whole walk's to take.
        #[cfg(test)]
        if super::tests::forced_exhaustions_left() != 0 {
            return Err((key, value));
        }
        if self.placed >= self.shape.max_insertions || self.wide_bucket {
            return Err((key, value));
        }
        let probe = self.prf.prepare(hash);
        let Some(lane) = self.narrow_head_vacancy(probe) else {
            return Err((key, value));
        };
        #[cfg(test)]
        super::tests::count_walk();
        // SAFETY: the walk just found the lane, and the unit was read at
        // the key's filter location, with no write since either.
        unsafe { self.place_new_entry(lane, key, value, membership, unit, probe.fingerprint()) };
        Ok(self.slot_of(lane.ctrl))
    }

    /// Places a key the caller has proven absent, after the growth the
    /// table is due, and returns its slot: the first free slot of its
    /// placement walk. Out of line, and the last thing its callers do.
    #[inline(never)]
    pub(super) fn insert_absent(&mut self, key: K, value: V, hash: u64) -> usize {
        if self.placed >= self.shape.max_insertions {
            self.make_room_for_insert();
        }
        if self.wide_bucket {
            // Laid out after the narrow-bucket insert.
            hint::cold_path();
            return if self.wide_group() {
                self.insert_absent_wide::<GROUP_SIZE, false>(key, value, hash)
            } else {
                self.insert_absent_wide::<NARROW_GROUP_SIZE, true>(key, value, hash)
            };
        }
        self.insert_absent_in::<NARROW_GROUP_SIZE, false>(key, value, hash)
    }

    /// [`Self::insert_absent_in`] in a shape whose buckets are wider than a
    /// narrow group. Out of line, so the narrow-bucket insert keeps one copy
    /// of the walk, which no branch on the width enters.
    #[inline(never)]
    fn insert_absent_wide<const LANES: usize, const MULTI_GROUP: bool>(
        &mut self,
        key: K,
        value: V,
        hash: u64,
    ) -> usize {
        self.insert_absent_in::<LANES, MULTI_GROUP>(key, value, hash)
    }

    /// The placement of [`Self::insert_absent`] past its growth, in a shape
    /// whose bucket class `LANES` and `MULTI_GROUP` name; see
    /// [`Self::search_vacancy_in`].
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn insert_absent_in<const LANES: usize, const MULTI_GROUP: bool>(
        &mut self,
        key: K,
        value: V,
        hash: u64,
    ) -> usize {
        // Past the growth, which changes the probe seed and the filter
        // geometry.
        let probe = self.prf.prepare(hash);
        let membership = self.membership_slot(hash);
        let Some(lane) = self.search_vacancy_in::<LANES, MULTI_GROUP>(probe) else {
            return self.place_after_exhausted_walk(key, value, hash, membership);
        };
        let unit = self.membership_gate_at(membership).unit;
        // SAFETY: the walk just found the lane, and the unit was read at
        // the key's filter location, with no write since either.
        unsafe { self.place_new_entry(lane, key, value, membership, unit, probe.fingerprint()) };
        self.slot_of(lane.ctrl)
    }

    /// Writes an absent key and its value to the free slot `lane`, records
    /// the key in the filter, and counts it.
    ///
    /// # Safety
    ///
    /// `lane` is a free slot of the table's storage, which nothing has
    /// replaced since the lane was found. `unit` is the filter unit at
    /// `membership`, with no write to the filter since it was read.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) unsafe fn place_new_entry(
        &mut self,
        lane: VacantLane<SlotEntry<K, V>>,
        key: K,
        value: V,
        membership: MembershipSlot,
        unit: FilterUnit,
        key_fingerprint: u8,
    ) {
        #[cfg(debug_assertions)]
        {
            use crate::raw::arena::ArenaSlots;
            use crate::raw::control;

            let slot = self.slot_of(lane.ctrl);
            assert!(slot < self.shape.slots);
            // SAFETY: the slot is in bounds.
            assert!(control::is_free(unsafe { self.storage.control_at(slot) }));
            assert_eq!(lane.entry, self.storage.data_ptr().wrapping_add(slot));
            assert_eq!(
                lane.level_bit,
                self.level_bit(slot),
                "level bit of slot {slot}"
            );
            assert_eq!(unit, self.membership_gate_at(membership).unit);
        }
        // Before the stores through the storage's pointers, which could
        // otherwise force the count to be loaded again.
        self.placed += 1;
        // A table with slots has filter units, so `membership.index` is
        // below their count.
        debug_assert_ne!(self.membership.region.words, 0);
        // SAFETY: as above; `&mut self` makes the access exclusive.
        unsafe {
            *self.membership_ptr().add(membership.index) =
                filter::recording(unit, membership.bits, lane.level_bit);
        }
        // SAFETY: the caller's lane is a free slot of the storage, so its
        // entry holds nothing; the entry comes before the control that
        // makes it live.
        unsafe {
            lane.entry
                .cast::<SlotEntry<K, V>>()
                .write(SlotEntry { value, key });
            *lane.ctrl.as_ptr() = key_fingerprint;
        }
    }

    pub(super) fn next_growth_slots(&self, needed: usize) -> Option<usize> {
        if needed >= isize::MAX as usize {
            return None;
        }
        let requested = needed.max(self.shape.max_insertions.saturating_mul(2));
        FunnelShape::for_insert_budget(requested, self.reserve_fraction)
            .ok()
            .map(|shape| shape.n)
    }

    /// Makes room for one more insert once [`Self::placed`] reaches the
    /// insertion limit: grows the table if the entries have reached it too,
    /// and otherwise counts the deletes that made the room.
    #[cold]
    #[inline(never)]
    fn make_room_for_insert(&mut self) {
        if self.entries() >= self.shape.max_insertions {
            self.grow_for_next_insert();
        } else {
            self.settle_counts();
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_for_next_insert(&mut self) {
        let slots = self
            .next_growth_slots(self.entries().saturating_add(1))
            .expect("capacity overflow");
        self.resize_with_transition(slots, EpochTransition::Growth);
    }

    /// Rebuilds to `slots` under a fresh probe seed and walks `key_hash`
    /// again, returning the new vacancy and filter slot. Out of line so the
    /// insert paths carry one inlined copy of the placement walk, not two.
    #[cold]
    #[inline(never)]
    fn redraw_for_placement(
        &mut self,
        slots: usize,
        key_hash: u64,
    ) -> (Option<VacantLane<SlotEntry<K, V>>>, MembershipSlot) {
        self.resize_with_transition(slots, EpochTransition::PlacementRecovery);
        let membership = self.membership_slot(key_hash);
        let lane = self.search_vacancy(self.prf.prepare(key_hash));
        (lane, membership)
    }

    /// Places a known-absent key whose placement walk found no free slot.
    ///
    /// An entry of the walk with the key's full hash is one no redraw can
    /// separate from it, so the key takes the first free slot outside its
    /// walk. Otherwise the table redraws its probe seed, rebuilding at the
    /// same size once and growing with each further draw, and walks again.
    /// Every draw past the first doubles the table, so the loop ends.
    #[cold]
    #[inline(never)]
    fn place_after_exhausted_walk(
        &mut self,
        key: K,
        value: V,
        key_hash: u64,
        mut membership: MembershipSlot,
    ) -> usize {
        let mut redrawn = false;
        loop {
            if self.walk_shares_hash(key_hash) {
                return self.place_outside_walk(key, value, key_hash, membership, redrawn);
            }
            let slots = if redrawn {
                self.next_growth_slots(self.entries().saturating_add(1))
                    .expect("capacity overflow")
            } else {
                self.shape.n
            };
            let lane;
            (lane, membership) = self.redraw_for_placement(slots, key_hash);
            redrawn = true;
            if let Some(lane) = lane {
                // Derived past the redraw, whose seed changes the fingerprint.
                let key_fingerprint = self.prf.prepare(key_hash).fingerprint();
                let unit = self.membership_gate_at(membership).unit;
                // SAFETY: the walk just found the lane, and the unit was
                // read at the key's filter location, with no write since.
                unsafe {
                    self.place_new_entry(lane, key, value, membership, unit, key_fingerprint);
                }
                return self.slot_of(lane.ctrl);
            }
        }
    }

    /// Places a key whose exhausted walk shares its hash in the first free
    /// slot anywhere, and counts the placement recovery: in the epoch a
    /// redraw just started, or in a new one.
    fn place_outside_walk(
        &mut self,
        key: K,
        value: V,
        key_hash: u64,
        membership: MembershipSlot,
        redrawn: bool,
    ) -> usize {
        let vacancy = self.vacancy_outside_walk();
        let key_fingerprint = self.prf.prepare(key_hash).fingerprint();
        let unit = self.membership_gate_at(membership).unit;
        // SAFETY: the search just found the slot free, and the unit was read
        // at the key's filter location, with no write since.
        unsafe {
            self.place_new_entry(
                self.lane_of(vacancy),
                key,
                value,
                membership,
                unit,
                key_fingerprint,
            );
        }
        self.exceptional_placement = true;
        if redrawn {
            self.epoch.note_placement_recovery();
        } else {
            // The deletes not yet counted belong to the epoch that ends.
            self.settle_counts();
            self.epoch
                .start_with_placement_recovery(EpochTransition::PlacementRecovery);
        }
        vacancy.slot
    }
}
