//! Inserts of absent keys: the general path, growth, recovery, and the entry write.

use core::hash::{BuildHasher, Hash};
use core::mem;

use allocator_api2::alloc::Allocator;

use super::filter::{FilterUnit, MembershipSlot, WideLevelBin};
use super::lookup::FoundLane;
use super::placement::Vacancy;
use super::shape::FunnelShape;
use super::{FunnelTable, filter};
use crate::epoch::EpochTransition;
use crate::exact::probe::PreparedFastFunnelProbe;
use crate::map;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::{control, hint};

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Every insert but the one [`map::TableBackend::insert`] finishes
    /// itself: the duplicate search for a key the filter recorded, then the
    /// placement of an absent one. `unit` is the key's filter unit, read at
    /// `index`. Out of line so the common insert makes no call.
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
        index: usize,
        unit: FilterUnit,
    ) -> Option<V> {
        if self.wide_bucket {
            // Laid out after the narrow-bucket insert.
            hint::cold_path();
            return self.insert_general_wide(key, value, hash, index, unit);
        }
        self.insert_general_in::<false>(key, value, hash, index, unit)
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
        index: usize,
        unit: FilterUnit,
    ) -> Option<V> {
        self.insert_general_in::<true>(key, value, hash, index, unit)
    }

    /// [`Self::insert_general`] in a shape that is `WIDE_BUCKET` or not.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn insert_general_in<const WIDE_BUCKET: bool>(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        index: usize,
        unit: FilterUnit,
    ) -> Option<V> {
        if let Some(levels) = WideLevelBin::of_recording_unit(unit, filter::membership_bit(hash)) {
            match self.first_match_as(&key, self.prf.prepare(hash), levels, WIDE_BUCKET) {
                Ok(found) => {
                    let mut entry = found.entry;
                    // SAFETY: a `Found` names an initialized entry of this
                    // table, which `&mut self` makes this call's alone.
                    let stored = unsafe { &mut entry.as_mut().value };
                    return Some(mem::replace(stored, value));
                }
                Err(last) if self.unmatched_is_absent(last) => {}
                Err(_) => return self.insert_past_head(key, value, hash, false),
            }
        } else if self.head_left != 0 {
            // The caller's head walk ran and found no free lane.
            return self.insert_past_head(key, value, hash, true);
        }
        self.insert_absent::<WIDE_BUCKET>(key, value, hash, index, unit, self.prf.prepare(hash))
    }

    /// The rest of [`Self::insert_general`] for an absent key: through the
    /// head, which the deletes since the counts were last settled may have
    /// made room in, or else past it. `probe` is the key's.
    ///
    /// The head placement calls nothing, and the one call here is the last
    /// thing a key the head does not take needs.
    #[inline(never)]
    fn insert_absent<const WIDE_BUCKET: bool>(
        &mut self,
        key: K,
        value: V,
        hash: u64,
        index: usize,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
    ) -> Option<V> {
        let membership = MembershipSlot {
            index,
            bits: filter::membership_bit(hash),
        };
        if self.head_left == 0 {
            hint::cold_path();
            self.reopen_head();
        }
        // SAFETY: the caller read `unit` at `index`, with no write since.
        let placed = unsafe {
            self.place_through_head_as(&key, &value, membership, unit, probe, WIDE_BUCKET)
        };
        if placed.is_some() {
            // The table took both.
            mem::forget(key);
            mem::forget(value);
            return None;
        }
        self.insert_past_head(key, value, hash, true)
    }

    /// The rest of [`Self::insert_general`] for a key the head did not
    /// take: the walk past the head finds a key the first-match scan could
    /// not settle, and the placement walk places an `absent` one after the
    /// growth the table is due.
    ///
    /// One function for both, and the last thing its caller does, so that
    /// caller keeps nothing across a call.
    #[inline(never)]
    fn insert_past_head(&mut self, key: K, value: V, hash: u64, absent: bool) -> Option<V> {
        if !absent && let Some(lane) = self.find_past_head::<K, FoundLane>(&key, hash) {
            let slot = self.slot_of(lane);
            return Some(map::TableBackend::replace_value(self, slot, value));
        }
        self.insert_for_vacant_by_walk(key, value, hash);
        None
    }

    /// Out of line: the rebuild loops place nearly every entry through the
    /// head and keep nothing live for this.
    #[inline(never)]
    pub(super) fn place_new_entry(
        &mut self,
        vacancy: Vacancy,
        key: K,
        value: V,
        membership: MembershipSlot,
        key_fingerprint: u8,
    ) {
        let Vacancy { slot, level_bit } = vacancy;
        debug_assert!(
            // SAFETY: a vacancy is a probed in-bounds slot.
            control::is_free(unsafe { self.storage.control_at(slot) }),
            "stale Funnel vacancy at slot {slot}"
        );
        // SAFETY: callers pass a free slot from a probe within the storage,
        // and `key_fingerprint` is an occupied control.
        unsafe {
            self.storage
                .write_with_control(slot, SlotEntry { value, key }, key_fingerprint);
        }
        debug_assert_eq!(level_bit, self.level_bit(slot), "level bit of slot {slot}");
        self.record_membership(membership, level_bit);
        // One more entry: out of the head's placements while it has any,
        // which keeps them within the limit less the entries.
        if self.head_left == 0 {
            self.entries_base += 1;
        } else {
            self.head_left -= 1;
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

    /// Grows the table if the next insert would exceed the insertion limit.
    #[inline]
    fn prepare_vacant_insert(&mut self) {
        if self.entries() >= self.shape.max_insertions {
            self.grow_for_next_insert();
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
    ) -> (Option<Vacancy>, MembershipSlot) {
        self.resize_with_transition(slots, EpochTransition::PlacementRecovery);
        let membership = self.membership_slot(key_hash);
        let vacancy = self.search_vacancy(self.prf.prepare(key_hash));
        (vacancy, membership)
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
            let vacancy;
            (vacancy, membership) = self.redraw_for_placement(slots, key_hash);
            redrawn = true;
            if let Some(vacancy) = vacancy {
                // Derived past the redraw, whose seed changes the fingerprint.
                let key_fingerprint = self.prf.prepare(key_hash).fingerprint();
                self.place_new_entry(vacancy, key, value, membership, key_fingerprint);
                return vacancy.slot;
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
        self.place_new_entry(vacancy, key, value, membership, key_fingerprint);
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

    /// Places a key the caller has proven absent by the placement walk,
    /// after the growth the table is due. Out of line, so its callers' own
    /// placement keeps nothing across a call.
    #[inline(never)]
    pub(super) fn insert_for_vacant_by_walk(&mut self, key: K, value: V, hash: u64) -> usize {
        self.prepare_vacant_insert();
        // Past the growth, which changes the probe seed and the filter
        // geometry.
        let probe = self.prf.prepare(hash);
        let vacancy = self.search_vacancy(probe);
        let membership = self.membership_slot(hash);
        let Some(vacancy) = vacancy else {
            return self.place_after_exhausted_walk(key, value, hash, membership);
        };
        self.place_new_entry(vacancy, key, value, membership, probe.fingerprint());
        vacancy.slot
    }
}
