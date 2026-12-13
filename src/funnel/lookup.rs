//! Lookups: the first-match head scan, the walk past the head, and the full scan.

use core::hash::{BuildHasher, Hash};
use core::marker::PhantomData;
use core::mem::{self, MaybeUninit};
use core::ptr::{self, NonNull};

use allocator_api2::alloc::Allocator;
use equivalent::Equivalent;

use super::bucket::BucketScanResult;
#[cfg(test)]
use super::filter;
use super::filter::{
    OVERFLOW_LEVEL, OVERFLOW_LEVEL_BIT, SHALLOWEST_LEVEL, UNIT_BIN_BITS, WideLevelBin,
};
use super::head::HeadLevel;
use super::{FunnelTable, bucket};
use crate::exact::probe::{self, PreparedFastFunnelProbe};
use crate::raw::arena::{self, ArenaSlots, SlotEntry};
use crate::raw::bitmask::{BitMask, LEAD_ORIGIN};
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::control::CTRL_EMPTY;
use crate::raw::hint;
use crate::raw::simd;

/// A live entry and its control byte. Lookups return both, so no caller
/// re-derives one address from the other.
pub(super) struct Found<'a, K, V> {
    pub(super) lane: NonNull<u8>,
    pub(super) entry: NonNull<SlotEntry<K, V>>,
    /// The table borrow the entry lives under.
    table: PhantomData<&'a SlotEntry<K, V>>,
}

impl<K, V> Clone for Found<'_, K, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K, V> Copy for Found<'_, K, V> {}

/// The part of a [`Found`] a lookup's caller wants. A lookup is instantiated
/// per projection, so each builds that part alone, and the walk past the
/// head it hands off to returns one word.
pub(super) trait FoundPart<'a, K, V> {
    type Part;

    fn of(found: Found<'a, K, V>) -> Self::Part;
}

/// The entry's control byte, which names its slot.
pub(super) struct FoundLane;

impl<'a, K, V> FoundPart<'a, K, V> for FoundLane {
    type Part = NonNull<u8>;

    #[inline]
    fn of(found: Found<'a, K, V>) -> NonNull<u8> {
        found.lane
    }
}

pub(super) struct FoundEntry;

impl<'a, K: 'a, V: 'a> FoundPart<'a, K, V> for FoundEntry {
    type Part = &'a SlotEntry<K, V>;

    #[inline]
    fn of(found: Found<'a, K, V>) -> &'a SlotEntry<K, V> {
        // SAFETY: a `Found` names an initialized entry of the table it
        // borrows for `'a`.
        unsafe { found.entry.as_ref() }
    }
}

/// A known-absent search, retained only while the entry borrows its map.
#[derive(Debug)]
pub struct FunnelVacant {
    pub(super) hash: u64,
}

/// What [`FunnelTable::find_recorded_for_entry`] returns in place of a slot
/// for a key it settles as absent. Allocated slot indices are below
/// `isize::MAX`, so the two largest `usize` values name no slot.
const ENTRY_ABSENT: usize = usize::MAX;
/// What [`FunnelTable::find_recorded_for_entry`] returns in place of a slot
/// for a key it leaves to the walk past the head.
pub(super) const ENTRY_UNSETTLED: usize = usize::MAX - 1;

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// The ordered walk, read-only: the buckets of [`Self::search_vacancy`]
    /// in the same order, restricted to the levels set in the key's bin
    /// `levels`, shallowest first. It stops only at a real EMPTY and skips
    /// tombstones. The reference [`Self::lookup_past_head`] answers as,
    /// given the first-match scan.
    #[cfg(test)]
    pub(super) fn lookup_recorded_levels<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        key_fingerprint: u8,
        levels: u16,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let mut ordinary = filter::recorded_head_levels(levels);
        while ordinary != 0 {
            let index = ordinary.leading_zeros();
            ordinary ^= SHALLOWEST_LEVEL >> index;
            let index = index as usize;
            match self.lookup_level(key, probe, index, key_fingerprint) {
                BucketScanResult::Hit(slot) => return Some(slot),
                BucketScanResult::Empty(_) => return None,
                BucketScanResult::Full => {}
            }
        }
        if levels & OVERFLOW_LEVEL_BIT == 0 {
            return None;
        }
        self.lookup_overflow_levels(key, probe, key_fingerprint)
    }

    /// Lookup over the ordinary levels the key's bin recorded, comparing the
    /// key against the fingerprint matches of each bucket's groups. `Err` is
    /// not yet an answer: it carries the head entry scanned last, from which
    /// [`Self::unmatched_is_absent`] settles it or hands the lookup to
    /// [`Self::lookup_past_head`].
    ///
    /// A group without the fingerprint cannot hold the key, so the walk
    /// moves on without the ordered walk's `EMPTY` test, which only shortens
    /// misses the filter let through.
    ///
    /// In a shape of narrow buckets, calls nothing but the key
    /// comparison, so the lookup that finds its key runs wherever this is
    /// inlined without a call.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn first_match<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        levels: WideLevelBin,
    ) -> Result<Found<'_, K, V>, &HeadLevel<SlotEntry<K, V>>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        self.first_match_as(key, probe, levels, self.wide_bucket)
    }

    /// [`Self::first_match`] in a shape that is `wide_bucket` or not, which
    /// must be the table's.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn first_match_as<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        levels: WideLevelBin,
        wide_bucket: bool,
    ) -> Result<Found<'_, K, V>, &HeadLevel<SlotEntry<K, V>>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        debug_assert_eq!(wide_bucket, self.wide_bucket);
        if wide_bucket {
            // Laid out after the narrow-bucket walk.
            hint::cold_path();
            if self.wide_group() {
                return self.first_match_out_of_line::<GROUP_SIZE, false, Q>(key, probe, levels);
            }
            return self.first_match_out_of_line::<NARROW_GROUP_SIZE, true, Q>(key, probe, levels);
        }
        self.first_match_in::<NARROW_GROUP_SIZE, false, Q>(key, probe, levels, 1)
    }

    /// [`Self::first_match`] over buckets of groups of `LANES` lanes, more than
    /// one if `MULTI_GROUP`, in a shape whose buckets are wider than a narrow
    /// group. Out of line, so the narrow-bucket walk keeps one copy of the
    /// scan, which no branch on the width enters.
    #[inline(never)]
    fn first_match_out_of_line<const LANES: usize, const MULTI_GROUP: bool, Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        levels: WideLevelBin,
    ) -> Result<Found<'_, K, V>, &HeadLevel<SlotEntry<K, V>>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let groups = if MULTI_GROUP {
            self.shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        self.first_match_in::<LANES, MULTI_GROUP, Q>(key, probe, levels, groups)
    }

    /// The walk of [`Self::first_match`] over buckets of `groups` groups of
    /// `LANES` lanes, `MULTI_GROUP` unless that is one.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn first_match_in<const LANES: usize, const MULTI_GROUP: bool, Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        levels: WideLevelBin,
        groups: usize,
    ) -> Result<Found<'_, K, V>, &HeadLevel<SlotEntry<K, V>>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        debug_assert_eq!(groups, self.shape.bucket_groups().max(1));
        debug_assert!(self.shape.n == 0 || LANES == self.shape.group_lanes());
        let fingerprint_word = probe.fingerprint_word();
        // Fingerprint matches of the group at `ctrl`.
        let scan = |ctrl: *mut [u8; LANES]| -> u64 {
            // SAFETY: a group of the key's bucket ends at or before `slots`.
            // An entry that is no level draws its bucket from `slots`, and
            // the control array pads a whole bucket past them
            // (`FunnelShape::ctrl_tail`), so each of that bucket's groups
            // reads padding alone; every shape that recorded a key has
            // slots. Every lane of a group is a lane of the bucket but its
            // padding, which no fingerprint matches.
            unsafe { simd::eq_fingerprint::<LANES>(ctrl.cast(), fingerprint_word) }.0
        };
        // The entry at the lead match of the group at `ctrl`, whose lane
        // [`LEAD_ORIGIN`] has its entry at `origin`, if it holds the key. A
        // bucket holds a key once, so the order the matches are compared in
        // changes no answer, and the walk takes them in the order the group
        // backend locates cheapest.
        let holding_key = |ctrl: *mut [u8; LANES],
                           origin: *mut MaybeUninit<SlotEntry<K, V>>,
                           matches: u64|
         -> Option<Found<'_, K, V>> {
            let matches = BitMask(matches);
            // SAFETY: every caller passes a non-empty set: the group mask
            // `scan` returned, or what is left of it once lead lanes are
            // cleared. A matched lane lies inside its bucket and carries the
            // fingerprint, so the slot is in bounds and occupied.
            let (lane, entry) = unsafe {
                (
                    NonNull::new_unchecked(
                        ctrl.cast::<u8>()
                            .add(LEAD_ORIGIN)
                            .offset(matches.lead_offset(1)),
                    ),
                    NonNull::new_unchecked(
                        origin
                            .byte_offset(matches.lead_offset(mem::size_of::<SlotEntry<K, V>>()))
                            .cast::<SlotEntry<K, V>>(),
                    ),
                )
            };
            // SAFETY: as above, the entry is initialized.
            let stored = unsafe { &entry.as_ref().key };
            key.equivalent(stored).then_some(Found {
                lane,
                entry,
                table: PhantomData,
            })
        };
        // A passed gate means a recorded key, so the table has slots.
        debug_assert_ne!(self.shape.n, 0);
        // The leading zeros of the unit are the index of its bin's
        // shallowest level. The overflow bit reaches an absent entry: it
        // stands where the level past the last recorded one would. That
        // entry is no level, and it scans a bucket of the padding past the
        // slots, which matches nothing.
        let unit = levels.get();
        // The walk steps a pointer to the table itself and reads the head
        // at its offset from there, so the head's address is never formed.
        // The first step is taken from the table and the rest from the
        // step before, so the first costs no copy of the table's address.
        let table = ptr::from_ref(self).cast::<HeadLevel<SlotEntry<K, V>>>();
        let mut distance = unit.leading_zeros();
        let mut stepped = table.wrapping_add(distance as usize);
        // The head entry the walk stands on.
        macro_rules! take_level {
            () => {{
                // SAFETY: the distances stepped so far add up to the index
                // of a set bit of the unit's bin, at most `OVERFLOW_LEVEL`,
                // so they name one of the head's `HEAD_ENTRIES` entries,
                // which outlive the borrow of `self`.
                unsafe { &*stepped.wrapping_byte_add(mem::offset_of!(Self, head)) }
            }};
        }
        // The key in a head level, if the level holds it. A macro and not a
        // closure, so that each scan is laid out where it is used: the
        // first level then runs in line from the gate, and only a deeper
        // level takes the loop's jump back.
        macro_rules! key_in {
            ($level:expr) => {{
                let level = $level;
                let bucket = probe::ordinary_funnel_bucket(probe, level.multiplier, level.buckets);
                // The bucket's groups are consecutive, from its first.
                let first = if MULTI_GROUP { bucket * groups } else { bucket };
                // SAFETY: the bucket's groups are groups of the level.
                let mut ctrl = unsafe { level.group::<LANES>(first) };
                // SAFETY: as above.
                let mut origin = unsafe { level.lead_origin_entry::<LANES>(first) };
                let mut left = groups;
                'bucket: loop {
                    let mut matches = scan(ctrl);
                    loop {
                        if matches == 0 {
                            break;
                        }
                        if let Some(found) = holding_key(ctrl, origin, matches) {
                            break 'bucket Some(found);
                        }
                        // Another key shares the fingerprint.
                        hint::cold_path();
                        // SAFETY: the test above: the set is not empty, and
                        // it is the scan's mask less whole lanes.
                        matches = unsafe { BitMask(matches).without_lead() }.0;
                    }
                    left -= 1;
                    if !MULTI_GROUP || left == 0 {
                        break None;
                    }
                    ctrl = ctrl.wrapping_add(1);
                    origin = origin
                        .cast::<[MaybeUninit<SlotEntry<K, V>>; LANES]>()
                        .wrapping_add(1)
                        .cast();
                }
            }};
        }
        let mut level = take_level!();
        if let Some(found) = key_in!(level) {
            return Ok(found);
        }
        // The bin's bits after the first, which the walk visits next: moved
        // up by the distance stepped so far, so each keeps its distance from
        // the entry the walk stands on, and with the first cleared at the
        // top. The membership half is dropped first, so only levels follow;
        // the first step read through it, as a recorded unit's leading
        // zeros are its bin's. The bin is not empty, so the distance is
        // below its width.
        let mut pending = ((unit & UNIT_BIN_BITS) << distance) & !SHALLOWEST_LEVEL;
        while pending != 0 {
            distance = pending.leading_zeros();
            stepped = stepped.wrapping_add(distance as usize);
            pending = (pending << distance) & !SHALLOWEST_LEVEL;
            level = take_level!();
            if let Some(found) = key_in!(level) {
                return Ok(found);
            }
        }
        Err(level)
    }

    /// Whether a lookup [`Self::first_match`] found nothing for is absent,
    /// given the head entry it scanned last. Otherwise the walk past the
    /// head decides: the key may sit outside its walk, or in a level the
    /// head does not hold. The scan ends at an absent entry exactly when the
    /// bin records such a level: the overflow bit is the last it reaches.
    #[inline]
    pub(super) fn unmatched_is_absent(&self, last: &HeadLevel<SlotEntry<K, V>>) -> bool {
        !last.is_absent() && !self.exceptional_placement
    }

    /// Tombstone-blind scan of the key's bucket in ordinary level `index`.
    ///
    /// Forced inline: the call per visited level would cost more than the
    /// scan.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn lookup_level<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        index: usize,
        key_fingerprint: u8,
    ) -> BucketScanResult<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let shape = &self.shape;
        let level = &shape.levels[index];
        let bucket = level.bucket_of(probe);
        let (ctrl_ptr, start) = (self.storage.ctrl_ptr(), shape.bucket_start(level, bucket));
        let holding_key = |slot| {
            // SAFETY: a matched lane lies inside the bucket and carries the
            // fingerprint, so it is an occupied slot.
            let entry = unsafe { self.storage.get_ref(slot) };
            key.equivalent(&entry.key).then_some(slot)
        };
        // SAFETY: a bucket ends at or before `slots`, in groups of the
        // shape's width; `holding_key` is given matched lanes alone.
        unsafe {
            if self.wide_group() {
                bucket::scan_clean_funnel_bucket::<GROUP_SIZE, _>(
                    ctrl_ptr,
                    start,
                    1,
                    key_fingerprint,
                    holding_key,
                )
            } else {
                bucket::scan_clean_funnel_bucket::<NARROW_GROUP_SIZE, _>(
                    ctrl_ptr,
                    start,
                    shape.bucket_groups_in::<NARROW_GROUP_SIZE>(),
                    key_fingerprint,
                    holding_key,
                )
            }
        }
    }

    /// Read-only walk for a key [`Self::first_match`] found in none of the
    /// buckets it scanned, its bin `levels`: the overflow leg, if the bin
    /// records the overflow bit. The first-match scan read every bucket of
    /// a level below that bit whole.
    ///
    /// The answer is the ordered walk's, which also stops at an `EMPTY` lane
    /// of a visited bucket: a slot returns to `EMPTY` only when the epoch is
    /// rebuilt, so that lane was free when the key was placed, and placement
    /// takes the first free slot of the walk, so the key is not deeper. The
    /// level holding a live key always has its bit set, as bits only
    /// accumulate and a refresh re-records every live entry. Entries placed
    /// outside their walk are the caller's full scan's concern.
    #[inline]
    fn lookup_past_head<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        key_fingerprint: u8,
        levels: u16,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        if levels & OVERFLOW_LEVEL_BIT == 0 {
            return None;
        }
        self.lookup_overflow_levels(key, probe, key_fingerprint)
    }

    /// Overflow leg of [`Self::lookup_past_head`]: every ordinary level
    /// from `OVERFLOW_LEVEL` on, then the special arrays, as the placement
    /// walk visits them.
    ///
    /// Out of line: most keys never record the overflow bit, and inlining
    /// this leg would give the hot walk a second copy of the level scan.
    #[inline(never)]
    fn lookup_overflow_levels<Q>(
        &self,
        key: &Q,
        probe: PreparedFastFunnelProbe,
        key_fingerprint: u8,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        if self.shape.n == 0 {
            return None;
        }
        for index in OVERFLOW_LEVEL..self.shape.levels.len() {
            match self.lookup_level(key, probe, index, key_fingerprint) {
                BucketScanResult::Hit(slot) => return Some(slot),
                BucketScanResult::Empty(_) => return None,
                BucketScanResult::Full => {}
            }
        }

        self.shape.find_special_slot(self.prf, probe, |slot| {
            // SAFETY: the shape visits only slots inside its special arrays.
            let ctrl = unsafe { self.storage.control_at(slot) };
            if ctrl == CTRL_EMPTY {
                return Some(false);
            }
            if ctrl != key_fingerprint {
                return None;
            }
            // SAFETY: a fingerprint control is occupied, so the slot is
            // initialized.
            let entry = unsafe { self.storage.get_ref(slot) };
            key.equivalent(&entry.key).then_some(true)
        })
    }

    /// Only epochs that placed a key outside its walk reach this scan.
    #[cold]
    #[inline(never)]
    fn find_by_full_scan<Q>(&self, key: &Q, key_fingerprint: u8) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        arena::find_by_fingerprint(core::slice::from_ref(&self.storage), key_fingerprint, key)
            .map(|(_, slot, _)| slot)
    }

    /// [`Self::find_location_past_head`] in an epoch that placed a key
    /// outside its walk: [`Self::lookup_past_head`], then the full scan. A
    /// key goes outside its walk only when no slot of the walk is free, and
    /// a slot returns to `EMPTY` only when the epoch is rebuilt, so a walk
    /// with an `EMPTY` slot rules the key out without the scan.
    #[cold]
    #[inline(never)]
    fn find_location_in_displaced_epoch<Q>(
        &self,
        key: &Q,
        key_hash: u64,
        levels: u16,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let probe = self.prf.prepare(key_hash);
        let key_fingerprint = probe.fingerprint();
        if let Some(slot) = self.lookup_past_head(key, probe, key_fingerprint, levels) {
            return Some(slot);
        }
        let walk_has_empty = self.walk_any(probe, |slot| {
            // SAFETY: a walk visits in-bounds slots.
            unsafe { self.storage.control_at(slot) == CTRL_EMPTY }
        });
        if walk_has_empty {
            return None;
        }
        self.find_by_full_scan(key, key_fingerprint)
    }

    /// The filter gate and exceptional full scan around the tombstone-blind
    /// lookup walk, which visits only the levels the key's bin has recorded.
    ///
    /// Forced inline down from the shell's lookups, as the walk behind the
    /// gate is: a lookup that finds its key then runs in its caller, which
    /// makes no call for it and reads the entry at the address the walk
    /// formed. The fingerprint is derived past the gate, so a filter-rejected
    /// miss prepares no probe.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn find_live<'a, Q, P>(&'a self, key: &Q, key_hash: u64) -> Option<P::Part>
    where
        Q: Equivalent<K> + ?Sized,
        P: FoundPart<'a, K, V>,
    {
        // The unit stays at register width, as the gate's load left it, so
        // the walk does not widen it again.
        let levels = self.membership_gate(key_hash).recorded()?;
        if self.wide_bucket {
            // Laid out after the narrow-bucket walk.
            hint::cold_path();
            if self.wide_group() {
                return self
                    .find_recorded_out_of_line::<GROUP_SIZE, false, Q, P>(key, key_hash, levels);
            }
            return self
                .find_recorded_out_of_line::<NARROW_GROUP_SIZE, true, Q, P>(key, key_hash, levels);
        }
        self.find_recorded_in::<NARROW_GROUP_SIZE, false, Q, P>(key, key_hash, levels, 1)
    }

    /// [`Self::find_live`] past the gate over buckets of groups of `LANES`
    /// lanes, more than one if `MULTI_GROUP`, in a shape whose buckets are
    /// wider than a narrow group. Out of line whole, so the narrow-bucket
    /// lookup's caller keeps none of this walk's state.
    #[inline(never)]
    fn find_recorded_out_of_line<'a, const LANES: usize, const MULTI_GROUP: bool, Q, P>(
        &'a self,
        key: &Q,
        key_hash: u64,
        levels: WideLevelBin,
    ) -> Option<P::Part>
    where
        Q: Equivalent<K> + ?Sized,
        P: FoundPart<'a, K, V>,
    {
        let groups = if MULTI_GROUP {
            self.shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        self.find_recorded_in::<LANES, MULTI_GROUP, Q, P>(key, key_hash, levels, groups)
    }

    /// [`Self::find_live`] past the gate, over buckets of `groups` groups of
    /// `LANES` lanes, `MULTI_GROUP` unless that is one.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find_recorded_in<'a, const LANES: usize, const MULTI_GROUP: bool, Q, P>(
        &'a self,
        key: &Q,
        key_hash: u64,
        levels: WideLevelBin,
        groups: usize,
    ) -> Option<P::Part>
    where
        Q: Equivalent<K> + ?Sized,
        P: FoundPart<'a, K, V>,
    {
        let probe = self.prf.prepare(key_hash);
        match self.first_match_in::<LANES, MULTI_GROUP, Q>(key, probe, levels, groups) {
            Ok(found) => Some(P::of(found)),
            Err(last) if self.unmatched_is_absent(last) => None,
            Err(_) => self.find_past_head::<Q, P>(key, key_hash),
        }
    }

    /// The slot whose control byte is `lane`, which must be one of the
    /// storage's.
    #[inline]
    pub(super) fn slot_of(&self, lane: NonNull<u8>) -> usize {
        lane.as_ptr().addr() - self.storage.ctrl_ptr().addr()
    }

    /// [`Self::find_location_past_head`] for a key [`Self::first_match`]
    /// found in none of the buckets it scanned.
    ///
    /// Probe preparation stays next to the walk so the prepared probe never
    /// crosses a call boundary, and the level bin is loaded again so the
    /// first-match scan keeps none of its state for this walk.
    #[inline(never)]
    pub(super) fn find_past_head<'a, Q, P>(&'a self, key: &Q, key_hash: u64) -> Option<P::Part>
    where
        Q: Equivalent<K> + ?Sized,
        P: FoundPart<'a, K, V>,
    {
        let levels = self.membership_gate(key_hash).levels();
        let slot = self.find_location_past_head(key, key_hash, levels)?;
        // SAFETY: the walk returns only occupied in-bounds slots.
        Some(P::of(unsafe { self.found_at(slot) }))
    }

    /// The slot of a key [`Self::first_match`] found in none of the
    /// buckets it scanned, its bin `levels`: [`Self::lookup_past_head`], or
    /// [`Self::find_location_in_displaced_epoch`] in an epoch that placed a
    /// key outside its walk. The epoch is tested first, so the common walk
    /// keeps nothing live for the scan.
    #[inline(never)]
    pub(super) fn find_location_past_head<Q>(
        &self,
        key: &Q,
        key_hash: u64,
        levels: u16,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        if self.exceptional_placement {
            return self.find_location_in_displaced_epoch(key, key_hash, levels);
        }
        let probe = self.prf.prepare(key_hash);
        self.lookup_past_head(key, probe, probe.fingerprint(), levels)
    }

    /// The ordered walk's slot for a key with bin `levels`:
    /// [`Self::lookup_recorded_levels`], then the full scan in an epoch
    /// that placed a key outside its walk. The reference every lookup
    /// answers as.
    #[cfg(test)]
    pub(super) fn find_location_by_walk<Q>(
        &self,
        key: &Q,
        key_hash: u64,
        levels: u16,
    ) -> Option<usize>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let probe = self.prf.prepare(key_hash);
        let key_fingerprint = probe.fingerprint();
        match self.lookup_recorded_levels(key, probe, key_fingerprint, levels) {
            Some(slot) => Some(slot),
            None if self.exceptional_placement => self.find_by_full_scan(key, key_fingerprint),
            None => None,
        }
    }

    /// # Safety
    ///
    /// `slot` is in bounds and occupied.
    #[inline]
    unsafe fn found_at(&self, slot: usize) -> Found<'_, K, V> {
        Found {
            // SAFETY: the storage holds a control byte per slot, and its
            // base is not null.
            lane: unsafe { NonNull::new_unchecked(self.storage.ctrl_ptr().add(slot)) },
            // SAFETY: the caller keeps `slot` in bounds, and the data base
            // is not null.
            entry: unsafe { NonNull::new_unchecked(self.storage.slot_ptr(slot)) },
            table: PhantomData,
        }
    }

    /// The first-match scan of [`map::TableBackend::find_for_entry`](crate::map::TableBackend::find_for_entry) for a
    /// key the filter recorded: the slot of a present key, [`ENTRY_ABSENT`]
    /// for one the scan settles as absent, and [`ENTRY_UNSETTLED`]
    /// otherwise. One word and no call, so a present key is found without
    /// a frame or a store.
    #[inline(never)]
    pub(super) fn find_recorded_for_entry<Q>(
        &self,
        key: &Q,
        hash: u64,
        levels: WideLevelBin,
    ) -> usize
    where
        Q: Equivalent<K> + ?Sized,
    {
        let probe = self.prf.prepare(hash);
        match self.first_match(key, probe, levels) {
            Ok(found) => self.slot_of(found.lane),
            Err(last) if self.unmatched_is_absent(last) => ENTRY_ABSENT,
            Err(_) => ENTRY_UNSETTLED,
        }
    }
}
