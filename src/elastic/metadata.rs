//! The metadata tail: per-word route summaries and the membership filter.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use crate::membership;
use crate::raw::iter::OccupiedIndices;

use super::ElasticTable;
use super::geometry::{self, MAX_ELASTIC_SLOTS};
use super::route::PreparedElasticRoute;

/// A route summary: the levels the keys of one bin of a metadata word
/// occupy, as [`ElasticRouteFilter::summary`] reads it.
pub(super) type SummaryBin = u8;
/// Bins a metadata word splits its keys over, by their
/// [`MetadataPlace::summary_bin`]. A bin's summary opens a level for every
/// key of the bin, so the fewer keys share one, the fewer levels a walk
/// visits for nothing.
pub(super) const SUMMARY_BINS: usize = 8;
const _: () = assert!(SUMMARY_BINS.is_power_of_two());
/// Levels a key's route summary tracks, one bit each above the sentinel's;
/// the last bit stands for every deeper level.
pub(super) const ROUTE_SUMMARY_LEVELS: usize = SummaryBin::BITS as usize - 1;

/// One word of the metadata tail: the route summaries of its bins, then the
/// membership lane. `repr(C)` keeps the lane in the second machine word.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct TailWord {
    pub(super) level_bins: [SummaryBin; SUMMARY_BINS],
    pub(super) membership: u64,
}
/// A stored route summary no level has recorded a key in: every level's bit
/// set, the sentinel's clear.
pub(super) const NO_LEVELS_OCCUPIED: SummaryBin = !1;
/// Bits each key sets in its membership-filter word. A lookup whose bits are
/// not all set skips the probe walk, since the key cannot be present. Every
/// operation builds and tests the bits, the ones the filter passes too, so a
/// further bit costs each of them and saves only the walks of the absent
/// keys it newly rejects.
pub(super) const MEMBERSHIP_BITS: usize = 1;
/// Logical slots one metadata word covers. Fewer slots a word leave the
/// filter sparser, so it passes fewer absent keys, and leave each summary
/// fewer keys, so a walk skips more levels; the metadata tail grows in
/// proportion.
pub(super) const FILTER_SLOTS_PER_WORD: usize = 4;

/// Bits of a [`MetadataPlace`] that pick one bit of a membership lane.
const LANE_BIT_INDEX_BITS: u32 = u64::BITS.trailing_zeros();
/// Bits of a [`MetadataPlace`] below its word index: one lane bit index for
/// each membership bit.
#[allow(clippy::cast_possible_truncation)]
pub(super) const PLACE_FRACTION_BITS: u32 = LANE_BIT_INDEX_BITS * MEMBERSHIP_BITS as u32;
// A tail has no more words than the largest table has slots, so
// `MetadataPlace::scale` shifts no word count out: the scale of a tail
// with a word is not zero.
const _: () = assert!(MAX_ELASTIC_SLOTS.leading_zeros() >= PLACE_FRACTION_BITS);
const _: () = assert!(SUMMARY_BINS <= u64::BITS as usize);

/// A key's place in the metadata tail: its word, its membership bits there
/// and its summary bin, all from one multiply-high reduction of the
/// signature. The reduction reads the signature from its top down, so the
/// place shares no signature bit with the control fingerprint, which is the
/// low end, until the tail is wide enough to need them all.
///
/// The word index is the reduction's top; the bits below it, the fraction
/// the word index rounds away, hold one lane bit index for each membership
/// bit; and the summary bin is the top of that fraction.
#[derive(Clone, Copy)]
pub(super) struct MetadataPlace {
    reduction: u64,
}

impl MetadataPlace {
    /// The multiplier [`Self::new`] takes for a tail of `words` words. A
    /// reduction is below its scale, so every place of the scale has its
    /// word in the tail. No table's word count shifts out, so only an
    /// empty tail has a zero scale.
    #[inline]
    pub(super) const fn scale(words: usize) -> u64 {
        (words as u64) << PLACE_FRACTION_BITS
    }

    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) const fn new(signature: u64, scale: u64) -> Self {
        Self {
            reduction: ((signature as u128 * scale as u128) >> u64::BITS) as u64,
        }
    }

    /// Index of the key's word, which is below the word count the scale
    /// was made from ([`Self::scale`]), so the cast loses nothing.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) const fn word(self) -> usize {
        (self.reduction >> PLACE_FRACTION_BITS) as usize
    }

    /// The key's membership bits of its word's lane. A one-hot shift takes
    /// its distance modulo the lane's width, so each bit reads its own field
    /// of the fraction whatever sits above it.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) const fn bits(self) -> u64 {
        let mut bits = 0;
        let mut field = 0;
        while field < PLACE_FRACTION_BITS {
            bits |= 1_u64.wrapping_shl((self.reduction >> field) as u32);
            field += LANE_BIT_INDEX_BITS;
        }
        bits
    }

    /// [`Self::bits`] and their pairs ([`paired_bits`]), built apart from
    /// the bits so an insert that replaces a value builds no pair.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) const fn bits_with_pair(self) -> u64 {
        (1 | paired_bits(1)).rotate_left(self.reduction as u32)
    }

    /// The key's bin of its word's summaries.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(super) const fn summary_bin(self) -> usize {
        (self.reduction >> (PLACE_FRACTION_BITS - SUMMARY_BINS.trailing_zeros())) as usize
            & (SUMMARY_BINS - 1)
    }
}

/// A key's place in a table's metadata tail and its word's membership lane
/// as [`ElasticTable::route_filter`] read it, for an insert to record over
/// or a removal to forget from without reducing the key or reading the word
/// again.
#[derive(Clone, Copy)]
pub(super) struct LaneRead {
    pub(super) place: MetadataPlace,
    lane: u64,
    /// The bits an insert of the key sets in the lane.
    pub(super) bits: u64,
}

/// The lane bit paired with each bit of `bits`. A key recorded while its
/// bit is already set sets the pair's too, so a bit whose pair is clear
/// belongs to one live key at most, and the removal of that key may clear
/// it ([`ElasticTable::forget_membership`]).
///
/// The pairing is an involution: a bit is cleared only while its pair is
/// clear, when no live key has the pair for its own bit and so none counts
/// on the cleared bit as its mark.
#[inline]
pub(super) const fn paired_bits(bits: u64) -> u64 {
    bits.rotate_right(u64::BITS / 2)
}
// One bit a key, so a key's bit and its pair are two bits of the lane.
const _: () = assert!(MEMBERSHIP_BITS == 1);

/// The metadata word of one prepared key and its membership answer.
#[derive(Clone, Copy)]
pub(super) struct ElasticRouteFilter<'a> {
    /// `false` proves the key is absent.
    pub(super) maybe_present: bool,
    pub(super) read: LaneRead,
    word: &'a TailWord,
}

impl ElasticRouteFilter<'_> {
    /// The read an insert of the key records over: the key's bit, and its
    /// pair's ([`paired_bits`]) when the lane already holds the key's.
    #[inline]
    pub(super) fn recording(self) -> LaneRead {
        let LaneRead { place, lane, bits } = self.read;
        LaneRead {
            place,
            lane,
            bits: bits | paired_bits(lane & bits),
        }
    }

    /// Summary bits of the levels the key's bin has occupied. Bit `i` covers
    /// level `i` for `i < ROUTE_SUMMARY_LEVELS - 1`; the last bit is
    /// saturating and covers every deeper level. Read apart from the
    /// membership answer, so a lookup that ends before it narrows its levels
    /// does not load them.
    #[inline]
    pub(super) fn level_mask(self) -> SummaryBin {
        !self.word.level_bins[self.read.place.summary_bin()] >> 1
    }

    /// The stored summary of the bin, which keeps the levels the bin never
    /// occupied set. A schedule walk starts from it
    /// (`ProbeSchedule::walk_start`) and closes its levels
    /// ([`schedule::closed_levels`](super::schedule::closed_levels)).
    #[inline]
    pub(super) fn summary(self) -> SummaryBin {
        self.word.level_bins[self.read.place.summary_bin()]
    }

    /// [`Self::level_mask`] widened by [`expand_level_mask`].
    #[inline]
    pub(super) fn expanded_level_mask(self) -> u64 {
        expand_level_mask(self.level_mask())
    }
}

/// Widens the saturating last summary bit over every level index it stands
/// for, so a lookup tests `1 << level` directly instead of clamping the
/// level on each schedule step.
#[inline]
const fn expand_level_mask(level_mask: SummaryBin) -> u64 {
    // The last bit moves to the sign, extends, and moves back.
    (((level_mask << 1).cast_signed() as i64) >> 1).cast_unsigned()
}

/// Maps a level index onto its route-summary bit. Levels past the summary's
/// width share the last bit, so a wide geometry still narrows every shallow
/// level instead of disabling the summary outright.
#[inline]
pub(super) const fn summary_level(level: usize) -> usize {
    if level < ROUTE_SUMMARY_LEVELS - 1 {
        level
    } else {
        ROUTE_SUMMARY_LEVELS - 1
    }
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    #[inline]
    pub(super) fn membership_ptr(&self) -> *mut TailWord {
        self.metadata_words
    }

    /// Tests the membership scalar of the key's metadata word:
    /// `maybe_present == false` proves the key is absent. The word's
    /// summary bins narrow the candidate levels.
    #[inline]
    pub(super) fn route_filter(&self, prepared: PreparedElasticRoute) -> ElasticRouteFilter<'_> {
        // A zero scale reduces every signature to place zero, whose word is
        // then `NO_METADATA`: no bit is set there, so the filter rejects
        // the key.
        let place = MetadataPlace::new(prepared.signature(), self.metadata_scale);
        let bits = place.bits();
        // SAFETY: the place's word is below the word count, and the cached
        // region covers exactly that many initialized, properly aligned
        // `TailWord`s; with no words it is zero and `metadata_words`
        // addresses the one word of `NO_METADATA`.
        let word = unsafe { &*self.membership_ptr().add(place.word()) };
        let lane = word.membership;
        ElasticRouteFilter {
            maybe_present: lane & bits == bits,
            read: LaneRead { place, lane, bits },
            word,
        }
    }

    #[inline]
    fn record_membership(&mut self, route: PreparedElasticRoute, summary_bit: SummaryBin) {
        let read = self.route_filter(route).recording();
        // SAFETY: the filter read `read` just now.
        unsafe { self.record_membership_over(summary_bit, read) };
    }

    /// Records a key in `summary_bit`'s level over `read`.
    ///
    /// # Safety
    ///
    /// `read` is the key's, as [`Self::route_filter`] reads it now.
    #[inline]
    pub(super) unsafe fn record_membership_over(
        &mut self,
        summary_bit: SummaryBin,
        read: LaneRead,
    ) {
        let LaneRead { place, lane, bits } = read;
        if self.metadata_scale != 0 {
            // SAFETY: the caller's place is the one the filter reduces for
            // this tail, so its word indexes an initialized word of it,
            // which a scale that is not zero says the table has; `&mut
            // self` makes the borrow exclusive.
            let metadata = unsafe { &mut *self.membership_ptr().add(place.word()) };
            metadata.membership = lane | bits;
            metadata.level_bins[place.summary_bin()] &= !summary_bit;
        }
    }

    /// Clears a removed key's membership bit where no other live key can
    /// hold it, so the key's next lookup or insert ends at the filter.
    ///
    /// # Safety
    ///
    /// `read` is the key's, as [`Self::route_filter`] read it with the key
    /// present, and the table's metadata is as it was then.
    #[inline]
    pub(super) unsafe fn forget_membership(&mut self, read: LaneRead) {
        let LaneRead { place, lane, bits } = read;
        debug_assert_eq!(bits, place.bits(), "the read carries a pair mark");
        debug_assert_eq!(lane & bits, bits, "the filter did not pass the key");
        // The key's bit where the lane holds no pair for it, else nothing.
        // The lane holds the bit, so flipping it clears it.
        let unshared = bits & !paired_bits(lane);
        // SAFETY: the filter passed the key, so its word holds a bit: it is
        // a word of this table's tail, not the empty tail's shared one, and
        // `&mut self` makes the write exclusive.
        unsafe { (*self.membership_ptr().add(place.word())).membership = lane ^ unshared };
    }

    pub(super) fn clear_membership(&mut self) {
        // SAFETY: `self.membership` was laid out together with `self.arena`.
        unsafe {
            geometry::reset_metadata(self.membership, self.arena.as_ptr());
        }
        self.rearm_deletes();
    }

    pub(super) fn copy_membership_from(&mut self, source: &Self) {
        // SAFETY: each region was laid out for its own table's arena, so the two
        // never overlap; clones share geometry, so word counts match.
        unsafe {
            self.membership.copy_from::<TailWord>(
                self.arena.as_ptr(),
                source.membership,
                source.arena.as_ptr(),
            );
        };
    }

    /// Re-record the filter from the live entries, dropping the bits departed
    /// keys left behind. Entries stay put; only the metadata tail is rewritten.
    /// A refresh that [`membership::hash_live_keys`] cannot finish leaves
    /// the filter as it was and stays owed to the next settling delete.
    #[cold]
    #[inline(never)]
    pub(super) fn refresh_membership(&mut self) {
        let Some(hashes) = membership::hash_live_keys(
            &self.levels,
            self.live(),
            &self.hash_builder,
            self.alloc.clone(),
            |_| {},
        ) else {
            return;
        };
        self.epoch.note_deletes(self.stale_membership());
        self.clear_membership();
        // The same scan order as above pairs each entry with its hash.
        let mut hashes = hashes.into_iter();
        for level_idx in 0..self.levels.len() {
            let summary_bit = self.levels[level_idx].summary_bit();
            let mut scan = OccupiedIndices::new();
            while scan.step(&self.levels[level_idx]).is_some() {
                let Some(hash) = hashes.next() else {
                    return;
                };
                self.record_membership(PreparedElasticRoute::new(hash), summary_bit);
            }
        }
    }
}
