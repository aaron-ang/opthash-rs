//! The membership filter: one unit per key group, holding membership bits and the levels its keys were recorded at.

use crate::exact::geometry;
use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use super::FunnelTable;
use crate::membership::{self, MembershipRegion};

/// Level-bin bit shared by every ordinary level from this index on and by both
/// special arrays: the lowest bit. Shallower levels each own a bit above it,
/// level zero the highest, so the leading zeros of a bin count up to its
/// shallowest recorded level.
pub(super) const OVERFLOW_LEVEL: usize = u16::BITS as usize - 1;
// Every plan has a level for each bit above the shared one, so a walk over
// those levels meets no absent head entry; `FunnelShape::try_from_slots`
// holds each shape to it.
const _: () = assert!(geometry::MIN_FUNNEL_LEVELS > OVERFLOW_LEVEL);
pub(super) const OVERFLOW_LEVEL_BIT: u16 = 1;

/// Level-bin bit of ordinary level `level`.
#[inline]
pub(super) fn level_bit_of(level: usize) -> u16 {
    if level < OVERFLOW_LEVEL {
        (1 << OVERFLOW_LEVEL) >> level
    } else {
        OVERFLOW_LEVEL_BIT
    }
}

/// Bit of level zero in a filter unit, the top bit of its level bin.
pub(super) const SHALLOWEST_LEVEL: u32 = 1 << (u32::BITS - 1);

/// The levels below `OVERFLOW_LEVEL` that a level bin records, level zero in
/// the top bit, so the leading zeros of a non-empty set are the index of its
/// shallowest level.
#[cfg(test)]
pub(super) fn recorded_head_levels(levels: u16) -> u32 {
    u32::from(levels & !OVERFLOW_LEVEL_BIT) << (u32::BITS - u16::BITS)
}

/// A filter unit: membership bits in its low half, the key's level bin in
/// its high half.
pub(super) type FilterUnit = u32;

/// Membership bits of a filter unit, its low half.
pub(super) const MEMBERSHIP_BITS: u32 = FilterUnit::BITS - u16::BITS;

/// The key's bit of a filter unit's membership half, from the low bits of
/// the hash; the unit index draws on the high half.
#[inline]
pub(super) const fn membership_bit(key_hash: u64) -> u32 {
    #[allow(clippy::cast_possible_truncation)]
    {
        1 << (key_hash as u32 & (MEMBERSHIP_BITS - 1))
    }
}

/// One key's filter location: which unit, and which membership bit of it.
/// Computed once per operation and carried to the record step, so placement
/// never re-derives it.
#[derive(Clone, Copy)]
pub(super) struct MembershipSlot {
    pub(super) index: usize,
    pub(super) bits: u32,
}

pub(super) use level_bin::WideLevelBin;

mod level_bin {
    use core::num::NonZeroU32;

    use super::{FilterUnit, UNIT_BIN_BITS, unit_records};

    /// A filter unit that records a key, as loaded: its level bin in the top
    /// half, never empty, and its membership bits below. The leading zeros
    /// of the unit are therefore the index of the bin's shallowest level,
    /// at most [`OVERFLOW_LEVEL`](super::OVERFLOW_LEVEL). The first-match
    /// walk steps the head by those counts, and the head has an entry for
    /// each.
    #[derive(Clone, Copy)]
    pub(in crate::funnel) struct WideLevelBin(NonZeroU32);

    impl WideLevelBin {
        /// `unit` if it holds a membership bit of `bits`. Its bin is not
        /// empty: a unit is only ever cleared whole, copied from another
        /// table's, or written by [`recording`](super::recording), which
        /// sets a level-bin bit with each membership bit.
        #[inline]
        pub(in crate::funnel) const fn of_recording_unit(
            unit: FilterUnit,
            bits: u32,
        ) -> Option<Self> {
            if unit_records(unit, bits) {
                debug_assert!(unit & UNIT_BIN_BITS != 0);
                // SAFETY: a unit with a set bit is not zero.
                Some(Self(unsafe { NonZeroU32::new_unchecked(unit) }))
            } else {
                None
            }
        }

        #[inline]
        pub(in crate::funnel) fn get(self) -> u32 {
            self.0.get()
        }
    }
}

/// A loaded filter unit paired with the key's bit, split from the test so the
/// load can be issued before the work that hides its latency. An absent tail
/// yields a gate that never passes, matching an empty table. It omits the
/// unit index: a lookup never records, and carrying it costs the miss path on
/// every call.
#[derive(Clone, Copy)]
pub(super) struct MembershipGate {
    pub(super) unit: FilterUnit,
    pub(super) bits: u32,
}

impl MembershipGate {
    /// `false` proves no insert ever recorded this key.
    #[cfg(test)]
    #[inline]
    pub(super) const fn passes(self) -> bool {
        unit_records(self.unit, self.bits)
    }

    /// The unit as the first-match walk reads it, if it passes.
    #[inline]
    pub(super) const fn recorded(self) -> Option<WideLevelBin> {
        WideLevelBin::of_recording_unit(self.unit, self.bits)
    }

    /// The unit's level bin: a set bit marks a level some key sharing the
    /// unit was recorded at.
    #[inline]
    pub(super) const fn levels(self) -> u16 {
        unit_levels(self.unit)
    }
}

/// Whether a filter unit's membership half holds the bit `bits`.
#[inline]
pub(super) const fn unit_records(unit: FilterUnit, bits: u32) -> bool {
    unit & bits != 0
}

/// The level bin of a filter unit.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn unit_levels(unit: FilterUnit) -> u16 {
    (unit >> MEMBERSHIP_BITS) as u16
}

/// The bits of a filter unit that hold its level bin, in their place.
pub(super) const UNIT_BIN_BITS: FilterUnit = !((1 << MEMBERSHIP_BITS) - 1);

/// A membership bit and a level bin, each in its half of a filter unit.
#[inline]
pub(super) const fn unit_of(bits: u32, levels: u16) -> FilterUnit {
    bits | (levels as FilterUnit) << MEMBERSHIP_BITS
}

/// `unit` once it records a key with membership bit `bits` at `level_bit`.
/// Every record of a key goes through here, so a unit that holds a
/// membership bit holds a level-bin bit too, as [`WideLevelBin`] requires.
#[inline]
pub(super) fn recording(unit: FilterUnit, bits: u32, level_bit: u16) -> FilterUnit {
    debug_assert!(level_bit.is_power_of_two());
    let recorded = unit | unit_of(bits, level_bit);
    debug_assert_ne!(recorded & UNIT_BIN_BITS, 0);
    recorded
}

/// A table's filter tail: where it sits in the arena, and its base address.
#[derive(Clone, Copy)]
pub(super) struct FilterTail {
    pub(super) region: MembershipRegion,
    /// The gate is a lookup's first dependent load, so its base is cached
    /// rather than rebuilt from the arena base and region offset. An empty
    /// region points at [`NO_FILTER_UNIT`], which rejects every key, so the
    /// gate needs no emptiness test; nothing writes through that pointer.
    ///
    /// A unit holds a membership half and one level bin, so one load at a
    /// scaled index off the base reads both.
    pub(super) base: *mut FilterUnit,
}

/// The filter unit an empty table's gate reads: nothing recorded.
pub(super) static NO_FILTER_UNIT: FilterUnit = 0;

impl FilterTail {
    /// # Safety
    ///
    /// `region` must have been laid out for the arena at `arena_base`.
    pub(super) unsafe fn new(region: MembershipRegion, arena_base: *mut u8) -> Self {
        let base = if region.words == 0 {
            (&raw const NO_FILTER_UNIT).cast_mut()
        } else {
            // SAFETY: the caller's contract is `ptr`'s.
            unsafe { region.ptr::<FilterUnit>(arena_base) }
        };
        Self { region, base }
    }
}

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    #[inline]
    pub(super) fn membership_ptr(&self) -> *mut FilterUnit {
        self.membership.base
    }

    /// This key's filter unit index and bit for the current epoch. Only an
    /// empty geometry has no units; its index is then zero, and the gate reads
    /// the shared all-zero unit, which no key passes.
    #[inline]
    pub(super) fn membership_slot(&self, key_hash: u64) -> MembershipSlot {
        MembershipSlot {
            index: membership::word(key_hash, self.membership.region.words),
            bits: membership_bit(key_hash),
        }
    }

    /// Loads this key's filter unit without testing it, so a lookup can
    /// prepare the probe while the load is in flight.
    #[inline]
    pub(super) fn membership_gate(&self, key_hash: u64) -> MembershipGate {
        self.membership_gate_at(self.membership_slot(key_hash))
    }

    /// [`Self::membership_gate`] for a slot the caller keeps, so an insert can
    /// record at the same slot without re-deriving it after placement.
    #[inline]
    pub(super) fn membership_gate_at(&self, slot: MembershipSlot) -> MembershipGate {
        // SAFETY: `slot.index` is a multiply-high reduction below `words`, and
        // the arena's tail holds exactly that many units; with none it is
        // zero, and the base is the shared empty unit.
        let unit = unsafe { *self.membership_ptr().add(slot.index) };
        MembershipGate {
            unit,
            bits: slot.bits,
        }
    }

    /// Level-bin bit for an entry stored at `slot`. Levels are contiguous from
    /// slot zero, and the special arrays follow the last of them, so the slot
    /// alone names its level.
    #[inline]
    pub(super) fn level_bit(&self, slot: usize) -> u16 {
        if slot >= self.level_bin_start(OVERFLOW_LEVEL) {
            return OVERFLOW_LEVEL_BIT;
        }
        // Level zero starts at slot zero, so the later levels starting at or
        // before `slot` count up to its level. Most entries sit in the first
        // few levels, so the walk is short.
        level_bit_of(
            self.shape
                .levels
                .iter()
                .skip(1)
                .take_while(|level| level.offset <= slot)
                .count(),
        )
    }

    /// First slot of level bin `bin`: the level of that index, or the start
    /// of the special arrays for the last bin and for any bin the table has
    /// no level for.
    #[inline]
    fn level_bin_start(&self, bin: usize) -> usize {
        self.shape
            .levels
            .get(bin)
            .map_or(self.shape.primary_offset, |level| level.offset)
    }

    /// Records a key under a filter location derived from this epoch, at the
    /// level-bin bit of the slot it is stored in, including entries
    /// exceptional recovery places outside their walk.
    #[inline]
    pub(super) fn record_membership(&mut self, membership: MembershipSlot, level_bit: u16) {
        if self.membership.region.words != 0 {
            // SAFETY: as in `membership_gate`; `&mut self` makes the borrow
            // exclusive.
            unsafe {
                let unit = self.membership_ptr().add(membership.index);
                *unit = recording(*unit, membership.bits, level_bit);
            }
        }
    }

    pub(super) fn clear_membership(&mut self) {
        // SAFETY: `region` was laid out for `self.arena`.
        unsafe {
            self.membership
                .region
                .clear::<FilterUnit>(self.arena.as_ptr());
        }
        self.stale_membership = 0;
    }

    /// Re-record the filter from the live entries, dropping the bits departed
    /// keys left behind. Entries stay put; only the filter tail is rewritten.
    /// A refresh that [`membership::hash_live_keys`] cannot finish leaves
    /// the filter as it was and stays owed to the next settling delete.
    #[cold]
    #[inline(never)]
    pub(super) fn refresh_membership(&mut self) {
        // The scan yields slots in rising order, so the hashes of one level
        // bin are contiguous and a count per bin recovers each hash's bin.
        let mut bin_entries = [0_usize; OVERFLOW_LEVEL + 1];
        let mut bin = 0;
        let mut bin_end = self.level_bin_start(1);
        let mut in_bin = 0;
        let Some(hashes) = membership::hash_live_keys(
            core::slice::from_ref(&self.storage),
            self.entries(),
            &self.hash_builder,
            self.alloc.clone(),
            |slot| {
                while slot >= bin_end {
                    bin_entries[bin] = in_bin;
                    in_bin = 0;
                    bin += 1;
                    bin_end = if bin < OVERFLOW_LEVEL {
                        self.level_bin_start(bin + 1)
                    } else {
                        usize::MAX
                    };
                }
                in_bin += 1;
            },
        ) else {
            return;
        };
        bin_entries[bin] = in_bin;
        // The tombstones of the deletes the filter now forgets stay.
        self.refreshed_deletes = self.refreshed_deletes.wrapping_add(self.stale_membership);
        self.clear_membership();
        let mut hashes = hashes.into_iter();
        for (bin, entries) in bin_entries.into_iter().enumerate() {
            let level_bit = level_bit_of(bin);
            for hash in hashes.by_ref().take(entries) {
                self.record_membership(self.membership_slot(hash), level_bit);
            }
        }
    }
}
