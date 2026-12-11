//! The membership filter: one unit per key group, holding membership bits and the levels its keys were recorded at.

use crate::exact::geometry;
use crate::membership::MembershipRegion;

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

/// Bit of level zero in [`recorded_head_levels`].
pub(super) const SHALLOWEST_LEVEL: u32 = 1 << (u32::BITS - 1);

/// The levels below `OVERFLOW_LEVEL` that a level bin records, level zero in
/// the top bit, so the leading zeros of a non-empty set are the index of its
/// shallowest level.
#[inline]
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

    use super::{FilterUnit, unit_records};

    /// A filter unit that records a key, as loaded: its level bin in the top
    /// half, where the leading zeros of the unit are the index of the bin's
    /// shallowest level, and its membership bits below. The first-match walk
    /// steps the head by those counts; the head has an entry for every count
    /// a unit that is not zero can have.
    #[derive(Clone, Copy)]
    pub(in crate::funnel) struct WideLevelBin(NonZeroU32);

    impl WideLevelBin {
        /// `unit` if it holds a membership bit of `bits`. Such a unit is not
        /// zero, and every insert that sets a membership bit records a level
        /// with it, so its bin is not empty either.
        #[inline]
        pub(in crate::funnel) const fn of_recording_unit(
            unit: FilterUnit,
            bits: u32,
        ) -> Option<Self> {
            if unit_records(unit, bits) {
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
