//! Control-group scans. Exactly one backend module is compiled, selected by the
//! `opthash_*_group` cfg that `build.rs` derives from the target architecture;
//! the ladder at the bottom re-exports its mask functions and the end of a
//! mask its lead walk starts from.
//!
//! A group is `GROUP_SIZE` control bytes, the widest one scan reads, and a
//! narrow group `NARROW_GROUP_SIZE` of them on every target. Every mask
//! function is `unsafe`: `ptr` must be valid to read the bytes of its group.

use super::bitmask::BitMask;
use super::config::{GROUP_SIZE, NARROW_GROUP_SIZE};

/// Eight-lane NEON scan; each lane's match fills its byte of the `u64` mask.
#[cfg(opthash_neon_group)]
mod neon {
    use core::arch::aarch64;

    use super::BitMask;
    use crate::raw::control::{OCCUPIED_BIT, control_fingerprint_low};

    /// The highest match is located by one leading-zero count; the lowest
    /// needs a bit reversal before the count.
    pub(crate) const LEADS_FROM_LAST_LANE: bool = true;

    /// Collapses an 8-lane compare into its `BitMask` bit pattern.
    #[inline]
    #[must_use]
    unsafe fn lane_mask(cmp: aarch64::uint8x8_t) -> BitMask {
        // SAFETY: NEON is baseline on aarch64; lane 0 of a 1-lane vector exists.
        BitMask(unsafe { aarch64::vget_lane_u64(aarch64::vreinterpret_u64_u8(cmp), 0) })
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_mask_narrow(ptr: *const u8, target: u8) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        unsafe {
            let bytes = aarch64::vld1_u8(ptr);
            lane_mask(aarch64::vceq_u8(bytes, aarch64::vdup_n_u8(target)))
        }
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_fingerprint_narrow(ptr: *const u8, word: u64) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        unsafe { eq_mask_narrow(ptr, control_fingerprint_low(word)) }
    }

    /// The free lanes of a group, read through the vector unit: the
    /// reference [`free_lanes_narrow`] is tested against.
    #[cfg(test)]
    unsafe fn free_mask_narrow(ptr: *const u8) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        unsafe {
            let bytes = aarch64::vld1_u8(ptr);
            // `OCCUPIED_BIT` is the sign bit of each lane.
            lane_mask(aarch64::vcgez_s8(aarch64::vreinterpret_s8_u8(bytes)))
        }
    }

    /// The slot bits of `lanes` whose control is free. Read as one word, so
    /// a caller that only tests and locates the lowest free lane keeps the
    /// group out of the vector registers.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn free_lanes_narrow(ptr: *const u8, lanes: u64) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`;
        // a byte array has no alignment to meet.
        let word = u64::from_le_bytes(unsafe { ptr.cast::<[u8; 8]>().read() });
        // `OCCUPIED_BIT` is the top bit of each lane; the shift brings it to
        // the lane's slot bit.
        BitMask(lanes & !(word >> OCCUPIED_BIT.trailing_zeros()))
    }

    /// Bitmask of occupied slots; padding and tombstones are excluded.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn occupied_mask_group(ptr: *const u8) -> BitMask {
        // SAFETY: caller guarantees `GROUP_SIZE` (8) readable bytes at `ptr`.
        unsafe {
            let bytes = aarch64::vld1_u8(ptr);
            lane_mask(aarch64::vcltz_s8(aarch64::vreinterpret_s8_u8(bytes)))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE};

        /// One slot bit per lane of a group.
        const ALL_LANES: u64 = 0x0101_0101_0101_0101;

        #[test]
        fn free_lanes_are_the_free_mask_cut_to_the_asked_lanes() {
            // Every pair of control bytes, in every pair of adjacent lanes,
            // so a lane's answer is seen not to leak into its neighbour.
            for low in 0..=u8::MAX {
                for high in [CTRL_EMPTY, CTRL_TOMBSTONE, 0x7f, OCCUPIED_BIT, u8::MAX] {
                    for lane in 0..7 {
                        let mut controls = [OCCUPIED_BIT | 0x2a; 8];
                        controls[lane] = low;
                        controls[lane + 1] = high;
                        // SAFETY: `controls` holds exactly one 8-byte group.
                        let free = unsafe { free_mask_narrow(controls.as_ptr()) }.0;
                        for lanes in [ALL_LANES, ALL_LANES >> 16, 1 << (8 * lane), 0] {
                            // SAFETY: as above.
                            let cut = unsafe { free_lanes_narrow(controls.as_ptr(), lanes) }.0;
                            assert_eq!(cut, free & lanes, "{controls:02x?} lanes={lanes:#x}");
                        }
                    }
                }
            }
        }

        #[test]
        fn eight_lane_masks_preserve_control_order() {
            let controls = [
                CTRL_EMPTY,
                CTRL_TOMBSTONE,
                OCCUPIED_BIT,
                OCCUPIED_BIT | 7,
                CTRL_EMPTY,
                OCCUPIED_BIT | 7,
                CTRL_TOMBSTONE,
                u8::MAX,
            ];

            // SAFETY: `controls` holds exactly one 8-byte group.
            let matches: alloc::vec::Vec<_> =
                unsafe { eq_mask_narrow(controls.as_ptr(), OCCUPIED_BIT | 7) }.collect();
            // SAFETY: as above.
            let free: alloc::vec::Vec<_> = unsafe { free_mask_narrow(controls.as_ptr()) }.collect();
            // SAFETY: as above.
            let occupied: alloc::vec::Vec<_> =
                unsafe { occupied_mask_group(controls.as_ptr()) }.collect();

            assert_eq!(matches, [3, 5]);
            assert_eq!(free, [0, 1, 4, 6]);
            assert_eq!(occupied, [2, 3, 5, 7]);
        }
    }
}

/// Sixteen-lane SSE2 scan, narrow groups in the low half of a vector;
/// `movemask` packs one bit per lane.
#[cfg(opthash_x86_16_group)]
mod sse2 {
    // x86 unaligned loads require alignment casts that clippy cannot prove safe.
    #![allow(clippy::cast_ptr_alignment)]

    use core::arch::x86_64::{self, __m128i};

    use super::BitMask;
    use crate::raw::control::OCCUPIED_BIT;

    /// The lowest match is located by one trailing-zero count; the leading
    /// count of baseline x86-64 is a bit scan that needs a correction.
    pub(crate) const LEADS_FROM_LAST_LANE: bool = false;

    /// One bit per lane, set where the control byte carries `OCCUPIED_BIT`
    /// (the sign bit `movemask` extracts).
    #[inline]
    #[must_use]
    unsafe fn occupied_bits(ptr: *const u8) -> u32 {
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees 16 readable
        // bytes.
        unsafe { x86_64::_mm_movemask_epi8(load_group(ptr)).cast_unsigned() & 0xFFFF }
    }

    /// Copies a byte to each byte of a 32-bit word when multiplied by it.
    const BYTE_LANES: u32 = 0x0101_0101;

    /// The slot bits of a narrow group's lanes.
    const NARROW_LANES: u32 = 0xFF;

    /// Loads a narrow group into the low half of a vector, its high half
    /// zero bytes.
    ///
    /// # Safety
    ///
    /// `ptr` must be valid to read 8 bytes.
    #[inline]
    #[must_use]
    unsafe fn load_narrow(ptr: *const u8) -> __m128i {
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees 8 readable
        // bytes and `loadl` has no alignment requirement.
        unsafe { x86_64::_mm_loadl_epi64(ptr.cast::<__m128i>()) }
    }

    /// Loads a group.
    ///
    /// # Safety
    ///
    /// `ptr` must be valid to read 16 bytes.
    #[inline]
    #[must_use]
    unsafe fn load_group(ptr: *const u8) -> __m128i {
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees 16 readable
        // bytes and `loadu` has no alignment requirement.
        unsafe { x86_64::_mm_loadu_si128(ptr.cast::<__m128i>()) }
    }

    /// The lanes of `data` whose byte equals the matching byte of `spread`,
    /// a 32-bit word repeated across the vector by one shuffle, as baseline
    /// SSE2 has no single byte broadcast.
    #[inline]
    #[must_use]
    fn eq_spread(data: __m128i, spread: u32) -> u32 {
        // SAFETY: SSE2 is baseline on x86_64.
        unsafe {
            let target =
                x86_64::_mm_shuffle_epi32::<0>(x86_64::_mm_cvtsi32_si128(spread.cast_signed()));
            x86_64::_mm_movemask_epi8(x86_64::_mm_cmpeq_epi8(data, target)).cast_unsigned()
        }
    }

    /// The spread word of the fingerprint `control_fingerprint_low(word)`:
    /// the low byte of `word` in every byte, with `OCCUPIED_BIT` set in the
    /// spread word, so the byte needs no masking before the spread.
    #[inline]
    fn fingerprint_spread(word: u64) -> u32 {
        #[allow(clippy::cast_possible_truncation)]
        let low = u32::from(word as u8);
        (low * BYTE_LANES) | (u32::from(OCCUPIED_BIT) * BYTE_LANES)
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_mask_narrow(ptr: *const u8, target: u8) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        let data = unsafe { load_narrow(ptr) };
        // A zero target matches the zero bytes past the group.
        BitMask(u64::from(
            eq_spread(data, u32::from(target) * BYTE_LANES) & NARROW_LANES,
        ))
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_mask_group(ptr: *const u8, target: u8) -> BitMask {
        // SAFETY: caller guarantees 16 readable bytes.
        let data = unsafe { load_group(ptr) };
        BitMask(u64::from(eq_spread(data, u32::from(target) * BYTE_LANES)))
    }

    /// Lanes whose control byte is `control_fingerprint_low(word)`. The
    /// mask needs no cut: no zero byte past the group matches a
    /// fingerprint.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_fingerprint_narrow(ptr: *const u8, word: u64) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        let data = unsafe { load_narrow(ptr) };
        BitMask(u64::from(eq_spread(data, fingerprint_spread(word))))
    }

    /// Lanes whose control byte is `control_fingerprint_low(word)`.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_fingerprint_group(ptr: *const u8, word: u64) -> BitMask {
        // SAFETY: caller guarantees 16 readable bytes.
        let data = unsafe { load_group(ptr) };
        BitMask(u64::from(eq_spread(data, fingerprint_spread(word))))
    }

    /// The slot bits of `lanes`, lanes of a narrow group, whose control is
    /// free.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn free_lanes_narrow(ptr: *const u8, lanes: u64) -> BitMask {
        debug_assert_eq!(lanes & !u64::from(NARROW_LANES), 0);
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees
        // `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        let occupied = unsafe { x86_64::_mm_movemask_epi8(load_narrow(ptr)) }.cast_unsigned();
        BitMask(u64::from(occupied ^ NARROW_LANES) & lanes)
    }

    /// The slot bits of `lanes` whose control is free.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn free_lanes_group(ptr: *const u8, lanes: u64) -> BitMask {
        // SAFETY: caller guarantees 16 readable bytes.
        BitMask(u64::from(unsafe { occupied_bits(ptr) } ^ 0xFFFF) & lanes)
    }

    /// Bitmask of occupied slots; padding and tombstones are excluded.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn occupied_mask_group(ptr: *const u8) -> BitMask {
        // SAFETY: caller guarantees 16 readable bytes.
        BitMask(u64::from(unsafe { occupied_bits(ptr) }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE, OCCUPIED_BIT};

        /// One slot bit per lane of a narrow group.
        const ALL_LANES: u64 = NARROW_LANES as u64;

        #[test]
        fn free_lanes_are_the_free_lanes_among_the_asked_ones() {
            for low in (0..=u8::MAX).step_by(if cfg!(miri) { 15 } else { 1 }) {
                for high in [CTRL_EMPTY, CTRL_TOMBSTONE, 0x7f, OCCUPIED_BIT, u8::MAX] {
                    for lane in 0..7 {
                        let mut controls = [OCCUPIED_BIT | 0x2a; 8];
                        controls[lane] = low;
                        controls[lane + 1] = high;
                        let free = controls
                            .iter()
                            .enumerate()
                            .filter(|(_, control)| *control & OCCUPIED_BIT == 0)
                            .fold(0_u64, |free, (lane, _)| free | 1 << lane);
                        for lanes in [ALL_LANES, ALL_LANES >> 3, 1 << lane, 0] {
                            // SAFETY: `controls` holds exactly one narrow
                            // group.
                            let cut = unsafe { free_lanes_narrow(controls.as_ptr(), lanes) }.0;
                            assert_eq!(cut, free & lanes, "{controls:02x?} lanes={lanes:#x}");
                        }
                    }
                }
            }
        }

        #[test]
        fn group_free_lanes_are_the_free_lanes_among_the_asked_ones() {
            for low in (0..=u8::MAX).step_by(if cfg!(miri) { 15 } else { 1 }) {
                for high in [CTRL_EMPTY, CTRL_TOMBSTONE, 0x7f, OCCUPIED_BIT, u8::MAX] {
                    for lane in 0..15 {
                        let mut controls = [OCCUPIED_BIT | 0x2a; 16];
                        controls[lane] = low;
                        controls[lane + 1] = high;
                        let free = controls
                            .iter()
                            .enumerate()
                            .filter(|(_, control)| *control & OCCUPIED_BIT == 0)
                            .fold(0_u64, |free, (lane, _)| free | 1 << lane);
                        for lanes in [0xFFFF, 0xFFFF >> 6, 1 << lane, 0] {
                            // SAFETY: `controls` holds exactly one group.
                            let cut = unsafe { free_lanes_group(controls.as_ptr(), lanes) }.0;
                            assert_eq!(cut, free & lanes, "{controls:02x?} lanes={lanes:#x}");
                        }
                    }
                }
            }
        }

        #[test]
        fn narrow_masks_hold_the_lanes_of_the_group_alone() {
            // A whole-group read would see these bytes past the narrow
            // group; the narrow scans must not.
            let mut controls = [CTRL_EMPTY; 16];
            controls[..8].copy_from_slice(&[
                CTRL_TOMBSTONE,
                CTRL_EMPTY,
                OCCUPIED_BIT | 7,
                0x02,
                OCCUPIED_BIT | 7,
                OCCUPIED_BIT,
                CTRL_EMPTY,
                OCCUPIED_BIT | 1,
            ]);
            controls[8..].fill(OCCUPIED_BIT | 7);
            let ptr = controls.as_ptr();
            // SAFETY: `controls` holds sixteen readable bytes.
            unsafe {
                assert_eq!(eq_mask_narrow(ptr, CTRL_EMPTY).0, 0b0100_0010);
                assert_eq!(eq_mask_narrow(ptr, OCCUPIED_BIT | 7).0, 0b0001_0100);
                assert_eq!(eq_fingerprint_narrow(ptr, 7).0, 0b0001_0100);
                assert_eq!(free_lanes_narrow(ptr, ALL_LANES).0, 0b0100_1011);
            }
            // Zero bytes past the group, as the narrow load reads them.
            controls[8..].fill(CTRL_EMPTY);
            let ptr = controls.as_ptr();
            // SAFETY: as above.
            unsafe {
                assert_eq!(eq_mask_narrow(ptr, CTRL_EMPTY).0, 0b0100_0010);
                assert_eq!(eq_fingerprint_narrow(ptr, 0x80).0, 0b0010_0000);
            }
        }
    }
}

/// Portable SWAR-8 fallback control scan: 8 control bytes packed into one
/// `u64`, matched with exact borrow-free masks. Lane `i`'s match is flagged by
/// its high bit at bit `8*i + 7` (`BITMASK_STRIDE` 8).
#[cfg(opthash_scalar_group)]
mod swar {
    use super::BitMask;
    use crate::raw::control::control_fingerprint_low;

    const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HI: u64 = 0x8080_8080_8080_8080;
    const ONES: u64 = 0x0101_0101_0101_0101;

    /// Either end is correct, and the targets this fallback serves differ in
    /// which count is cheap, so the choice between them is arbitrary.
    pub(crate) const LEADS_FROM_LAST_LANE: bool = true;

    /// Load eight control bytes as one little-endian word (lane `i` = bits `[8*i, 8*i+7]`).
    ///
    /// # Safety
    ///
    /// `ptr` must be valid to read 8 bytes.
    #[inline]
    unsafe fn word(ptr: *const u8) -> u64 {
        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: caller guarantees 8 readable bytes; the read is unaligned.
        let raw = unsafe { ptr.cast::<u64>().read_unaligned() };
        raw.to_le()
    }

    /// 0x80 in each lane equal to `target`. Exact: matching `CTRL_EMPTY` never
    /// flags a tombstone or an occupied byte.
    #[inline]
    fn eq_mask(word: u64, target: u8) -> u64 {
        let cmp = word ^ (u64::from(target).wrapping_mul(ONES));
        let ne = (((cmp & LO7).wrapping_add(LO7)) | cmp) & HI; // 0x80 where != target
        ne ^ HI
    }

    /// 0x80 in each occupied lane (`OCCUPIED_BIT` set).
    #[inline]
    fn occupied_mask(word: u64) -> u64 {
        word & HI
    }

    /// 0x80 in each EMPTY|TOMBSTONE lane.
    #[inline]
    fn free_mask(word: u64) -> u64 {
        occupied_mask(word) ^ HI
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_mask_narrow(ptr: *const u8, target: u8) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        BitMask(eq_mask(unsafe { word(ptr) }, target))
    }

    #[inline]
    #[must_use]
    pub(crate) unsafe fn eq_fingerprint_narrow(ptr: *const u8, word: u64) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        unsafe { eq_mask_narrow(ptr, control_fingerprint_low(word)) }
    }

    /// The slot bits of `lanes` whose control is free.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn free_lanes_narrow(ptr: *const u8, lanes: u64) -> BitMask {
        // SAFETY: caller guarantees `NARROW_GROUP_SIZE` (8) readable bytes at `ptr`.
        BitMask(free_mask(unsafe { word(ptr) }) & lanes)
    }

    /// Bitmask of occupied slots; padding and tombstones are excluded.
    #[inline]
    #[must_use]
    pub(crate) unsafe fn occupied_mask_group(ptr: *const u8) -> BitMask {
        // SAFETY: caller guarantees `GROUP_SIZE` (8) readable bytes at `ptr`.
        BitMask(occupied_mask(unsafe { word(ptr) }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE, OCCUPIED_BIT};

        fn word(bytes: [u8; 8]) -> u64 {
            u64::from_le_bytes(bytes)
        }
        // Naive per-byte references in the SWAR encoding: 0x80 in lane `i` (bit
        // `8*i + 7`) when the predicate holds for byte `i`.
        fn ref_eq(bytes: [u8; 8], target: u8) -> u64 {
            let mut m = 0u64;
            for (i, &b) in bytes.iter().enumerate() {
                if b == target {
                    m |= 0x80u64 << (8 * i);
                }
            }
            m
        }
        fn ref_occupied(bytes: [u8; 8]) -> u64 {
            let mut m = 0u64;
            for (i, &b) in bytes.iter().enumerate() {
                if b & OCCUPIED_BIT != 0 {
                    m |= 0x80u64 << (8 * i);
                }
            }
            m
        }

        // Representative and adversarial words: cross-byte borrow adjacencies
        // (0x00/0x01/0x80) and the full 0..=255 range, not just real control bytes.
        fn sample_words() -> [[u8; 8]; 11] {
            [
                [CTRL_EMPTY; 8],
                [CTRL_TOMBSTONE; 8],
                [0x2a; 8],
                [1, 2, 3, 4, 5, 6, 7, 8],
                [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
                [0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                [0x7f, 0x80, 0x00, 0x01, 0x7f, 0x80, 0x00, 0x01],
                [0xff, 0xfe, 0xfd, 0xfc, 0x80, 0x7f, 0x01, 0x00],
                [0x00, 0x80, 0x00, 0x80, 0x00, 0x80, 0x00, 0x80],
                [0x00, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ]
        }

        #[test]
        fn eq_matches_reference_for_every_target() {
            for bytes in sample_words() {
                for target in 0..=u8::MAX {
                    assert_eq!(
                        eq_mask(word(bytes), target),
                        ref_eq(bytes, target),
                        "word={bytes:02x?} target={target:#04x}"
                    );
                }
            }
        }

        #[test]
        fn free_and_occupied_partition_all_lanes() {
            for bytes in sample_words() {
                let f = free_mask(word(bytes));
                let o = occupied_mask(word(bytes));
                assert_eq!(o, ref_occupied(bytes), "occupied mismatch: {bytes:02x?}");
                assert_eq!(f & o, 0, "free/occupied overlap: {bytes:02x?}");
                assert_eq!(f | o, HI, "free|occupied != all lanes: {bytes:02x?}");
            }
        }

        #[test]
        fn free_is_empty_or_tombstone() {
            assert_eq!(free_mask(word([CTRL_EMPTY; 8])), HI);
            assert_eq!(free_mask(word([CTRL_TOMBSTONE; 8])), HI);
            assert_eq!(occupied_mask(word([CTRL_EMPTY; 8])), 0);
            assert_eq!(occupied_mask(word([CTRL_TOMBSTONE; 8])), 0);
            for fp in OCCUPIED_BIT..=u8::MAX {
                assert_eq!(occupied_mask(word([fp; 8])), HI, "fp {fp:#04x}");
                assert_eq!(free_mask(word([fp; 8])), 0, "fp {fp:#04x}");
            }
        }

        #[test]
        fn free_lanes_are_the_free_lanes_among_the_asked_ones() {
            const ALL_LANES: u64 = HI;
            for bytes in sample_words() {
                let free = ref_occupied(bytes) ^ HI;
                for lanes in [ALL_LANES, ALL_LANES >> 16, 0x80 << 24, 0] {
                    // SAFETY: `bytes` holds exactly one 8-byte group.
                    let cut = unsafe { free_lanes_narrow(bytes.as_ptr(), lanes) }.0;
                    assert_eq!(cut, free & lanes, "{bytes:02x?} lanes={lanes:#x}");
                }
            }
        }
    }
}

#[cfg(opthash_neon_group)]
use neon as backend;
#[cfg(opthash_x86_16_group)]
use sse2 as backend;
#[cfg(opthash_scalar_group)]
use swar as backend;

pub(crate) use backend::{LEADS_FROM_LAST_LANE, occupied_mask_group};
// A group of eight lanes is a narrow one.
#[cfg(opthash_x86_16_group)]
use backend::{eq_fingerprint_group, eq_mask_group, free_lanes_group};
#[cfg(not(opthash_x86_16_group))]
use backend::{
    eq_fingerprint_narrow as eq_fingerprint_group, eq_mask_narrow as eq_mask_group,
    free_lanes_narrow as free_lanes_group,
};

/// Whether `LANES` is the width of a group rather than of a narrow group,
/// the only two widths a scan takes.
const fn is_group<const LANES: usize>() -> bool {
    const { assert!(LANES == NARROW_GROUP_SIZE || LANES == GROUP_SIZE) };
    LANES != NARROW_GROUP_SIZE
}

/// Lanes of the `LANES`-lane group at `ptr` whose control byte is `target`.
#[inline]
#[must_use]
pub(crate) unsafe fn eq_mask<const LANES: usize>(ptr: *const u8, target: u8) -> BitMask {
    // SAFETY: the caller's contract.
    unsafe {
        if is_group::<LANES>() {
            eq_mask_group(ptr, target)
        } else {
            backend::eq_mask_narrow(ptr, target)
        }
    }
}

/// Lanes of the `LANES`-lane group at `ptr` whose control byte is
/// `control_fingerprint_low(word)`.
#[inline]
#[must_use]
pub(crate) unsafe fn eq_fingerprint<const LANES: usize>(ptr: *const u8, word: u64) -> BitMask {
    // SAFETY: the caller's contract.
    unsafe {
        if is_group::<LANES>() {
            eq_fingerprint_group(ptr, word)
        } else {
            backend::eq_fingerprint_narrow(ptr, word)
        }
    }
}

/// The slot bits of `lanes`, lanes of the `LANES`-lane group at `ptr`, whose
/// control is free. A caller that only tests and locates the lowest free
/// lane keeps a narrow group out of the vector registers where the backend
/// reads it as one word.
#[inline]
#[must_use]
pub(crate) unsafe fn free_lanes<const LANES: usize>(ptr: *const u8, lanes: u64) -> BitMask {
    // SAFETY: the caller's contract.
    unsafe {
        if is_group::<LANES>() {
            free_lanes_group(ptr, lanes)
        } else {
            backend::free_lanes_narrow(ptr, lanes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{eq_fingerprint, eq_mask};
    use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
    use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE, OCCUPIED_BIT, control_fingerprint_low};

    #[test]
    fn fingerprint_matches_the_byte_of_its_word() {
        let words = [
            0,
            0x7f,
            0x80,
            0xff,
            0x2a,
            !0x7f,
            u64::MAX,
            0x1234_5678_9abc_def0,
        ];
        for word in words {
            let byte = control_fingerprint_low(word);
            let mut controls = [CTRL_EMPTY; 16];
            controls[1] = CTRL_TOMBSTONE;
            controls[3] = byte;
            controls[6] = byte ^ 1;
            controls[7] = byte & !OCCUPIED_BIT;
            controls[15] = byte;
            // SAFETY: `controls` holds a group of either width.
            let (fingerprint, plain) = unsafe {
                (
                    eq_fingerprint::<NARROW_GROUP_SIZE>(controls.as_ptr(), word),
                    eq_mask::<NARROW_GROUP_SIZE>(controls.as_ptr(), byte),
                )
            };
            assert_eq!(fingerprint.0, plain.0, "word {word:#x}");
            // SAFETY: as above.
            let (fingerprint, plain) = unsafe {
                (
                    eq_fingerprint::<GROUP_SIZE>(controls.as_ptr(), word),
                    eq_mask::<GROUP_SIZE>(controls.as_ptr(), byte),
                )
            };
            assert_eq!(fingerprint.0, plain.0, "word {word:#x}");
        }
    }
}
