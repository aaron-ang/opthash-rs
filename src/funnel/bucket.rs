//! Bucket groups: padding lanes and the lane scans over one bucket.
//!
//! A bucket spans whole groups of the width [`group_lanes`] gives its
//! shape, and every scan reads one of them: its own bucket's lanes and
//! padding, never a neighbour's lanes.

use crate::raw::bitmask::{BITMASK_SLOT_BIT, BITMASK_STRIDE};
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE};
use crate::raw::simd;

/// Control byte of a bucket's padding lanes. It is free, so no scan takes it
/// for an entry, and it is not EMPTY, so the EMPTY controls of a bucket's
/// group are lanes of the bucket.
pub(super) const CTRL_PADDING: u8 = 0x02;
const _: () = assert!(CTRL_PADDING != CTRL_EMPTY && CTRL_PADDING != CTRL_TOMBSTONE);

/// Lanes of each group an ordinary bucket of `beta` lanes spans: one
/// narrow group for a bucket that fits one, on every target, so no target
/// pads it to a wider group; one group for a bucket that fits that; and
/// narrow groups for a wider bucket, which pad it least.
pub(super) const fn group_lanes(beta: usize) -> usize {
    if beta > NARROW_GROUP_SIZE && beta.div_ceil(GROUP_SIZE) == 1 {
        GROUP_SIZE
    } else {
        NARROW_GROUP_SIZE
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BucketScanResult<T> {
    Hit(T),
    Empty(usize),
    Full,
}

/// Tombstone-blind scan of an ordinary bucket: the `groups` groups of
/// `LANES` lanes from `start`, in order, up to the first EMPTY lane. Never
/// inspects tombstones, and reads padding lanes as neither EMPTY nor a
/// match. A lookup needs nothing more.
///
/// # Safety
///
/// `ctrl_ptr.add(start)` must be readable for those groups, and every
/// slot passed to `inspect_match` must be valid for the corresponding data
/// arena.
#[inline]
pub(super) unsafe fn scan_clean_funnel_bucket<const LANES: usize, T>(
    ctrl_ptr: *const u8,
    start: usize,
    groups: usize,
    fingerprint: u8,
    mut inspect_match: impl FnMut(usize) -> Option<T>,
) -> BucketScanResult<T> {
    for group in 0..groups {
        let start = start + group * LANES;
        // SAFETY: the caller keeps every group of the bucket readable.
        let group = unsafe { ctrl_ptr.add(start) };
        // SAFETY: as above.
        let matches = unsafe { simd::eq_mask::<LANES>(group, fingerprint) };
        // SAFETY: as above.
        let first_empty = unsafe { simd::eq_mask::<LANES>(group, CTRL_EMPTY) }.next();
        let semantic_lanes = first_empty.unwrap_or(LANES);
        for lane in matches {
            if lane >= semantic_lanes {
                break;
            }
            if let Some(hit) = inspect_match(start + lane) {
                return BucketScanResult::Hit(hit);
            }
        }
        if let Some(empty_lane) = first_empty {
            return BucketScanResult::Empty(start + empty_lane);
        }
    }
    BucketScanResult::Full
}

/// The slot bits of a group mask that are its lanes.
const ALL_LANES: u64 = {
    let mut lanes = 0;
    let mut lane = 0;
    while lane < GROUP_SIZE {
        lanes |= 1 << (lane * BITMASK_STRIDE as usize + BITMASK_SLOT_BIT as usize);
        lane += 1;
    }
    lanes
};

/// The slot bits of a group mask that are its first `lanes` lanes, at
/// least one and at most [`GROUP_SIZE`]. A mask of a narrow group has its
/// lanes where a group mask has its first ones.
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn low_lanes(lanes: usize) -> u64 {
    debug_assert!(lanes != 0 && lanes <= GROUP_SIZE);
    ALL_LANES >> ((GROUP_SIZE - lanes) as u32 * BITMASK_STRIDE)
}

/// The first group of an ordinary bucket with a free (EMPTY or TOMBSTONE)
/// lane, as its first slot, with those lanes as a group mask: the bucket's
/// `groups` groups of `LANES` lanes from slot `start` of `ctrl_ptr`, whole
/// but the last, of which `last` holds the lanes. An empty mask names the
/// last group: no lane of the bucket is free.
///
/// # Safety
///
/// `ctrl_ptr` must be readable for `groups` groups from slot `start`, and
/// `groups` at least one.
#[allow(clippy::inline_always)]
#[inline(always)]
pub(super) unsafe fn first_free_group<const LANES: usize>(
    ctrl_ptr: *const u8,
    start: usize,
    groups: usize,
    last: u64,
) -> (usize, u64) {
    // SAFETY: the caller keeps every group this reads readable.
    let free_in = |group: usize, lanes: u64| unsafe {
        simd::free_lanes::<LANES>(ctrl_ptr.add(group), lanes).0
    };
    let last_group = start + (groups - 1) * LANES;
    let mut group = start;
    while group != last_group {
        let free = free_in(group, low_lanes(LANES));
        if free != 0 {
            return (group, free);
        }
        group += LANES;
    }
    (last_group, free_in(last_group, last))
}

/// The slot of the lowest lane set in `free`, a mask of the group from slot
/// `group`.
#[inline]
pub(super) fn lowest_slot(group: usize, free: u64) -> usize {
    group + (free.trailing_zeros() / BITMASK_STRIDE) as usize
}

/// First free (EMPTY or TOMBSTONE) slot of an ordinary bucket; see
/// [`first_free_group`].
///
/// # Safety
///
/// As for [`first_free_group`].
#[inline]
pub(super) unsafe fn first_free_in_bucket<const LANES: usize>(
    ctrl_ptr: *const u8,
    start: usize,
    groups: usize,
    last: u64,
) -> Option<usize> {
    // SAFETY: the caller's contract.
    let (group, free) = unsafe { first_free_group::<LANES>(ctrl_ptr, start, groups, last) };
    (free != 0).then(|| lowest_slot(group, free))
}
