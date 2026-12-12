//! Bucket groups: padding lanes and the lane scans over one bucket.

use crate::raw::bitmask::{BITMASK_SLOT_BIT, BITMASK_STRIDE};
use crate::raw::config::GROUP_SIZE;
use crate::raw::control::{CTRL_EMPTY, CTRL_TOMBSTONE};
use crate::raw::simd;

/// Control byte of a bucket's padding lanes. It is free, so no scan takes it
/// for an entry, and it is not EMPTY, so the EMPTY controls of a bucket's
/// group are lanes of the bucket.
pub(super) const CTRL_PADDING: u8 = 0x02;
const _: () = assert!(CTRL_PADDING != CTRL_EMPTY && CTRL_PADDING != CTRL_TOMBSTONE);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BucketScanResult<T> {
    Hit(T),
    Empty(usize),
    Full,
}

/// Tombstone-blind scan of one masked SIMD group containing `logical_lanes`
/// controls: stops at the first EMPTY lane and never inspects tombstones. A
/// lookup needs nothing more.
///
/// # Safety
///
/// `ctrl_ptr.add(start)` must be readable for `GROUP_SIZE` bytes,
/// `logical_lanes <= GROUP_SIZE`, and every slot passed to `inspect_match`
/// must be valid for the corresponding data arena.
#[inline]
pub(super) unsafe fn scan_clean_funnel_group<T>(
    ctrl_ptr: *const u8,
    start: usize,
    logical_lanes: usize,
    fingerprint: u8,
    inspect_match: &mut impl FnMut(usize) -> Option<T>,
) -> BucketScanResult<T> {
    // SAFETY: caller guarantees `GROUP_SIZE` readable bytes at `start`.
    let group = unsafe { ctrl_ptr.add(start) };
    // SAFETY: as above, `group` is readable for one full group.
    let matches = unsafe { simd::eq_mask_group(group, fingerprint) };
    // Iterator search on purpose: a test of the lowest lane against the
    // bound is the same test, but here LLVM lowers it to a select chain
    // instead of one test-and-branch.
    // SAFETY: as above.
    let first_empty = unsafe { simd::eq_mask_group(group, CTRL_EMPTY) }
        .into_iter()
        .find(|&lane| lane < logical_lanes);
    let semantic_lanes = first_empty.unwrap_or(logical_lanes);

    for lane in matches {
        if lane >= semantic_lanes {
            break;
        }
        let slot = start + lane;
        if let Some(hit) = inspect_match(slot) {
            return BucketScanResult::Hit(hit);
        }
    }
    if let Some(empty_lane) = first_empty {
        return BucketScanResult::Empty(start + empty_lane);
    }
    BucketScanResult::Full
}

/// Tombstone-blind scan over `length` logical controls; see
/// [`scan_clean_funnel_group`].
///
/// # Safety
///
/// `ctrl_ptr.add(start)` must be readable through `length + GROUP_SIZE - 1`
/// bytes, and every slot passed to `inspect_match` must be a valid logical
/// slot for the corresponding data arena.
pub(super) unsafe fn scan_clean_funnel_bucket<T>(
    ctrl_ptr: *const u8,
    start: usize,
    length: usize,
    fingerprint: u8,
    mut inspect_match: impl FnMut(usize) -> Option<T>,
) -> BucketScanResult<T> {
    let end = start + length;
    let mut position = start;
    while position < end {
        let logical_lanes = GROUP_SIZE.min(end - position);
        // SAFETY: `position < start + length`, so a full group from `position`
        // stays within the caller's readable span.
        match unsafe {
            scan_clean_funnel_group(
                ctrl_ptr,
                position,
                logical_lanes,
                fingerprint,
                &mut inspect_match,
            )
        } {
            BucketScanResult::Full => {}
            result => return result,
        }
        position += logical_lanes;
    }
    BucketScanResult::Full
}

/// The first slot among `length` controls from `start` whose control is
/// `fingerprint` and which `holds_key` accepts. Reads no other control, so
/// it neither stops at an EMPTY lane nor looks past a tombstone.
///
/// # Safety
///
/// `ctrl_ptr.add(start)` must be readable through `length + GROUP_SIZE - 1`
/// bytes, and every slot passed to `holds_key` must be a valid logical slot
/// for the corresponding data arena.
#[inline]
pub(super) unsafe fn first_match_in_lanes(
    ctrl_ptr: *const u8,
    start: usize,
    length: usize,
    fingerprint: u8,
    mut holds_key: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let end = start + length;
    let mut position = start;
    while position < end {
        let lanes = GROUP_SIZE.min(end - position);
        // SAFETY: `position < start + length`, so a full group from
        // `position` stays within the caller's readable span.
        let matches = unsafe { simd::eq_mask_group(ctrl_ptr.add(position), fingerprint) };
        for lane in matches {
            if lane >= lanes {
                break;
            }
            if holds_key(position + lane) {
                return Some(position + lane);
            }
        }
        position += lanes;
    }
    None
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
/// least one and at most [`GROUP_SIZE`].
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn low_lanes(lanes: usize) -> u64 {
    debug_assert!(lanes != 0 && lanes <= GROUP_SIZE);
    ALL_LANES >> ((GROUP_SIZE - lanes) as u32 * BITMASK_STRIDE)
}

/// The lanes of an ordinary bucket as [`first_free_in_bucket`] reads them:
/// those of its head group, and the offset of its tail's last group from
/// the tail's first with that last group's lanes, none without a tail.
#[derive(Clone, Copy)]
pub(super) struct BucketLanes {
    head: u64,
    last_group: usize,
    last: u64,
}

impl BucketLanes {
    /// The lanes of a bucket `beta` lanes wide, at least one.
    #[allow(clippy::cast_possible_truncation)]
    pub(super) fn of(beta: usize) -> Self {
        let tail = beta.saturating_sub(GROUP_SIZE);
        let last_group = tail.saturating_sub(1) / GROUP_SIZE * GROUP_SIZE;
        Self {
            head: ALL_LANES >> (GROUP_SIZE.saturating_sub(beta) as u32 * BITMASK_STRIDE),
            last_group,
            last: if tail == 0 {
                0
            } else {
                low_lanes(tail - last_group)
            },
        }
    }
}

/// First free (EMPTY or TOMBSTONE) lane of an ordinary bucket: its head
/// group's lanes from `head`, then its tail's from `tail`, whole groups and
/// then the last.
///
/// # Safety
///
/// `ctrl_ptr` must be readable for a group from `head` and from each group
/// of the tail.
#[inline]
pub(super) unsafe fn first_free_in_bucket(
    ctrl_ptr: *const u8,
    head: usize,
    tail: usize,
    lanes: BucketLanes,
) -> Option<usize> {
    // SAFETY: the caller keeps every group this reads readable.
    let free_in =
        |group: usize, mask: u64| unsafe { simd::free_lanes_group(ctrl_ptr.add(group), mask).0 };
    let at = |group: usize, free: u64| group + (free.trailing_zeros() / BITMASK_STRIDE) as usize;
    let free = free_in(head, lanes.head);
    if free != 0 {
        return Some(at(head, free));
    }
    if lanes.last == 0 {
        return None;
    }
    let last = tail + lanes.last_group;
    let mut group = tail;
    while group != last {
        let free = free_in(group, ALL_LANES);
        if free != 0 {
            return Some(at(group, free));
        }
        group += GROUP_SIZE;
    }
    let free = free_in(last, lanes.last);
    (free != 0).then(|| at(last, free))
}
