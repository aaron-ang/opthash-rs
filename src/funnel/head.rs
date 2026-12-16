//! The head: per-level lookup descriptors.

use core::mem::MaybeUninit;
use core::ptr;

use super::filter::OVERFLOW_LEVEL;
use super::shape::FunnelShape;
use super::storage::FlatStorage;
use crate::raw::arena::ArenaSlots;
use crate::raw::bitmask::LEAD_ORIGIN;

/// Entries of [`FunnelTable::head`](super::FunnelTable::head): one for each count of leading zeros a
/// [`WideLevelBin`](super::filter::WideLevelBin) can have. Its bin is never
/// empty, so the count is the index of a level-bin bit: its level's for a
/// level below [`OVERFLOW_LEVEL`], and that index for the overflow bit.
pub(super) const HEAD_ENTRIES: usize = OVERFLOW_LEVEL + 1;

/// One level as the first-match lookup and the placement walk read it: its
/// draw, and where its buckets start in the control and entry arrays, so
/// neither walk adds the level's offset to a base.
// Declaration order is layout order: a draw reads the multiplier with the
// bucket count, and a scan the two addresses together. The size is a power
// of two on 64-bit targets, so a walk steps between entries by a shift.
#[repr(C)]
pub(super) struct HeadLevel<T> {
    /// See [`FunnelPrf::chain_multiplier`](crate::exact::probe::FunnelPrf::chain_multiplier); zero for an entry that stands
    /// for a level the head does not hold.
    pub(super) multiplier: u64,
    pub(super) buckets: usize,
    pub(super) ctrl: *mut u8,
    /// The entry of lane [`LEAD_ORIGIN`] of the level's first group. The
    /// lookup counts a match from a group's lane [`LEAD_ORIGIN`], and from
    /// here that count alone is the entry's offset.
    pub(super) lead_origin: *mut MaybeUninit<T>,
}

impl<T> HeadLevel<T> {
    /// What a head holds until [`write_head_levels`] writes it.
    pub(super) const UNWRITTEN: Self = Self {
        multiplier: 0,
        buckets: 0,
        ctrl: ptr::null_mut(),
        lead_origin: ptr::null_mut(),
    };

    /// Whether this entry stands for a level the head does not hold: every
    /// level of a shape without slots, and the overflow levels.
    #[inline]
    pub(super) fn is_absent(&self) -> bool {
        self.multiplier == 0
    }

    /// Control group `group` of the level, its groups `LANES` lanes wide.
    /// Addressed in groups so the group index scales in the load that reads
    /// it.
    ///
    /// # Safety
    ///
    /// `group` is a group of one of the level's buckets, or zero for an
    /// entry that is no level.
    #[inline]
    pub(super) unsafe fn group<const LANES: usize>(&self, group: usize) -> *mut [u8; LANES] {
        // SAFETY: the caller keeps the group inside the level.
        unsafe { self.ctrl.cast::<[u8; LANES]>().add(group) }
    }

    /// The entry of lane [`LEAD_ORIGIN`] of group `group` of the level, its
    /// groups `LANES` lanes wide.
    ///
    /// # Safety
    ///
    /// As for [`Self::group`].
    #[inline]
    pub(super) unsafe fn lead_origin_entry<const LANES: usize>(
        &self,
        group: usize,
    ) -> *mut MaybeUninit<T> {
        // SAFETY: the caller keeps the group inside the level.
        unsafe {
            self.lead_origin
                .cast::<[MaybeUninit<T>; LANES]>()
                .add(group)
                .cast()
        }
    }

    /// The entry of slot `slot` of the level.
    ///
    /// # Safety
    ///
    /// `slot` is below the level's slot count.
    #[inline]
    pub(super) unsafe fn entry(&self, slot: usize) -> *mut MaybeUninit<T> {
        // SAFETY: the first bucket's lane `LEAD_ORIGIN` is that many slots
        // into the level, so stepping back that far reaches the level's
        // first slot, and the caller keeps `slot` inside the level.
        unsafe { self.lead_origin.sub(LEAD_ORIGIN).add(slot) }
    }
}

impl<T> Clone for HeadLevel<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for HeadLevel<T> {}

/// Writes `head` as the head of a table with `shape` over `storage`: an
/// entry for each level that owns a level-bin bit, addressing the groups of
/// its buckets, then an absent one for the overflow bit. A shape
/// without slots has no level, so all its level entries are absent. Every
/// entry that is no level draws bucket zero at the
/// [`CTRL_PADDING`](super::bucket::CTRL_PADDING) that ends the control array,
/// which spans a whole bucket ([`FunnelShape::ctrl_tail`]): a scan of any of
/// its groups finds no entry and no EMPTY lane, so its data address is never
/// read through.
pub(super) fn write_head_levels<T>(
    head: &mut [HeadLevel<T>; HEAD_ENTRIES],
    shape: &FunnelShape,
    storage: &FlatStorage<T>,
) {
    // In bounds for a shape with slots: the control array holds a bucket of
    // padding past them. A shape without slots is never scanned.
    head.fill(HeadLevel {
        multiplier: 0,
        buckets: 0,
        ctrl: storage.ctrl_ptr().wrapping_add(shape.slots),
        lead_origin: storage.data_ptr().wrapping_add(shape.slots),
    });
    if shape.n != 0 {
        for (entry, level) in head
            .iter_mut()
            .zip(shape.levels.iter().take(OVERFLOW_LEVEL))
        {
            *entry = HeadLevel {
                multiplier: level.multiplier,
                buckets: level.buckets,
                // In bounds: the storage holds `shape.slots` slots, and a
                // level starts below that count.
                ctrl: storage.ctrl_ptr().wrapping_add(level.offset),
                // In bounds as well: a level starts with a whole group.
                lead_origin: storage.data_ptr().wrapping_add(level.offset + LEAD_ORIGIN),
            };
        }
    }
}
