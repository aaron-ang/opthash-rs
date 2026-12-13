//! The head: per-level lookup descriptors and the head placement.

use core::hash::{BuildHasher, Hash};
use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};

use allocator_api2::alloc::Allocator;

use super::filter::{FilterUnit, MembershipSlot, OVERFLOW_LEVEL};
use super::shape::FunnelShape;
use super::storage::FlatStorage;
use super::{FunnelTable, bucket, filter};
use crate::exact::probe::{self, PreparedFastFunnelProbe};
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::bitmask::LEAD_ORIGIN;
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::{hint, simd};

/// Entries of [`FunnelTable::head`]: one for each count of leading zeros a
/// [`WideLevelBin`](super::filter::WideLevelBin) can have. Its bin is never
/// empty, so the count is the index of a level-bin bit: its level's for a
/// level below [`OVERFLOW_LEVEL`], and that index for the overflow bit.
pub(super) const HEAD_ENTRIES: usize = OVERFLOW_LEVEL + 1;

/// One level as the first-match lookup and the head placement read it: its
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

/// A free slot of the head walk, and the level-bin bit an entry placed
/// there records.
pub(super) struct HeadVacancy<T> {
    /// The free slot's control byte and entry.
    pub(super) lane: *mut u8,
    entry: *mut MaybeUninit<T>,
    pub(super) level_bit: u16,
}

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// [`Self::search_vacancy`] over the levels that own a level-bin bit: the
    /// first free lane of the walk, EMPTY or a tombstone. `None` hands the
    /// insert to the general walk: no vacancy in those levels. The walk of
    /// [`Self::place_through_head`], which tests hold that placement to.
    #[cfg(test)]
    pub(super) fn first_free_in_head(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<HeadVacancy<SlotEntry<K, V>>> {
        let groups = self.shape.bucket_groups();
        let mut word = probe.chain_word(self.prf.level_step());
        (0..OVERFLOW_LEVEL).find_map(|index| {
            let vacancy = if self.shape.group_lanes() == NARROW_GROUP_SIZE {
                self.first_free_in_head_level::<NARROW_GROUP_SIZE, true>(
                    word,
                    index,
                    groups,
                    self.last_lanes,
                )
            } else {
                self.first_free_in_head_level::<GROUP_SIZE, true>(
                    word,
                    index,
                    groups,
                    self.last_lanes,
                )
            };
            word = word.wrapping_mul(self.prf.level_step());
            vacancy
        })
    }

    /// One step of the head walk: the first free lane of the key's bucket in
    /// head entry `index`, if it has one. `word` is the key's
    /// random word in that level, which the caller steps from the level
    /// before by [`FunnelPrf::level_step`](crate::exact::probe::FunnelPrf::level_step).
    /// `MULTI_GROUP` walks a bucket of `groups` groups of `LANES` lanes, and
    /// its absence one of a single group; `last` is [`Self::last_lanes`].
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn first_free_in_head_level<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        word: u64,
        index: usize,
        groups: usize,
        last: u64,
    ) -> Option<HeadVacancy<SlotEntry<K, V>>> {
        let level = &self.head[index];
        let bucket = probe::reduce_word(word, level.buckets);
        // Every head entry the walk visits is a level:
        // `FunnelShape::try_from_slots` builds no shape with fewer levels
        // than the walk.
        debug_assert!(index < self.shape.levels.len());
        debug_assert_eq!(groups, self.shape.bucket_groups());
        debug_assert_eq!(LANES, self.shape.group_lanes());
        debug_assert_eq!(last, self.last_lanes);
        let (group, free) = if MULTI_GROUP {
            // SAFETY: a bucket's groups end at or before `slots`.
            unsafe {
                bucket::first_free_group::<LANES>(level.ctrl, bucket * groups * LANES, groups, last)
            }
        } else {
            // SAFETY: as above.
            let free =
                unsafe { simd::free_lanes::<LANES>(level.group::<LANES>(bucket).cast(), last) };
            (bucket * LANES, free.0)
        };
        (free != 0).then(|| {
            // One slot index for both addresses.
            let slot = bucket::lowest_slot(group, free);
            HeadVacancy {
                // SAFETY: a free lane of the bucket is a slot of the level.
                // Addressed from the level, not from the group just read,
                // which leaves that read its scaled group index.
                lane: unsafe { level.ctrl.add(slot) },
                // SAFETY: as above.
                entry: unsafe { level.entry(slot) },
                level_bit: filter::level_bit_of(index),
            }
        })
    }

    /// The head placement: moves an absent key and its value to the first
    /// free lane of the head walk, EMPTY or a tombstone, and records the
    /// key in the filter, returning the lane it took. `None` when the head
    /// has no placement left or no vacancy for the key, which then stays
    /// where it is. In a shape of narrow buckets, calls nothing.
    ///
    /// # Safety
    ///
    /// `unit` must be the filter unit of `membership`, itself from
    /// [`Self::membership_slot`], with no write to the table since either
    /// was read. After `Some` the caller must forget `key` and `value`:
    /// the table owns them.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) unsafe fn place_through_head(
        &mut self,
        key: &K,
        value: &V,
        membership: MembershipSlot,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
    ) -> Option<NonNull<u8>> {
        // SAFETY: the caller's contract.
        unsafe { self.place_through_head_as(key, value, membership, unit, probe, self.wide_bucket) }
    }

    /// [`Self::place_through_head`] in a shape that is `wide_bucket` or not.
    ///
    /// # Safety
    ///
    /// As for [`Self::place_through_head`], and `wide_bucket` is the
    /// table's.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) unsafe fn place_through_head_as(
        &mut self,
        key: &K,
        value: &V,
        membership: MembershipSlot,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
        wide_bucket: bool,
    ) -> Option<NonNull<u8>> {
        debug_assert_eq!(wide_bucket, self.wide_bucket);
        // No more placements than the limit less the entries, and none on
        // the far side of the limit.
        debug_assert!(self.head_left <= self.shape.max_insertions.saturating_sub(self.entries()));
        // Read with the count, which it sits next to.
        let (last, head_left) = (self.last_lanes, self.head_left);
        if head_left == 0 {
            return None;
        }
        #[cfg(test)]
        if super::tests::head_closed() {
            return None;
        }
        if wide_bucket {
            // Laid out after the narrow-bucket walk.
            hint::cold_path();
            // SAFETY: the caller's contract.
            return unsafe {
                if self.wide_group() {
                    self.place_through_head_out_of_line::<GROUP_SIZE, false>(
                        key, value, membership, unit, probe, head_left,
                    )
                } else {
                    self.place_through_head_out_of_line::<NARROW_GROUP_SIZE, true>(
                        key, value, membership, unit, probe, head_left,
                    )
                }
            };
        }
        // SAFETY: the caller's contract, and `head_left` is the table's.
        unsafe {
            self.place_through_head_in::<NARROW_GROUP_SIZE, false>(
                key, value, membership, unit, probe, head_left, 1, last,
            )
        }
    }

    /// [`Self::place_through_head`] over buckets of groups of `LANES` lanes,
    /// more than one if `MULTI_GROUP`, in a shape whose buckets are wider than
    /// a narrow group. Out of line, so the narrow-bucket walk keeps one copy of
    /// the head walk, which no branch on the width enters.
    ///
    /// # Safety
    ///
    /// As for [`Self::place_through_head`], and `head_left` is the table's
    /// and not zero.
    #[inline(never)]
    unsafe fn place_through_head_out_of_line<const LANES: usize, const MULTI_GROUP: bool>(
        &mut self,
        key: &K,
        value: &V,
        membership: MembershipSlot,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
        head_left: usize,
    ) -> Option<NonNull<u8>> {
        let groups = if MULTI_GROUP {
            self.shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        // SAFETY: the caller's contract.
        unsafe {
            self.place_through_head_in::<LANES, MULTI_GROUP>(
                key,
                value,
                membership,
                unit,
                probe,
                head_left,
                groups,
                self.last_lanes,
            )
        }
    }

    /// The walk of [`Self::place_through_head`] over buckets of `groups`
    /// groups of `LANES` lanes, `MULTI_GROUP` unless that is one, with `last`
    /// the table's [`Self::last_lanes`].
    ///
    /// The placement is written out once per level, after that level's
    /// scan: each copy then records its own level bit as a constant. The
    /// pair comes by reference so that those copies keep none of their own
    /// on the stack.
    ///
    /// # Safety
    ///
    /// As for [`Self::place_through_head`], and `head_left` is the table's
    /// and not zero.
    #[allow(clippy::inline_always, clippy::too_many_arguments)]
    #[inline(always)]
    unsafe fn place_through_head_in<const LANES: usize, const MULTI_GROUP: bool>(
        &mut self,
        key: &K,
        value: &V,
        membership: MembershipSlot,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
        head_left: usize,
        groups: usize,
        last: u64,
    ) -> Option<NonNull<u8>> {
        // SAFETY: head placements are left only in a table with slots, so
        // its filter has units and `membership.index` is below their count.
        let recorded = unsafe { self.membership_ptr().add(membership.index) };
        let level_step = self.prf.level_step();
        let mut word = probe.chain_word(level_step);
        // One copy of the step per level, each with a constant index: the
        // walk then keeps no index and checks no bound.
        macro_rules! walk {
            ($($index:literal)*) => {
                const { assert!([$($index),*].len() == OVERFLOW_LEVEL) };
                $(
                    if $index != 0 {
                        word = word.wrapping_mul(level_step);
                    }
                    if let Some(vacancy) =
                        self.first_free_in_head_level::<LANES, MULTI_GROUP>(
                            word, $index, groups, last,
                        )
                    {
                        let entry = vacancy.entry.cast::<SlotEntry<K, V>>();
                        // SAFETY: the vacancy is a free lane read just
                        // above, so its entry is writable and holds
                        // nothing; the caller gives up the pair. The
                        // caller vouches for the rest.
                        unsafe {
                            (&raw mut (*entry).key).copy_from_nonoverlapping(key, 1);
                            (&raw mut (*entry).value).copy_from_nonoverlapping(value, 1);
                            self.record_in_head(
                                head_left, recorded, membership, unit, probe, &vacancy,
                            );
                        }
                        // SAFETY: a lane of the storage is not null.
                        return Some(unsafe { NonNull::new_unchecked(vacancy.lane) });
                    }
                )*
            };
        }
        walk!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        None
    }

    /// Makes the entry just written at `vacancy` a live one: records its key
    /// in the filter, counts it, and writes its control.
    ///
    /// # Safety
    ///
    /// `unit` must be the filter unit of `membership`, itself from
    /// [`Self::membership_slot`], `recorded` that unit's address, `head_left`
    /// the table's, and `vacancy` from [`Self::first_free_in_head_level`],
    /// with no write to the table since any of them was read but the
    /// entry's own.
    ///
    /// Every table word the placement needs comes as an argument, read
    /// before the entry's store, which could otherwise force each to be
    /// loaded again.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    unsafe fn record_in_head(
        &mut self,
        head_left: usize,
        recorded: *mut FilterUnit,
        membership: MembershipSlot,
        unit: FilterUnit,
        probe: PreparedFastFunnelProbe,
        vacancy: &HeadVacancy<SlotEntry<K, V>>,
    ) {
        debug_assert_ne!(self.membership.region.words, 0);
        #[cfg(debug_assertions)]
        {
            use crate::raw::control;

            let slot = self.slot_of(NonNull::new(vacancy.lane).unwrap());
            assert_eq!(vacancy.level_bit, self.level_bit(slot));
            // SAFETY: a vacancy is a slot of the storage.
            assert_eq!(vacancy.entry.cast(), unsafe { self.storage.slot_ptr(slot) });
            // SAFETY: a vacancy's control is readable.
            assert!(control::is_free(unsafe { *vacancy.lane }));
        }
        debug_assert_eq!(head_left, self.head_left);
        // SAFETY: `recorded` is this key's filter unit, and `&mut self`
        // makes the access exclusive.
        unsafe { *recorded = filter::recording(unit, membership.bits, vacancy.level_bit) };
        self.head_left = head_left - 1;
        // SAFETY: the vacancy is a lane of the storage. Its control is the
        // last store: after the entry it names, and where the per-level
        // copies of this placement share no more than their ends.
        unsafe { *vacancy.lane = probe.fingerprint() };
    }

    /// Gives a head without placements left those the deletes since the
    /// counts were last settled made room for.
    #[inline]
    pub(super) fn reopen_head(&mut self) {
        debug_assert_eq!(self.head_left, 0);
        // The entries are the base less the uncounted deletes.
        let room = (self.shape.max_insertions + self.uncounted_deletes())
            .saturating_sub(self.entries_base);
        debug_assert_eq!(room, self.shape.max_insertions - self.entries());
        self.entries_base += room;
        self.head_left = room;
    }
}
