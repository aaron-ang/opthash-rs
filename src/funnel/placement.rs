//! The placement walk's vacancy search and its exhaustion fallback.

use core::hash::{BuildHasher, Hash};
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use allocator_api2::alloc::Allocator;

use super::filter::{OVERFLOW_LEVEL, OVERFLOW_LEVEL_BIT};
use super::{FunnelTable, bucket, filter};
use crate::exact::probe::{self, PreparedFastFunnelProbe};
use crate::map::TableBackend;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::{control, hint, simd};

/// A free slot and the level-bin bit an entry placed there records. The
/// placement walk knows the level it stopped at; carrying the bit spares the
/// insert a slot-to-level search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Vacancy {
    pub(super) slot: usize,
    pub(super) level_bit: u16,
}

/// A free slot as the placement walk finds it: its control byte and its
/// entry, addressed from the level, and the level-bin bit an entry placed
/// there records. Valid until the table's storage is replaced.
pub(super) struct VacantLane<T> {
    pub(super) ctrl: NonNull<u8>,
    pub(super) entry: *mut MaybeUninit<T>,
    pub(super) level_bit: u16,
}

impl<T> Clone for VacantLane<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for VacantLane<T> {}

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// A vacancy at `slot`, found by a walk that did not track its level.
    #[inline]
    pub(super) fn vacancy_at(&self, slot: usize) -> Vacancy {
        Vacancy {
            slot,
            level_bit: self.level_bit(slot),
        }
    }

    /// The lane of `vacancy`, a slot of the storage.
    #[inline]
    pub(super) fn lane_of(&self, vacancy: Vacancy) -> VacantLane<SlotEntry<K, V>> {
        let Vacancy { slot, level_bit } = vacancy;
        debug_assert!(slot < self.shape.slots);
        VacantLane {
            // SAFETY: the slot is in bounds, and a lane of the storage is
            // not null.
            ctrl: unsafe { NonNull::new_unchecked(self.storage.ctrl_ptr().add(slot)) },
            entry: self.storage.data_ptr().wrapping_add(slot),
            level_bit,
        }
    }

    /// The vacancy of `lane`, a lane of the storage.
    #[inline]
    pub(super) fn vacancy_of(&self, lane: VacantLane<SlotEntry<K, V>>) -> Vacancy {
        Vacancy {
            slot: self.slot_of(lane.ctrl),
            level_bit: lane.level_bit,
        }
    }

    /// Placement walk for a key already known to be absent: the key's bucket
    /// in each ordinary level, shallowest first, then the special arrays,
    /// returning the first free slot. No fingerprint mask, no key compares.
    /// `None` is an exhausted walk. The table has slots: every caller is
    /// under the insertion limit, which an empty shape leaves at zero.
    ///
    /// Forced inline: the loop keeps many registers live, so a call costs more
    /// in prologue and epilogue than the walk. The levels past the head stay
    /// out of line because almost every insert finds its slot in the head's.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn search_vacancy(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<VacantLane<SlotEntry<K, V>>> {
        debug_assert_ne!(self.shape.n, 0);
        if self.wide_bucket {
            // Laid out after the narrow-bucket walk.
            hint::cold_path();
            let free = if self.wide_group() {
                self.search_vacancy_out_of_line::<GROUP_SIZE, false>(probe)
            } else {
                self.search_vacancy_out_of_line::<NARROW_GROUP_SIZE, true>(probe)
            };
            return free.map(|vacancy| self.lane_of(vacancy));
        }
        self.search_vacancy_in::<NARROW_GROUP_SIZE, false>(probe)
    }

    /// [`Self::search_vacancy`] over buckets of groups of `LANES` lanes, more
    /// than one if `MULTI_GROUP`, in a shape whose buckets are wider than a
    /// narrow group. Out of line, so the narrow-bucket walk keeps one copy of
    /// the walk, which no branch on the width enters. Returns the vacancy,
    /// which returns in registers where a lane would not.
    #[inline(never)]
    fn search_vacancy_out_of_line<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<Vacancy> {
        self.search_vacancy_in::<LANES, MULTI_GROUP>(probe)
            .map(|lane| self.vacancy_of(lane))
    }

    /// The walk of [`Self::search_vacancy`] over buckets of groups of
    /// `LANES` lanes, more than one if `MULTI_GROUP` and one otherwise,
    /// which is the shape's bucket class.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn search_vacancy_in<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<VacantLane<SlotEntry<K, V>>> {
        #[cfg(test)]
        if super::tests::walk_counted_and_forced_exhausted() {
            return None;
        }
        match self.head_vacancy::<LANES, MULTI_GROUP>(probe) {
            Ok(lane) => Some(lane),
            Err(word) => self
                .search_vacancy_past_head::<LANES, MULTI_GROUP>(probe, word)
                .map(|slot| {
                    self.lane_of(Vacancy {
                        slot,
                        level_bit: OVERFLOW_LEVEL_BIT,
                    })
                }),
        }
    }

    /// [`Self::search_vacancy`] over the levels that own a level-bin bit in
    /// a shape whose buckets are narrow ones, which a caller checks. `None`
    /// leaves the rest of the walk to [`Self::search_vacancy`]. Calls
    /// nothing.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn narrow_head_vacancy(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<VacantLane<SlotEntry<K, V>>> {
        debug_assert!(!self.wide_bucket);
        self.head_vacancy::<NARROW_GROUP_SIZE, false>(probe).ok()
    }

    /// The first part of [`Self::search_vacancy_in`]: the levels that own a
    /// level-bin bit, read through the head, which holds each one's
    /// addresses. `Err` carries the key's word in the first level past them.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn head_vacancy<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Result<VacantLane<SlotEntry<K, V>>, u64> {
        debug_assert_ne!(self.shape.n, 0);
        debug_assert_eq!(LANES, self.shape.group_lanes());
        // Every shape with slots has a level for each head entry the walk
        // reads: `FunnelShape::try_from_slots` builds none with fewer.
        debug_assert!(self.shape.levels.len() > OVERFLOW_LEVEL);
        let groups = if MULTI_GROUP {
            self.shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        let last = self.last_lanes;
        // Each level's word is the level before's times the step, which
        // is what its multiplier makes of the key's folded word.
        let level_step = self.prf.level_step();
        let mut word = probe.chain_word(level_step);
        let mut level_bit = filter::level_bit_of(0);
        for level in &self.head[..OVERFLOW_LEVEL] {
            let bucket = probe::reduce_word(word, level.buckets);
            word = word.wrapping_mul(level_step);
            let (group, free) = if MULTI_GROUP {
                // SAFETY: a bucket's groups end at or before `slots`.
                unsafe {
                    bucket::first_free_group::<LANES>(
                        level.ctrl,
                        bucket * groups * LANES,
                        groups,
                        last,
                    )
                }
            } else {
                // SAFETY: as above. Addressed in groups, so the bucket
                // index scales in the load.
                let free =
                    unsafe { simd::free_lanes::<LANES>(level.group::<LANES>(bucket).cast(), last) };
                (bucket * LANES, free.0)
            };
            if free != 0 {
                let slot = bucket::lowest_slot(group, free);
                return Ok(VacantLane {
                    // SAFETY: a free lane of the bucket is a slot of the
                    // level, and a lane of the storage is not null.
                    ctrl: unsafe { NonNull::new_unchecked(level.ctrl.add(slot)) },
                    // SAFETY: as above.
                    entry: unsafe { level.entry(slot) },
                    level_bit,
                });
            }
            level_bit >>= 1;
        }
        Err(word)
    }

    /// The rest of [`Self::search_vacancy`] past the levels of the head: the
    /// levels that share the overflow bit, with `word` the key's word in the
    /// first of them, then the special arrays. Returns the bare slot: every
    /// slot past the head shares the overflow bit, and a slot alone returns
    /// in registers.
    #[inline(never)]
    fn search_vacancy_past_head<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
        mut word: u64,
    ) -> Option<usize> {
        let shape = &self.shape;
        let ctrl_ptr = self.storage.ctrl_ptr();
        let groups = if MULTI_GROUP {
            shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        let level_step = self.prf.level_step();
        for level in &shape.levels[OVERFLOW_LEVEL..] {
            let bucket = probe::reduce_word(word, level.buckets);
            word = word.wrapping_mul(level_step);
            let start = level.offset + bucket * groups * LANES;
            // SAFETY: a bucket's groups end at or before `slots`.
            let free = unsafe {
                bucket::first_free_in_bucket::<LANES>(ctrl_ptr, start, groups, self.last_lanes)
            };
            if free.is_some() {
                return free;
            }
        }
        self.search_vacancy_special(probe)
    }

    /// Special-array leg of [`Self::search_vacancy`]: primary probes, then the
    /// two fallback buckets a lane of each in turn. Returns the bare
    /// slot: every special slot shares the overflow bit.
    #[inline]
    fn search_vacancy_special(&self, probe: PreparedFastFunnelProbe) -> Option<usize> {
        self.shape.find_special_slot(self.prf, probe, |slot| {
            // SAFETY: the shape visits only slots inside its special arrays.
            control::is_free(unsafe { self.storage.control_at(slot) }).then_some(true)
        })
    }

    /// Whether `visit` accepts a slot of the placement walk of `probe`, taken
    /// in walk order: the key's bucket in each ordinary level, then its
    /// special-array probes. Only exhausted walks and lookups in a table
    /// that placed a key outside its walk visit every slot.
    #[cold]
    #[inline(never)]
    pub(super) fn walk_any(
        &self,
        probe: PreparedFastFunnelProbe,
        mut visit: impl FnMut(usize) -> bool,
    ) -> bool {
        let shape = &self.shape;
        if shape.n == 0 {
            return false;
        }
        for level in &shape.levels {
            let start = shape.bucket_start(level, level.bucket_of(probe));
            if (start..start + shape.beta).any(&mut visit) {
                return true;
            }
        }
        shape
            .find_special_slot(self.prf, probe, |slot| visit(slot).then_some(true))
            .is_some()
    }

    /// Whether an entry of the placement walk of `key_hash` has that full
    /// hash. Every draw sends equal hashes down the same walk, so no redraw
    /// separates a key from such an entry.
    pub(super) fn walk_shares_hash(&self, key_hash: u64) -> bool {
        let probe = self.prf.prepare(key_hash);
        let key_fingerprint = probe.fingerprint();
        self.walk_any(probe, |slot| {
            // SAFETY: a walk visits in-bounds slots, and one holding the
            // key's fingerprint is occupied.
            unsafe {
                self.storage.control_at(slot) == key_fingerprint
                    && self.hash(&self.storage.get_ref(slot).key) == key_hash
            }
        })
    }

    /// Whether every entry outside its placement walk shares its full hash
    /// with an entry of that walk, so that no redraw would place it.
    #[cold]
    #[inline(never)]
    pub(super) fn displaced_share_hashes(&self) -> bool {
        (0..self.shape.slots).all(|slot| {
            // SAFETY: `slot` is below the storage capacity.
            if !control::is_occupied(unsafe { self.storage.control_at(slot) }) {
                return true;
            }
            // SAFETY: the slot is occupied.
            let key_hash = self.hash(&unsafe { self.storage.get_ref(slot) }.key);
            self.walk_any(self.prf.prepare(key_hash), |walked| walked == slot)
                || self.walk_shares_hash(key_hash)
        })
    }

    /// The first free slot anywhere, for a key whose placement walk is
    /// exhausted. Callers run under the insertion limit, which reserves one.
    #[cold]
    #[inline(never)]
    pub(super) fn vacancy_outside_walk(&self) -> Vacancy {
        let shape = &self.shape;
        // A padding lane is never placed in. Every level starts at a whole
        // bucket, so a slot's lane in its bucket is its remainder.
        let stride = shape.bucket_stride();
        let padding = |slot: usize| slot < shape.primary_offset && slot % stride >= shape.beta;
        let slot = (0..shape.slots)
            .find(|&slot| {
                // SAFETY: `slot` is below the storage capacity.
                !padding(slot) && control::is_free(unsafe { self.storage.control_at(slot) })
            })
            .expect("Funnel insertion limit reserves a free slot");
        self.vacancy_at(slot)
    }
}
