//! The placement walk's vacancy search and its exhaustion fallback.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use super::filter::OVERFLOW_LEVEL_BIT;
use super::{FunnelTable, bucket, filter};
use crate::exact::probe::{self, PreparedFastFunnelProbe};
use crate::map::TableBackend;
use crate::raw::arena::ArenaSlots;
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::{control, hint};

/// A free slot and the level-bin bit an entry placed there records. The
/// placement walk knows the level it stopped at; carrying the bit spares the
/// insert a slot-to-level search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Vacancy {
    pub(super) slot: usize,
    pub(super) level_bit: u16,
}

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

    /// Placement walk for a key already known to be absent: the key's bucket
    /// in each ordinary level, shallowest first, then the special arrays,
    /// returning the first free slot. No fingerprint mask, no key compares.
    /// `None` is an exhausted walk.
    ///
    /// Forced inline: the loop keeps many registers live, so a call costs more
    /// in prologue and epilogue than the walk. The special-array tail stays out
    /// of line because almost every insert finds its slot in the funnel.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn search_vacancy(&self, probe: PreparedFastFunnelProbe) -> Option<Vacancy> {
        #[cfg(test)]
        if super::tests::walk_counted_and_forced_exhausted() {
            return None;
        }
        if self.shape.n == 0 {
            return None;
        }
        if self.wide_bucket {
            // Laid out after the narrow-bucket walk.
            hint::cold_path();
            if self.wide_group() {
                return self.search_vacancy_out_of_line::<GROUP_SIZE, false>(probe);
            }
            return self.search_vacancy_out_of_line::<NARROW_GROUP_SIZE, true>(probe);
        }
        self.search_vacancy_in::<NARROW_GROUP_SIZE, false>(probe)
    }

    /// [`Self::search_vacancy`] over buckets of groups of `LANES` lanes, more
    /// than one if `MULTI_GROUP`, in a shape whose buckets are wider than a
    /// narrow group. Out of line, so the narrow-bucket walk keeps one copy of
    /// the walk, which no branch on the width enters.
    #[inline(never)]
    fn search_vacancy_out_of_line<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<Vacancy> {
        self.search_vacancy_in::<LANES, MULTI_GROUP>(probe)
    }

    /// The walk of [`Self::search_vacancy`] in a shape with slots, over
    /// buckets of groups of `LANES` lanes, more than one if `MULTI_GROUP`
    /// and one otherwise.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn search_vacancy_in<const LANES: usize, const MULTI_GROUP: bool>(
        &self,
        probe: PreparedFastFunnelProbe,
    ) -> Option<Vacancy> {
        let shape = &self.shape;
        debug_assert_eq!(LANES, shape.group_lanes());
        let ctrl_ptr = self.storage.ctrl_ptr();
        let groups = if MULTI_GROUP {
            shape.bucket_groups_in::<LANES>()
        } else {
            1
        };
        // Each level's word is the level before's times the step, which
        // is what its multiplier makes of the key's folded word.
        let level_step = self.prf.level_step();
        let mut word = probe.chain_word(level_step);
        for (index, level) in shape.levels.iter().enumerate() {
            let bucket = probe::reduce_word(word, level.buckets);
            word = word.wrapping_mul(level_step);
            let start = level.offset + bucket * groups * LANES;
            // SAFETY: a bucket's groups end at or before `slots`.
            let free = unsafe {
                bucket::first_free_in_bucket::<LANES>(ctrl_ptr, start, groups, self.last_lanes)
            };
            if let Some(slot) = free {
                return Some(Vacancy {
                    slot,
                    level_bit: filter::level_bit_of(index),
                });
            }
        }
        self.search_vacancy_special(probe).map(|slot| Vacancy {
            slot,
            level_bit: OVERFLOW_LEVEL_BIT,
        })
    }

    /// Special-array leg of [`Self::search_vacancy`]: primary probes, then the
    /// two fallback buckets a lane of each in turn. Returns the bare
    /// slot: every special slot shares the overflow bit, and a slot alone
    /// returns in registers.
    #[inline(never)]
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
