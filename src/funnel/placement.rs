//! The placement walk's vacancy search and its exhaustion fallback.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;

use super::bucket::BucketLanes;
use super::filter::OVERFLOW_LEVEL_BIT;
use super::shape::FunnelShape;
use super::{FunnelTable, bucket, filter};
use crate::exact::probe::{self, PreparedFastFunnelProbe};
use crate::raw::arena::ArenaSlots;
use crate::raw::config::GROUP_SIZE;
use crate::raw::control;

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
        super::tests::VACANCY_WALKS.with(|walks| walks.set(walks.get() + 1));
        if self.shape.n == 0 {
            return None;
        }
        let shape = &self.shape;
        let ctrl_ptr = self.storage.ctrl_ptr();
        let lanes = BucketLanes::of(shape.beta);
        // Each level's word is the level before's times the step, which
        // is what its multiplier makes of the key's folded word.
        let level_step = self.prf.level_step();
        let mut word = probe.ordinary_first_word(level_step);
        for (index, level) in shape.levels.iter().enumerate() {
            let bucket = probe::ordinary_bucket_of_word(word, level.buckets);
            word = word.wrapping_mul(level_step);
            // SAFETY: a head group and every group of a tail start before
            // `slots`, and the control array pads a group past `slots`.
            let free = unsafe {
                bucket::first_free_in_bucket(
                    ctrl_ptr,
                    FunnelShape::head_start(level, bucket),
                    shape.tail_start(level, bucket),
                    lanes,
                )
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
        self.shape.find_special_slot(probe, |slot| {
            // SAFETY: the shape visits only slots inside its special arrays.
            control::is_free(unsafe { self.storage.control_at(slot) }).then_some(true)
        })
    }

    /// Only an exhausted placement walk reaches this scan.
    #[cold]
    #[inline(never)]
    fn first_free_global(&self) -> Option<usize> {
        let shape = &self.shape;
        // A padding lane is never placed in.
        let padding = |slot: usize| slot < shape.primary_offset && slot % GROUP_SIZE >= shape.beta;
        (0..shape.slots).find(|&slot| {
            // SAFETY: `slot` is below the storage capacity.
            !padding(slot) && control::is_free(unsafe { self.storage.control_at(slot) })
        })
    }

    /// Maps a known-absent search to `(vacancy, exceptional)`: its vacancy, or
    /// the first free slot anywhere once the walk is exhausted. Both callers
    /// run under the insertion limit, which reserves a free slot.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn resolve_vacancy(&self, vacancy: Option<Vacancy>) -> (Vacancy, bool) {
        if let Some(vacancy) = vacancy {
            (vacancy, false)
        } else {
            let slot = self
                .first_free_global()
                .expect("Funnel insertion limit reserves a free slot");
            (self.vacancy_at(slot), true)
        }
    }
}
