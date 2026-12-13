//! The funnel geometry: ordinary levels of buckets, then the special array's primary and fallback halves.

use alloc::boxed::Box;

use super::bucket::{self, CTRL_PADDING};
use super::filter::OVERFLOW_LEVEL;
use super::lifecycle::FUNNEL_PROBE_SEED;
use crate::ReserveFraction;
use crate::capacity;
use crate::error::TryReserveError;
use crate::exact::geometry::{self, PaperConfig};
use crate::exact::probe::{self, FunnelPrf, PreparedFastFunnelProbe};
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::control::CTRL_EMPTY;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LevelShape {
    /// See [`FunnelPrf::chain_multiplier`].
    pub(super) multiplier: u64,
    pub(super) buckets: usize,
    pub(super) offset: usize,
}

impl LevelShape {
    /// The key's bucket in this level.
    #[inline]
    pub(super) fn bucket_of(&self, probe: PreparedFastFunnelProbe) -> usize {
        probe::ordinary_funnel_bucket(probe, self.multiplier, self.buckets)
    }
}

#[derive(Clone, Debug)]
pub(super) struct FunnelShape {
    pub(super) max_insertions: usize,
    pub(super) beta: usize,
    pub(super) n: usize,
    pub(super) levels: Box<[LevelShape]>,
    pub(super) loglog_ceiling: usize,
    pub(super) primary_offset: usize,
    pub(super) primary_len: usize,
    pub(super) fallback_offset: usize,
    pub(super) fallback_bucket_width: usize,
    pub(super) fallback_bucket_count: usize,
    /// Slots of the storage, padding lanes included; `n` counts the rest.
    pub(super) slots: usize,
}

// An ordinary level stores its buckets one after another, each as whole
// groups of `group_lanes` lanes: `bucket_groups` of them, the lanes of the
// bucket first and the rest of its last group padding, which holds
// `CTRL_PADDING` and no entry. A bucket's lanes are then its first `beta`
// slots, and its first group is group `b * bucket_groups` of its level.
impl FunnelShape {
    /// Lanes of each group an ordinary bucket spans; see
    /// [`bucket::group_lanes`].
    #[inline]
    pub(super) fn group_lanes(&self) -> usize {
        bucket::group_lanes(self.beta)
    }

    /// Whether an ordinary bucket is wider than a narrow group, so that it
    /// spans more than one narrow group or one wider group.
    #[inline]
    pub(super) fn wide_bucket(&self) -> bool {
        self.beta > NARROW_GROUP_SIZE
    }

    /// Whether an ordinary bucket is one group wider than a narrow group.
    /// Never on a target whose groups are narrow ones.
    #[inline]
    pub(super) fn wide_group(&self) -> bool {
        self.group_lanes() != NARROW_GROUP_SIZE
    }

    /// Whole groups an ordinary bucket spans.
    #[inline]
    pub(super) fn bucket_groups(&self) -> usize {
        self.beta.div_ceil(self.group_lanes())
    }

    /// [`Self::bucket_groups`] where the shape's groups are known to be
    /// `LANES` lanes wide, which folds the division to a shift.
    #[inline]
    pub(super) fn bucket_groups_in<const LANES: usize>(&self) -> usize {
        debug_assert!(self.n == 0 || LANES == self.group_lanes());
        self.beta.div_ceil(LANES)
    }

    /// Slots an ordinary bucket spans, padding included. A wide group spans
    /// the slots of the narrow groups a bucket of its width would, so the
    /// stride is in narrow groups whatever the shape's groups.
    #[inline]
    pub(super) fn bucket_stride(&self) -> usize {
        const { assert!(GROUP_SIZE <= 2 * NARROW_GROUP_SIZE) };
        self.beta.div_ceil(NARROW_GROUP_SIZE) * NARROW_GROUP_SIZE
    }

    /// Control bytes past the slots, each [`CTRL_PADDING`]: one bucket's
    /// stride and at least one group, so that a bucket scanned from the end
    /// of the slots, as a head entry that is no level draws, and a group
    /// scan of the last slots both read padding alone. None without slots.
    pub(super) fn ctrl_tail(&self) -> usize {
        if self.slots == 0 {
            0
        } else {
            self.bucket_stride().max(GROUP_SIZE)
        }
    }

    /// The slot bits of a group mask that are lanes of an ordinary bucket's
    /// last group, the rest being its padding. None in a shape without
    /// slots.
    pub(super) fn last_lanes(&self) -> u64 {
        if self.n == 0 {
            return 0;
        }
        bucket::low_lanes(self.beta - (self.bucket_groups() - 1) * self.group_lanes())
    }

    /// The first slot of bucket `bucket` in `level`.
    #[inline]
    pub(super) fn bucket_start(&self, level: &LevelShape, bucket: usize) -> usize {
        level.offset + bucket * self.bucket_stride()
    }
}

impl FunnelShape {
    pub(super) fn empty() -> Self {
        Self {
            n: 0,
            max_insertions: 0,
            levels: Box::new([]),
            beta: 0,
            loglog_ceiling: 0,
            primary_offset: 0,
            primary_len: 0,
            fallback_offset: 0,
            fallback_bucket_width: 0,
            fallback_bucket_count: 0,
            slots: 0,
        }
    }

    /// Visits primary probes, then alternating fallback bucket slots. The visitor
    /// continues on `None`, accepts on `Some(true)`, and stops on `Some(false)`.
    /// Every visited slot lies inside the primary or fallback array.
    ///
    /// The special array's words continue the key's chain under `prf`, the
    /// oracle the shape's level multipliers come from: one word per primary
    /// probe after the last level's, then one per fallback choice.
    #[inline]
    pub(super) fn find_special_slot(
        &self,
        prf: FunnelPrf,
        probe: PreparedFastFunnelProbe,
        mut inspect: impl FnMut(usize) -> Option<bool>,
    ) -> Option<usize> {
        let level_step = prf.level_step();
        let mut word = probe.chain_word(prf.chain_multiplier(self.levels.len() as u64));
        for _ in 0..self.loglog_ceiling {
            let slot = self.primary_offset + probe::reduce_word(word, self.primary_len);
            if let Some(found) = inspect(slot) {
                return found.then_some(slot);
            }
            word = word.wrapping_mul(level_step);
        }

        let first_bucket = probe::reduce_word(word, self.fallback_bucket_count);
        let second_bucket =
            probe::reduce_word(word.wrapping_mul(level_step), self.fallback_bucket_count);
        for slot_in_bucket in 0..self.fallback_bucket_width {
            for bucket in [first_bucket, second_bucket] {
                let slot =
                    self.fallback_offset + bucket * self.fallback_bucket_width + slot_in_bucket;
                if let Some(found) = inspect(slot) {
                    return found.then_some(slot);
                }
            }
        }
        None
    }

    /// Sets each level's multiplier to `prf`'s. A shape is built with the
    /// initial oracle's, which a table under another oracle replaces as it
    /// installs the shape.
    pub(super) fn use_prf(&mut self, prf: FunnelPrf) {
        for (index, level) in self.levels.iter_mut().enumerate() {
            level.multiplier = prf.chain_multiplier(index as u64);
        }
    }

    pub(super) fn from_slots(n: usize, reserve: ReserveFraction) -> Result<Self, TryReserveError> {
        Self::try_from_slots(n, reserve).map_err(TryReserveError::from)
    }

    /// Writes [`CTRL_PADDING`] to the padding lanes of every ordinary bucket
    /// and EMPTY to the other lanes of its last group.
    ///
    /// # Safety
    ///
    /// `ctrl_ptr` must be writable for `self.slots` bytes, none of them the
    /// control of an initialized entry.
    pub(super) unsafe fn reset_ordinary_controls(&self, ctrl_ptr: *mut u8) {
        // SAFETY: the caller's contract.
        unsafe {
            if self.group_lanes() == NARROW_GROUP_SIZE {
                self.reset_padding::<NARROW_GROUP_SIZE>(ctrl_ptr);
            } else {
                self.reset_padding::<GROUP_SIZE>(ctrl_ptr);
            }
        }
    }

    /// [`Self::reset_ordinary_controls`] in a shape whose buckets span
    /// groups of `LANES` lanes.
    ///
    /// # Safety
    ///
    /// As for [`Self::reset_ordinary_controls`].
    unsafe fn reset_padding<const LANES: usize>(&self, ctrl_ptr: *mut u8) {
        debug_assert_eq!(LANES, self.group_lanes());
        let lanes = self.beta % LANES;
        if lanes == 0 {
            return;
        }
        let mut last = [CTRL_EMPTY; LANES];
        last[lanes..].fill(CTRL_PADDING);
        // SAFETY: the ordinary levels are whole buckets below
        // `primary_offset`, itself at most `slots`, and each bucket ends with
        // its last group.
        let write = |start: usize| unsafe { ctrl_ptr.add(start).cast::<[u8; LANES]>().write(last) };
        let stride = self.bucket_stride();
        if stride == LANES {
            // A constant step, which the compiler can unroll.
            (0..self.primary_offset).step_by(LANES).for_each(write);
        } else {
            (stride - LANES..self.primary_offset)
                .step_by(stride)
                .for_each(write);
        }
    }

    pub(super) fn try_from_slots(n: usize, reserve: ReserveFraction) -> Result<Self, ShapeError> {
        if n == 0 {
            return Ok(Self::empty());
        }
        let config = PaperConfig::new(n, reserve.exponent()).map_err(|_| ShapeError::Infeasible)?;
        let plan = config.funnel_plan().map_err(|_| ShapeError::Infeasible)?;
        // A bucket's lanes and the padding of its last group.
        let lanes = bucket::group_lanes(plan.beta());
        let bucket_slots = plan.beta().div_ceil(lanes) * lanes;
        let mut offset = 0_usize;
        let mut unpadded = 0_usize;
        let mut levels = Vec::new();
        levels
            .try_reserve_exact(plan.alpha())
            .map_err(|_| ShapeError::Alloc)?;
        let prf = FunnelPrf::new(FUNNEL_PROBE_SEED);
        let mut multiplier = prf.chain_multiplier(0);
        for bucket_count in plan.ordinary_bucket_counts() {
            // A draw from no buckets would still name bucket zero.
            if bucket_count == 0 {
                return Err(ShapeError::Infeasible);
            }
            levels.push(LevelShape {
                multiplier,
                buckets: bucket_count,
                offset,
            });
            offset = offset
                .checked_add(
                    bucket_count
                        .checked_mul(bucket_slots)
                        .ok_or(ShapeError::Oversize)?,
                )
                .ok_or(ShapeError::Oversize)?;
            // No overflow: at most the padded count above.
            unpadded += bucket_count * plan.beta();
            multiplier = multiplier.wrapping_mul(prf.level_step());
        }
        // The placement walk reads the head's levels unchecked.
        if levels.len() <= OVERFLOW_LEVEL {
            return Err(ShapeError::Infeasible);
        }
        let primary_offset = offset;
        let primary_len = plan.special_primary_len();
        let fallback_bucket_count = plan.fallback_bucket_count();
        // A draw from an empty range would still name index zero.
        if primary_len == 0 || fallback_bucket_count == 0 {
            return Err(ShapeError::Infeasible);
        }
        let fallback_offset = primary_offset
            .checked_add(primary_len)
            .ok_or(ShapeError::Oversize)?;
        let fallback_len = plan.special_fallback_len();
        let slots = fallback_offset
            .checked_add(fallback_len)
            .ok_or(ShapeError::Oversize)?;
        if slots - (offset - unpadded) != n {
            return Err(ShapeError::Infeasible);
        }
        Ok(Self {
            n,
            max_insertions: config.max_insertions(),
            levels: levels.into_boxed_slice(),
            beta: plan.beta(),
            loglog_ceiling: plan.loglog_ceiling(),
            primary_offset,
            primary_len,
            fallback_offset,
            fallback_bucket_width: plan.fallback_bucket_width(),
            fallback_bucket_count,
            slots,
        })
    }

    pub(super) fn for_insert_budget(
        requested: usize,
        reserve: ReserveFraction,
    ) -> Result<Self, TryReserveError> {
        if requested == 0 {
            return Ok(Self::empty());
        }
        let d = reserve.exponent();
        if !(geometry::MIN_FUNNEL_RESERVE_EXPONENT..usize::BITS).contains(&d) {
            return Err(TryReserveError::CapacityOverflow);
        }
        let mut n = capacity::exact_capacity_for(requested, reserve)
            .ok_or(TryReserveError::CapacityOverflow)?
            .max(2);

        let alpha = usize::try_from(u128::from(d) * 4 + 10)
            .map_err(|_| TryReserveError::CapacityOverflow)?;
        let beta =
            usize::try_from(u128::from(d) * 2).map_err(|_| TryReserveError::CapacityOverflow)?;
        n = n.max(
            alpha
                .checked_mul(beta)
                .and_then(|value| value.checked_add(2))
                .ok_or(TryReserveError::CapacityOverflow)?,
        );

        n = geometry::funnel_minimum_slots(d, n).ok_or(TryReserveError::CapacityOverflow)?;
        loop {
            match Self::try_from_slots(n, reserve) {
                Ok(shape) if shape.max_insertions >= requested => return Ok(shape),
                Ok(_) | Err(ShapeError::Infeasible) => {}
                // More slots only pad to more, and no table that large can
                // be allocated, so a larger `n` is not worth trying.
                Err(error) => return Err(error.into()),
            }
            n = n.checked_add(1).ok_or(TryReserveError::CapacityOverflow)?;
        }
    }
}

/// Why a slot count has no [`FunnelShape`].
pub(super) enum ShapeError {
    /// The paper's geometry does not come out at exactly this many slots;
    /// another count may.
    Infeasible,
    /// The padded buckets need more slots than can be counted.
    Oversize,
    Alloc,
}

impl From<ShapeError> for TryReserveError {
    fn from(error: ShapeError) -> Self {
        match error {
            ShapeError::Infeasible | ShapeError::Oversize => Self::CapacityOverflow,
            ShapeError::Alloc => Self::AllocError,
        }
    }
}
