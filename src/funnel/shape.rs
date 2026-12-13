//! The funnel geometry: ordinary levels of buckets, then the special array's primary and fallback halves.

use alloc::boxed::Box;

use super::bucket::{self, CTRL_PADDING};
use super::filter::OVERFLOW_LEVEL;
use super::lifecycle::FUNNEL_PROBE_SEED;
use crate::ReserveFraction;
use crate::capacity;
use crate::error::TryReserveError;
use crate::exact::geometry::{self, PaperConfig};
use crate::exact::probe::{
    self, FUNNEL_SPECIAL_FALLBACK_A_BASE, FUNNEL_SPECIAL_FALLBACK_B_BASE,
    FUNNEL_SPECIAL_PRIMARY_BASE, FunnelPrf, PreparedFastFunnelDomainProbe, PreparedFastFunnelProbe,
    PreparedProbeRange,
};
use crate::raw::config::GROUP_SIZE;
use crate::raw::control::CTRL_EMPTY;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LevelShape {
    /// See [`FunnelPrf::ordinary_multiplier`].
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
    pub(super) primary_range: PreparedProbeRange,
    pub(super) fallback_offset: usize,
    pub(super) fallback_bucket_width: usize,
    pub(super) fallback_bucket_range: PreparedProbeRange,
    /// Slots of the storage, padding lanes included; `n` counts the rest.
    pub(super) slots: usize,
}

// An ordinary level stores the head group of each bucket, one after another,
// then the tail of each. A bucket's head group is a whole group holding its
// first lanes, so the group of bucket `b` is group `b` of its level; a
// bucket no wider than a group pads its head group with lanes that hold
// `CTRL_PADDING` and no entry, and has no tail. The tail holds the lanes
// past the first group's worth, packed, so a level has no padding past its
// head groups.
impl FunnelShape {
    /// The lanes of an ordinary bucket that its head group holds.
    #[inline]
    pub(super) fn head_width(&self) -> usize {
        self.beta.min(GROUP_SIZE)
    }

    /// The lanes of an ordinary bucket past its head group.
    #[inline]
    pub(super) fn tail_width(&self) -> usize {
        self.beta - self.head_width()
    }

    /// The first slot of bucket `bucket`'s head group in `level`.
    #[inline]
    pub(super) fn head_start(level: &LevelShape, bucket: usize) -> usize {
        level.offset + bucket * GROUP_SIZE
    }

    /// The first slot of bucket `bucket`'s tail in `level`.
    #[inline]
    pub(super) fn tail_start(&self, level: &LevelShape, bucket: usize) -> usize {
        level.offset + level.buckets * GROUP_SIZE + bucket * self.tail_width()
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
            primary_range: PreparedProbeRange::empty(),
            fallback_offset: 0,
            fallback_bucket_width: 0,
            fallback_bucket_range: PreparedProbeRange::empty(),
            slots: 0,
        }
    }

    /// Whether the head placement places in this shape: one with slots
    /// whose buckets have no tail, so a bucket's head group is all of it.
    #[inline]
    pub(super) fn places_through_head(&self) -> bool {
        self.n != 0 && self.tail_width() == 0
    }

    /// The slot bits of a group mask that are lanes of a bucket the head
    /// placement places in, the rest being its padding. None in a shape it
    /// does not place in.
    pub(super) fn head_lanes(&self) -> u64 {
        if !self.places_through_head() {
            return 0;
        }
        bucket::low_lanes(self.beta)
    }

    /// Entries a table may place through its head.
    pub(super) fn head_insertions(&self) -> usize {
        if self.places_through_head() {
            self.max_insertions
        } else {
            0
        }
    }

    #[inline]
    pub(super) fn encode_logical_probe(&self, logical_probe: usize) -> u8 {
        debug_assert!(logical_probe < self.loglog_ceiling);
        #[allow(
            clippy::cast_possible_truncation,
            reason = "shape construction validates the counter lane"
        )]
        {
            logical_probe as u8
        }
    }

    #[inline]
    pub(super) fn sample(
        prepared: &PreparedFastFunnelDomainProbe,
        logical_probe: u8,
        range: PreparedProbeRange,
    ) -> Option<usize> {
        probe::unbiased_prepared_funnel_probe_index_in_range(
            prepared,
            logical_probe,
            range,
            probe::RANGE_WORD_CAP,
        )
        .ok()
        .map(|probe| probe.index)
    }

    /// Visits primary probes, then alternating fallback bucket slots. The visitor
    /// continues on `None`, accepts on `Some(true)`, and stops on `Some(false)`.
    /// Every visited slot lies inside the primary or fallback array.
    #[inline]
    pub(super) fn find_special_slot(
        &self,
        probe: PreparedFastFunnelProbe,
        mut inspect: impl FnMut(usize) -> Option<bool>,
    ) -> Option<usize> {
        let primary_probe = probe.prepare_counter_base(FUNNEL_SPECIAL_PRIMARY_BASE);
        for logical_probe in 0..self.loglog_ceiling {
            let local = Self::sample(
                &primary_probe,
                self.encode_logical_probe(logical_probe),
                self.primary_range,
            )?;
            let slot = self.primary_offset + local;
            if let Some(found) = inspect(slot) {
                return found.then_some(slot);
            }
        }

        let first_probe = probe.prepare_counter_base(FUNNEL_SPECIAL_FALLBACK_A_BASE);
        let first_bucket = Self::sample(&first_probe, 0, self.fallback_bucket_range)?;
        let second_probe = probe.prepare_counter_base(FUNNEL_SPECIAL_FALLBACK_B_BASE);
        let second_bucket = Self::sample(&second_probe, 0, self.fallback_bucket_range)?;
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
            level.multiplier = prf
                .ordinary_multiplier(index as u64)
                .expect("a shape's levels fit every oracle's encoding");
        }
    }

    pub(super) fn from_slots(n: usize, reserve: ReserveFraction) -> Result<Self, TryReserveError> {
        Self::try_from_slots(n, reserve).map_err(TryReserveError::from)
    }

    /// Writes [`CTRL_PADDING`] to the padding lanes of every ordinary bucket
    /// and EMPTY to its other lanes.
    ///
    /// # Safety
    ///
    /// `ctrl_ptr` must be writable for `self.slots` bytes, none of them the
    /// control of an initialized entry.
    pub(super) unsafe fn reset_ordinary_controls(&self, ctrl_ptr: *mut u8) {
        if self.beta >= GROUP_SIZE {
            return;
        }
        let mut bucket = [CTRL_EMPTY; GROUP_SIZE];
        bucket[self.beta..].fill(CTRL_PADDING);
        for start in (0..self.primary_offset).step_by(GROUP_SIZE) {
            // SAFETY: a bucket narrower than a group is its head group, so
            // the ordinary levels are whole groups below `primary_offset`,
            // itself at most `slots`.
            unsafe { ctrl_ptr.add(start).cast::<[u8; GROUP_SIZE]>().write(bucket) };
        }
    }

    pub(super) fn try_from_slots(n: usize, reserve: ReserveFraction) -> Result<Self, ShapeError> {
        if n == 0 {
            return Ok(Self::empty());
        }
        let config = PaperConfig::new(n, reserve.exponent()).map_err(|_| ShapeError::Infeasible)?;
        let plan = config.funnel_plan().map_err(|_| ShapeError::Infeasible)?;
        // A bucket's lanes, or its head group if that holds more.
        let bucket_slots = plan.beta().max(GROUP_SIZE);
        let mut offset = 0_usize;
        let mut unpadded = 0_usize;
        let mut levels = Vec::new();
        levels
            .try_reserve_exact(plan.alpha())
            .map_err(|_| ShapeError::Alloc)?;
        for (level_index, bucket_count) in plan.ordinary_bucket_counts().enumerate() {
            // A draw from no buckets would still name bucket zero.
            if bucket_count == 0 {
                return Err(ShapeError::Infeasible);
            }
            levels.push(LevelShape {
                multiplier: FunnelPrf::new(FUNNEL_PROBE_SEED)
                    .ordinary_multiplier(level_index as u64)
                    .ok_or(ShapeError::Infeasible)?,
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
        }
        // The head placement walks its levels unchecked.
        if levels.len() <= OVERFLOW_LEVEL {
            return Err(ShapeError::Infeasible);
        }
        let primary_offset = offset;
        let primary_len = plan.special_primary_len();
        let primary_range =
            PreparedProbeRange::new(primary_len).map_err(|_| ShapeError::Infeasible)?;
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
        let loglog_ceiling =
            u8::try_from(plan.loglog_ceiling()).map_err(|_| ShapeError::Infeasible)?;
        Ok(Self {
            n,
            max_insertions: config.max_insertions(),
            levels: levels.into_boxed_slice(),
            beta: plan.beta(),
            loglog_ceiling: usize::from(loglog_ceiling),
            primary_offset,
            primary_range,
            fallback_offset,
            fallback_bucket_width: plan.fallback_bucket_width(),
            fallback_bucket_range: PreparedProbeRange::new(plan.fallback_bucket_count())
                .map_err(|_| ShapeError::Infeasible)?,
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
