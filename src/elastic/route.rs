//! A key's prepared probe route and the bounds of the lookup schedule.

use core::hash::{BuildHasher, Hash};
use core::mem;

use allocator_api2::alloc::Allocator;

use crate::exact::probe::{self, CounterPrf, PreparedElasticProbe};
use crate::raw::arena::ArenaSlots;

use super::ElasticTable;
use super::level::MAX_LEVELS;
use super::placement::ELASTIC_PROBE_BUDGET_C;

/// Fixed construction seed shared by placement, lookup, and membership.
/// Zero keeps the routing signature the key's hash itself; the probe words
/// are keyed by their fold multiplier.
pub(super) const ELASTIC_PROBE_SEED: u64 = 0;

/// Largest paper query position a placement may take. The lookup schedule
/// covers every position up to it, so a vacancy past it counts as a failed
/// probe. A level's positions grow with its probe, so the cap also bounds
/// how many probes each level's search visits, which the paper's fallback
/// search leaves unbounded.
pub(super) const QUERY_POSITION_CAP: u128 = 1_000_000;

/// Most probes any level reaches within `QUERY_POSITION_CAP`, so every
/// level's probe index is below it.
pub(super) const QUERY_PROBE_LIMIT: u64 = {
    let mut limit = 0;
    let mut level = 0;
    while level < MAX_LEVELS {
        if LEVEL_PROBE_LIMIT[level] > limit {
            limit = LEVEL_PROBE_LIMIT[level];
        }
        level += 1;
    }
    limit
};

/// Counter base of level zero's first probe, the schedule's direct route.
pub(super) const H11_COUNTER_BASE: u32 = probe::elastic_counter_base(0, 0);

const _: () = assert!(u32::BITS as u64 <= probe::ELASTIC_LEVEL_LIMIT);
const _: () = assert!(QUERY_PROBE_LIMIT <= probe::ELASTIC_LOGICAL_LIMIT);
const _: () = {
    let max_case1_logical_probes = ELASTIC_PROBE_BUDGET_C as u64 * (u32::BITS as u64 - 1).pow(2);
    assert!(max_case1_logical_probes <= probe::ELASTIC_LOGICAL_LIMIT);
};

#[derive(Clone, Copy)]
pub(super) struct PreparedElasticRoute {
    pub(super) probe: PreparedElasticProbe,
}

impl PreparedElasticRoute {
    #[inline]
    pub(super) fn new(hash: u64) -> Self {
        Self {
            probe: CounterPrf::new(ELASTIC_PROBE_SEED).prepare_elastic(hash),
        }
    }

    #[inline]
    pub(super) const fn signature(self) -> u64 {
        self.probe.routing_signature()
    }

    /// The hash [`Self::new`] took, so a callee handed the route needs no
    /// second copy of it.
    #[inline]
    pub(super) const fn key_hash(self) -> u64 {
        self.signature() ^ ELASTIC_PROBE_SEED
    }
}

const _: () = assert!(mem::size_of::<PreparedElasticRoute>() == 8);

/// Full probe-schedule length per level count, computed at compile time so
/// construction, resize, and clone size the schedule without walking every
/// level's probes.
pub(super) const PROBE_SCHEDULE_CAPACITY: [usize; MAX_LEVELS + 1] = {
    let mut capacities = [0; MAX_LEVELS + 1];
    let mut level = 0;
    while level < MAX_LEVELS {
        capacities[level + 1] = capacities[level] + level_route_count(level);
        level += 1;
    }
    capacities
};

/// Paper probes a lookup can reach in each level: those with
/// `phi <= QUERY_POSITION_CAP`. Placement stops there, so a vacancy past the
/// cap counts as a failed probe.
pub(super) const LEVEL_PROBE_LIMIT: [u64; MAX_LEVELS] = {
    let mut limits = [0; MAX_LEVELS];
    let mut level = 0;
    while level < MAX_LEVELS {
        // `level_route_count` skips level 0's first probe, which the
        // direct-slot fast path covers.
        let first_probe_skipped = if level == 0 { 1 } else { 0 };
        limits[level] = (level_route_count(level) + first_probe_skipped) as u64;
        level += 1;
    }
    limits
};

/// Routes a full schedule holds for `level`: its probes at positions up to
/// `QUERY_POSITION_CAP`, less level zero's first, which is the direct slot.
const fn level_route_count(level: usize) -> usize {
    let paper_level = level as u128 + 1;
    let mut paper_probe = if level == 0 { 2 } else { 1 };
    let mut count = 0;
    loop {
        let Ok(phi) = probe::elastic_phi(paper_level, paper_probe) else {
            panic!("bounded Elastic query coordinate");
        };
        if phi > QUERY_POSITION_CAP {
            break;
        }
        count += 1;
        paper_probe += 1;
    }
    count
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    pub(super) fn route_prepared(
        &self,
        level: usize,
        probe: PreparedElasticProbe,
        logical_index: u64,
    ) -> Option<usize> {
        let level = u32::try_from(level).ok()?;
        let counter_base = probe::elastic_counter_base(level, logical_index);
        self.route_prepared_counter(level as usize, probe, counter_base)
    }

    #[inline]
    pub(super) fn route_prepared_counter(
        &self,
        level: usize,
        probe: PreparedElasticProbe,
        counter_base: u32,
    ) -> Option<usize> {
        let upper = self.levels.get(level)?.capacity();
        probe::unbiased_prepared_elastic_probe_index(probe, counter_base, upper)
            .ok()
            .map(|probe| probe.index)
    }
}

#[cfg(test)]
impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    pub(super) fn route_exact(
        &self,
        level: usize,
        key_hash: u64,
        logical_index: u64,
    ) -> Option<usize> {
        let probe = CounterPrf::new(ELASTIC_PROBE_SEED).prepare_elastic(key_hash);
        self.route_prepared(level, probe, logical_index)
    }
}
