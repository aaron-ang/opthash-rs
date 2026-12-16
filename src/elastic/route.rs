//! A key's prepared probe route.

use core::hash::{BuildHasher, Hash};
use core::mem;

use allocator_api2::alloc::Allocator;

use crate::exact::probe::{self, CounterPrf, PreparedElasticProbe};

use super::ElasticTable;

/// Fixed construction seed shared by placement, lookup, and membership.
/// Zero keeps the routing signature the key's hash itself; the probe words
/// are keyed by their fold multiplier.
pub(super) const ELASTIC_PROBE_SEED: u64 = 0;

const _: () = assert!(u32::BITS as u64 <= probe::ELASTIC_LEVEL_LIMIT);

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

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// The slot of `level` that the key's logical probe `logical_index`
    /// draws.
    pub(super) fn route_prepared(
        &self,
        level: usize,
        probe: PreparedElasticProbe,
        logical_index: u64,
    ) -> Option<usize> {
        let region = self.levels.get(level)?;
        let sequence_index = probe::elastic_run_index(region.sequence_run, logical_index);
        let word = probe.sequence(self.fold_multiplier).word(sequence_index);
        Some(probe::shifted_elastic_index(word, region.index_shift()))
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
        self.route_prepared(
            level,
            PreparedElasticRoute::new(key_hash).probe,
            logical_index,
        )
    }
}
