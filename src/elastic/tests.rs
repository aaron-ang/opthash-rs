use super::geometry::MAX_ELASTIC_SLOTS;
use super::metadata::{
    FILTER_SLOTS_PER_WORD, MEMBERSHIP_BITS, NO_LEVELS_OCCUPIED, PLACE_FRACTION_BITS,
    ROUTE_SUMMARY_LEVELS, SUMMARY_BINS, SummaryBin,
};
use super::placement::ELASTIC_PROBE_BUDGET_C;
use super::route::ELASTIC_PROBE_SEED;
use super::schedule::{PhiRoute, SENTINEL_BIT, SENTINEL_LEVEL};
use super::*;
use crate::capacity;
use crate::exact::probe::{self, CounterPrf, PreparedElasticProbe};
use crate::membership;

use core::hash::{BuildHasher, Hasher};
use core::mem::ManuallyDrop;
use core::num::{NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloc::vec::Vec;

use crate::exact::geometry::PaperConfig;
use crate::exact::reference::{ScalarElastic, ScalarElasticLimits};
use crate::map::TableBackend;
use crate::test_support::{
    self, CountDrop, Deterministic, FixedElasticHashMap, FixedHashBuilder, HashedKey,
    IdentityBuildHasher, PanicHashKey, PanicOnFirstDrop, ToggleAllocator, fixed_hasher,
};
use alloc::sync::Arc;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Clone, Copy)]
struct ConstHashBuilder;

struct ConstHasher;

impl Hasher for ConstHasher {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, _: &[u8]) {}
}

impl BuildHasher for ConstHashBuilder {
    type Hasher = ConstHasher;

    fn build_hasher(&self) -> Self::Hasher {
        ConstHasher
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Zst;

#[repr(align(256))]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct OverAligned(u64);

/// A table and the scalar paper model, stepped together.
struct ExactTrace {
    table: ElasticTable<u64, u64, IdentityBuildHasher>,
    scalar: ScalarElastic<CounterPrf>,
}

fn assert_exact_trace(n: usize, reserve_exponent: u32, identities: impl IntoIterator<Item = u64>) {
    let mut trace = ExactTrace::new(n, reserve_exponent);
    for identity in identities {
        trace.insert(identity);
    }
}

impl ExactTrace {
    fn new(n: usize, reserve_exponent: u32) -> Self {
        let reserve = ReserveFraction::from_exponent(reserve_exponent).unwrap();
        let config = PaperConfig::new(n, reserve_exponent).unwrap();
        let plan = config.elastic_plan();
        let table = table_of(n, reserve, IdentityBuildHasher);
        assert_eq!(
            table
                .levels
                .iter()
                .map(ArenaSlots::capacity)
                .collect::<Vec<_>>(),
            plan.level_lengths().collect::<Vec<_>>()
        );
        assert_eq!(
            table.scheduler.batch_ends.as_ref(),
            plan.batch_quotas()
                .scan(0_usize, |total, quota| {
                    *total += quota;
                    Some(*total)
                })
                .collect::<Vec<_>>()
        );

        let limits = ScalarElasticLimits::new(
            NonZeroUsize::new(ELASTIC_PROBE_BUDGET_C as usize).unwrap(),
            NonZeroU32::new(probe::RANGE_WORD_CAP).unwrap(),
            NonZeroU64::MAX,
            NonZeroU128::MAX,
        );
        let scalar = ScalarElastic::new(config, CounterPrf::new(ELASTIC_PROBE_SEED), limits);
        Self { table, scalar }
    }

    /// Inserts `identity` into both and returns the level it went to.
    fn insert(&mut self, identity: u64) -> usize {
        let Self { table, scalar } = self;
        let prepared = PreparedElasticRoute::new(identity);
        assert_eq!(table.hash_builder.hash_one(identity), identity);
        assert!(table.live() < table.max_insertions);
        let target = table.scheduler.target(table.live());
        let placement = table.choose_slot(prepared.probe, target).unwrap();
        let expected = scalar.insert(identity);
        let global_slot = table.levels[..placement.level]
            .iter()
            .map(ArenaSlots::capacity)
            .sum::<usize>()
            + placement.slot;

        // The oracle's case label is not carried by the table; its
        // observable outcome (level, slot, and paper position) is.
        assert_eq!(placement.level, expected.location.level);
        assert_eq!(placement.slot, expected.location.slot_in_level);
        assert_eq!(global_slot, expected.location.global_slot);
        assert_eq!(placement.phi(), expected.phi);
        assert_eq!(
            placement.phi(),
            probe::elastic_phi(
                expected.location.level as u128 + 1,
                u128::from(expected.paper_probe)
            )
            .unwrap()
        );

        assert_eq!(
            table.place_new_entry::<true>(
                identity,
                identity,
                prepared,
                control::control_fingerprint_low(identity),
                placement,
            ),
            (placement.level, placement.slot)
        );
        self.assert_occupancy_matches();
        let table = &self.table;
        assert_eq!(
            table.find(&identity, identity),
            Some((placement.level, placement.slot))
        );
        let query = self.scalar.query(identity);
        assert_eq!(query.global_slot, global_slot);
        assert!(
            query.found_position <= placement.phi(),
            "lookup order visits phi={} no later than placement phi={}",
            query.found_position,
            placement.phi()
        );
        placement.level
    }

    /// Removes `identity` from both.
    fn remove(&mut self, identity: u64) {
        let location = self.table.find(&identity, identity).unwrap();
        assert_eq!(
            map::TableBackend::remove(&mut self.table, location),
            (identity, identity)
        );
        self.scalar.remove(identity);
        self.assert_occupancy_matches();
    }

    fn assert_occupancy_matches(&self) {
        assert_eq!(
            self.table
                .levels
                .iter()
                .map(|level| self.table.live_in(level) as usize)
                .collect::<Vec<_>>(),
            self.scalar.level_occupancy()
        );
    }
}

/// An empty table of `slots` slots at `reserve`.
fn table_of<K: Eq + Hash, V, S: BuildHasher>(
    slots: usize,
    reserve: ReserveFraction,
    hash_builder: S,
) -> ElasticTable<K, V, S> {
    ElasticTable::try_with_slots_and_reserve_fraction_and_hasher_in(
        slots,
        reserve,
        hash_builder,
        Global,
    )
    .unwrap()
}

/// An empty table of `slots` slots at the default reserve.
fn table_with_slots<S: BuildHasher>(slots: usize, hash_builder: S) -> ElasticTable<u64, u64, S> {
    table_of(slots, ReserveFraction::DEFAULT, hash_builder)
}

/// An empty table sized for `capacity` inserts at the default reserve.
fn fixed_table<K: Eq + Hash, V>(capacity: usize) -> ElasticTable<K, V, FixedHashBuilder> {
    ElasticTable::with_capacity_and_reserve_and_hasher_in(
        capacity,
        ReserveFraction::DEFAULT,
        fixed_hasher(),
        Global,
    )
}

/// An `ElasticHashMap` whose `u64` keys are their own hashes.
fn identity_map(capacity: usize) -> ElasticHashMap<u64, u64, IdentityBuildHasher> {
    ElasticHashMap::with_capacity_and_hasher(capacity, IdentityBuildHasher)
}

/// Inserts each of `keys` as its own value, asserting it was absent.
fn insert_new<S: BuildHasher>(
    table: &mut ElasticTable<u64, u64, S>,
    keys: impl IntoIterator<Item = u64>,
) {
    for key in keys {
        let hash = table.hash_builder.hash_one(key);
        assert_eq!(table.insert(key, key, hash), None);
    }
}

/// Whether the membership filter passes `hash`.
fn filter_passes<K: Eq + Hash, V, S: BuildHasher, A: Allocator + Clone>(
    table: &ElasticTable<K, V, S, A>,
    hash: u64,
) -> bool {
    table
        .route_filter(PreparedElasticRoute::new(hash))
        .maybe_present
}

/// Levels the schedule holds routes of: every level up to the deepest one
/// with a scheduled probe.
fn scheduled_levels<K, V, S>(table: &ElasticTable<K, V, S>) -> usize {
    table
        .levels
        .iter()
        .rposition(|level| level.scheduled_probes != 0)
        .map_or(0, |level| level + 1)
}

/// Whether some level past the first holds an entry.
fn spilled_past_level_zero<K: Eq + Hash, V, S: BuildHasher>(table: &ElasticTable<K, V, S>) -> bool {
    table
        .levels
        .iter()
        .skip(1)
        .any(|level| table.live_in(level) > 0)
}

/// Writes `key` into `slot` of `level` behind the placement's back, counted
/// as a placement.
fn plant<S>(table: &mut ElasticTable<u64, u64, S>, level: usize, slot: usize, key: u64, control: u8)
where
    S: BuildHasher,
{
    assert!(slot < table.levels[level].capacity());
    // SAFETY: `slot` is in bounds.
    unsafe {
        table.levels[level].write_with_control(slot, SlotEntry { key, value: key }, control);
    }
    let counters = table.levels[level].counters_mut();
    table.uncounted.count_one(&mut counters.len);
    table.placed += 1;
}

/// Inserts `key` by the general insert alone and returns the value it
/// replaced.
fn general_insert(
    table: &mut ElasticTable<u64, u64, FixedHashBuilder>,
    key: u64,
    value: u64,
    hash: u64,
) -> Option<u64> {
    if let Some(location) = table.find(&key, hash) {
        return Some(table.replace_value(location, value));
    }
    table.insert_for_vacant_entry_prepared(
        key,
        value,
        PreparedElasticRoute::new(hash),
        control::control_fingerprint_low(hash),
    );
    None
}

/// Twin tables agree on each level's live count, tombstones and scheduled
/// probes.
fn assert_levels_match<S: BuildHasher>(
    ours: &ElasticTable<u64, u64, S>,
    theirs: &ElasticTable<u64, u64, S>,
) {
    assert_eq!(ours.levels.len(), theirs.levels.len());
    for (a, b) in ours.levels.iter().zip(&theirs.levels) {
        assert_eq!(ours.live_in(a), theirs.live_in(b));
        assert_eq!(a.tombstones(), b.tombstones());
        assert_eq!(a.scheduled_probes, b.scheduled_probes);
    }
}

/// Advances a 64-bit linear congruential generator and returns its new state.
fn lcg_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

/// A fixed `(step, key, insert)` trace over keys in `0..universe`, in four
/// phases of `phase` steps: fill, thin out, refill, then churn.
fn churn(universe: u64, phase: u64) -> impl Iterator<Item = (u64, u64, bool)> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..phase * 4).map(move |step| {
        let draw = lcg_next(&mut state);
        let insert = match step / phase {
            0 | 2 => draw >> 60 != 0,
            1 => draw >> 62 == 0,
            _ => draw >> 63 == 0,
        };
        (step, (draw >> 33) % universe, insert)
    })
}

#[test]
fn elastic_placement_matches_the_scalar_model_with_the_current_level_low() {
    let mut low_placements = 0;
    for &(n, reserve_exponent) in &[(64, 1), (128, 2)] {
        let mut trace = ExactTrace::new(n, reserve_exponent);
        let batch_ends = trace.table.scheduler.batch_ends.clone();
        let mut identity = 0;
        let mut level_of = Vec::new();
        for batch in 1..batch_ends.len() {
            let current = batch - 1;
            while trace.table.live() < batch_ends[batch] {
                level_of.push((identity, trace.insert(identity)));
                identity += 1;
            }
            let level = &trace.table.levels[current];
            let free = level.capacity() - trace.table.live_in(level) as usize;
            let threshold = level.half_reserve as usize;
            // Only a threshold of two or more tells itself from its half.
            if free != threshold || threshold < 2 {
                continue;
            }
            let other = level_of
                .iter()
                .position(|&(_, level)| level == batch)
                .unwrap();
            trace.remove(level_of.swap_remove(other).0);
            assert_eq!(
                trace.table.scheduler.target_at(trace.table.live()),
                BatchTarget::LevelPair(current)
            );
            let placed = trace.insert(identity);
            assert_eq!(placed, batch);
            level_of.push((identity, placed));
            identity += 1;
            low_placements += 1;
        }
    }
    assert!(low_placements > 0);
}

#[test]
fn settled_limit_is_zero_without_the_bounds_a_settled_insert_assumes() {
    let table = |slots| table_with_slots(slots, fixed_hasher());
    let shifted = table(32);
    let levels = &shifted.levels;
    assert_ne!(shifted.membership.words, 0);
    assert_eq!(
        settled::settled_limit(levels, levels.len(), shifted.membership, 7),
        7
    );
    // A batch past the last level pair.
    assert_eq!(
        settled::settled_limit(levels, levels.len() + 1, shifted.membership, 7),
        0
    );
    // No filter word to record in.
    assert_eq!(
        settled::settled_limit(levels, levels.len(), MembershipRegion::EMPTY, 7),
        0
    );
    // No level zero.
    assert_eq!(
        settled::settled_limit(&levels[..0], 0, shifted.membership, 7),
        0
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn elastic_placement_matches_the_scalar_paper_model() {
    assert_exact_trace(8, 3, [0, 1, 2, 1523, 2540, 2541, 2542]);
    // The small reserves too, where a level's room ends nearest the fill
    // its batches give it.
    let cases = [
        (32, 4),
        (64, 6),
        (256, 8),
        (1_024, 1),
        (1_024, 2),
        (4_096, 1),
        (4_096, 3),
    ];
    for &(n, reserve_exponent) in &cases {
        let target = PaperConfig::new(n, reserve_exponent)
            .unwrap()
            .max_insertions();
        assert_exact_trace(
            n,
            reserve_exponent,
            (0..target).map(|identity| identity as u64),
        );
        assert_exact_trace(n, reserve_exponent, (0..target as u64).map(scattered));
    }
}

/// The room every level keeps, past half its reserve, adds up to at least
/// the table's insertion limit, so a table below the limit has a level
/// with room.
#[test]
fn the_levels_room_covers_the_insertion_limit() {
    for reserve_exponent in 1..=24 {
        let reserve = ReserveFraction::from_exponent(reserve_exponent).unwrap();
        for bits in 1..usize::BITS.min(41) {
            let n = 1_usize << bits;
            let config = PaperConfig::new(n, reserve_exponent).unwrap();
            let room: usize = config
                .elastic_plan()
                .level_lengths()
                .map(|length| length - reserve.floor_half_reserved(length))
                .sum();
            assert!(
                room >= config.max_insertions(),
                "{n} slots, 2^-{reserve_exponent}"
            );
        }
    }
}

#[test]
fn every_supported_geometry_has_query_positions() {
    assert_eq!(
        PaperConfig::new(
            usize::try_from(MAX_ELASTIC_SLOTS).unwrap_or(usize::MAX),
            ReserveFraction::DEFAULT.exponent()
        )
        .unwrap()
        .elastic_plan()
        .level_count(),
        u32::BITS as usize
    );
    #[cfg(target_pointer_width = "64")]
    {
        let max_slots = usize::try_from(MAX_ELASTIC_SLOTS).unwrap();
        assert!(ElasticGeometry::for_insert_budget(max_slots, ReserveFraction::DEFAULT).is_none());
        let result = ElasticTable::<u64, u64, _>::try_with_slots_and_reserve_fraction_and_hasher_in(
            max_slots + 1,
            ReserveFraction::DEFAULT,
            IdentityBuildHasher,
            Global,
        );
        assert!(matches!(result, Err(TryReserveError::CapacityOverflow)));
    }
    // Every probe of the widest level has a query position.
    assert!(probe::elastic_phi(u128::from(u32::BITS), 1 << 31).is_ok());
}

/// Schedules `probes(level)` probes of each level, up to its capacity.
fn schedule_probes<K: Eq + Hash, V, S: BuildHasher>(
    table: &mut ElasticTable<K, V, S>,
    probes: impl Fn(usize) -> u32,
) {
    for (level, region) in table.levels.iter_mut().enumerate() {
        region.scheduled_probes = probes(level).min(region.capacity);
    }
    table.probe_schedule.rebuild(&table.levels);
}

/// `(level, logical probe)` of every route a schedule holds with
/// `probes[level]` probes of each level, in position order.
fn routes_in_position_order(probes: &[u32]) -> Vec<(usize, u64)> {
    let mut expected = Vec::new();
    for (level, &count) in probes.iter().enumerate() {
        // Level 0's first probe is the direct route.
        for logical in u64::from(level == 0)..u64::from(count) {
            let phi = probe::elastic_phi(level as u128 + 1, u128::from(logical) + 1).unwrap();
            expected.push((phi, level, logical));
        }
    }
    expected.sort_unstable();
    expected
        .into_iter()
        .map(|(_, level, logical)| (level, logical))
        .collect()
}

/// `(level, logical probe)` of every route `table`'s schedule holds.
fn scheduled_routes<K, V, S>(table: &ElasticTable<K, V, S>) -> Vec<(usize, u64)> {
    table
        .probe_schedule
        .routes()
        .iter()
        .map(|route| {
            let (level, logical) = route.coordinates();
            (level as usize, logical)
        })
        .collect()
}

#[test]
fn query_schedule_stays_in_position_order_through_every_extension() {
    let mut table = table_with_slots(4_096, IdentityBuildHasher);
    let level_count = table.levels.len();
    assert!(level_count >= 4);
    let mut probes = vec![0; level_count];
    // Levels join one at a time, then each grows, deeper ones faster.
    for step in 0..level_count * 4 {
        let level = step % level_count;
        let capacity = table.levels[level].capacity;
        probes[level] = (probes[level] * 2 + 1 + u32::try_from(level).unwrap()).min(capacity);
        schedule_probes(&mut table, |level| probes[level]);
        assert_eq!(scheduled_routes(&table), routes_in_position_order(&probes));
        assert!(table.probe_schedule.addresses(&table.levels));
    }
}

#[test]
fn query_schedule_holds_every_route_once_in_position_order() {
    let mut table = table_with_slots(8_192, IdentityBuildHasher);
    schedule_probes(&mut table, |_| u32::MAX);
    for route in table.probe_schedule.routes() {
        let (level, _) = route.coordinates();
        assert_eq!(level, u32::from(route.level()));
        // The route tests and closes its own level's bit, one above the
        // level, and no other.
        let bit = 2_u64 << level;
        let step = route.as_step();
        assert!(step.is_closed(bit) && !step.is_closed(!bit));
        assert_eq!(step.close(0), bit);
        assert_eq!(step.sequence_index(), route.sequence_index());
        let region = &table.levels[level as usize];
        assert_eq!(route.control(), region.ctrl_ptr.cast_const());
    }
    let capacities: Vec<u32> = table.levels.iter().map(|level| level.capacity).collect();
    assert_eq!(table.probe_schedule.routes().len(), 8_192 - 1);
    assert_eq!(
        scheduled_routes(&table),
        routes_in_position_order(&capacities)
    );
    assert!(table.probe_schedule.addresses(&table.levels));
}

/// Panics in the drop that finds `drops` at `panic_at`.
struct PanicOnNthDrop {
    drops: Arc<AtomicUsize>,
    panic_at: usize,
}

impl Drop for PanicOnNthDrop {
    fn drop(&mut self) {
        assert_ne!(
            self.drops.fetch_add(1, Ordering::Relaxed),
            self.panic_at,
            "intentional drop panic"
        );
    }
}

#[test]
fn lookups_find_every_live_entry_after_a_clear_that_panicked() {
    const KEYS: usize = 900;
    for panic_at in [0, 1, KEYS / 2, KEYS - 2, KEYS - 1] {
        let drops = Arc::new(AtomicUsize::new(0));
        let value = || PanicOnNthDrop {
            drops: drops.clone(),
            panic_at,
        };
        let mut map = ManuallyDrop::new(FixedElasticHashMap::<u64, PanicOnNthDrop>::with_capacity(
            KEYS,
        ));
        for key in 0..KEYS as u64 {
            map.insert(key, value());
        }

        let result = catch_unwind(AssertUnwindSafe(|| map.clear()));
        assert!(result.is_err());
        // The drain stopped at the panicking drop, which left the map too.
        assert_eq!(map.len(), KEYS - panic_at - 1);
        let found = (0..KEYS as u64)
            .filter(|key| map.get(key).is_some())
            .count();
        assert_eq!(found, map.len());

        // The interrupted drain reads as a run of removals: later inserts
        // place without a recovery.
        let recoveries = map.epoch().placement_recoveries;
        let live = map.len();
        for key in KEYS as u64..2 * KEYS as u64 {
            map.insert(key, value());
        }
        assert_eq!(map.epoch().placement_recoveries, recoveries);
        assert_eq!(map.len(), live + KEYS);
        let found = (0..2 * KEYS as u64)
            .filter(|key| map.get(key).is_some())
            .count();
        assert_eq!(found, map.len());

        map.clear();
        assert!(map.is_empty());
        // SAFETY: `map` is not used after this drop.
        unsafe { ManuallyDrop::drop(&mut map) };
    }
}

#[test]
fn clear_tombstones_each_slot_before_dropping_its_value() {
    test_support::assert_clear_tombstones_each_slot_before_dropping_its_value::<
        ElasticTable<u64, PanicOnFirstDrop, FixedHashBuilder>,
    >(
        |table| {
            table
                .levels
                .iter()
                .flat_map(|level| (0..level.capacity()).map(|slot| level.checked_control(slot)))
                .collect()
        },
        assert_counters_match_controls,
    );
}

#[test]
fn caught_hash_panic_during_try_resize_keeps_every_entry() {
    test_support::assert_hash_panic_during_resize_keeps_every_entry::<
        ElasticTable<PanicHashKey, CountDrop, FixedHashBuilder>,
    >(assert_counters_match_controls);
}

/// A rebuild that unwinds part way puts back levels whose settled inserts
/// stood uncounted when it began, and they still count.
#[test]
fn caught_hash_panic_during_a_rebuild_keeps_uncounted_settled_inserts() {
    let panic = Arc::new(AtomicBool::new(false));
    let never = Arc::new(AtomicBool::new(false));
    let key_drops = Arc::new(AtomicUsize::new(0));
    // Half the keys unwind, so the rebuild places some before it does.
    let key = |id: u64| PanicHashKey {
        id,
        armed: if id.is_multiple_of(2) {
            never.clone()
        } else {
            panic.clone()
        },
        drops: key_drops.clone(),
    };
    let mut map = FixedElasticHashMap::<PanicHashKey, u64>::with_capacity(32);
    for id in 0..16_u64 {
        map.insert(key(id), id);
    }
    assert_ne!(map.table().uncounted.pending(map.table().placed), 0);
    assert_counters_match_controls(map.table());
    // The rebuild copies in scan order, and its first key does not unwind.
    assert!(map.keys().next().unwrap().id.is_multiple_of(2));

    panic.store(true, Ordering::SeqCst);
    let result = catch_unwind(AssertUnwindSafe(|| map.try_reserve(4_096)));
    assert!(result.is_err());
    panic.store(false, Ordering::SeqCst);

    assert_eq!(map.len(), 16);
    assert_ne!(map.table().uncounted.pending(map.table().placed), 0);
    assert_counters_match_controls(map.table());
    for id in 16..24_u64 {
        map.insert(key(id), id);
    }
    assert_counters_match_controls(map.table());
    for id in 0..24_u64 {
        assert_eq!(map.get(&key(id)), Some(&id));
    }
}

#[test]
fn level_counters_sit_ahead_of_their_control_bytes_without_overlap() {
    for capacity in [1, 2, 7, 56, 300, 1792, 5000] {
        let mut table = fixed_table::<u64, u64>(capacity);
        let layout =
            geometry::elastic_arena_layout::<u64, u64>(table.total_slots, table.levels.len())
                .unwrap();
        let base = table.arena.as_ptr().addr();
        let mut control_end = base;
        let mut data_end = base + layout.data_base_off;
        for level in &table.levels {
            let counters = ptr::from_ref(level.counters()).addr();
            assert!(counters >= control_end);
            assert_eq!(counters % mem::align_of::<LevelCounters>(), 0);
            assert_eq!(
                counters + mem::size_of::<LevelCounters>(),
                level.ctrl_ptr.addr()
            );
            control_end = level.ctrl_ptr.addr() + level.capacity();
            assert!(level.data_ptr.addr() >= data_end);
            data_end =
                level.data_ptr.addr() + level.capacity() * mem::size_of::<SlotEntry<u64, u64>>();
        }
        assert!(control_end <= base + layout.data_base_off);
        assert!(data_end <= base + layout.membership.offset);

        // Filling every level leaves each count equal to its occupancy, so
        // no control byte or entry was written over a counter.
        for key in 0..capacity as u64 {
            let hash = table.hash(&key);
            table.insert(key, key, hash);
        }
        for level in &table.levels {
            let occupied = (0..level.capacity())
                // SAFETY: the slot is in bounds.
                .filter(|&slot| control::is_occupied(unsafe { level.control_at(slot) }))
                .count();
            assert_eq!(table.live_in(level) as usize, occupied);
            assert_eq!(level.tombstones(), 0);
        }
        for key in 0..capacity as u64 {
            let hash = table.hash(&key);
            assert!(table.find(&key, hash).is_some());
        }
    }
}

#[test]
fn interrupted_filter_refresh_keeps_every_live_key_reachable() {
    test_support::assert_interrupted_refresh_keeps_live_keys_reachable::<
        ElasticTable<PanicHashKey, u64, FixedHashBuilder, ToggleAllocator>,
    >(
        |table, hash| {
            table
                .route_filter(PreparedElasticRoute::new(hash))
                .maybe_present
        },
        ElasticTable::stale_membership,
    );
}

#[test]
fn elastic_metadata_is_appended_without_moving_control_or_data() {
    fn assert_layout<K, V>() {
        for &slots in &[0, 1, 7, 8, 31, 256] {
            let levels = if slots == 0 { 0 } else { 3 };
            let extent = slots + level::counter_bytes(levels);
            let (base, data_offset) = arena::layout_for_extents::<K, V>(extent, extent).unwrap();
            let extended = geometry::elastic_arena_layout::<K, V>(slots, levels).unwrap();
            assert_eq!(extended.data_base_off, data_offset);
            if slots == 0 {
                assert_eq!(extended.layout.size(), 0);
                assert_eq!(extended.membership.words, 0);
            } else {
                assert_eq!(extended.membership.offset, base.size());
                assert_eq!(
                    extended.membership.words,
                    slots.div_ceil(FILTER_SLOTS_PER_WORD)
                );
                assert!(extended.layout.size() > base.size());
            }
        }
    }

    assert_layout::<u64, u64>();
    assert_layout::<Zst, Zst>();
    assert_layout::<OverAligned, OverAligned>();
    assert!(mem::size_of::<TailWord>() <= 4 * FILTER_SLOTS_PER_WORD);

    let table = fixed_table::<OverAligned, OverAligned>(64);
    let layout = geometry::elastic_arena_layout::<OverAligned, OverAligned>(
        table.total_slots,
        table.levels.len(),
    )
    .unwrap();
    assert_eq!(
        table.metadata_words.addr(),
        // SAFETY: the membership offset lies within the arena layout.
        unsafe { table.arena.as_ptr().add(layout.membership.offset) }.addr()
    );
    assert_eq!(table.metadata_words.addr() % mem::align_of::<TailWord>(), 0);
    for word in 0..table.membership.words {
        // SAFETY: `word < words` indexes an initialized metadata word.
        let metadata = unsafe { *table.metadata_words.add(word) };
        assert_eq!(metadata.membership, 0);
        assert_eq!(metadata.level_bins, [NO_LEVELS_OCCUPIED; SUMMARY_BINS]);
    }
    assert_eq!(
        table.levels[0].data_ptr().addr() % mem::align_of::<OverAligned>(),
        0
    );
}

#[test]
fn batch_target_follows_the_live_count_in_both_directions() {
    let mut map: FixedElasticHashMap<usize, usize> = FixedElasticHashMap::with_capacity(1024);
    let quota = map.table().scheduler.batch_ends[0];
    assert!(quota > 0);

    for key in 0..quota {
        map.insert(key, key);
    }
    // The inserts so far were bootstrap placements; the next opens the
    // first level pair and moves the cached batch with it.
    assert_eq!(map.table().scheduler.current_batch_index, 0);
    map.insert(quota, quota);
    assert!(map.table().scheduler.current_batch_index > 0);
    let len = map.len();
    assert_eq!(
        map.table().scheduler.target_at(len),
        BatchTarget::LevelPair(0)
    );

    // Two removals put the live count back inside the bootstrap window.
    assert_eq!(map.remove(&0), Some(0));
    assert_eq!(map.remove(&1), Some(1));
    let len = map.len();
    assert_eq!(map.table().scheduler.target_at(len), BatchTarget::Bootstrap);

    // The scalar oracle's prefix-sum rule, restated: batch `i` holds the
    // positions in `[ends[i-1], ends[i])`.
    let ends = map.table().scheduler.batch_ends.clone();
    let mut scheduler = map.table().scheduler.clone();
    for len in 0..*ends.last().unwrap() {
        let expected = ends.iter().position(|&end| len < end).unwrap();
        let target = scheduler.target(len);
        let index = match target {
            BatchTarget::Bootstrap => 0,
            BatchTarget::LevelPair(pair) => pair + 1,
        };
        assert_eq!(index, expected, "len {len}");
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn pop_first_churn_restores_paper_placement() {
    test_support::assert_pop_first_churn_restores_paper_placement::<
        ElasticTable<u64, u64, FixedHashBuilder>,
    >(|_| false);
}

#[test]
fn duplicate_insert_does_not_advance_the_paper_schedule() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(64);
    assert_eq!(map.insert(7, 11), None);
    let batch = map.table().scheduler.current_batch_index;
    let len = map.len();
    let target = map.table().scheduler.target_at(len);

    assert_eq!(map.insert(7, 13), Some(11));
    assert_eq!(map.len(), 1);
    assert_eq!(map.table().scheduler.current_batch_index, batch);
    let len = map.len();
    assert_eq!(map.table().scheduler.target_at(len), target);
    assert_eq!(map.get(&7), Some(&13));
}

/// Independent restatement of a key's place in a tail of `words` words, as
/// its word, its membership bits and its summary bin, kept here so a change
/// to the derivation has to be deliberate.
fn metadata_place_from_signature(signature: u64, words: usize) -> (usize, u64, usize) {
    let lane_bits = u128::from(u64::BITS);
    let fraction = lane_bits.pow(u32::try_from(MEMBERSHIP_BITS).unwrap());
    let reduction =
        (u128::from(signature) * u128::try_from(words).unwrap() * fraction) >> u64::BITS;
    let mut bits = 0;
    let mut field = reduction % fraction;
    let mut top_field = 0;
    for _ in 0..MEMBERSHIP_BITS {
        top_field = field % lane_bits;
        bits |= 1_u64 << top_field;
        field /= lane_bits;
    }
    let bin = top_field / (lane_bits / u128::try_from(SUMMARY_BINS).unwrap());
    (
        usize::try_from(reduction / fraction).unwrap(),
        bits,
        usize::try_from(bin).unwrap(),
    )
}

#[test]
fn metadata_place_matches_its_restatement() {
    for hash in (0..16_384_u64).map(|value| value.rotate_left(19) ^ value.rotate_left(51)) {
        let signature = PreparedElasticRoute::new(hash).signature();
        // The last two are the largest counts whose scale keeps every bit.
        let most = usize::MAX >> PLACE_FRACTION_BITS;
        for words in [1_usize, 3, 17, 257, 65_537, most - 1, most] {
            let place = MetadataPlace::new(signature, MetadataPlace::scale(words));
            assert!(place.word() < words);
            assert_eq!(
                (place.word(), place.bits(), place.summary_bin()),
                metadata_place_from_signature(signature, words),
                "signature {signature:#x} over {words} words"
            );
        }
    }
}

#[test]
fn elastic_controls_keep_the_public_hash_fingerprint() {
    let hash = 1_u64;
    let mut map = identity_map(64);

    map.insert(hash, 7);
    let location = map.table().find(&hash, hash).unwrap();

    assert_eq!(
        map.table().levels[location.0].checked_control(location.1),
        control::control_fingerprint_low(hash)
    );
}

#[test]
fn blocked_membership_never_forgets_inserted_hashes() {
    let key_count = if cfg!(miri) { 128_u64 } else { 1_024_u64 };
    let mut map = identity_map(usize::try_from(key_count * 2).unwrap());
    for key in 0..key_count {
        map.insert(key, key);
    }
    for key in 0..key_count {
        assert!(filter_passes(map.table(), key));
    }
}

#[test]
fn prepared_membership_remains_valid_across_growth() {
    let key = 0xD1B5_4A32_D192_ED03_u64;
    let mut map = identity_map(1);

    map.insert(key, 7);
    assert!(filter_passes(map.table(), key));
    let old_slots = map.table().total_slots;

    map.reserve(1_024);
    assert!(map.table().total_slots > old_slots);
    assert!(filter_passes(map.table(), key));
    assert_eq!(map.get(&key), Some(&7));
}

#[test]
fn all_vacant_entry_apis_record_membership() {
    let mut map = identity_map(128);

    map.try_insert(11, 1).unwrap();
    map.entry(22).or_insert(2);
    map.get_or_insert_key_with(&33_u64, 3, |key| *key);

    for key in [11_u64, 22, 33] {
        assert!(filter_passes(map.table(), key));
        assert!(map.contains_key(&key));
    }
}

#[test]
fn drain_and_failed_reserve_preserve_membership_invariants() {
    let mut map = identity_map(128);
    for key in 0_u64..64 {
        map.insert(key, key);
    }
    assert!(map.try_reserve(usize::MAX).is_err());
    for key in 0_u64..64 {
        assert!(filter_passes(map.table(), key));
        assert_eq!(map.get(&key), Some(&key));
    }

    map.drain().for_each(drop);
    assert!(map.is_empty());
    for key in 0_u64..64 {
        assert!(!filter_passes(map.table(), key));
    }
}

#[test]
fn allocator_failure_does_not_publish_or_forget_membership() {
    let fail = Arc::new(AtomicBool::new(true));
    let alloc = ToggleAllocator::new(Arc::clone(&fail));
    let failed = ElasticHashMap::<u64, u64, IdentityBuildHasher, ToggleAllocator>::
        try_with_capacity_and_reserve_and_hasher_in(
            128,
            ReserveFraction::DEFAULT,
            IdentityBuildHasher,
            alloc.clone(),
        );
    assert!(matches!(
        failed,
        Err(TryBuildError::Reserve(TryReserveError::AllocError))
    ));

    fail.store(false, Ordering::SeqCst);
    let mut map = ElasticHashMap::<u64, u64, IdentityBuildHasher, ToggleAllocator>::
        with_capacity_and_reserve_and_hasher_in(
            128,
            ReserveFraction::DEFAULT,
            IdentityBuildHasher,
            alloc,
        );
    for key in 0_u64..64 {
        map.insert(key, key ^ 0x5a);
    }

    fail.store(true, Ordering::SeqCst);
    assert_eq!(map.try_reserve(4_096), Err(TryReserveError::AllocError));
    for key in 0_u64..64 {
        assert!(filter_passes(map.table(), key));
        assert_eq!(map.get(&key), Some(&(key ^ 0x5a)));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn colliding_hashes_remain_distinguishable_through_delete_and_reuse() {
    let mut map: ElasticHashMap<u64, u64, ConstHashBuilder> =
        ElasticHashMap::with_capacity_and_hasher(512, ConstHashBuilder);
    let colliding_count = 64_u64;
    for key in 0..colliding_count {
        map.insert(key, key);
    }
    assert_eq!(map.remove(&0), Some(0));
    assert_eq!(map.insert(u64::MAX, 7), None);
    for key in 1..colliding_count {
        assert_eq!(map.get(&key), Some(&key));
    }
    assert_eq!(map.get(&u64::MAX), Some(&7));
}

/// Keys that share one hash share every probe sequence, and a level's
/// probes are a permutation of it: they fill the table to its insertion
/// limit on their probes, with no rebuild, and churn keeps every one
/// findable.
#[test]
#[cfg_attr(miri, ignore)]
fn keys_with_one_hash_fill_the_table_on_their_probes() {
    let mut map: ElasticHashMap<u64, u64, ConstHashBuilder> =
        ElasticHashMap::with_capacity_and_hasher(1_024, ConstHashBuilder);
    let capacity = map.capacity() as u64;
    for key in 0..capacity {
        assert_eq!(map.insert(key, !key), None);
    }
    let table = map.table();
    assert_eq!(map.epoch().generation, 0);
    assert_eq!(map.epoch().placement_recoveries, 0);
    // Each level a key took holds a run of its probes from the first.
    for (level, region) in table.levels.iter().enumerate() {
        let live = table.live_in(region);
        let deepest = (0..u64::from(region.capacity))
            .filter(|&probe| {
                let slot = table.route_exact(level, 0, probe).unwrap();
                !control::is_free(region.checked_control(slot))
            })
            .max()
            .map_or(0, |probe| probe + 1);
        assert_eq!(deepest, u64::from(live), "level {level}");
        assert!(u64::from(region.scheduled_probes) >= deepest);
    }
    for key in 0..capacity {
        assert_eq!(map.get(&key), Some(&!key));
    }
    for key in (0..capacity).step_by(3) {
        assert_eq!(map.remove(&key), Some(!key));
        assert_eq!(map.insert(capacity + key, key), None);
    }
    assert_eq!(map.capacity() as u64, capacity);
    assert_eq!(map.epoch().placement_recoveries, 0);
    for key in 0..capacity {
        let expected = if key % 3 == 0 { None } else { Some(!key) };
        assert_eq!(map.get(&key).copied(), expected);
        if key % 3 == 0 {
            assert_eq!(map.get(&(capacity + key)), Some(&key));
        }
    }
}

#[test]
fn direct_lookup_returns_the_compared_slot_reference() {
    let mut table = fixed_table::<usize, usize>(1024);
    let mut insertion_count = 0;
    while insertion_count < table.max_insertions && !spilled_past_level_zero(&table) {
        let key = insertion_count;
        table.place_unique(
            SlotEntry {
                key,
                value: key ^ 0xa5a5,
            },
            table.hash_builder.hash_one(key),
        );
        insertion_count += 1;
    }
    // A table rebuild schedules its placements' probes at its end.
    table.probe_schedule.rebuild(&table.levels);
    assert!(
        spilled_past_level_zero(&table),
        "test must exercise lookup beyond level 0"
    );

    for key in 0..insertion_count {
        let hash = table.hash_builder.hash_one(key);
        let location = table
            .find(&key, hash)
            .expect("inserted key must have a location");
        let direct = table
            .find_entry(&key, hash)
            .expect("inserted key must have an entry reference");
        // SAFETY: `find` returns an occupied in-bounds slot.
        let resolved = unsafe { table.levels[location.0].get_ref(location.1) };
        assert!(ptr::eq(direct, resolved), "key {key} returned a new slot");
    }

    let missing = usize::MAX;
    let hash = table.hash_builder.hash_one(missing);
    assert!(table.find_entry(&missing, hash).is_none());
}

#[test]
fn delete_below_cleanup_threshold_preserves_survivor_locations() {
    let mut map: FixedElasticHashMap<usize, usize> = FixedElasticHashMap::with_capacity(512);
    for key in 0..100 {
        map.insert(key, key);
    }
    let locations = |map: &FixedElasticHashMap<usize, usize>| {
        let table = map.table();
        (1..100)
            .map(|key| table.find(&key, table.hash_builder.hash_one(key)).unwrap())
            .collect::<Vec<_>>()
    };
    let before = locations(&map);
    assert_eq!(map.remove(&0), Some(0));
    assert_eq!(locations(&map), before);
}

#[test]
fn rebuild_inserts_advance_batch_scheduler() {
    let mut table = fixed_table::<usize, usize>(1024);
    let initial_quota = table.scheduler.batch_ends[0];
    assert!(
        initial_quota > 0,
        "test requires a non-empty bootstrap batch"
    );

    for key in 0..=initial_quota {
        table.place_unique(
            SlotEntry { key, value: key },
            table.hash_builder.hash_one(key),
        );
    }

    let len = table.live();
    assert_eq!(table.scheduler.target(len), BatchTarget::LevelPair(0));
    assert!(table.scheduler.current_batch_index > 0);
}

#[test]
#[cfg_attr(miri, ignore)]
fn vacant_insert_uses_the_table_insertion_limit() {
    let mut table = fixed_table::<usize, usize>(1024);
    let rebuild_slots = table.total_slots * 2;
    let rebuild_geometry =
        ElasticGeometry::for_slots(rebuild_slots, table.reserve_fraction).unwrap();
    let bootstrap_quota = rebuild_geometry.batch_plan[0];

    for key in 0..bootstrap_quota {
        table.place_unique(
            SlotEntry { key, value: key },
            table.hash_builder.hash_one(key),
        );
    }
    let live = table.live();
    table.max_insertions = live;
    table.placed = live;
    table.scheduler.rearm(membership::refresh_deletes(live));
    table.scheduler.settled_limit = live;
    table.scheduler.sync(live);
    let previous_slots = table.total_slots;

    let key = bootstrap_quota;
    let hash = table.hash_builder.hash_one(key);
    TableBackend::insert_for_vacant(&mut table, key, key, hash);

    assert!(table.total_slots > previous_slots);
    let len = table.live();
    assert_eq!(table.scheduler.target(len), BatchTarget::LevelPair(0));
    assert!(table.scheduler.current_batch_index > 0);
}

#[test]
fn retain_does_not_trigger_mid_iter_resize_with_clustered_tombstones() {
    let mut map: FixedElasticHashMap<i32, i32> = FixedElasticHashMap::with_capacity(256);
    let cap = i32::try_from(map.capacity()).expect("test capacity fits i32");
    let n = cap * 2 / 3;
    for i in 0..n {
        map.insert(i, i);
    }
    let initial_capacity = map.capacity();
    map.retain(|k, _| k % 2 == 0);

    let expected_count = (0..n).filter(|i| i % 2 == 0).count();
    assert_eq!(map.len(), expected_count);
    for i in 0..n {
        if i % 2 == 0 {
            assert_eq!(map.get(&i), Some(&i), "kept key {i} missing");
        } else {
            assert!(map.get(&i).is_none(), "dropped key {i} survived");
        }
    }
    assert_eq!(
        map.capacity(),
        initial_capacity,
        "retain cannot resize while its scan is active"
    );
}

#[test]
fn inserts_spill_to_deeper_levels_at_high_load() {
    // Paper §4: batches push later inserts into deeper levels.
    let mut map: FixedElasticHashMap<i32, i32> = FixedElasticHashMap::with_capacity(512);
    assert!(
        map.table().levels.len() > 1,
        "test requires multi-level layout"
    );
    let max = i32::try_from(map.capacity()).expect("test capacity fits i32");
    for i in 0..max {
        map.insert(i, i);
    }
    assert!(
        spilled_past_level_zero(map.table()),
        "expected the exact batch schedule to populate a deeper level"
    );
    for i in 0..max {
        assert_eq!(map.get(&i), Some(&i));
    }
}

#[test]
fn drop_continues_past_a_panicking_value() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mut map = FixedElasticHashMap::<usize, PanicOnFirstDrop>::with_capacity(256);
    // Fill until entries spill past level 0, so the walk resumed after the
    // panic must cross levels.
    let mut inserted = 0;
    while !spilled_past_level_zero(map.table()) {
        map.insert(inserted, PanicOnFirstDrop(drops.clone()));
        inserted += 1;
    }
    assert!(catch_unwind(AssertUnwindSafe(|| drop(map))).is_err());
    // The panicking value counts too, so every value dropped exactly once.
    assert_eq!(drops.load(Ordering::SeqCst), inserted);
}

/// Random inserts, removes, and small `retain` sweeps over a fixed key
/// space settle the table near three fifths full while the live count keeps
/// crossing batch boundaries. Every live key stays where one of its level's
/// scheduled probes reaches it.
#[test]
#[cfg_attr(miri, ignore)]
fn delete_churn_keeps_every_key_on_its_scheduled_probes() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(0);
    let mut model = alloc::collections::BTreeMap::new();
    let mut draws = (0..).map(scattered);
    let mut next = || draws.next().unwrap();
    for step in 0..200_000_u64 {
        let key = next() % 2_000;
        match next() % 10 {
            0..5 => {
                assert_eq!(map.insert(key, step), model.insert(key, step));
            }
            5..8 => {
                assert_eq!(map.remove(&key), model.remove(&key));
            }
            8 => {
                let residue = next() % 97;
                map.retain(|&k, _| k % 97 != residue);
                model.retain(|&k, _| k % 97 != residue);
            }
            _ => {}
        }
        if (step + 1) % 20_000 == 0 {
            let table = map.table();
            assert_eq!(table.live(), model.len());
            for (&key, value) in &model {
                let hash = table.hash_builder.hash_one(key);
                let (level, slot) = table.find(&key, hash).expect("a live key is found");
                let probes = u64::from(table.levels[level].scheduled_probes);
                assert!(
                    (0..probes).any(|probe| table.route_exact(level, hash, probe) == Some(slot)),
                    "step {step}, key {key}"
                );
                assert_eq!(map.get(&key), Some(value));
            }
        }
    }
}

/// Below the insertion limit some target places every key, whatever the
/// levels' fills: each level is left empty, part filled, or full, at
/// random, and keys of every hash find a free slot on the active target or
/// on another one.
#[test]
#[cfg_attr(miri, ignore)]
fn some_target_places_every_key_below_the_insertion_limit() {
    let mut draw = 7_u64;
    let mut off_target = 0;
    for _ in 0..400 {
        let mut table = table_with_slots(256, IdentityBuildHasher);
        let mut key = 0;
        for level in 0..table.levels.len() {
            let capacity = table.levels[level].capacity();
            let fill = match lcg_next(&mut draw) >> 62 {
                0 => 0,
                1 => capacity,
                _ => usize::try_from(lcg_next(&mut draw) >> 33).unwrap() % capacity,
            };
            let start = usize::try_from(lcg_next(&mut draw) >> 33).unwrap();
            for offset in 0..fill {
                if table.live() + 1 >= table.max_insertions {
                    break;
                }
                plant(
                    &mut table,
                    level,
                    (start + offset) % capacity,
                    key,
                    control::OCCUPIED_BIT,
                );
                key += 1;
            }
        }
        let target = table.scheduler.target_at(table.live());
        for hash in (0..64).map(scattered) {
            let probe = PreparedElasticRoute::new(hash).probe;
            let placement = table.choose_slot(probe, target).or_else(|| {
                off_target += 1;
                table.choose_slot_on_other_targets(probe, target)
            });
            let placement = placement.expect("some target places the key");
            let control = table.levels[placement.level].checked_control(placement.slot);
            assert!(control::is_free(control));
        }
    }
    assert_ne!(off_target, 0, "fixture needs active targets that fail");
}

/// Case 1 searches its whole budget, however deep, and no further: a
/// vacancy its last budgeted probe finds is taken in the current level, and
/// one just past the budget leaves the key to the next level.
#[test]
#[cfg_attr(miri, ignore)]
fn case_one_searches_its_whole_budget_and_no_further() {
    const LEVEL: usize = 8;
    // At this reserve the Case 1 budget runs deep into the level.
    let reserve = ReserveFraction::from_exponent(16).unwrap();
    let place_with_open_probe = |open: u64| {
        let mut table = table_of::<u64, u64, _>(1 << 20, reserve, IdentityBuildHasher);
        let level_slots = table.levels[LEVEL].capacity();
        let budget = probe::elastic_dyadic_probe_budget(
            level_slots / 16,
            level_slots,
            reserve.exponent(),
            ELASTIC_PROBE_BUDGET_C as usize,
        )
        .unwrap() as u64;
        // Fill the level to one sixteenth free, keeping only the key's probe
        // `open` free among its first `budget + 1`; leave the next level
        // empty.
        let probed = (0..=budget)
            .map(|index| table.route_exact(LEVEL, 0, index).unwrap())
            .collect::<Vec<_>>();
        let open_slot = probed[usize::try_from(open).unwrap()];
        let mut next_key = 0_u64;
        for slot in probed.into_iter().chain(0..level_slots) {
            if slot == open_slot
                || !control::is_free(table.levels[LEVEL].checked_control(slot))
                || table.levels[LEVEL].free_slots(table.live_in(&table.levels[LEVEL]))
                    == level_slots / 16
            {
                continue;
            }
            plant(&mut table, LEVEL, slot, next_key, control::OCCUPIED_BIT);
            next_key += 1;
        }
        let prepared = PreparedElasticRoute::new(0);
        let placement = table
            .choose_slot(prepared.probe, BatchTarget::LevelPair(LEVEL))
            .unwrap();
        (placement, budget)
    };
    let budget = place_with_open_probe(0).1;
    assert!(budget > 64, "fixture needs a deep budget");
    let (inside, _) = place_with_open_probe(budget - 1);
    assert_eq!((inside.level, inside.paper_probe), (LEVEL, budget));
    let (past, _) = place_with_open_probe(budget);
    assert_eq!(past.level, LEVEL + 1);
}

#[test]
fn a_table_without_metadata_words_rejects_every_lookup() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(0);
    assert_eq!(map.table().membership.words, 0);
    for key in 0..1_000_u64 {
        let prepared = PreparedElasticRoute::new(map.table().hash_builder.hash_one(key));
        let filter = map.table().route_filter(prepared);
        assert!(!filter.maybe_present);
        assert_eq!(filter.level_mask(), 0);
        assert_eq!(map.get(&key), None);
        assert!(!map.contains_key(&key));
        assert_eq!(map.remove(&key), None);
    }

    // The first insert grows into a table with words of its own.
    assert_eq!(map.insert(7, 70), None);
    assert_ne!(map.table().membership.words, 0);
    assert_eq!(map.get(&7), Some(&70));
    assert_eq!(map.get(&8), None);
}

/// Reinserting each key of a filled table replaces its value in place.
#[test]
fn reinsert_replaces_the_value() {
    const KEYS: u64 = 600;
    let mut table = table_with_slots(1_024, fixed_hasher());
    insert_new(&mut table, 0..KEYS);
    let len = table.live();
    for key in 0..KEYS {
        let hash = table.hash_builder.hash_one(key);
        assert_eq!(table.insert(key, key ^ 0xff, hash), Some(key));
        assert_eq!(table.find_value(&key, hash), Some(&(key ^ 0xff)));
    }
    assert_eq!(table.live(), len);
    let hash = table.hash_builder.hash_one(KEYS);
    assert_eq!(table.insert(KEYS, 1, hash), None);
    assert_eq!(table.live(), len + 1);
    assert_eq!(table.find_value(&KEYS, hash), Some(&1));
}

#[test]
fn schedule_lookup_agrees_with_the_full_scan() {
    let mut hits = 0;
    let mut filtered_misses = 0;
    let mut walked_misses = 0;
    let (slot_counts, floor): (&[usize], _) = if cfg!(miri) {
        (&[32, 128, 256], 100)
    } else {
        (&[32, 128, 1_024, 2_048, 4_096, 8_192], 1_000)
    };
    for &slots in slot_counts {
        let mut table = table_with_slots(slots, fixed_hasher());
        let budget = table.max_insertions as u64;
        insert_new(&mut table, 0..budget);
        for key in (0..budget).step_by(3) {
            let hash = table.hash_builder.hash_one(key);
            let location = table.find(&key, hash).unwrap();
            assert_eq!(table.remove(location), (key, key));
        }
        insert_new(&mut table, (0..budget).step_by(6));
        assert!(table.probe_schedule.addresses(&table.levels));
        for key in 0..2 * budget {
            let hash = table.hash_builder.hash_one(key);
            let prepared = PreparedElasticRoute::new(hash);
            let fingerprint = control::control_fingerprint_low(hash);
            let scheduled = table.find(&key, hash);
            let scanned = arena::find_by_fingerprint(&table.levels, fingerprint, &key)
                .map(|(level, slot, _)| (level, slot));
            assert_eq!(scheduled, scanned);
            assert_eq!(scheduled.is_some(), key < budget && key % 6 != 3);
            let filter = table.route_filter(prepared);
            match (scheduled, filter.maybe_present) {
                (Some(_), _) => hits += 1,
                (None, true) => walked_misses += 1,
                (None, false) => filtered_misses += 1,
            }
        }
    }
    assert!(hits > floor && filtered_misses > floor && walked_misses > 0);
}

#[test]
fn settled_insert_slot_agrees_with_the_general_placement() {
    const KEYS: u64 = if cfg!(miri) { 600 } else { 6_000 };
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(0);
    let mut settled = 0;
    let mut unsettled = 0;
    for key in 0..KEYS {
        // Removing an earlier key now and then leaves tombstones for the
        // searches to reuse and moves the live count back across batches.
        if key % 7 == 3 {
            map.remove(&(key / 2));
        }
        let table = map.table();
        let probe = PreparedElasticRoute::new(table.hash_builder.hash_one(key)).probe;
        if let Some((level, slot, control)) = table.settled_slot(probe) {
            // SAFETY: the settled search returns a slot of `level`.
            assert_eq!(control, unsafe { table.levels[level].control_at(slot) });
            let target = table.scheduler.target_at(table.live());
            let general = table
                .choose_slot(probe, target)
                .expect("the settled search found a slot");
            assert_eq!((level, slot), (general.level, general.slot));
            assert!(general.paper_probe <= u64::from(table.levels[level].scheduled_probes));
            settled += 1;
        } else {
            unsettled += 1;
        }
        map.insert(key, key);
    }
    assert!(settled > unsettled);
    assert!(unsettled > 16);
    for key in 0..KEYS {
        let removed = (0..KEYS).any(|later| later % 7 == 3 && later / 2 == key && later > key);
        assert_eq!(map.get(&key).is_some(), !removed, "{key}");
    }
}

#[test]
fn vacancy_search_agrees_with_the_routed_probes() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(1_024);
    for key in 0..900 {
        map.insert(key, key);
    }
    let table = map.table();
    let mut found = 0;
    let mut missed = 0;
    let keys = if cfg!(miri) { 300_u64 } else { 2_000 };
    for key in 0..keys {
        let hash = table.hash_builder.hash_one(key);
        let probe = PreparedElasticRoute::new(hash).probe;
        for level in 0..table.levels.len() {
            for budget in [0, 1, 2, 7, 64] {
                let region = &table.levels[level];
                let shifted = table.first_vacancy(probe, level, budget);
                let routed = (0..budget).find_map(|logical| {
                    let slot = table.route_exact(level, hash, logical)?;
                    // SAFETY: a route is a slot of its level.
                    let free = control::is_free(unsafe { region.control_at(slot) });
                    free.then_some((slot, logical + 1))
                });
                assert_eq!(shifted, routed);
                if let Ok(budget @ 1..) = u16::try_from(budget) {
                    // SAFETY: `region` is `level`, and the budget is not zero.
                    let settled = unsafe {
                        settled::first_settled_vacancy(
                            probe.sequence(table.fold_multiplier),
                            ptr::from_ref(region).cast_mut(),
                            level::settled_word(region.summary_bit(), budget),
                        )
                    }
                    .map(|found| {
                        assert!(ptr::eq(found.level, region));
                        assert_eq!(found.summary_bit, region.summary_bit());
                        // SAFETY: the search returns a slot of `region`.
                        assert_eq!(found.control, unsafe { region.control_at(found.slot) });
                        found.slot
                    });
                    assert_eq!(settled, shifted.map(|(slot, _)| slot));
                }
                if shifted.is_some() {
                    found += 1;
                } else {
                    missed += 1;
                }
            }
        }
    }
    assert!(found > 1_000 && missed > 1_000);
}

/// What the settled insert reads from a table instead of deriving: each
/// level's constants and the bounds the settled limit stands for.
fn assert_cached_state_matches<S>(table: &ElasticTable<u64, u64, S>) {
    for (index, level) in table.levels.iter().enumerate() {
        assert_eq!(level.summary_bit(), 2 << metadata::summary_level(index));
        assert_eq!(
            level.sequence_run,
            probe::elastic_level_run(index, level.index_shift())
        );
        assert_eq!(
            level.half_reserve as usize,
            table.reserve_fraction.floor_half_reserved(level.capacity())
        );
    }
    let settled_limit = table.scheduler.settled_limit;
    assert_eq!(settled_limit, table.max_insertions);
    if settled_limit != 0 {
        assert!(table.scheduler.batch_ends.len() <= table.levels.len());
        assert_ne!(table.membership.words, 0);
    }
}

#[test]
fn schedule_addresses_the_levels_of_every_table_it_serves() {
    type Table = ElasticTable<u64, u64, FixedHashBuilder>;
    fn check(table: &Table) {
        assert!(table.probe_schedule.addresses(&table.levels));
        assert_cached_state_matches(table);
        for level in &table.levels {
            for slot in [0, level.capacity() - 1] {
                // SAFETY: the control bytes are this table's and the slot is
                // in bounds; neither pointer is read.
                let (scheduled, direct) = unsafe {
                    (
                        ProbeSchedule::entry_at::<SlotEntry<u64, u64>>(
                            table.probe_schedule.entry_origin(),
                            level.ctrl_ptr,
                            slot,
                        ),
                        level.slot_ptr(slot),
                    )
                };
                assert_eq!(scheduled, direct);
            }
        }
        let first = &table.levels[0];
        for slot in [0, first.capacity() - 1] {
            assert_eq!(
                ProbeSchedule::direct_entry::<SlotEntry<u64, u64>>(
                    table.probe_schedule.direct_reach().2,
                    slot,
                ),
                // SAFETY: the slot is in bounds; the pointer is not read.
                unsafe { first.slot_ptr(slot) },
            );
        }
    }
    let slot_counts: &[usize] = if cfg!(miri) {
        &[2, 4, 32, 64]
    } else {
        &[2, 4, 32, 1_024, 2_048, 4_096]
    };
    for &slots in slot_counts {
        let mut table = table_with_slots(slots, fixed_hasher());
        check(&table);
        // Twice the budget takes the table through a growth.
        let keys = 2 * table.max_insertions as u64;
        for key in 0..keys {
            insert_new(&mut table, [key]);
            check(&table);
        }
        let cloned = map::TableBackend::clone_table(&table);
        check(&cloned);
        // A clone's schedule addresses its own levels, not its source's.
        assert!(!cloned.probe_schedule.addresses(&table.levels));
        for key in 0..keys + 64 {
            let hash = table.hash_builder.hash_one(key);
            assert_eq!(cloned.find(&key, hash).is_some(), key < keys);
        }
        map::TableBackend::clear(&mut table);
        check(&table);
    }
}

/// A table without levels walks the schedule every such table shares:
/// through a clear, a clone and a drain it stays the schedule of no levels,
/// every lookup misses, and the first insert leaves it for one of its own.
#[test]
fn a_table_without_levels_walks_the_shared_schedule() {
    type Table = ElasticTable<u64, u64, FixedHashBuilder>;
    fn assert_levelless(table: &Table) {
        assert!(table.levels.is_empty());
        assert!(table.probe_schedule.addresses(&table.levels));
        assert_eq!(table.probe_schedule.routes(), []);
        for summary in SummaryBin::MIN..=SummaryBin::MAX {
            assert_eq!(table.probe_schedule.walk_routes(summary), []);
        }
        for key in 0..64 {
            let hash = table.hash_builder.hash_one(key);
            assert_eq!(table.find_value(&key, hash), None);
        }
    }
    let mut table = table_with_slots(0, fixed_hasher());
    let shared = table.probe_schedule.direct();
    assert_levelless(&table);
    map::TableBackend::clear(&mut table);
    assert_levelless(&table);
    assert_eq!(table.probe_schedule.direct(), shared);
    let cloned = map::TableBackend::clone_table(&table);
    assert_levelless(&cloned);
    assert_eq!(cloned.probe_schedule.direct(), shared);

    let hash = table.hash_builder.hash_one(7);
    assert_eq!(table.insert(7, 7, hash), None);
    assert_ne!(table.probe_schedule.direct(), shared);
    let storage = map::TableBackend::take_storage(&mut table);
    assert_levelless(&table);
    assert_eq!(table.probe_schedule.direct(), shared);
    map::TableBackend::restore_storage(&mut table, storage);
    assert_ne!(table.probe_schedule.direct(), shared);
    assert!(table.probe_schedule.addresses(&table.levels));
    assert_eq!(table.find_value(&7, hash), None);
}

/// Small enough to run under Miri, and reaches the lookup's direct route,
/// the sentinel's control bytes, the static empty filter word and the
/// settled insert on every table shape.
#[test]
fn lookup_and_insert_paths_hold_on_every_small_table_shape() {
    type Table = ElasticTable<u64, u64, FixedHashBuilder>;
    fn assert_holds(table: &Table, present: impl Fn(u64) -> bool, keys: u64) {
        assert!(table.probe_schedule.addresses(&table.levels));
        for key in 0..keys + 8 {
            let hash = table.hash_builder.hash_one(key);
            assert_eq!(table.find_value(&key, hash), present(key).then_some(&key));
        }
    }
    let mut settled = 0;
    for slots in [0, 2, 4, 8, 16, 32, 64] {
        let mut table = table_with_slots(slots, fixed_hasher());
        assert_holds(&table, |_| false, 0);
        // Twice the budget takes the table through a growth.
        let budget = table.max_insertions;
        let keys = 2 * budget.max(8) as u64;
        for key in 0..keys {
            let hash = table.hash_builder.hash_one(key);
            let probe = PreparedElasticRoute::new(hash).probe;
            settled += usize::from(table.settled_slot(probe).is_some());
            assert_eq!(table.insert(key, key, hash), None);
            assert_eq!(table.insert(key, key, hash), Some(key));
        }
        assert!(table.max_insertions > budget, "slots {slots}");
        assert_holds(&table, |key| key < keys, keys);

        let cloned = map::TableBackend::clone_table(&table);
        for key in (0..keys).step_by(2) {
            let hash = table.hash_builder.hash_one(key);
            let location = table.find(&key, hash).unwrap();
            assert_eq!(table.remove(location), (key, key));
        }
        assert_holds(&table, |key| key < keys && key % 2 == 1, keys);
        assert_holds(&cloned, |key| key < keys, keys);

        map::TableBackend::clear(&mut table);
        assert_holds(&table, |_| false, keys);
        insert_new(&mut table, 0..4);
        assert_holds(&table, |key| key < 4, keys);
    }
    assert!(settled > 0);
}

#[test]
fn lookups_resolve_on_the_smallest_tables() {
    for slots in [2, 4, 8] {
        let mut table = table_with_slots(slots, fixed_hasher());
        let budget = table.max_insertions as u64;
        insert_new(&mut table, 0..budget);
        for key in 0..64 {
            let hash = table.hash_builder.hash_one(key);
            assert_eq!(table.find(&key, hash).is_some(), key < budget);
        }
    }
}

#[test]
fn clone_carries_the_schedule_onto_its_own_levels() {
    const KEYS: u64 = 3_000;
    let mut map: FixedElasticHashMap<u64, u64> =
        FixedElasticHashMap::with_capacity(usize::try_from(KEYS).unwrap());
    for key in 0..KEYS - 64 {
        map.insert(key, key);
    }
    let mut cloned = map.clone();
    {
        let (source, copy) = (map.table(), cloned.table());
        assert!(scheduled_levels(source) >= 3);
        assert!(
            copy.levels
                .iter()
                .map(|level| level.scheduled_probes)
                .eq(source.levels.iter().map(|level| level.scheduled_probes))
        );
        assert_eq!(
            copy.probe_schedule.routes().len(),
            source.probe_schedule.routes().len()
        );
        for (ours, theirs) in copy
            .probe_schedule
            .routes()
            .iter()
            .zip(source.probe_schedule.routes())
        {
            assert_eq!(
                (ours.level(), ours.index_shift(), ours.sequence_index()),
                (
                    theirs.level(),
                    theirs.index_shift(),
                    theirs.sequence_index()
                )
            );
            assert_eq!(
                ours.control(),
                copy.levels[ours.level() as usize].ctrl_ptr.cast_const()
            );
            assert_ne!(ours.control(), theirs.control());
        }
        assert!(copy.probe_schedule.addresses(&copy.levels));
        assert!(!copy.probe_schedule.addresses(&source.levels));
        // The copy's walks start where the source's do.
        assert!(source.probe_schedule.has_group_runs());
        assert!(copy.probe_schedule.has_group_runs());
        assert_eq!(
            copy.probe_schedule.speculates(),
            source.probe_schedule.speculates()
        );
    }
    drop(map);
    for key in 0..KEYS - 64 {
        assert_eq!(cloned.get(&key), Some(&key));
    }
    for key in KEYS - 64..KEYS {
        cloned.insert(key, key);
    }
    for key in 0..KEYS {
        assert_eq!(cloned.get(&key), Some(&key));
    }
    assert_eq!(cloned.get(&KEYS), None);
}

#[test]
fn seeded_operation_mix_matches_an_ordered_map_model() {
    const KEY_SPACE: u64 = if cfg!(miri) { 200 } else { 3_000 };
    const STEPS: u64 = if cfg!(miri) { 4_000 } else { 200_000 };
    let mut next = test_support::xorshift_stream(0x9e37_79b9_7f4a_7c15_u64);
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(16);
    let mut model = alloc::collections::BTreeMap::<u64, u64>::new();
    for step in 0..STEPS {
        let roll = next() % 10_000;
        let key = next() % KEY_SPACE;
        match roll {
            0..5_000 => assert_eq!(map.insert(key, step), model.insert(key, step)),
            5_000..7_500 => assert_eq!(map.remove(&key), model.remove(&key)),
            7_500..9_980 => assert_eq!(map.get(&key), model.get(&key)),
            9_980..9_988 => {
                let modulus = 2 + next() % 5;
                map.retain(|key, _| key % modulus != 0);
                model.retain(|key, _| key % modulus != 0);
            }
            9_988..9_992 => {
                let mut drained = map.drain().collect::<Vec<_>>();
                let expected = mem::take(&mut model).into_iter().collect::<Vec<_>>();
                drained.sort_unstable();
                assert_eq!(drained, expected);
            }
            9_992..9_995 => {
                map.clear();
                model.clear();
            }
            _ => map = map.clone(),
        }
        assert_eq!(map.len(), model.len());
        if step % 4_096 == 0 {
            for key in 0..KEY_SPACE {
                assert_eq!(map.get(&key), model.get(&key));
            }
            assert_eq!(map.iter().count(), model.len());
        }
    }
    for key in 0..KEY_SPACE {
        assert_eq!(map.get(&key), model.get(&key));
    }
}

/// Whether `level` is where the paper lets a key inserted under `target` go.
fn target_holds(target: BatchTarget, level: usize) -> bool {
    match target {
        BatchTarget::Bootstrap => level == 0,
        BatchTarget::LevelPair(current) => level == current || level == current + 1,
    }
}

#[test]
fn all_zero_and_all_one_hashes_place_inside_their_active_pair() {
    let capacities: &[usize] = if cfg!(miri) {
        &[256]
    } else {
        &[256, 2_048, 16_384]
    };
    for &capacity in capacities {
        let mut map = identity_map(capacity);
        let limit = map.capacity();
        for filler in 1..limit as u64 {
            if filler % (limit as u64 / 32) == 1 {
                for special in [0, u64::MAX] {
                    let mut probed = map.clone();
                    let table = probed.table();
                    let target = table.scheduler.target_at(table.live());
                    probed.insert(special, 0);
                    let table = probed.table();
                    let (level, _) = table.find(&special, special).unwrap();
                    assert!(
                        target_holds(target, level),
                        "hash {special:#x} after {} of {limit} keys: level {level}, {target:?}",
                        filler - 1
                    );
                    assert_eq!(probed.epoch().placement_recoveries, 0);
                }
            }
            map.insert(filler, filler);
        }
        assert_eq!(map.capacity(), limit);
    }
}

#[test]
fn the_fold_multiplier_as_a_hash_stays_findable() {
    const KEY: u64 = probe::ELASTIC_FOLD_MULTIPLIER;
    let capacities: &[usize] = if cfg!(miri) {
        &[16, 64]
    } else {
        &[16, 256, 2_048]
    };
    for &capacity in capacities {
        let mut map = identity_map(capacity);
        let limit = map.capacity();
        for filler in 1..limit as u64 {
            let mut probed = map.clone();
            assert_eq!(probed.insert(KEY, 1), None);
            assert_eq!(probed.insert(KEY, 2), Some(1));
            assert_eq!(probed.len(), map.len() + 1);
            assert_eq!(probed.get(&KEY), Some(&2));
            for present in 1..filler {
                assert_eq!(probed.get(&present), Some(&present));
            }
            assert_eq!(probed.epoch().placement_recoveries, 0);
            assert_eq!(probed.remove(&KEY), Some(2));
            assert_eq!(probed.get(&KEY), None);
            map.insert(filler, filler);
        }
    }
}

/// Free slots of the table's level `level`.
fn free_in<K: Eq + Hash, V, S: BuildHasher>(table: &ElasticTable<K, V, S>, level: usize) -> usize {
    let level = &table.levels[level];
    level.free_slots(table.live_in(level))
}

/// Each level's counters against its control bytes, the table's live count
/// against the levels', and every stored route summary's sentinel bit.
fn assert_counters_match_controls<K: Eq + Hash, V>(table: &ElasticTable<K, V, FixedHashBuilder>) {
    let mut live = 0;
    for level in &table.levels {
        let (mut occupied, mut tombstones) = (0, 0);
        for slot in 0..level.capacity() {
            // SAFETY: `slot` is below the level's capacity.
            let control = unsafe { level.control_at(slot) };
            occupied += usize::from(!control::is_free(control));
            tombstones += usize::from(control == crate::raw::control::CTRL_TOMBSTONE);
        }
        assert_eq!(table.live_in(level) as usize, occupied);
        assert_eq!(level.tombstones() as usize, tombstones);
        live += occupied;
    }
    assert_eq!(table.live(), live);
    // A walk stops at the sentinel only while every stored summary keeps
    // the sentinel's bit clear.
    for word in 0..table.membership.words {
        // SAFETY: `word < words` indexes an initialized metadata word.
        let metadata = unsafe { *table.metadata_words.add(word) };
        for bin in metadata.level_bins {
            assert_eq!(u64::from(bin) & SENTINEL_BIT, 0);
        }
    }
}

#[test]
fn settled_inserts_match_an_ordered_map_model() {
    const STEPS: u64 = if cfg!(miri) { 1_500 } else { 60_000 };
    let slot_counts: &[usize] = if cfg!(miri) { &[256] } else { &[1_024, 4_096] };
    for &slots in slot_counts {
        let mut table = table_with_slots(slots, fixed_hasher());
        let key_space = table.max_insertions as u64 * 2;
        let mut model = alloc::collections::BTreeMap::<u64, u64>::new();
        let mut next = test_support::xorshift_stream(0x2545_f491_4f6c_dd1d_u64);
        let (mut settled, mut reused) = (0, 0);
        for step in 0..STEPS {
            let roll = next() % 100;
            let key = next() % key_space;
            let hash = table.hash_builder.hash_one(key);
            if roll < 55 {
                if model.len() == table.max_insertions && !model.contains_key(&key) {
                    continue;
                }
                let fresh = !model.contains_key(&key);
                let settles = fresh
                    && table
                        .scheduler
                        .would_settle(table.placed, table.stale_membership());
                let tombstones = |table: &ElasticTable<u64, u64, FixedHashBuilder>| {
                    table.levels.iter().map(Level::tombstones).sum::<u32>()
                };
                let before = tombstones(&table);
                assert_eq!(table.insert(key, step, hash), model.insert(key, step));
                if settles {
                    settled += 1;
                    reused += usize::from(tombstones(&table) < before);
                    assert!(filter_passes(&table, hash));
                }
            } else if roll < 85 {
                let removed = table
                    .find_for_entry(&key, hash)
                    .ok()
                    .map(|location| table.remove(location).1);
                assert_eq!(removed, model.remove(&key));
            }
            assert_eq!(table.find_value(&key, hash), model.get(&key));
            assert_eq!(table.live(), model.len());
            if step % 512 == 0 {
                assert_counters_match_controls(&table);
                for key in 0..key_space {
                    let hash = table.hash_builder.hash_one(key);
                    assert_eq!(table.find_value(&key, hash), model.get(&key));
                }
            }
        }
        assert_counters_match_controls(&table);
        assert!(settled > 0);
        assert!(reused > 0);
    }
}

#[test]
fn settled_gate_follows_the_live_count_through_a_clear_that_panicked() {
    const CAPACITY: usize = if cfg!(miri) { 120 } else { 900 };
    let full = FixedElasticHashMap::<u64, u64>::with_capacity(CAPACITY)
        .table()
        .max_insertions;
    let mut settled = 0;
    // The drain stops with the live count in an earlier batch than the one
    // the table filled to.
    for panic_at in [full / 2, full - full / 8, full - 2] {
        let drops = Arc::new(AtomicUsize::new(0));
        let value = || PanicOnNthDrop {
            drops: drops.clone(),
            panic_at,
        };
        let mut map = ManuallyDrop::new(FixedElasticHashMap::<u64, PanicOnNthDrop>::with_capacity(
            CAPACITY,
        ));
        for key in 0..full as u64 - 1 {
            map.insert(key, value());
        }
        assert!(map.table().scheduler.current_batch_index > 0);

        let result = catch_unwind(AssertUnwindSafe(|| map.clear()));
        assert!(result.is_err());
        let table = map.table();
        assert_eq!(table.live(), full - 1 - panic_at - 1);
        // Every entry the clear took closed the gate behind it.
        assert!(!table.scheduler.settles(table.placed));
        assert_eq!(
            table
                .scheduler
                .would_settle(table.placed, table.stale_membership()),
            table.scheduler.covers(table.live())
        );

        let follow_ups = full as u64..full as u64 + if cfg!(miri) { 20 } else { 100 };
        for key in follow_ups {
            let table = map.table();
            assert!(!table.scheduler.settles(table.placed) || table.scheduler.covers(table.live()));
            assert_eq!(
                table
                    .scheduler
                    .would_settle(table.placed, table.stale_membership()),
                table.scheduler.covers(table.live())
            );
            let probe = PreparedElasticRoute::new(table.hash_builder.hash_one(key)).probe;
            let general = table
                .choose_slot(probe, table.scheduler.target_at(table.live()))
                .map(|placement| (placement.level, placement.slot));
            let settles = table
                .scheduler
                .would_settle(table.placed, table.stale_membership());
            map.insert(key, value());
            assert!(map.get(&key).is_some());
            if settles {
                // The insert itself took the slot the general placement
                // names.
                let table = map.table();
                let took = table.find(&key, table.hash_builder.hash_one(key));
                assert_eq!(took, general);
                settled += 1;
            }
        }

        map.clear();
        assert!(map.is_empty());
        // SAFETY: the map is not used again.
        unsafe { ManuallyDrop::drop(&mut map) };
    }
    assert!(settled > 0);
}

/// An insert settles exactly for a live count inside the cached batch and
/// under the insertion limit, and the gate is never open for another count.
fn assert_settled_gate(table: &ElasticTable<u64, u64, FixedHashBuilder>) {
    let in_batch = table.live() < table.max_insertions && table.scheduler.covers(table.live());
    assert_eq!(
        table
            .scheduler
            .would_settle(table.placed, table.stale_membership()),
        in_batch
    );
    assert!(in_batch || !table.scheduler.settles(table.placed));
}

/// An open gate stands on the plan the table gives now, and ends no later
/// than that plan does.
fn assert_open_gate_is_the_plan(table: &ElasticTable<u64, u64, FixedHashBuilder>) {
    if !table.scheduler.settles(table.placed) {
        return;
    }
    let plan = table.settled_plan().expect("an open gate has a plan");
    assert_eq!(
        table.plan_words(plan.level, plan.budget, plan.fallback),
        // SAFETY: the gate is open.
        unsafe { table.open_words() }
    );
    assert!(table.scheduler.settled_end <= plan.end);
}

/// Past an insert the gate is open wherever the table has a plan, on that
/// plan, except where the insert was the last its plan held for.
fn assert_gate_past_an_insert(table: &ElasticTable<u64, u64, FixedHashBuilder>) {
    assert_open_gate_is_the_plan(table);
    assert!(
        table.scheduler.settles(table.placed)
            || table.scheduler.settled_end == table.placed
            || table.settled_plan().is_none()
    );
}

#[test]
fn settled_gate_is_the_batch_window_under_the_insertion_limit() {
    for slots in [1_024, 4_096] {
        let mut table = table_with_slots(slots, fixed_hasher());
        let mut settled_inserts = 0;
        for key in 0..table.max_insertions as u64 {
            assert_settled_gate(&table);
            settled_inserts += usize::from(table.scheduler.settles(table.placed));
            let hash = table.hash_builder.hash_one(key);
            assert_eq!(table.insert(key, key, hash), None);
        }
        assert!(!table.scheduler.settles(table.placed));
        assert!(settled_inserts > table.max_insertions / 2);

        // Every removal shuts the gate. The insert after it reopens the gate
        // inside the cached batch and re-syncs the batch outside it.
        let full = table.max_insertions as u64;
        let mut reopened = 0;
        for key in 0..full {
            let hash = table.hash_builder.hash_one(key);
            let location = table.find_for_entry(&key, hash).ok().unwrap();
            assert_eq!(table.remove(location), (key, key));
            assert!(!table.scheduler.settles(table.placed));
            assert_settled_gate(&table);
            if key % 7 == 0 {
                let fresh = full + key;
                let hash = table.hash_builder.hash_one(fresh);
                assert_eq!(table.insert(fresh, fresh, hash), None);
                assert_settled_gate(&table);
                assert_gate_past_an_insert(&table);
                reopened += usize::from(table.scheduler.settles(table.placed));
            }
        }
        assert_ne!(reopened, 0);
    }
}

/// `take` against the search and the removal it fuses, on twin tables
/// through the same operations: present, absent and departed keys, past
/// the removals that start maintenance.
#[test]
#[cfg_attr(miri, ignore)]
fn take_agrees_with_find_then_remove() {
    for slots in [1_024, 2_048] {
        let build = || table_with_slots(slots, fixed_hasher());
        let (mut fused, mut split) = (build(), build());
        let capacity = fused.max_insertions as u64;
        let universe = capacity + capacity / 2;

        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut maintained = false;
        for step in 0..capacity * 12 {
            let draw = lcg_next(&mut state);
            let key = (draw >> 33) % universe;
            let hash = fused.hash_builder.hash_one(key);
            // Fill first, then remove more often than insert, then refill.
            let insert = match step / (capacity * 2) {
                0 | 3 => draw >> 60 != 0,
                _ => draw >> 62 == 0,
            };
            if insert {
                if fused.live() < fused.max_insertions && fused.find(&key, hash).is_none() {
                    assert_eq!(fused.insert(key, step, hash), None);
                    assert_eq!(split.insert(key, step, hash), None);
                }
            } else {
                let before = fused.stale_membership();
                let taken = fused.take(&key, hash);
                let removed = split
                    .find(&key, hash)
                    .map(|location| split.remove(location));
                assert_eq!(taken, removed);
                maintained |= taken.is_some() && fused.stale_membership() <= before;
            }
            assert_eq!(fused.live(), split.live());
            assert_eq!(fused.stale_membership(), split.stale_membership());
        }
        assert!(maintained, "removals never reached maintenance");

        assert_eq!(fused.epoch_snapshot(), split.epoch_snapshot());
        assert_levels_match(&fused, &split);
        for key in 0..universe {
            let hash = fused.hash_builder.hash_one(key);
            assert_eq!(fused.find(&key, hash), split.find(&key, hash));
            assert_eq!(
                fused.find_entry(&key, hash).map(|entry| entry.value),
                split.find_entry(&key, hash).map(|entry| entry.value)
            );
        }
    }
}

#[test]
fn reusing_a_tombstone_past_the_threshold_starts_a_cleanup_inside_the_batch() {
    let mut map = FixedElasticHashMap::<u64, u64>::with_capacity(1_024);
    // Stay in the bootstrap batch, which starts at zero: no removal can
    // take the live count out of it.
    let live = {
        let scheduler = &map.table().scheduler;
        assert_eq!(scheduler.current_batch_index, 0);
        scheduler.batch_end as u64 - 8
    };
    for key in 0..live {
        map.insert(key, key);
    }
    let threshold = {
        let level = &map.table().levels[0];
        assert_eq!(u64::from(map.table().live_in(level)), live);
        capacity::tombstone_cleanup_threshold(level.capacity()) as u64
    };
    let departed = threshold + 4;
    assert!(departed < live);
    for key in 0..departed {
        assert_eq!(map.remove(&key), Some(key));
    }
    assert!(map.table().levels[0].needs_cleanup());
    assert_eq!(map.epoch().generation, 0);

    // Insert until one lands on a tombstone. The level stays past its
    // threshold and the live count inside the batch throughout.
    let mut key = live;
    loop {
        let tombstones = map.table().levels[0].tombstones();
        map.insert(key, key);
        key += 1;
        let table = map.table();
        assert_eq!(map.epoch().generation, 0);
        assert_eq!(table.scheduler.current_batch_index, 0);
        if table.levels[0].tombstones() < tombstones {
            break;
        }
        assert!(key < live + 8, "no insert reused a tombstone");
    }
    assert!(map.table().levels[0].needs_cleanup());

    map.insert(key, key);
    let epoch = map.epoch();
    assert_eq!(epoch.generation, 1);
    assert_eq!(epoch.transition, EpochTransition::TombstoneCleanup);
    assert!(
        map.table()
            .levels
            .iter()
            .all(|level| level.tombstones() == 0)
    );
    for present in departed..=key {
        assert_eq!(map.get(&present), Some(&present));
    }
}

#[test]
fn a_scan_that_spends_the_delete_budget_refreshes_the_filter() {
    let mut map = FixedElasticHashMap::<u64, u64>::with_capacity(1_024);
    let live = map.capacity() as u64 / 2;
    for key in 0..live {
        map.insert(key, key);
    }
    let budget = membership::refresh_deletes(map.table().max_insertions);

    // Churn one key up to two removals short of the budget: the insert
    // retakes the tombstone, so no level nears its cleanup threshold.
    let churned = live;
    for _ in 0..budget - 2 {
        map.insert(churned, churned);
        assert_eq!(map.remove(&churned), Some(churned));
    }
    assert_eq!(map.table().stale_membership(), budget - 2);

    // The scan's removals spend the rest. No single removal runs
    // maintenance inside a scan, so the scan's end has to.
    map.retain(|key, _| *key >= 4);
    let table = map.table();
    assert!(!table.levels.iter().any(Level::needs_cleanup));
    assert_eq!(table.stale_membership(), 0);
    assert_eq!(map.epoch().generation, 0);
    assert_eq!(map.len() as u64, live - 4);
}

#[test]
#[cfg_attr(miri, ignore)]
fn schedule_lookup_agrees_past_the_summary_width() {
    const SAMPLE_STRIDE: u64 = 4_099;
    const ABSENT_STRIDE: usize = 16;
    const SCATTER: u64 = 0x9E37_79B9_7F4A_7C15;
    const ABSENT: u64 = 1 << 63;
    // A thin reserve lets the fill reach the levels that share the
    // summary's last bit, and the ones past it.
    let mut table = table_of(
        1 << 18,
        ReserveFraction::from_exponent(17).unwrap(),
        fixed_hasher(),
    );
    assert!(table.levels.len() > ROUTE_SUMMARY_LEVELS);
    let budget = table.max_insertions as u64;
    insert_new(&mut table, 0..budget);
    assert!(table.probe_schedule.addresses(&table.levels));

    let saturated = ROUTE_SUMMARY_LEVELS - 1;
    let mut saturated_hits = 0;
    let mut hits_past_the_summary = 0;
    let mut deep_walked_misses = 0;
    let mut shallow_walked_misses = 0;
    let mut filtered_misses = 0;
    // A walk for an absent key the filter passes is the slow case, so the
    // absent keys are a sample.
    for index in (0..budget).chain((budget..2 * budget).step_by(ABSENT_STRIDE)) {
        // The absent keys are scattered: a run of consecutive ones folds
        // to places that interleave with the present run's, and then the
        // filter rejects nearly all of them.
        let key = if index < budget {
            index
        } else {
            index.wrapping_mul(SCATTER) | ABSENT
        };
        let hash = table.hash_builder.hash_one(key);
        let prepared = PreparedElasticRoute::new(hash);
        let fingerprint = control::control_fingerprint_low(hash);
        let scheduled = table.find(&key, hash);
        assert_eq!(scheduled.is_some(), index < budget, "key {key}");
        let filter = table.route_filter(prepared);
        let mask = filter.expanded_level_mask();
        let deep_open = filter.maybe_present && mask >> saturated != 0;
        let deep_hit = scheduled.is_some_and(|(level, _)| level >= saturated);
        if let Some((level, _)) = scheduled {
            assert_ne!(mask & (1 << level), 0, "key {key} level {level}");
            saturated_hits += usize::from(level == saturated);
            hits_past_the_summary += usize::from(level > saturated);
        } else if deep_open {
            deep_walked_misses += 1;
        } else if filter.maybe_present {
            shallow_walked_misses += 1;
        } else {
            filtered_misses += 1;
        }
        // The scan reads every slot, so it runs on the deep hits, the deep
        // walked misses and a sample of the rest.
        if deep_hit || deep_open || index % SAMPLE_STRIDE == 0 {
            let scanned = arena::find_by_fingerprint(&table.levels, fingerprint, &key)
                .map(|(level, slot, _)| (level, slot));
            assert_eq!(scheduled, scanned, "key {key}");
        }
    }
    assert!(saturated_hits > 0 && hits_past_the_summary > 0);
    assert!(
        deep_walked_misses > 0 && shallow_walked_misses > 0 && filtered_misses > 0,
        "{deep_walked_misses} {shallow_walked_misses} {filtered_misses} {saturated_hits} \
         {hits_past_the_summary}"
    );
}

/// A settled insert against the general one, on twin tables through the
/// same inserts and removals, with an ordered map as the model: the plan
/// the gate opens on, through every case and budget the fill of a batch's
/// levels walks it through and every removal that closes it, puts each key
/// in the slot the paper's insertion case chooses afresh.
#[test]
#[cfg_attr(miri, ignore)]
fn settled_plan_places_every_key_where_the_general_insert_does() {
    use alloc::collections::BTreeMap;

    for slots in [1_024, 1 << 15] {
        let build = || table_with_slots(slots, fixed_hasher());
        let (mut settled, mut general) = (build(), build());
        let mut model = BTreeMap::new();
        let capacity = settled.max_insertions as u64;
        let universe = capacity + capacity / 2;

        let (mut through_gate, mut inserts) = (0_u64, 0_u64);
        for (step, key, insert) in churn(universe, capacity * 2) {
            let hash = settled.hash_builder.hash_one(key);
            if insert {
                if settled.live() == settled.max_insertions && !model.contains_key(&key) {
                    continue;
                }
                let absent = !model.contains_key(&key);
                through_gate += u64::from(absent && settled.scheduler.settles(settled.placed));
                inserts += u64::from(absent);
                let previous = model.insert(key, step);
                assert_eq!(settled.insert(key, step, hash), previous);
                assert_eq!(general_insert(&mut general, key, step, hash), previous);
                assert_open_gate_is_the_plan(&settled);
                assert_open_gate_is_the_plan(&general);
                if absent {
                    assert_gate_past_an_insert(&settled);
                    assert_gate_past_an_insert(&general);
                }
            } else {
                let removed = model.remove(&key);
                assert_eq!(settled.take(&key, hash).map(|(_, value)| value), removed);
                assert_eq!(general.take(&key, hash).map(|(_, value)| value), removed);
                assert!(!settled.scheduler.settles(settled.placed) || removed.is_none());
            }
            assert_eq!(settled.find(&key, hash), general.find(&key, hash));
            assert_eq!(settled.live(), model.len());
        }
        assert!(
            through_gate > inserts / 2,
            "{through_gate} of {inserts} inserts found the gate open"
        );

        assert_eq!(settled.epoch_snapshot(), general.epoch_snapshot());
        assert_levels_match(&settled, &general);
        for key in 0..universe {
            let hash = settled.hash_builder.hash_one(key);
            assert_eq!(settled.find(&key, hash), general.find(&key, hash));
            assert_eq!(
                settled.find_entry(&key, hash).map(|entry| entry.value),
                model.get(&key).copied()
            );
        }
    }
}

/// Settled inserts count late into their level; the general insert counts
/// at once. Twin tables through the same inserts, removals, clears and
/// growth, one by each insert, read the same at every step: each level's
/// live count, which is also the count of its occupied control bytes, the
/// capacity, the epoch and every key's slot. So do copies taken while
/// inserts stand uncounted.
#[test]
fn late_counted_settled_inserts_read_as_counted_at_once() {
    const STEPS: u64 = if cfg!(miri) { 1_200 } else { 120_000 };
    type Table = ElasticTable<u64, u64, FixedHashBuilder>;
    let build = || table_with_slots(64, fixed_hasher());
    let (mut late, mut eager) = (build(), build());
    let mut model = alloc::collections::BTreeMap::<u64, u64>::new();
    let mut next = test_support::xorshift_stream(0x853c_49e6_748f_ea9b_u64);
    let uncounted = |table: &Table| table.uncounted.pending(table.placed);
    let (mut removed_under, mut cleared_under, mut copied_under) = (0_u32, 0_u32, 0_u32);
    let (mut grown, mut most_uncounted) = (0_u32, 0_u32);
    for step in 0..STEPS {
        let roll = next() % 1_000;
        // Past the capacity in the first half, so the tables grow; within
        // it in the second, so removals and reuse meet a full table.
        let key_space = if step < STEPS / 2 {
            late.max_insertions as u64 * 2
        } else {
            late.max_insertions as u64
        };
        let key = next() % key_space;
        let hash = late.hash_builder.hash_one(key);
        let slots = late.total_slots;
        if roll < 600 {
            let previous = model.insert(key, step);
            assert_eq!(late.insert(key, step, hash), previous);
            assert_eq!(general_insert(&mut eager, key, step, hash), previous);
        } else if roll < 990 {
            removed_under += u32::from(uncounted(&late) != 0 && model.contains_key(&key));
            let removed = model.remove(&key);
            assert_eq!(late.take(&key, hash).map(|(_, value)| value), removed);
            assert_eq!(eager.take(&key, hash).map(|(_, value)| value), removed);
        } else if roll < 992 {
            cleared_under += u32::from(uncounted(&late) != 0);
            model.clear();
            late.clear();
            eager.clear();
        } else {
            copied_under += u32::from(uncounted(&late) != 0);
            let copy = late.clone_table();
            assert_eq!(uncounted(&copy), 0);
            assert_counters_match_controls(&copy);
            assert_eq!(copy.epoch_snapshot(), late.epoch_snapshot());
        }
        assert_eq!(uncounted(&eager), 0);
        most_uncounted = most_uncounted.max(uncounted(&late));
        grown += u32::from(late.total_slots > slots);
        assert_eq!(late.live(), model.len());
        assert_eq!(late.total_slots, eager.total_slots);
        assert_eq!(late.epoch_snapshot(), eager.epoch_snapshot());
        assert_eq!(late.find(&key, hash), eager.find(&key, hash));
        assert_levels_match(&late, &eager);
        if step % 64 == 0 || step + 1 == STEPS {
            assert_counters_match_controls(&late);
            for (&key, &value) in &model {
                let hash = late.hash_builder.hash_one(key);
                let found = late.find(&key, hash);
                assert_eq!(found, eager.find(&key, hash));
                assert_eq!(
                    late.find_entry(&key, hash).map(|entry| entry.value),
                    Some(value)
                );
            }
        }
    }
    assert!(
        most_uncounted > 1,
        "no run of settled inserts stood uncounted"
    );
    assert!(removed_under > 0 && cleared_under > 0 && copied_under > 0);
    assert!(grown > 1, "the tables grew {grown} times");
}

type FallbackTable = ElasticTable<u64, u64, FixedHashBuilder>;

/// Inserts `key` into the table that inserts settled and into the one that
/// takes the general insert alone, and checks both place it alike.
fn insert_settled_and_general(settled: &mut FallbackTable, general: &mut FallbackTable, key: u64) {
    let hash = fixed_hasher().hash_one(key);
    assert_eq!(settled.insert(key, key, hash), None);
    assert_eq!(general_insert(general, key, key, hash), None);
    assert_eq!(
        settled.find(&key, hash),
        general.find(&key, hash),
        "key {key}"
    );
    assert_gate_past_an_insert(settled);
    assert_gate_past_an_insert(general);
}

/// What the second pair's current level has free above half its reserve.
fn fallback_room(table: &FallbackTable) -> usize {
    free_in(table, 1) - table.levels[1].half_reserve as usize
}

/// A settled and a general table filled alike far enough into the second
/// pair of levels that its current level's budget turns keys away, with
/// the next key to insert.
fn tables_at_the_fallback() -> (FallbackTable, FallbackTable, u64) {
    let build = || table_with_slots(1 << 12, fixed_hasher());
    let (mut settled, mut general) = (build(), build());
    let mut next_key = 0_u64;
    while settled.scheduler.target_at(settled.live()) != BatchTarget::LevelPair(1)
        || fallback_room(&settled) > 8
    {
        insert_settled_and_general(&mut settled, &mut general, next_key);
        next_key += 1;
    }
    (settled, general, next_key)
}

#[test]
#[cfg_attr(miri, ignore)]
fn settled_fallback_ends_where_its_level_comes_down_to_a_quarter_free() {
    const BLOCK: usize = 64;
    let insert = insert_settled_and_general;
    let hash_of = |key: u64| fixed_hasher().hash_one(key);
    let room = fallback_room;
    let fallback_low = |table: &FallbackTable| free_in(table, 2) * 4 <= table.levels[2].capacity();

    let (mut settled, mut general, mut next_key) = tables_at_the_fallback();
    assert!(!fallback_low(&settled));

    // Blocks of keys leave and as many arrive, so the batch never ends, and
    // they leave the current level only while it is near half its reserve,
    // so it stays as full while the keys it turns away fill the level after
    // it. The gate stays open through a block's arrivals.
    let mut live_keys: Vec<u64> = (0..next_key).collect();
    let mut fell_back = 0;
    let mut blocks_past_low = 0;
    while blocks_past_low < 8 {
        assert!(live_keys.len() < 1 << 16, "the fallback level never filled");
        blocks_past_low += usize::from(fallback_low(&settled));
        let mut left = 0;
        live_keys.retain(|&key| {
            let hash = hash_of(key);
            let from = usize::from(room(&settled) < 8 + BLOCK);
            let leaves = left < BLOCK
                && settled
                    .find(&key, hash)
                    .is_some_and(|(level, _)| level == from);
            if leaves {
                assert_eq!(settled.take(&key, hash), general.take(&key, hash));
                left += 1;
            }
            !leaves
        });
        assert_ne!(left, 0);
        for _ in 0..left {
            let before = settled.live_in(&settled.levels[2]);
            let through_fallback =
                settled.scheduler.settles(settled.placed) && !settled.settled_fallback.is_null();
            insert(&mut settled, &mut general, next_key);
            fell_back +=
                usize::from(through_fallback && settled.live_in(&settled.levels[2]) > before);
            live_keys.push(next_key);
            next_key += 1;
        }
        assert_eq!(
            settled.scheduler.target_at(settled.live()),
            BatchTarget::LevelPair(1)
        );
    }
    assert!(fell_back > 16, "{fell_back} keys fell back");

    for key in 0..next_key {
        let hash = hash_of(key);
        assert_eq!(settled.find(&key, hash), general.find(&key, hash));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn settled_fallback_bound_holds_where_its_level_recrosses_a_quarter_free() {
    let insert = insert_settled_and_general;
    let hash_of = |key: u64| fixed_hasher().hash_one(key);
    let room = fallback_room;
    // What the level after the current one has free above a quarter of its
    // slots.
    let margin =
        |table: &FallbackTable| free_in(table, 2).saturating_sub(table.levels[2].capacity() / 4);

    let (mut settled, mut general, mut next_key) = tables_at_the_fallback();

    // Keys leave the current level to keep it near half its reserve, the
    // level after it to keep it near a quarter free, and the first level to
    // keep the batch from ending, so the level after the current one comes
    // down to a quarter free again and again, under an open gate.
    let mut live_keys: Vec<u64> = (0..next_key).collect();
    let base_live = settled.live();
    let mut crossed_open = 0;
    for _ in 0..4_000 {
        let mut removed = 0_usize;
        live_keys.retain(|&key| {
            let hash = hash_of(key);
            let level = settled.find(&key, hash).unwrap().0;
            let leaves = (level == 1 && room(&settled) < 40)
                || (level == 2 && margin(&settled) < 2)
                || (level == 0 && settled.live() > base_live);
            if leaves {
                assert_eq!(settled.take(&key, hash), general.take(&key, hash));
                removed += 1;
            }
            !leaves
        });
        let was_above = margin(&settled) > 0;
        let mut open_through = true;
        for _ in 0..removed.max(8) {
            if room(&settled) <= 1 {
                break;
            }
            let open = settled.scheduler.settles(settled.placed);
            insert(&mut settled, &mut general, next_key);
            open_through &= open || settled.scheduler.settles(settled.placed);
            live_keys.push(next_key);
            next_key += 1;
        }
        crossed_open += usize::from(was_above && margin(&settled) == 0 && open_through);
        assert_eq!(
            settled.scheduler.target_at(settled.live()),
            BatchTarget::LevelPair(1)
        );
    }
    assert!(crossed_open > 4, "{crossed_open} crossings");
}

#[test]
fn settled_plan_stays_readable_past_a_replaced_value() {
    let mut table = table_with_slots(1 << 8, fixed_hasher());
    insert_new(&mut table, 0..20);
    assert!(table.scheduler.settles(table.placed));
    let hash = table.hash_builder.hash_one(3_u64);
    let location = table.find(&3, hash).unwrap();
    assert_eq!(map::TableBackend::replace_value(&mut table, location, 9), 3);
    // Replacing a value borrows the levels and leaves the gate open on the
    // plan the next inserts read.
    assert!(table.scheduler.settles(table.placed));
    insert_new(&mut table, 100..110);
    assert_eq!(table.find(&3, hash).map(|_| ()), Some(()));
}

#[test]
#[cfg_attr(miri, ignore = "leaks the drained levels by design")]
fn settled_plan_is_not_read_past_a_leaked_drain() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(256);
    for key in 0..20 {
        map.insert(key, key);
    }
    assert!(map.table().scheduler.settles(map.table().placed));
    // A drain takes the levels the settled plan addresses, and the table it
    // leaves behind closes the gate on them, so leaking the drain leaves no
    // plan to read.
    let mut drain = map.drain();
    drain.next().unwrap();
    mem::forget(drain);
    assert!(!map.table().scheduler.settles(map.table().placed));
    for key in 100..110 {
        assert_eq!(map.insert(key, key), None);
    }
    for key in (0..20).chain(100..110) {
        assert_eq!(map.get(&key).is_some(), key >= 100, "{key}");
    }
}

/// Model check of the walk starts: under every summary value, the routes
/// between a walk's start and its sentinel that the summary leaves open are
/// the scheduled routes it leaves open, in the same order. The walk skips
/// the others and closes levels by what it probes, so it probes the same
/// slots from either start. Checked over schedules that hold some levels'
/// probes and not others', and deep ones as well as shallow.
#[test]
#[cfg_attr(miri, ignore)]
fn every_walk_start_leads_to_the_routes_its_summary_leaves_open() {
    for slots in [16, 64, 1_024, 1 << 15] {
        let mut table = table_with_slots(slots, IdentityBuildHasher);
        let level_count = table.levels.len();
        let named = table.probe_schedule.named_levels();
        let profiles: [fn(usize, u32) -> u32; 4] = [
            |level, probes| if level == 0 { probes } else { 0 },
            |level, probes| {
                if level < schedule::GROUPED_LEVELS {
                    probes
                } else {
                    0
                }
            },
            |_, probes| probes,
            |level, probes| probes >> level.min(31),
        ];
        let mut grouped_walks = 0;
        for profile in profiles {
            for probes in [0, 1, 2, 8, 64, 1_024] {
                schedule_probes(&mut table, |level| profile(level, probes));
                let schedule = &table.probe_schedule;
                assert!(schedule.addresses(&table.levels), "{slots} slots");
                for summary in SummaryBin::MIN..=SummaryBin::MAX {
                    let closed = schedule::closed_levels(summary);
                    let open = |route: &&PhiRoute| !route.as_step().is_closed(closed);
                    let walked = schedule.walk_routes(summary);
                    assert!(
                        walked
                            .iter()
                            .filter(open)
                            .eq(schedule.routes().iter().filter(open)),
                        "{slots} slots, {probes} probes, summary {summary:#010b}"
                    );
                    // A walk that starts at a level's run, or at a group's,
                    // steps over no route its summary closes.
                    let stored = summary & !NO_LEVELS_OCCUPIED == 0
                        && (level_count..ROUTE_SUMMARY_LEVELS)
                            .all(|level| summary & (2 << level) != 0);
                    let start = schedule.walk_start(summary);
                    if stored && start != schedule.walk_start(0) {
                        assert_eq!(walked.iter().filter(open).count(), walked.len());
                        let open_levels = (0..level_count)
                            .filter(|&level| closed & (2 << level) == 0)
                            .count();
                        grouped_walks += u32::from(open_levels > 1);
                    }
                }
            }
        }
        // Only a table with levels past the named ones has group runs.
        assert_eq!(grouped_walks != 0, named < level_count, "{slots} slots");
    }
}

#[test]
fn run_walk_steps_over_its_level_routes_and_stops_at_a_sentinel() {
    let mut table = table_with_slots(8_192, IdentityBuildHasher);
    let level_count = table.levels.len();
    assert!(level_count >= ROUTE_SUMMARY_LEVELS);
    schedule_probes(&mut table, |_| 64);
    let schedule = &table.probe_schedule;
    assert_eq!(schedule.named_levels(), ROUTE_SUMMARY_LEVELS - 1);

    let walk = |summary: SummaryBin, level: Option<usize>| {
        let mut run = schedule.walk_start(summary).run().unwrap();
        let held = schedule
            .routes()
            .iter()
            .filter(|route| Some(usize::from(route.level())) == level);
        let mut steps = 0;
        for held in held {
            // SAFETY: the walk is ahead of the run's sentinel, which follows
            // every route of the level.
            let sequence_index = unsafe { run.step() };
            assert_eq!(sequence_index, held.as_step().sequence_index());
            // SAFETY: the walk has stepped onto a route of the schedule.
            assert_eq!(unsafe { *run.route() }, *held);
            steps += 1;
        }
        // SAFETY: as above; the level's last route is ahead of the sentinel.
        assert_eq!(unsafe { run.step() }, 0);
        // SAFETY: the sentinel is a route of the schedule.
        assert_eq!(unsafe { (*run.route()).level() }, SENTINEL_LEVEL);
        steps
    };
    assert_eq!(walk(NO_LEVELS_OCCUPIED, None), 0);
    for level in 0..ROUTE_SUMMARY_LEVELS - 1 {
        assert_ne!(walk(NO_LEVELS_OCCUPIED & !(2 << level), Some(level)), 0);
    }
    // Two open levels are no level's run, and here a group's: the walk
    // steps over the routes of the two and no other.
    let pair = NO_LEVELS_OCCUPIED & !0b110;
    assert!(
        schedule
            .walk_start(pair)
            .run()
            .is_err_and(|start| start != schedule.direct())
    );
    assert_eq!(
        schedule.walk_routes(pair),
        schedule
            .routes()
            .iter()
            .filter(|route| route.level() < 2)
            .copied()
            .collect::<Vec<_>>()
    );
}

type ComparesCountedMap = ElasticHashMap<ComparesCounted, u64, FixedHashBuilder>;

/// A schedule takes the level-zero walk start ahead of the summary while
/// no level past the first two holds an entry and stops once one does,
/// through a clone, a rebuild into more slots, a shrink and a clear. The
/// walk starts stay those the summaries name either way.
#[test]
fn walks_speculate_on_level_zero_until_a_deeper_level_is_scheduled() {
    let mut map = FixedElasticHashMap::<u64, u64>::with_capacity_and_hasher(900, fixed_hasher());
    let schedule = |map: &FixedElasticHashMap<u64, u64>| {
        let table = map.table();
        assert!(table.probe_schedule.addresses(&table.levels));
        let speculates = table.probe_schedule.speculates();
        assert_eq!(speculates, scheduled_levels(table) <= 2);
        (scheduled_levels(table), speculates)
    };
    assert_eq!(schedule(&map), (0, true));
    let mut key = 0;
    while scheduled_levels(map.table()) <= 2 {
        assert!(map.table().probe_schedule.speculates());
        map.insert(key, key);
        key += 1;
    }
    let deeper = schedule(&map);
    assert!(deeper.0 > 2 && !deeper.1);
    assert_eq!(schedule(&map.clone()), deeper);
    for key in 0..key {
        assert_eq!(map.get(&key), Some(&key));
    }
    map.reserve(4 * map.capacity());
    schedule(&map);
    map.retain(|&key, _| key < 8);
    map.shrink_to_fit();
    assert!(schedule(&map).1);
    map.clear();
    assert!(schedule(&map).1);
}

/// A copy keeps its source's choice not to speculate where the source
/// holds a deeper level but no group's run, which a table whose levels
/// are all named has.
#[test]
fn clone_of_a_deep_schedule_without_group_runs_does_not_speculate() {
    let mut table = table_with_slots(64, IdentityBuildHasher);
    schedule_probes(&mut table, |level| {
        u32::from(level <= schedule::GROUPED_LEVELS)
    });
    assert!(!table.probe_schedule.has_group_runs());
    assert!(!table.probe_schedule.speculates());
    let copy = table.clone_table();
    assert!(!copy.probe_schedule.speculates());
    assert!(copy.probe_schedule.addresses(&copy.levels));
}

/// Clears the count of key compares and returns what it was.
fn take_key_compares() -> u64 {
    KEY_COMPARES.with(|compares| compares.replace(0))
}

/// Looks every key below `universe` up in both maps and asserts that they
/// find it in the same slot after the same key compares, and hold what
/// `model` does. Returns how many of the walks `started` would make start
/// at a run and how many at the direct route.
fn assert_twin_lookups_agree(
    started: &ComparesCountedMap,
    direct: &ComparesCountedMap,
    model: &alloc::collections::BTreeMap<u64, u64>,
    universe: u64,
) -> (u64, u64, u64) {
    let (started, direct) = (started.table(), direct.table());
    let (mut from_runs, mut from_groups, mut from_direct) = (0, 0, 0);
    for key in 0..universe {
        let counted = ComparesCounted::new(key, &started.hash_builder);
        let hash = started.hash_builder.hash_one(counted);
        take_key_compares();
        let found = started.find(&counted, hash);
        let ours = take_key_compares();
        assert_eq!(found, direct.find(&counted, hash));
        assert_eq!(ours, take_key_compares(), "key {key}");
        assert_eq!(
            started.find_entry(&counted, hash).map(|entry| entry.value),
            model.get(&key).copied()
        );
        let summary = started
            .route_filter(PreparedElasticRoute::new(hash))
            .summary();
        assert!(direct.probe_schedule.walk_start(summary).run().is_err());
        match started.probe_schedule.walk_start(summary).run() {
            Ok(_) => from_runs += 1,
            Err(start) if start == started.probe_schedule.direct() => from_direct += 1,
            Err(_) => from_groups += 1,
        }
    }
    (from_runs, from_groups, from_direct)
}

/// Twin maps take the same inserts and removals, with an ordered map as the
/// model: one starts each walk where its summary says, the other starts
/// every walk at the direct route. Through fills, removals that leave
/// tombstones, the rebuilds they bring and growth, both find every key in
/// the same slot after the same key compares, and neither finds an absent
/// one.
#[test]
#[cfg_attr(miri, ignore)]
fn walks_from_their_starts_probe_what_walks_from_the_direct_route_do() {
    let start_at_direct = |map: &mut ComparesCountedMap| {
        map.table_mut()
            .probe_schedule
            .start_walks_at_the_direct_route();
    };
    let mut cleanups = 0_u64;
    for capacity in [48, 900, 28_672] {
        let build = || ComparesCountedMap::with_capacity_and_hasher(capacity, fixed_hasher());
        let (mut started, mut direct) = (build(), build());
        let mut model = alloc::collections::BTreeMap::new();
        let universe = started.capacity() as u64;

        let (mut from_runs, mut from_groups, mut from_direct) = (0_u64, 0_u64, 0_u64);
        let mut tombstones = 0_u64;
        for (step, key, insert) in churn(universe, universe * 2) {
            let counted = ComparesCounted::new(key, started.hasher());
            let generation = started.epoch().generation;
            take_key_compares();
            let ours = if insert {
                let previous = model.insert(key, step);
                assert_eq!(started.insert(counted, step), previous);
                let ours = take_key_compares();
                assert_eq!(direct.insert(counted, step), previous);
                ours
            } else {
                let removed = model.remove(&key);
                assert_eq!(started.remove(&counted), removed);
                let ours = take_key_compares();
                assert_eq!(direct.remove(&counted), removed);
                ours
            };
            assert_eq!(ours, take_key_compares(), "step {step}");
            start_at_direct(&mut direct);
            assert_eq!(started.len(), model.len());
            assert_eq!(started.epoch(), direct.epoch());
            let epoch = started.epoch();
            cleanups += u64::from(
                epoch.generation != generation
                    && epoch.transition == EpochTransition::TombstoneCleanup,
            );
            let levels = &started.table().levels;
            tombstones += u64::from(levels.iter().any(|level| level.tombstones() != 0));
            if (step + 1) % universe == 0 {
                let (runs, groups, direct) =
                    assert_twin_lookups_agree(&started, &direct, &model, universe);
                from_runs += runs;
                from_groups += groups;
                from_direct += direct;
            }
        }
        assert_eq!(started.capacity() as u64, universe);
        assert!(tombstones > universe, "{capacity}");
        assert!(
            from_runs > universe && from_groups + from_direct > universe / 8,
            "{capacity}: {from_runs} walks from runs, {from_groups} from groups, {from_direct} from \
             the direct route"
        );
        // Only a table with levels past the named ones has groups.
        assert_eq!(
            from_groups != 0,
            started.table().probe_schedule.has_group_runs(),
            "{capacity}: {from_groups} walks from groups"
        );

        // Then past the capacity, into a grown table.
        for key in universe..2 * universe {
            let counted = ComparesCounted::new(key, started.hasher());
            model.insert(key, key);
            assert_eq!(started.insert(counted, key), None);
            assert_eq!(direct.insert(counted, key), None);
            start_at_direct(&mut direct);
        }
        assert!(started.capacity() as u64 > universe);
        assert_twin_lookups_agree(&started, &direct, &model, 2 * universe);
    }
    assert_ne!(cleanups, 0);
}

/// The splitmix64 output function.
fn splitmix_mix(mut word: u64) -> u64 {
    word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    word ^ (word >> 31)
}

/// Splitmix64 of `index`: keys with no structure in any bit.
fn scattered(index: u64) -> u64 {
    splitmix_mix(index.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// A hasher with nothing in its low bits leaves the filter as selective as
/// one that fills them: a key's place comes from the top of its hash.
///
/// Two bounds hold for every family. A key passes only if its first bit is
/// set, and the keys of a full table set at most [`MEMBERSHIP_BITS`] bits
/// each, so the passes of uniformly placed absent keys are a count whose
/// mean is at most that share of the sample. And the passes of a family
/// without low bits and of the family with them are two such counts. A
/// count of independent passes has a variance of at most its mean, so six
/// deviations allow the square of an excess thirty-six times the mean, and
/// the square of a difference of two counts twice that. The families share
/// their high bits, so their counts sit closer than counts of independent
/// samples would; the bound asks for no more than it can derive.
#[test]
#[cfg_attr(miri, ignore)]
fn the_filter_keeps_its_rate_for_hashes_without_low_bits() {
    const CAPACITY: u64 = 28_672;
    const SAMPLE: u64 = 4 * CAPACITY;
    let passes = |low_bits: u32| {
        let key_at = |index: u64| scattered(index) & !((1 << low_bits) - 1);
        let mut map = identity_map(usize::try_from(CAPACITY).unwrap());
        for index in 0..CAPACITY {
            assert_eq!(map.insert(key_at(index), index), None);
        }
        let table = map.table();
        let lane_bits = u64::try_from(table.membership.words).unwrap() * u64::from(u64::BITS);
        let mean =
            (SAMPLE * CAPACITY * u64::try_from(MEMBERSHIP_BITS).unwrap()).div_ceil(lane_bits);
        let mut passes = 0_u64;
        for index in CAPACITY..CAPACITY + SAMPLE {
            let key = key_at(index);
            assert!(!map.contains_key(&key));
            passes += u64::from(filter_passes(table, key));
        }
        let excess = passes.saturating_sub(mean);
        assert!(
            excess * excess <= 36 * mean,
            "{passes} of {SAMPLE} keys without their low {low_bits} bits pass, over a mean of \
             {mean}"
        );
        passes
    };
    let uniform = passes(0);
    for low_bits in [3, 6, 7] {
        let difference = passes(low_bits).abs_diff(uniform);
        assert!(
            difference * difference <= 72 * uniform,
            "keys without their low {low_bits} bits pass {difference} apart from {uniform}"
        );
    }
}

std::thread_local! {
    /// Key compares [`ComparesCounted`] made on this thread.
    static KEY_COMPARES: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// A key that counts its compares and hashes as the `u64` it holds. It
/// carries its control fingerprint, so a compare with a key of another
/// fingerprint, which the control byte should have ruled out, fails.
#[derive(Clone, Copy, Debug)]
struct ComparesCounted {
    key: u64,
    fingerprint: u8,
}

impl ComparesCounted {
    fn new(key: u64, hasher: &impl BuildHasher) -> Self {
        let unmarked = Self {
            key,
            fingerprint: 0,
        };
        Self {
            key,
            fingerprint: control::control_fingerprint_low(hasher.hash_one(unmarked)),
        }
    }
}

impl PartialEq for ComparesCounted {
    fn eq(&self, other: &Self) -> bool {
        assert_eq!(self.fingerprint, other.fingerprint);
        KEY_COMPARES.with(|compares| compares.set(compares.get() + 1));
        self.key == other.key
    }
}

impl Eq for ComparesCounted {}

impl Hash for ComparesCounted {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.key);
    }
}

/// Fills a table with the first keys of a family and looks up those and as
/// many more, absent ones, asserting that the compares against other keys
/// stay within what the family's own fingerprints explain.
///
/// A lookup probes each scheduled route at most once, and a probed slot
/// holds another key of the family, which shares the fingerprint with the
/// family's collision probability: the pairs of keys with equal
/// fingerprints, over all pairs. So the mean of the compares of as many
/// lookups as keys is at most the routes times the equal pairs over the
/// keys, and six deviations of a count with that mean allow the square of
/// an excess thirty-six times it. The routes overstate the probes a lookup
/// makes, so the bound catches compares that multiply past the family's
/// collisions, not a rate above the expected one, and a family whose keys
/// share one fingerprint is bound by the routes alone.
fn assert_compares_within_fingerprint_collisions<S: BuildHasher + Clone>(
    family: &str,
    hasher: &S,
    distinct_fingerprints: usize,
    key_at: impl Fn(u64) -> u64,
) {
    const CAPACITY: u64 = 28_672;
    let mut map: ElasticHashMap<ComparesCounted, u64, S> = ElasticHashMap::with_capacity_and_hasher(
        usize::try_from(CAPACITY).unwrap(),
        hasher.clone(),
    );
    let mut fingerprints = [0_u64; 1 << u8::BITS];
    for index in 0..CAPACITY {
        let key = ComparesCounted::new(key_at(index), hasher);
        fingerprints[usize::from(key.fingerprint)] += 1;
        assert_eq!(map.insert(key, index), None);
    }
    assert!(
        fingerprints.iter().filter(|&&keys| keys != 0).count() >= distinct_fingerprints,
        "{family}: fewer than {distinct_fingerprints} fingerprints"
    );
    let equal_pairs: u64 = fingerprints.iter().map(|keys| keys * keys).sum();
    let routes = u64::try_from(map.table().probe_schedule.routes().len()).unwrap() + 1;
    let mean = (routes * equal_pairs).div_ceil(CAPACITY);
    let within = |compares: u64, lookups: &str| {
        let excess = compares.saturating_sub(mean);
        assert!(
            excess * excess <= 36 * mean,
            "{family}: {compares} compares against other keys on {lookups}, over a mean of {mean}"
        );
    };

    KEY_COMPARES.with(|compares| compares.set(0));
    for index in 0..CAPACITY {
        assert_eq!(
            map.get(&ComparesCounted::new(key_at(index), hasher)),
            Some(&index)
        );
    }
    within(KEY_COMPARES.with(core::cell::Cell::get) - CAPACITY, "hits");

    KEY_COMPARES.with(|compares| compares.set(0));
    for index in CAPACITY..2 * CAPACITY {
        assert_eq!(map.get(&ComparesCounted::new(key_at(index), hasher)), None);
    }
    within(KEY_COMPARES.with(core::cell::Cell::get), "misses");
}

#[test]
#[cfg_attr(miri, ignore)]
fn compares_against_other_keys_stay_within_routes_times_fingerprint_collisions() {
    let fingerprints = 1_usize << (u8::BITS - 1);
    assert_compares_within_fingerprint_collisions(
        "hashed, consecutive",
        &fixed_hasher(),
        fingerprints,
        |index| index,
    );
    let identity = |family: &str, distinct_fingerprints: usize, key_at: &dyn Fn(u64) -> u64| {
        assert_compares_within_fingerprint_collisions(
            family,
            &IdentityBuildHasher,
            distinct_fingerprints,
            key_at,
        );
    };
    identity("consecutive", fingerprints, &|index| index);
    identity("odd multiples", fingerprints, &|index| {
        index.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    });
    // A step with three low zero bits leaves the fingerprint four.
    identity("thousands", fingerprints >> 3, &|index| index * 1_000);
    for shift in [6_u32, 7, 16, 32, 48] {
        let distinct = fingerprints >> shift.min(u8::BITS - 1);
        identity("shifted", distinct, &|index| (index + 1) << shift);
    }
    for low_bits in [3_u32, 6, 7] {
        identity(
            "scattered, no low bits",
            fingerprints >> low_bits,
            &|index| scattered(index) & !((1 << low_bits) - 1),
        );
    }
}

/// Where the placement walk puts a new key with `probe`: the first free
/// slot of the batch's insertion case, then of every other target's in
/// order, each level searched whatever its counts say of its fill.
fn walked_placement(
    table: &ElasticTable<u64, u64, FixedHashBuilder>,
    probe: PreparedElasticProbe,
) -> Option<(usize, usize)> {
    let search = |level: usize, budget: u64| table.first_vacancy(probe, level, budget);
    let target = table.scheduler.target_at(table.live());
    let pairs = table.levels.len().saturating_sub(1);
    let others = core::iter::once(BatchTarget::Bootstrap)
        .chain((0..pairs).map(BatchTarget::LevelPair))
        .filter(|&candidate| candidate != target);
    core::iter::once(target)
        .chain(others)
        .find_map(|candidate| table.choose_slot_with(candidate, search))
        .map(|placement| (placement.level, placement.slot))
}

/// Removes a key and inserts it again, over and over, in a table at
/// `live` keys, and checks each insert against [`walked_placement`].
/// Returns the inserts that found the gate's plan gone for a level without
/// room and those that settled.
fn assert_churn_places_where_the_walk_does(live: u64, pairs: u64) -> (u64, u64) {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(896);
    assert_eq!(map.table().max_insertions, 896);
    for key in 0..live {
        map.insert(key, key);
    }
    let (mut full, mut settled, mut rebuilt) = (0, 0, 0);
    let mut draw = 1_u64;
    for _ in 0..pairs {
        let key = (lcg_next(&mut draw) >> 33) % live;
        assert_eq!(map.remove(&key), Some(key));
        let table = map.table();
        let hash = table.hash_builder.hash_one(key);
        let probe = PreparedElasticRoute::new(hash).probe;
        let case = table.settled_case(table.scheduler.target_at(table.live()));
        if case.is_some_and(|(case, ..)| !case.region.has_room(table.live_in(case.region))) {
            assert_eq!(table.settled_plan(), None);
            full += 1;
        }
        let expected = walked_placement(table, probe);
        let generation = table.epoch.snapshot(table.live()).generation;
        settled += u64::from(table.settled_slot(probe).is_some());
        assert_eq!(map.insert(key, key), None);
        let table = map.table();
        if table.epoch.snapshot(table.live()).generation == generation {
            assert_eq!(table.find(&key, hash), expected);
        } else {
            rebuilt += 1;
        }
        assert_eq!(map.get(&key), Some(&key));
    }
    assert!(rebuilt * 100 < pairs);
    (full, settled)
}

#[test]
fn churn_at_the_insertion_limit_places_where_the_walk_does() {
    let pairs = if cfg!(miri) { 400 } else { 8_000 };
    let (full, settled) = assert_churn_places_where_the_walk_does(896, pairs);
    assert_ne!(full, 0);
    assert_ne!(settled, 0);
}

#[test]
fn churn_below_the_insertion_limit_places_where_the_walk_does() {
    let pairs = if cfg!(miri) { 400 } else { 8_000 };
    let (_, settled) = assert_churn_places_where_the_walk_does(600, pairs);
    assert!(settled * 10 > pairs * 9);
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_removal_finds_each_of_the_keys_of_one_hash() {
    let shared = |id: u64| HashedKey {
        hash: 0x9e37_79b9_7f4a_7c15,
        id,
    };
    let mut map: ElasticHashMap<HashedKey, u64, _> =
        ElasticHashMap::with_capacity_and_hasher(2_048, IdentityBuildHasher);
    let keys = map.capacity() as u64;
    // One hash for every key: each level's probes take them all.
    for id in 0..keys {
        assert_eq!(map.insert(shared(id), !id), None);
    }

    assert_eq!(map.remove(&shared(keys)), None);
    assert_eq!(map.remove_entry(&shared(keys)), None);
    // Last placed first, so the deepest keys go first.
    for id in (0..keys).rev() {
        if id % 2 == 0 {
            assert_eq!(map.remove(&shared(id)), Some(!id));
        } else {
            assert_eq!(map.remove_entry(&shared(id)), Some((shared(id), !id)));
        }
        assert_eq!(map.get(&shared(id)), None);
        assert_eq!(map.len() as u64, id);
    }
    assert_eq!(map.remove(&shared(0)), None);
}

/// A key's lone bit goes with it; a bit two keys set stays for the one that
/// is left, and so does a bit whose pair is another live key's own bit.
#[test]
fn a_removal_keeps_a_bit_whose_pair_is_set() {
    let new_map = || -> FixedElasticHashMap<u64, u64> { FixedElasticHashMap::with_capacity(64) };
    let passes = |map: &FixedElasticHashMap<u64, u64>, key: u64| {
        filter_passes(map.table(), map.table().hash_builder.hash_one(key))
    };
    let empty = new_map();
    let place = |key: u64| {
        let prepared = PreparedElasticRoute::new(empty.table().hash_builder.hash_one(key));
        let place = empty.table().route_filter(prepared).read.place;
        (place.word(), place.bits())
    };
    // Two keys on one bit, and a third whose own bit is their pair.
    let mut places = Vec::new();
    let (first, second) = (0_u64..10_000)
        .find_map(|second| {
            let first = places.iter().position(|&seen| seen == place(second));
            places.push(place(second));
            first.map(|first| (first as u64, second))
        })
        .unwrap();
    let (word, bit) = place(first);
    let opposite = (0_u64..100_000)
        .find(|&key| place(key) == (word, metadata::paired_bits(bit)))
        .unwrap();

    let mut map = new_map();
    map.insert(first, 1);
    assert_eq!(map.remove(&first), Some(1));
    assert!(!passes(&map, first));

    map.insert(first, 1);
    map.insert(second, 2);
    assert_eq!(map.remove(&first), Some(1));
    assert!(passes(&map, second));
    assert_eq!(map.get(&second), Some(&2));
    assert_eq!(map.remove(&second), Some(2));
    assert_eq!(map.get(&second), None);

    let mut map = new_map();
    map.insert(first, 1);
    map.insert(opposite, 3);
    assert_eq!(map.remove(&first), Some(1));
    assert!(passes(&map, opposite));
    assert_eq!(map.get(&opposite), Some(&3));
    map.insert(first, 1);
    assert_eq!(map.remove(&opposite), Some(3));
    assert!(passes(&map, first));
    assert_eq!(map.get(&first), Some(&1));
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_removal_forgets_only_a_bit_no_live_key_holds() {
    const KEYS: usize = 600;
    // Scattered keys: the fixed hasher spreads a run of consecutive
    // integers evenly, and evenly spread keys share no bit.
    let key_of = |id: u64| {
        let mixed = (id ^ (id >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed ^ (mixed >> 27)
    };
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(512);
    let passes = |map: &FixedElasticHashMap<u64, u64>, key: u64| {
        filter_passes(map.table(), map.table().hash_builder.hash_one(key))
    };
    let mut live = [false; KEYS];
    let mut forgotten = 0_usize;
    let mut kept = 0_usize;
    let mut state = 1_u64;
    for _ in 0..6_000 {
        let id = (lcg_next(&mut state) >> 33) % KEYS as u64;
        let key = key_of(id);
        let slot = usize::try_from(id).unwrap();
        if live[slot] {
            assert_eq!(map.remove(&key), Some(id));
            if passes(&map, key) {
                kept += 1;
            } else {
                forgotten += 1;
            }
        } else {
            assert_eq!(map.insert(key, id), None);
        }
        live[slot] = !live[slot];
        for probe in 0..KEYS as u64 {
            let present = live[usize::try_from(probe).unwrap()];
            assert!(
                !present || passes(&map, key_of(probe)),
                "the filter lost live key {probe}"
            );
            assert_eq!(map.get(&key_of(probe)).is_some(), present);
        }
    }
    assert!(forgotten > 0, "no removal cleared its key's bit");
    assert!(kept > 0, "no removal met a bit it had to keep");
}

/// A general insert the batch's own case places leaves the gate ending
/// where it stood, while the table stays on the plan the gate opened on:
/// with removals outstanding the bound is one on the placed count, which
/// still holds them.
#[test]
fn a_general_insert_on_the_open_plan_keeps_the_gate_end_past_removals() {
    const SLOTS: usize = if cfg!(miri) { 256 } else { 1_024 };
    let mut table = table_with_slots(SLOTS, fixed_hasher());
    let capacity = table.max_insertions as u64;
    let universe = capacity + capacity / 2;
    let mut model = alloc::collections::BTreeMap::<u64, u64>::new();
    let mut kept_past_removals = 0;
    for (step, key, insert) in churn(universe, capacity * 2) {
        let hash = table.hash_builder.hash_one(key);
        if !insert {
            let removed = table.take(&key, hash).map(|(_, value)| value);
            assert_eq!(removed, model.remove(&key));
            continue;
        }
        if model.contains_key(&key) || model.len() == table.max_insertions {
            continue;
        }
        let prepared = PreparedElasticRoute::new(hash);
        let end = table.scheduler.settled_end;
        let open = table
            .scheduler
            .settles(table.placed)
            // SAFETY: the gate is open.
            .then(|| unsafe { table.open_words() });
        let on_case = table
            .choose_slot(prepared.probe, table.scheduler.cached_target())
            .is_some();

        table.insert_for_vacant_entry_prepared(
            key,
            step,
            prepared,
            control::control_fingerprint_low(hash),
        );
        model.insert(key, step);
        assert_eq!(table.find_value(&key, hash), Some(&step));
        assert_eq!(table.live(), model.len());
        assert_open_gate_is_the_plan(&table);

        let same_plan = table
            .settled_case(table.scheduler.cached_target())
            .is_some_and(|(case, budget, fallback)| {
                Some(table.plan_words(case.level, budget, fallback)) == open
            });
        if on_case && same_plan && table.placed < end && table.scheduler.covers(table.live()) {
            assert_eq!(table.scheduler.settled_end, end, "step {step}");
            // The placed count alone is past the batch the live count is in.
            kept_past_removals += usize::from(!table.scheduler.covers(table.placed));
        }
    }
    for (key, value) in &model {
        let hash = table.hash_builder.hash_one(key);
        assert_eq!(table.find_value(key, hash), Some(value));
    }
    assert_counters_match_controls(&table);
    assert!(kept_past_removals > 0);
}

/// A level holding more tombstones than half its slots, and no more than
/// its cleanup threshold, takes an insert into one of them as any other:
/// the cached batch still covers the live count and no cleanup follows.
#[test]
fn reusing_a_tombstone_under_the_threshold_keeps_the_batch() {
    const SLOTS: usize = if cfg!(miri) { 256 } else { 1_024 };
    let mut map = FixedElasticHashMap::<u64, u64>::with_capacity(SLOTS);
    let live = {
        let scheduler = &map.table().scheduler;
        assert_eq!(scheduler.current_batch_index, 0);
        scheduler.batch_end as u64 - 8
    };
    for key in 0..live {
        map.insert(key, key);
    }
    let (half, threshold) = {
        let level = &map.table().levels[0];
        assert_eq!(u64::from(map.table().live_in(level)), live);
        (
            level.capacity() as u64 / 2,
            capacity::tombstone_cleanup_threshold(level.capacity()) as u64,
        )
    };
    // Two reused tombstones still leave the level over half.
    let departed = half + 3;
    assert!(departed <= threshold && departed < live);
    for key in 0..departed {
        assert_eq!(map.remove(&key), Some(key));
    }

    let mut key = live;
    for _ in 0..2 {
        loop {
            let tombstones = map.table().levels[0].tombstones();
            map.insert(key, key);
            key += 1;
            if map.table().levels[0].tombstones() < tombstones {
                break;
            }
            assert!(key < live + departed, "no insert reused a tombstone");
        }
        let table = map.table();
        assert!(u64::from(table.levels[0].tombstones()) > half);
        assert!(!table.levels[0].needs_cleanup());
        assert!(table.scheduler.covers(table.live()));
    }
    assert_eq!(map.epoch().generation, 0);
    for present in departed..key {
        assert_eq!(map.get(&present), Some(&present));
    }
}

/// Past the last batch's end the last batch stays the active one.
#[test]
fn a_live_count_at_or_past_the_last_batch_end_stays_in_the_last_batch() {
    let mut scheduler = BatchScheduler::new(scheduler::try_batch_ends(&[4, 6, 2]).unwrap(), 0, 0);
    assert_eq!(scheduler.target(3), BatchTarget::Bootstrap);
    assert_eq!(scheduler.target(11), BatchTarget::LevelPair(1));
    for len in [12, 13, usize::MAX] {
        assert_eq!(scheduler.target(len), BatchTarget::LevelPair(1), "{len}");
    }
    assert_eq!(scheduler.target(4), BatchTarget::LevelPair(0));
}

#[test]
fn drain_zeroes_the_level_counters_of_the_restored_storage() {
    let mut map: FixedElasticHashMap<i32, i32> = FixedElasticHashMap::with_capacity(512);
    let max = i32::try_from(map.capacity()).expect("test capacity fits i32");
    for i in 0..max {
        map.insert(i, i);
    }
    for i in 0..8 {
        assert_eq!(map.remove(&i), Some(i));
    }
    assert!(
        map.table()
            .levels
            .iter()
            .any(|level| level.tombstones() > 0),
        "fixture must leave tombstones"
    );

    drop(map.drain());
    let table = map.table();
    for level in &table.levels {
        assert_eq!(table.live_in(level), 0);
        assert_eq!(level.tombstones(), 0);
    }
}

#[test]
fn table_is_usable_while_its_storage_is_detached() {
    test_support::assert_usable_while_storage_detached::<
        ElasticTable<u64, String, test_support::FixedHashBuilder>,
    >();
}

/// Random deletes and inserts at full load keep every level's searches short:
/// a level that comes down to half its reserve takes no new key, so no level
/// fills to the end and no mark grows toward the level size.
#[test]
fn churn_at_full_load_keeps_the_schedule_short() {
    let mut map: FixedElasticHashMap<u64, u64> = FixedElasticHashMap::with_capacity(28_672);
    let capacity = map.capacity();
    let mut live: Vec<u64> = (0..capacity as u64).collect();
    for &key in &live {
        map.insert(key, key);
    }
    let rounds = 4 * capacity;
    let mut draw = 3_u64;
    let mut generation = map.epoch().generation;
    let mut rebuilds = 0;
    for next_key in (capacity as u64..).take(rounds) {
        let index = usize::try_from(lcg_next(&mut draw) >> 33).unwrap() % live.len();
        let key = live.swap_remove(index);
        assert_eq!(map.remove(&key), Some(key));
        map.insert(next_key, next_key);
        live.push(next_key);
        if map.epoch().generation != generation {
            rebuilds += 1;
            generation = map.epoch().generation;
        }
        let table = map.table();
        for level in &table.levels {
            assert!(
                level.scheduled_probes <= 1_024,
                "mark {} in a level of {}",
                level.scheduled_probes,
                level.capacity
            );
        }
        assert!(table.probe_schedule.routes().len() <= 2_048);
    }
    assert!(rebuilds <= rounds / capacity + 1, "{rebuilds} rebuilds");
}
