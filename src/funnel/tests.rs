use core::cell::{Cell, RefCell};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloc::sync::Arc;
use std::panic::{AssertUnwindSafe, catch_unwind};

use super::bucket::{BucketScanResult, CTRL_PADDING};
use super::filter::{
    MEMBERSHIP_BITS, OVERFLOW_LEVEL, OVERFLOW_LEVEL_BIT, UNIT_BIN_BITS, WideLevelBin,
};
use super::lifecycle::{FUNNEL_PROBE_SEED, FUNNEL_RESEED_STEP};
use super::placement::Vacancy;
use super::shape::LevelShape;
use super::storage::FunnelScanMode;
use super::*;
use crate::capacity;
use crate::exact::geometry::{self, PaperConfig};
use crate::exact::probe::{self, ProbeDomain, ProbeOracle};
use crate::exact::reference::{ScalarFunnel, ScalarFunnelInsert, ScalarFunnelLocation};
use crate::map::TableBackend;
use crate::membership;
use crate::raw::config::{GROUP_SIZE, NARROW_GROUP_SIZE};
use crate::raw::control::{self, CTRL_EMPTY};
use crate::raw::rebuild;
use crate::test_support::{
    self, CountDrop, HashedKey, IdentityBuildHasher, PanicHashKey, PanicOnFirstDrop,
    ToggleAllocator,
};

std::thread_local! {
    pub(super) static VACANCY_WALKS: Cell<usize> = const { Cell::new(0) };
    /// Placement walks to report exhausted, whatever they find: each entry
    /// is the walks to let through before the next, the last entry first.
    static FORCED_EXHAUSTIONS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    /// Whether the head declines every placement, leaving each to the walk.
    static HEAD_CLOSED: Cell<bool> = const { Cell::new(false) };
}

/// Whether the head declines every placement, as [`close_head`] set.
pub(super) fn head_closed() -> bool {
    HEAD_CLOSED.with(Cell::get)
}

/// Closes the head to placements on this thread, so every placement walks.
fn close_head(closed: bool) {
    HEAD_CLOSED.with(|head| head.set(closed));
}

/// Walks to let through before each forced exhaustion, in order.
fn force_exhaustions(gaps: &[usize]) {
    FORCED_EXHAUSTIONS.with_borrow_mut(|left| *left = gaps.iter().rev().copied().collect());
}

fn forced_exhaustions_left() -> usize {
    FORCED_EXHAUSTIONS.with_borrow(Vec::len)
}

/// Counts a placement walk, and takes a forced exhaustion if one is due.
pub(super) fn walk_counted_and_forced_exhausted() -> bool {
    VACANCY_WALKS.with(|walks| walks.set(walks.get() + 1));
    FORCED_EXHAUSTIONS.with_borrow_mut(|left| match left.last_mut() {
        None => false,
        Some(0) => {
            left.pop();
            true
        }
        Some(gap) => {
            *gap -= 1;
            false
        }
    })
}

/// Odd multiplier that spreads sequential indices over the hash space.
const SPREAD: u64 = 0x9E37_79B9_7F4A_7C15;

fn spread(index: u64) -> u64 {
    index.wrapping_mul(SPREAD)
}

fn reserve(d: u32) -> ReserveFraction {
    ReserveFraction::from_exponent(d).unwrap()
}

#[derive(Clone, Debug)]
struct CountingKey {
    id: u64,
    comparisons: Arc<AtomicUsize>,
}

impl PartialEq for CountingKey {
    fn eq(&self, other: &Self) -> bool {
        self.comparisons.fetch_add(1, Ordering::Relaxed);
        self.id == other.id
    }
}

impl Eq for CountingKey {}

impl Hash for CountingKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        // Each even key has an absent odd partner with the same hash.
        (self.id / 2).hash(state);
    }
}

/// What the ordered walk reports for a key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Walked {
    Hit(usize),
    /// The first free slot of the walk, for a key it does not hold.
    Vacant(usize),
    Full,
}

impl Walked {
    fn hit(self) -> Option<usize> {
        match self {
            Self::Hit(slot) => Some(slot),
            Self::Vacant(_) | Self::Full => None,
        }
    }

    fn vacant(self) -> Option<usize> {
        match self {
            Self::Vacant(slot) => Some(slot),
            Self::Hit(_) | Self::Full => None,
        }
    }
}

/// Every level bit `shape` can record: one per level, and the overflow bit.
/// A bit past the last level would index out of bounds.
fn every_level_bit(shape: &FunnelShape) -> u16 {
    (0..shape.levels.len()).fold(OVERFLOW_LEVEL_BIT, |bits, level| {
        bits | filter::level_bit_of(level)
    })
}

/// The ordered walk one control at a time: the key's bucket in each ordinary
/// level, shallowest first, then the primary probes, then the two fallback
/// buckets a lane of each in turn. It ends at the key or at the first EMPTY,
/// and every lookup and placement path is held to it.
fn ordered_walk<K, V, S>(table: &FunnelTable<K, V, S>, key: &K, hash: u64) -> Walked
where
    K: Eq + Hash,
    S: BuildHasher,
{
    let shape = &table.shape;
    let probe = table.prf.prepare(hash);
    let mut slots = Vec::new();
    // The special array draws from the chain words past the last level's.
    let special = |slots: &mut Vec<usize>| {
        let draw = |position: usize, upper| {
            let multiplier = table.prf.chain_multiplier(position as u64);
            probe::reduce_word(probe.chain_word(multiplier), upper)
        };
        let primary = shape.levels.len();
        for logical in 0..shape.loglog_ceiling {
            slots.push(shape.primary_offset + draw(primary + logical, shape.primary_len));
        }
        let fallback = primary + shape.loglog_ceiling;
        let [first, second] =
            [fallback, fallback + 1].map(|position| draw(position, shape.fallback_bucket_count));
        for lane in 0..shape.fallback_bucket_width {
            for bucket in [first, second] {
                slots.push(shape.fallback_offset + bucket * shape.fallback_bucket_width + lane);
            }
        }
    };
    if shape.n != 0 {
        for level in &shape.levels {
            let bucket = level.bucket_of(probe);
            slots.extend(bucket_slots(shape, level, bucket));
        }
        special(&mut slots);
    }

    let mut vacant = None;
    for slot in slots {
        // SAFETY: every slot of the walk is one of the storage's, and a
        // fingerprint control marks an initialized entry.
        match unsafe { table.storage.control_at(slot) } {
            CTRL_EMPTY => return Walked::Vacant(vacant.unwrap_or(slot)),
            CTRL_TOMBSTONE => {
                vacant.get_or_insert(slot);
            }
            control if control == probe.fingerprint() => {
                // SAFETY: as above.
                if unsafe { table.storage.get_ref(slot) }.key == *key {
                    return Walked::Hit(slot);
                }
            }
            _ => {}
        }
    }
    vacant.map_or(Walked::Full, Walked::Vacant)
}

#[derive(Clone, Copy, Debug)]
enum VacantPath {
    Entry,
    TryInsert,
    GetOrInsertKey,
}

#[test]
fn vacant_paths_place_without_a_walk_unless_the_table_grows() {
    use VacantPath::{Entry, GetOrInsertKey, TryInsert};

    for path in [Entry, TryInsert, GetOrInsertKey] {
        // (requested capacity, fill to growth, tombstone on the walk)
        for (requested, full, tombstone) in
            [(64, false, false), (64, false, true), (32, true, false)]
        {
            let comparisons = Arc::new(AtomicUsize::new(0));
            let key = |id| CountingKey {
                id,
                comparisons: comparisons.clone(),
            };
            let mut map =
                FunnelHashMap::with_capacity_and_hasher(requested, test_support::fixed_hasher());
            let capacity = map.capacity();
            let live = if full { capacity } else { 1 };
            for id in 0..live as u64 {
                map.insert(key(2 * id), id);
            }
            if tombstone {
                map.insert(key(1), 0);
                map.remove(&key(1));
                assert_eq!(tombstone_controls(map.table()), 1);
            }
            comparisons.store(0, Ordering::Relaxed);
            VACANCY_WALKS.with(|walks| walks.set(0));
            match path {
                Entry => assert_eq!(*map.entry(key(1)).or_insert(99), 99),
                TryInsert => assert_eq!(*map.try_insert(key(1), 99).unwrap(), 99),
                GetOrInsertKey => {
                    assert_eq!(map.get_or_insert_key_with(&key(1), 99, Clone::clone).id, 1);
                }
            }
            let walks = VACANCY_WALKS.with(Cell::get);
            let label = format!("{path:?} full={full} tombstone={tombstone}");
            if full {
                // Rebuild places each old key from the head walk; the new key
                // needs its own fresh walk.
                assert!(comparisons.load(Ordering::Relaxed) > 0, "{label}");
                assert_eq!(walks, 1, "{label}");
                assert!(map.capacity() > capacity, "{label}");
            } else {
                assert_eq!(comparisons.load(Ordering::Relaxed), 1, "{label}");
                assert_eq!(walks, 0, "{label}: the head takes the key");
                assert_eq!(map.capacity(), capacity, "{label}");
            }
            assert_eq!(map.len(), live + 1, "{label}");
            for id in 0..live as u64 {
                assert_eq!(map.get(&key(2 * id)), Some(&id), "{label}");
            }
            assert_eq!(map.get(&key(1)), Some(&99), "{label}");
        }
    }
}

/// Fills the placement walk of `hash` with keys from `first` on, each
/// stored under that hash, until the walk has no free slot.
fn fill_walk(table: &mut FunnelTable<u64, u64, IdentityBuildHasher>, hash: u64, first: u64) {
    let mut key = first;
    while let Walked::Vacant(_) = ordered_walk(table, &u64::MAX, hash) {
        table.insert_for_vacant_by_walk(key, key, hash);
        assert!(table.entries() < table.shape.max_insertions);
        key += 1;
    }
}

#[test]
fn entry_search_checks_exceptional_hits_before_reporting_a_key_absent() {
    let mut table = raw_table(512, 3);
    let key = 42;
    fill_walk(&mut table, key, 1_000);
    let slot = table.vacancy_outside_walk().slot;
    plant(&mut table, slot, key, 7);
    assert_eq!(table.find_for_entry(&key, key).ok(), Some(slot));
    assert_eq!(table.find(&key, key), Some(slot));

    // A different key with the same hash must complete the exceptional
    // scan before it is reported absent.
    assert!(table.find_for_entry(&99, key).is_err());
    assert_eq!(table.find(&99, key), None);
}

/// A key the filter rejects reaches its vacant entry unsearched, and the
/// entry's insert then places it through the head walk: no comparison and
/// no general placement walk.
#[test]
fn vacant_entry_filter_rejection_places_through_the_head_walk() {
    let comparisons = Arc::new(AtomicUsize::new(0));
    let key = CountingKey {
        id: 1,
        comparisons: comparisons.clone(),
    };
    let mut map = FunnelHashMap::with_capacity_and_hasher(64, test_support::fixed_hasher());
    VACANCY_WALKS.with(|walks| walks.set(0));
    let open = map.table().head_left;
    assert_eq!(*map.entry(key.clone()).or_insert(10), 10);
    assert_eq!(comparisons.load(Ordering::Relaxed), 0);
    assert_eq!(VACANCY_WALKS.with(Cell::get), 0);
    assert_eq!(map.table().head_left, open - 1);
    assert_eq!(map.get(&key), Some(&10));
}

#[test]
fn exhausted_vacant_entry_rebuilds_and_walks_again_before_exceptional_placement() {
    let mut table = raw_table(512, 3);
    let hash = 42;
    let absent = u64::MAX;
    // No key of the walk has the hash itself, so a redraw can separate them.
    fill_walk(&mut table, hash, 1_000);
    assert_eq!(ordered_walk(&table, &absent, hash), Walked::Full);
    let vacant = table.find_for_entry(&absent, hash).err().unwrap();
    let old_len = table.entries();
    let old_seed = table.prf;
    let old_epoch = table.epoch_snapshot();
    VACANCY_WALKS.with(|walks| walks.set(0));
    let inserted = table.insert_for_vacant(absent, 99, vacant);

    // The colliding keys were placed under one forced hash; the rebuild
    // rehashes them, so the walk after it finds a vacancy in the funnel.
    assert_eq!(
        VACANCY_WALKS.with(Cell::get),
        2,
        "the walk that finds no vacancy, and the walk after the rebuild"
    );
    assert_eq!(table.entries(), old_len + 1);
    assert_ne!(table.prf, old_seed);
    assert!(!table.exceptional_placement);
    assert_eq!(table.shape.n, 512, "the first redraw keeps the size");
    let epoch = table.epoch_snapshot();
    assert_eq!(epoch.transition, EpochTransition::PlacementRecovery);
    assert_eq!(epoch.generation, old_epoch.generation + 1);
    assert_eq!(
        epoch.placement_recoveries,
        old_epoch.placement_recoveries + 1
    );
    assert_eq!(table.find(&absent, hash), Some(inserted));
}

/// An insert whose walk a same-size redraw leaves exhausted grows under a
/// second draw, and never places outside the walk.
#[test]
fn exhausted_walk_redraws_at_the_same_size_then_grows() {
    let mut table = raw_table(512, 3);
    let keys: Vec<u64> = (1..=16).map(spread).collect();
    for &key in &keys {
        table.insert_for_vacant_by_walk(key, key, key);
    }
    let (prf, epoch) = (table.prf, table.epoch_snapshot());
    let absent = spread(99);
    // The first walk, then the walk after the same-size redraw.
    force_exhaustions(&[0, 0]);
    let inserted = table.insert_for_vacant_by_walk(absent, 0, absent);
    assert_eq!(forced_exhaustions_left(), 0);

    assert!(table.shape.n > 512);
    assert_eq!(
        table.prf,
        prf.reseeded(FUNNEL_RESEED_STEP)
            .reseeded(FUNNEL_RESEED_STEP)
    );
    assert!(!table.exceptional_placement);
    let after = table.epoch_snapshot();
    assert_eq!(after.transition, EpochTransition::PlacementRecovery);
    assert_eq!(after.generation, epoch.generation + 2);
    assert_eq!(after.placement_recoveries, epoch.placement_recoveries + 2);
    assert_eq!(table.find(&absent, absent), Some(inserted));
    for &key in &keys {
        assert!(table.find(&key, key).is_some(), "{key}");
    }
}

/// A shrink whose redraws keep displacing a survivor stops at the slots the
/// table had before it, keeping every entry.
#[test]
fn shrink_redraw_grows_no_larger_than_the_table_it_shrank() {
    let d = 3;
    let mut table = shape_table::<u64, u64>(budget_shape(6_000, d), d);
    let before = table.shape.n;
    let keys: Vec<u64> = (1..=budget_shape(4_096, d).max_insertions as u64)
        .map(spread)
        .collect();
    for &key in &keys {
        table.insert_for_vacant_by_walk(key, key, key);
    }
    // Every survivor walks, so the second gap reaches midway through the
    // redraw.
    close_head(true);
    let half = keys.len() / 2;
    force_exhaustions(&[half, keys.len() - 1]);
    table.shrink_to(0);
    close_head(false);
    assert_eq!(forced_exhaustions_left(), 0);
    assert!(table.shape.n < before, "the shrink stands");
    assert!(table.exceptional_placement, "the redraw fell through");
    // The forced exhaustion displaced a survivor whose walk still holds an
    // `EMPTY` slot, which only the test hook can do, so lookups are not
    // checked here.
    assert_eq!(table.entries(), keys.len());
}

/// A rebuild that leaves a survivor outside its walk, sharing its hash with
/// no entry of that walk, redraws at the same size, and grows when the
/// redraw fails too.
#[test]
fn rebuild_with_a_displaced_survivor_redraws_then_grows() {
    let d = 3;
    let shape = budget_shape(4_096, d);
    let target = budget_shape(8_192, d).n;
    for forced in [1, 2] {
        let mut table = shape_table::<u64, u64>(shape.clone(), d);
        let keys: Vec<u64> = (1..=table.shape.max_insertions as u64)
            .map(spread)
            .collect();
        for &key in &keys {
            table.insert_for_vacant_by_walk(key, key, key);
        }
        let (prf, epoch) = (table.prf, table.epoch_snapshot());
        // Midway through each rebuild, where the first free slot, which a
        // forced exhaustion takes, lies outside the survivor's walk. With the
        // head closed every survivor walks, so the second gap reaches midway
        // through the redraw.
        close_head(true);
        let half = keys.len() / 2;
        force_exhaustions(&[half, keys.len() - 1][..forced]);
        VACANCY_WALKS.with(|walks| walks.set(0));
        table.resize_with_transition(target, EpochTransition::ExplicitResize);
        close_head(false);
        assert_eq!(forced_exhaustions_left(), 0, "forced {forced}");
        assert_eq!(
            VACANCY_WALKS.with(Cell::get),
            keys.len() * (1 + forced),
            "forced {forced}"
        );

        assert_eq!(table.shape.n > target, forced == 2, "forced {forced}");
        let mut redrawn = prf;
        for _ in 0..forced {
            redrawn = redrawn.reseeded(FUNNEL_RESEED_STEP);
        }
        assert_eq!(table.prf, redrawn, "forced {forced}");
        assert!(!table.exceptional_placement, "forced {forced}");
        let after = table.epoch_snapshot();
        assert_eq!(after.transition, EpochTransition::PlacementRecovery);
        assert_eq!(after.generation, epoch.generation + 1 + forced as u64);
        assert_eq!(
            after.placement_recoveries,
            epoch.placement_recoveries + 1 + forced as u64,
            "the displacing rebuild and each redraw"
        );
        for &key in &keys {
            assert!(table.find(&key, key).is_some(), "forced {forced} {key}");
        }
    }
}

/// Keys that all share one hash stay correct through insert, lookup,
/// remove, iteration, clone, and rebuilds, and never redraw the seed.
#[test]
fn constant_hash_keys_survive_every_operation() {
    const KEYS: u64 = 3_000;
    let key = |id: u64| HashedKey { id, hash: SPREAD };
    let mut map = FunnelHashMap::with_capacity_and_hasher(64, IdentityBuildHasher);
    let prf = map.table().prf;
    for id in 0..KEYS {
        assert_eq!(map.insert(key(id), id), None, "{id}");
    }
    assert!(map.table().exceptional_placement);
    assert_eq!(map.table().prf, prf, "no redraw separates equal hashes");
    for id in 0..KEYS {
        assert_eq!(map.get(&key(id)), Some(&id), "{id}");
    }
    assert_eq!(map.get(&key(KEYS)), None);
    for id in (0..KEYS).step_by(2) {
        assert_eq!(map.remove(&key(id)), Some(id), "{id}");
    }
    let check = |map: &FunnelHashMap<HashedKey, u64, IdentityBuildHasher>| {
        let mut ids: Vec<u64> = map
            .iter()
            .map(|(key, &value)| {
                assert_eq!(key.id, value);
                value
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (1..KEYS).step_by(2).collect::<Vec<_>>());
        for id in 0..KEYS {
            assert_eq!(map.get(&key(id)), (id % 2 == 1).then_some(&id), "{id}");
        }
    };
    check(&map);
    check(&map.clone());
    map.shrink_to_fit();
    check(&map);
    map.reserve(map.len());
    check(&map);
    assert_eq!(map.table().prf, prf);
}

/// An exhausted walk holding a key with the same full hash places outside
/// the walk and starts a new epoch without a rebuild, and a delete not yet
/// counted belongs to the epoch that ends there.
#[test]
fn epoch_started_without_a_rebuild_leaves_earlier_deletes_behind() {
    let mut table = raw_table(512, 3);
    let (hash, other) = (42, 7);
    let (absent, gone) = (u64::MAX, u64::MAX - 1);
    table.insert_for_vacant_by_walk(gone, gone, other);
    table.insert_for_vacant_by_walk(hash, hash, hash);
    fill_walk(&mut table, hash, 1_000);
    let prf = table.prf;
    assert!(map::TableBackend::take(&mut table, &gone, other).is_some());
    assert_ne!(table.uncounted_deletes(), 0);
    assert_eq!(ordered_walk(&table, &absent, hash), Walked::Full);
    let generation = table.epoch_snapshot().generation;

    let vacant = table.find_for_entry(&absent, hash).err().unwrap();
    table.insert_for_vacant(absent, 99, vacant);

    let snapshot = table.epoch_snapshot();
    assert!(table.exceptional_placement);
    assert_eq!(table.prf, prf, "no redraw separates equal hashes");
    assert_eq!(snapshot.generation, generation + 1);
    assert!(!snapshot.had_delete);
    assert_eq!(snapshot.distinct_insertions, table.entries());
}

/// The slots of bucket `bucket` of `level` in lane order: its whole
/// groups, one after another, then the lanes of its last.
fn bucket_slots(
    shape: &FunnelShape,
    level: &LevelShape,
    bucket: usize,
) -> impl Iterator<Item = usize> + use<> {
    let start = level.offset + bucket * shape.bucket_stride();
    start..start + shape.beta
}

/// The smallest reserve exponent whose buckets are wider than one control
/// group on this target, with its smallest shape.
fn smallest_wide_shape() -> (u32, FunnelShape) {
    (3..=16)
        .map(|d| (d, budget_shape(1, d)))
        .find(|(_, shape)| shape.beta > NARROW_GROUP_SIZE)
        .unwrap()
}

/// `(slots, reserve exponent)` of the tables the placement-walk comparisons
/// fill: narrow buckets at three sizes, the smallest wide shape, and a large
/// exponent.
fn placement_shapes() -> [(usize, u32); 5] {
    let (wide, wide_shape) = smallest_wide_shape();
    [
        (344, 4),
        (4096, 3),
        (1 << 14, 3),
        (wide_shape.n, wide),
        (21_856, 10),
    ]
}

fn raw_table(n: usize, d: u32) -> FunnelTable<u64, u64, IdentityBuildHasher> {
    raw_table_of(n, d)
}

fn raw_table_of<K: Eq + Hash, V>(n: usize, d: u32) -> FunnelTable<K, V, IdentityBuildHasher> {
    shape_table(FunnelShape::from_slots(n, reserve(d)).unwrap(), d)
}

/// A table of `shape`, built at reserve exponent `d`.
fn shape_table<K: Eq + Hash, V>(
    shape: FunnelShape,
    d: u32,
) -> FunnelTable<K, V, IdentityBuildHasher> {
    FunnelTable::try_from_shape(shape, reserve(d), IdentityBuildHasher, Global).unwrap()
}

/// The smallest slot count from `at_least` that has a shape at reserve
/// exponent `d`.
fn feasible_slots(at_least: usize, d: u32) -> usize {
    (at_least..2 * at_least)
        .find(|&n| FunnelShape::from_slots(n, reserve(d)).is_ok())
        .unwrap()
}

/// The smallest shape that takes `budget` insertions at reserve exponent `d`.
fn budget_shape(budget: usize, d: u32) -> FunnelShape {
    FunnelShape::for_insert_budget(budget, reserve(d)).unwrap()
}

/// Places `key => value` at `slot`, regardless of where the placement walk
/// would put the key, and records the epoch as having placed a key outside
/// its funnel.
fn plant<V>(table: &mut FunnelTable<u64, V, IdentityBuildHasher>, slot: usize, key: u64, value: V) {
    table.place_new_entry(
        table.vacancy_at(slot),
        key,
        value,
        table.membership_slot(key),
        table.prf.prepare(key).fingerprint(),
    );
    table.exceptional_placement = true;
}

/// A table holding all its limit allows still shrinks when a smaller slot
/// count has the same limit.
#[test]
fn shrink_of_a_full_table_drops_the_slots_its_limit_does_not_need() {
    let reserve = reserve(3);
    let (slack, smallest) = (64..4096)
        .find_map(|n| {
            let shape = FunnelShape::from_slots(n, reserve).ok()?;
            let smallest = FunnelShape::for_insert_budget(shape.max_insertions, reserve).ok()?;
            (smallest.n < shape.n).then_some((shape.n, smallest.n))
        })
        .expect("a slot count past the smallest for its limit");
    let mut table = raw_table(slack, 3);
    let limit = table.shape.max_insertions as u64;
    for key in 0..limit {
        assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
    }
    map::TableBackend::shrink_to(&mut table, 0);
    assert_eq!(table.shape.n, smallest);
    assert_eq!(table.shape.max_insertions as u64, limit);
    for key in 0..limit {
        assert!(table.find(&key, key).is_some());
    }
}

/// Whether `slot` is a padding lane of an ordinary bucket, which no entry
/// may occupy.
fn is_padding<K, V, S>(table: &FunnelTable<K, V, S>, slot: usize) -> bool {
    slot < table.shape.primary_offset && slot % table.shape.bucket_stride() >= table.shape.beta
}

#[test]
fn dense_scan_preserves_order_while_removals_make_the_table_sparse() {
    let mut table = raw_table(344, 4);
    let slots = (0..table.shape.slots)
        .filter(|&slot| slot % 11 != 0 && !is_padding(&table, slot))
        .collect::<Vec<_>>();
    for &slot in &slots {
        plant(&mut table, slot, slot as u64, slot as u64 + 100);
    }
    let mut scan = map::TableBackend::scan(&table);
    assert!(matches!(scan.mode, FunnelScanMode::Dense(_)));
    for slot in slots {
        let (ptr, found) = map::TableBackend::scan_next(&table, &mut scan).unwrap();
        assert_eq!(found, slot);
        // SAFETY: `scan_next` yields occupied slots; `extract_finish` tombstones
        // this one before it could be read again.
        let entry = unsafe { ptr.read() };
        assert_eq!((entry.key, entry.value), (slot as u64, slot as u64 + 100));
        map::TableBackend::extract_finish(&mut table, slot);
    }
    assert!(map::TableBackend::scan_next(&table, &mut scan).is_none());
    assert!(map::TableBackend::scan_next(&table, &mut scan).is_none());
    assert_eq!(table.entries(), 0);
}

/// A dense scan of a shape whose buckets end short of a group boundary
/// visits every occupied slot once, in slot order, across the padding lanes
/// of the ordinary levels and on into the special arrays, and reads no
/// padding control: one planted to read as occupied is never reported. On
/// buckets narrower than a group and on buckets that span groups.
#[test]
fn dense_scan_steps_over_bucket_padding_into_the_special_arrays() {
    let (wide, _) = smallest_wide_shape();
    for d in [3, wide] {
        let mut table = shape_table(budget_shape(4_096, d), d);
        assert_ne!(table.shape.beta % NARROW_GROUP_SIZE, 0, "d {d}");
        let limit = table.shape.max_insertions as u64;
        for key in 0..limit - 2 {
            assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
        }
        let special = [table.shape.primary_offset, table.shape.slots - 1];
        for (key, slot) in (limit - 2..).zip(special) {
            // SAFETY: `slot < slots`, the storage capacity.
            assert!(control::is_free(unsafe { table.storage.control_at(slot) }));
            plant(&mut table, slot, key, key);
        }
        // SAFETY: `slot < slots`, the storage capacity.
        let occupied = (0..table.shape.slots)
            .filter(|&slot| control::is_occupied(unsafe { table.storage.control_at(slot) }))
            .collect::<Vec<_>>();
        let planted = (0..table.shape.slots)
            .filter(|&slot| is_padding(&table, slot))
            .step_by(7)
            .collect::<Vec<_>>();
        assert_ne!(planted, [] as [usize; 0]);
        let occupied_control = control::control_fingerprint_low(0);
        for &slot in &planted {
            // SAFETY: `slot < slots`, the storage capacity, and the slot holds
            // an entry under its occupied control; the padding is restored after
            // the scan.
            unsafe {
                table.storage.write_with_control(
                    slot,
                    SlotEntry { key: 0, value: 0 },
                    occupied_control,
                );
            }
        }
        assert_eq!(occupied.len(), table.entries());
        let mut scan = map::TableBackend::scan(&table);
        assert!(matches!(scan.mode, FunnelScanMode::Dense(_)));
        let mut scanned = Vec::new();
        while let Some((_, slot)) = map::TableBackend::scan_next(&table, &mut scan) {
            scanned.push(slot);
        }
        assert_eq!(scanned, occupied);
        assert!(map::TableBackend::scan_next(&table, &mut scan).is_none());
        for &slot in &planted {
            // SAFETY: `slot < slots`; this restores the padding control.
            unsafe { table.storage.set_control(slot, CTRL_PADDING) };
        }
    }
}

#[test]
fn sparse_scan_visits_group_boundaries_and_tail_once_in_slot_order() {
    let mut table = raw_table(32_767, 3);
    // Group boundaries in the special arrays, where every lane can hold an
    // entry.
    let base = table.shape.primary_offset.next_multiple_of(GROUP_SIZE);
    let slots = [
        0,
        base + GROUP_SIZE - 1,
        base + GROUP_SIZE,
        base + 3 * GROUP_SIZE + 2,
        table.shape.slots - 1,
    ];
    assert!(slots.is_sorted() && slots[3] < slots[4]);
    for slot in slots {
        assert!(!is_padding(&table, slot), "slot {slot}");
        plant(&mut table, slot, slot as u64, slot as u64 + 100);
    }
    // Include a deleted slot next to a live slot in a cached group.
    // SAFETY: the slot lies between two placed slots.
    unsafe { table.storage.mark_tombstone(base + GROUP_SIZE + 1) };
    let mut scan = map::TableBackend::scan(&table);
    for slot in slots {
        let (ptr, found) = map::TableBackend::scan_next(&table, &mut scan).unwrap();
        assert_eq!(found, slot);
        // SAFETY: `scan_next` yields occupied slots.
        assert_eq!(unsafe { (*ptr).value }, slot as u64 + 100);
        // Draining changes control bytes while the cursor holds its mask.
        // SAFETY: as above; `extract_finish` tombstones the slot after the move.
        let entry = unsafe { ptr.read() };
        assert_eq!(entry.key, slot as u64);
        map::TableBackend::extract_finish(&mut table, slot);
    }
    assert!(map::TableBackend::scan_next(&table, &mut scan).is_none());
    assert!(map::TableBackend::scan_next(&table, &mut scan).is_none());
    assert_eq!(table.entries(), 0);
}

/// A refresh of a filter no key has left re-records it as the inserts
/// did, level bins included, in shapes whose entries reach from the first
/// level into the special arrays.
#[test]
#[cfg_attr(miri, ignore)]
fn refresh_membership_rebuilds_the_recorded_filter() {
    let mut bins = 0;
    for (n, d) in [(344, 4), (4096, 3), (32_767, 3)] {
        let mut table = raw_table(n, d);
        for index in 0..table.shape.max_insertions as u64 {
            let key = spread(index);
            table.place_unique(SlotEntry { key, value: index }, key);
        }
        let recorded = filter_tail(&table);
        bins |= recorded
            .iter()
            .fold(0, |bins, unit| bins | filter::unit_levels(*unit));
        table.clear_membership();
        table.refresh_membership();
        assert_eq!(filter_tail(&table), recorded, "n {n} d {d}");
    }
    assert_ne!(bins & OVERFLOW_LEVEL_BIT, 0);
    assert!((bins & !OVERFLOW_LEVEL_BIT).count_ones() > 4);
}

/// Every unit of `table`'s filter tail, level bin and membership alike.
fn filter_tail<V>(table: &FunnelTable<u64, V, IdentityBuildHasher>) -> Vec<FilterUnit> {
    let units = table.membership.region.words;
    // SAFETY: the tail holds `units` initialized units from its base on; a
    // table without any reads none.
    unsafe { core::slice::from_raw_parts(table.membership_ptr(), units).to_vec() }
}

/// Every control byte and filter word of `table`.
fn controls_and_filter<V>(
    table: &FunnelTable<u64, V, IdentityBuildHasher>,
) -> (Vec<u8>, Vec<FilterUnit>) {
    // SAFETY: `slot < slots`, the storage capacity.
    let controls = (0..table.shape.slots)
        .map(|slot| unsafe { table.storage.control_at(slot) })
        .collect();
    (controls, filter_tail(table))
}

/// Replacing a present key swaps it where it sits: every control, the
/// filter, each count and the epoch stay as they were, in a table without
/// tombstones and in one with them. An absent key is inserted.
#[test]
fn replace_key_leaves_the_table_of_a_present_key_as_it_was() {
    const KEYS: u64 = 600;
    type Map = FunnelHashMap<u64, u64, IdentityBuildHasher>;

    fn state(map: &Map) -> impl PartialEq + use<> {
        let table = map.table();
        (
            controls_and_filter(table),
            [
                table.entries(),
                table.tombstone_bound(),
                table.stale_membership(),
                table.head_left,
            ],
            map::TableBackend::epoch_snapshot(table),
        )
    }

    let mut map =
        Map::with_capacity_and_hasher(usize::try_from(KEYS).unwrap(), IdentityBuildHasher);
    for index in 0..KEYS {
        map.insert(spread(index), index);
    }
    for removed in [0, 3] {
        for index in (0..KEYS).step_by(removed.max(1)).take(removed * 50) {
            assert_eq!(map.remove(&spread(index)), Some(index));
        }
        assert_eq!(tombstone_controls(map.table()) != 0, removed != 0);
        let before = state(&map);
        let present = map.len();
        for index in 0..KEYS {
            let key = spread(index);
            if map.contains_key(&key) {
                assert_eq!(map.replace_key(key, u64::MAX), Some(key));
                assert_eq!(map.get(&key), Some(&index));
            }
        }
        assert_eq!(map.len(), present);
        assert!(state(&map) == before, "removed {removed}");
    }
    let absent = spread(KEYS);
    let len = map.len();
    assert_eq!(map.replace_key(absent, 7), None);
    assert_eq!(map.get(&absent), Some(&7));
    assert_eq!(map.len(), len + 1);
}

/// The reference side inserts through the vacant-entry placement walk, which
/// shares no lookup or vacancy code with the frameless insert.
#[test]
#[cfg_attr(miri, ignore)]
fn frameless_insert_places_and_records_like_the_placement_walk() {
    for (n, d) in placement_shapes() {
        let mut inline = raw_table(n, d);
        let mut walked = raw_table(n, d);
        let budget = inline.shape.max_insertions as u64;
        for index in 0..budget {
            let key = spread(index);
            assert_eq!(
                map::TableBackend::insert(&mut inline, key, index, key),
                None
            );
            let slot = walked.insert_for_vacant_by_walk(key, index, key);
            assert_eq!(
                inline.find(&key, key),
                Some(slot),
                "n {n} d {d} index {index}"
            );
        }
        assert_eq!(inline.entries(), walked.entries());
        assert_eq!(controls_and_filter(&inline), controls_and_filter(&walked));
        for index in 0..budget {
            let key = spread(index);
            assert_eq!(
                map::TableBackend::insert(&mut inline, key, index + 1, key),
                Some(index)
            );
            assert_eq!(
                map::TableBackend::find_entry(&inline, &key, key).map(|entry| entry.value),
                Some(index + 1)
            );
        }
        assert_eq!(inline.entries(), walked.entries());
        assert_eq!(controls_and_filter(&inline), controls_and_filter(&walked));
        // The budget is spent, so an unrecorded key grows the table first.
        let key = (budget..2 * budget)
            .map(spread)
            .find(|&key| !inline.membership_gate(key).passes())
            .unwrap();
        assert_eq!(inline.entries(), inline.shape.max_insertions);
        assert_eq!(map::TableBackend::insert(&mut inline, key, 0, key), None);
        assert!(inline.shape.n > n, "n {n} d {d}");
        assert!(inline.entries() <= inline.shape.max_insertions);
    }
}

/// A rebuild places each survivor where the placement walk would, in slot
/// order, and records it the same way.
#[test]
#[cfg_attr(miri, ignore)]
fn rebuild_places_and_records_like_the_placement_walk() {
    for (n, d) in placement_shapes() {
        let rebuilt = assert_rebuild_matches_placement_walk(n, d, |index| index);
        assert!(!rebuild_prefetches(&rebuilt), "n {n} d {d}");
    }
}

/// [`rebuild_places_and_records_like_the_placement_walk`] over a table large
/// enough for the rebuild to hash ahead of its placements. Wide values reach
/// that size in few slots.
#[test]
fn prefetching_rebuild_places_and_records_like_the_placement_walk() {
    const BUDGET: usize = 300;
    type WideValue = [u64; 2047];
    let n = budget_shape(BUDGET, 3).n;
    let rebuilt =
        assert_rebuild_matches_placement_walk(n, 3, |index| -> WideValue { [index; 2047] });
    assert!(rebuilt.shape.beta <= NARROW_GROUP_SIZE);
    assert!(rebuild_prefetches(&rebuilt));

    if cfg!(miri) {
        return;
    }
    let (wide, _) = smallest_wide_shape();
    let n = budget_shape(BUDGET, wide).n;
    let rebuilt =
        assert_rebuild_matches_placement_walk(n, wide, |index| -> WideValue { [index; 2047] });
    assert!(rebuilt.shape.beta > NARROW_GROUP_SIZE);
    assert!(rebuild_prefetches(&rebuilt));
}

/// Whether a rebuild out of `table` hashes ahead of its placements.
fn rebuild_prefetches<V>(table: &FunnelTable<u64, V, IdentityBuildHasher>) -> bool {
    table.shape.slots * size_of::<SlotEntry<u64, V>>() >= rebuild::PREFETCH_MIN_BYTES
}

/// Fills a table of `n` slots, tombstones a third of it, rebuilds it at the
/// same size and compares it with a table the survivors were inserted into
/// through the placement walk. Returns the rebuilt table.
fn assert_rebuild_matches_placement_walk<V>(
    n: usize,
    d: u32,
    value_of: impl Fn(u64) -> V,
) -> FunnelTable<u64, V, IdentityBuildHasher>
where
    V: Copy + PartialEq + core::fmt::Debug,
{
    let mut rebuilt = raw_table_of::<u64, V>(n, d);
    let budget = rebuilt.shape.max_insertions as u64;
    let key_of = |index: u64| {
        let key = spread(index);
        (key ^ (key >> 32)).wrapping_mul(SPREAD)
    };
    for index in 0..budget {
        let key = key_of(index);
        assert!(map::TableBackend::insert(&mut rebuilt, key, value_of(index), key).is_none());
    }
    // Tombstones, so the rebuild has slots to reclaim.
    for index in (0..budget).step_by(3) {
        let key = key_of(index);
        let slot = rebuilt.find(&key, key).unwrap();
        map::TableBackend::remove(&mut rebuilt, slot);
    }
    let mut survivors = Vec::new();
    let mut scan = OccupiedIndices::new();
    while let Some(slot) = scan.step(&rebuilt.storage) {
        // SAFETY: `step` yields occupied in-bounds slots.
        let entry = unsafe { rebuilt.storage.get_ref(slot) };
        survivors.push((entry.key, entry.value));
    }
    rebuilt.resize_with_transition(n, EpochTransition::ExplicitResize);

    let mut walked = raw_table_of::<u64, V>(n, d);
    for &(key, value) in &survivors {
        walked.insert_for_vacant_by_walk(key, value, key);
    }
    assert_eq!(rebuilt.entries(), survivors.len(), "n {n} d {d}");
    assert_eq!(rebuilt.head_left, walked.head_left, "n {n} d {d}");
    assert_eq!(tombstone_controls(&rebuilt), 0);
    assert!(
        controls_and_filter(&rebuilt) == controls_and_filter(&walked),
        "n {n} d {d}"
    );
    for &(key, value) in &survivors {
        assert_eq!(
            map::TableBackend::find_entry(&rebuilt, &key, key).map(|entry| entry.value),
            Some(value)
        );
    }
    rebuilt
}

/// Removals and inserts in turn, through the calls a map makes: each insert
/// stores its key where the placement walk would put it, rebuilds nothing,
/// and leaves the table holding what a model map holds. The turns take back
/// the key just removed or a new one, alone or two at a time, at half the
/// insertion limit and at the limit, for long enough to refresh the filter
/// and to carry the tombstone bound past the cleanup threshold.
#[test]
#[cfg_attr(miri, ignore)]
fn churn_places_like_the_placement_walk_and_never_rebuilds() {
    for (n, d, fill) in [(4096, 3, 2), (4096, 3, 1), (1 << 14, 3, 1)] {
        let mut table = raw_table(n, d);
        let budget = table.shape.max_insertions as u64;
        let mut model = alloc::collections::BTreeMap::new();
        let mut live = (0..budget / fill).collect::<Vec<_>>();
        for &index in &live {
            let key = spread(index);
            map::TableBackend::insert(&mut table, key, index, key);
            model.insert(key, index);
        }
        let generation = table.epoch_snapshot().generation;
        let mut fresh = budget;
        let threshold = capacity::tombstone_cleanup_threshold(table.shape.n);
        let (mut taken_back, mut reopened, mut refreshed, mut past_threshold) = (0, 0, 0, 0);
        for turn in 0..3 * table.shape.max_insertions {
            let pairs = if turn % 7 == 6 { 2 } else { 1 };
            let mut removed = Vec::new();
            for pair in 0..pairs {
                let at = (turn * 31 + pair) % live.len();
                let index = live.swap_remove(at);
                let key = spread(index);
                let stale = table.stale_membership();
                assert_eq!(
                    map::TableBackend::take(&mut table, &key, key),
                    model.remove(&key).map(|value| (key, value)),
                    "n {n} turn {turn}"
                );
                refreshed += usize::from(table.stale_membership() < stale);
                removed.push(index);
            }
            for index in removed {
                let index = if turn % 2 == 0 {
                    index
                } else {
                    fresh += 1;
                    fresh
                };
                let key = spread(index);
                let probe = table.prf.prepare(key);
                let walk = table.search_vacancy(probe).unwrap();
                // A key with no free lane in the head goes by the walk.
                if let Some(head) = table.first_free_in_head(probe) {
                    assert_eq!(
                        walk.slot,
                        table.slot_of(NonNull::new(head.lane).unwrap()),
                        "n {n} turn {turn}"
                    );
                }
                // SAFETY: the walk's slot is below the storage capacity.
                let control = unsafe { table.storage.control_at(walk.slot) };
                taken_back += usize::from(control == CTRL_TOMBSTONE);
                reopened += usize::from(table.head_left == 0);
                past_threshold += usize::from(table.tombstone_bound() > threshold);
                assert_eq!(
                    map::TableBackend::insert(&mut table, key, index, key),
                    model.insert(key, index),
                    "n {n} turn {turn}"
                );
                assert_eq!(table.find(&key, key), Some(walk.slot), "n {n} turn {turn}");
                assert_ne!(
                    table.membership_gate(key).levels() & walk.level_bit,
                    0,
                    "n {n} turn {turn}"
                );
                assert_eq!(table.entries(), model.len(), "n {n} turn {turn}");
                live.push(index);
            }
            if turn % 257 == 0 {
                assert!(tombstone_controls(&table) <= table.tombstone_bound());
            }
        }
        assert_eq!(
            table.epoch_snapshot().generation,
            generation,
            "n {n} fill {fill}"
        );
        assert_ne!(taken_back, 0, "n {n} fill {fill}");
        assert_ne!(refreshed, 0, "n {n} fill {fill}");
        assert_ne!(past_threshold, 0, "n {n} fill {fill}");
        assert_ne!(reopened, 0, "n {n} fill {fill}");
        for (key, value) in &model {
            let slot = table.find(key, *key).unwrap();
            assert_eq!(table.find_entry(key, *key).unwrap().value, *value);
            assert_ne!(
                table.membership_gate(*key).levels() & table.level_bit(slot),
                0
            );
        }
        for index in 0..fresh {
            let key = spread(index);
            assert_eq!(table.find(&key, key).is_some(), model.contains_key(&key));
        }
    }
}

/// A table at its insertion limit takes a new key for one it gave up, where
/// the placement walk would put it, and grows for the key after that.
#[test]
#[cfg_attr(miri, ignore)]
fn insert_at_the_limit_fills_the_room_a_delete_made_and_then_grows() {
    let mut with_tombstones = 0;
    for turn in 0..32_u64 {
        let mut table = raw_table(4096, 3);
        let limit = table.shape.max_insertions;
        let budget = limit as u64;
        for index in 0..budget {
            let key = spread(index);
            map::TableBackend::insert(&mut table, key, index, key);
        }
        let slots = table.shape.slots;
        let gone = spread(turn * 97);
        assert_eq!(
            map::TableBackend::take(&mut table, &gone, gone),
            Some((gone, turn * 97))
        );
        let key = spread(budget + turn);
        let walk = table.search_vacancy(table.prf.prepare(key)).unwrap();
        assert_eq!(map::TableBackend::insert(&mut table, key, turn, key), None);
        assert_eq!(table.find(&key, key), Some(walk.slot));
        assert_eq!(table.shape.slots, slots, "turn {turn}");
        assert_eq!(table.entries(), table.shape.max_insertions);
        with_tombstones += usize::from(tombstone_controls(&table) != 0);
        let next = spread(budget + 32 + turn);
        assert_eq!(
            map::TableBackend::insert(&mut table, next, turn, next),
            None
        );
        assert!(table.shape.slots > slots, "turn {turn}");
        assert_eq!(table.entries(), table.shape.max_insertions.min(limit + 1));
        for index in (0..budget).filter(|index| *index != turn * 97) {
            let key = spread(index);
            assert_eq!(
                table.find_entry(&key, key).map(|entry| entry.value),
                Some(index)
            );
        }
        assert_eq!(table.find(&gone, gone), None);
    }
    assert_ne!(with_tombstones, 0);
}

/// An insert through a vacant entry lands where the placement walk lands
/// and leaves the same controls, filter and counts, in a table without
/// tombstones and in one with them, sized for its keys or grown from empty,
/// and the entry search then finds the key where the lookup does. Among
/// tombstones a shape with a head places some keys without the walk.
#[test]
#[cfg_attr(miri, ignore)]
fn vacant_entry_insert_places_like_the_placement_walk() {
    type Table = FunnelTable<u64, u64, IdentityBuildHasher>;

    fn enter(table: &mut Table, key: u64, value: u64) -> usize {
        let vacant = table.find_for_entry(&key, key).err().unwrap();
        table.insert_for_vacant(key, value, vacant)
    }
    fn counts(table: &Table) -> [usize; 3] {
        [
            table.entries(),
            tombstone_controls(table),
            table.stale_membership(),
        ]
    }

    for (n, d) in core::iter::once((0, 3)).chain(placement_shapes()) {
        let mut entered = raw_table(n, d);
        let mut walked = raw_table(n, d);
        let budget = match entered.shape.max_insertions {
            0 => 3_000,
            sized => sized as u64,
        };
        for index in 0..budget {
            let key = spread(index);
            let slot = enter(&mut entered, key, index);
            assert_eq!(
                slot,
                walked.insert_for_vacant_by_walk(key, index, key),
                "n {n} d {d} index {index}"
            );
            assert_eq!(entered.find_for_entry(&key, key).ok(), Some(slot));
        }
        assert_eq!(counts(&entered), counts(&walked), "n {n} d {d}");
        for index in (0..budget).step_by(4) {
            let key = spread(index);
            for table in [&mut entered, &mut walked] {
                let slot = table.find(&key, key).unwrap();
                TableBackend::remove(table, slot);
            }
        }
        // Removed keys, which the filter still records, and new ones in turn.
        let mut without_walk = 0;
        for (turn, index) in (0..budget).step_by(4).enumerate() {
            let index = if turn % 2 == 0 { index } else { budget + index };
            let key = spread(index);
            VACANCY_WALKS.with(|walks| walks.set(0));
            let slot = enter(&mut entered, key, index);
            without_walk += usize::from(VACANCY_WALKS.with(Cell::get) == 0);
            assert_eq!(
                slot,
                walked.insert_for_vacant_by_walk(key, index, key),
                "n {n} d {d} index {index}"
            );
            assert_eq!(entered.find_for_entry(&key, key).ok(), Some(slot));
            assert_eq!(counts(&entered), counts(&walked), "n {n} d {d}");
            assert_eq!(
                entered.epoch_snapshot(),
                walked.epoch_snapshot(),
                "n {n} d {d}"
            );
        }
        assert!(without_walk != 0 || entered.shape.n == 0, "n {n} d {d}");
        assert_eq!(controls_and_filter(&entered), controls_and_filter(&walked));
    }
}

/// A key placed outside its full walk, in a level-zero bucket its probe does
/// not select, is found by every lookup through the table's flag.
#[test]
fn lookup_finds_a_key_placed_outside_its_walk_in_a_recorded_level() {
    const KEYS: u64 = 4;
    let mut table = raw_table(4096, 3);
    let level = table.shape.levels[0];
    for index in 1..=KEYS {
        let key = spread(index);
        // A key goes outside its walk only once the walk is full.
        fill_walk(&mut table, key, u64::MAX / 2 + index * 1_000);
        let probe = table.prf.prepare(key);
        let own = probe::ordinary_funnel_bucket(probe, level.multiplier, level.buckets);
        // The first lane of an untouched level-zero bucket the probe does
        // not select.
        let (_, slot) = (0..level.buckets)
            .map(|bucket| (bucket, level.offset + bucket * table.shape.bucket_stride()))
            .find(|&(bucket, slot)| {
                // SAFETY: a level-zero bucket starts inside the storage.
                own != bucket && control::is_free(unsafe { table.storage.control_at(slot) })
            })
            .unwrap();
        assert_eq!(table.vacancy_at(slot).level_bit, filter::level_bit_of(0));
        plant(&mut table, slot, key, index);
    }
    assert!(table.exceptional_placement);
    for index in 1..=KEYS {
        let key = spread(index);
        assert_eq!(
            map::TableBackend::find_entry(&table, &key, key).map(|entry| entry.value),
            Some(index),
            "index {index}"
        );
        let slot = table.find(&key, key);
        assert!(slot.is_some(), "index {index}");
        assert_eq!(
            map::TableBackend::find_for_entry(&table, &key, key).ok(),
            slot,
            "index {index}"
        );
    }
}

/// What a differential run met, so each fixture can prove its coverage.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
struct DifferentialCoverage {
    growths: usize,
    full_budget_inserts: usize,
    clears: usize,
    reseeds: usize,
    tombstone_cleanups: usize,
    past_cleanup_threshold: bool,
    exceptional: bool,
    overflow_entries: bool,
    /// A live key whose folded word is zero.
    zero_word_keys: bool,
    overwrites: usize,
    wide_buckets: bool,
    narrow_buckets: bool,
    /// Inserts of an absent key that the head walk placed.
    head_placements: usize,
    /// Head placements that took a tombstone.
    tombstone_placements: usize,
    /// Inserts of an absent key below the budget into a head that had no
    /// placement left until the insert counted the deletes before it.
    reopened_head_inserts: usize,
    /// Checks of a table holding deletes its counters had yet to see.
    uncounted_deletes: usize,
}

/// Asserts each condition, naming the one that fails and the coverage.
macro_rules! assert_covered {
    ($coverage:ident, $($check:expr),+ $(,)?) => {
        $(assert!($check, "{}: {:?}", stringify!($check), $coverage);)+
    };
}

/// Lengths, in operations, of the stretches one differential cycle runs in
/// order, and how often the table is checked against the model.
#[derive(Clone, Copy)]
struct DifferentialStream {
    operations: usize,
    filling: usize,
    mixed: usize,
    draining: usize,
    clear_every: usize,
    check_every: usize,
}

impl DifferentialStream {
    const SMALL: Self = Self {
        operations: 60_000,
        filling: 4_096,
        mixed: 2_048,
        draining: 6_144,
        clear_every: 9_973,
        check_every: 251,
    };
}

type DifferentialTable = FunnelTable<HashedKey, u64, IdentityBuildHasher>;

/// Every model entry is found where the ordered walk finds it, with the
/// model's value, under a filter that records it; the table holds nothing
/// else.
fn assert_matches_model(
    table: &DifferentialTable,
    model: &alloc::collections::BTreeMap<HashedKey, u64>,
    absent: &[HashedKey],
    coverage: &mut DifferentialCoverage,
) {
    assert_eq!(table.entries(), model.len());
    assert!(table.entries() <= table.shape.max_insertions);
    // The head never has more placements left than the limit less the
    // entries.
    assert!(table.head_left <= table.shape.max_insertions.saturating_sub(model.len()));
    // The tombstone bound holds with the uncounted deletes added, and no
    // delete ran past the threshold it had to settle at.
    assert!(table.tombstone_bound() >= tombstone_controls(table));
    assert!(table.stale_membership() <= membership::refresh_deletes(table.shape.max_insertions));
    assert!(table.settle_left >= 1);
    coverage.uncounted_deletes += usize::from(table.uncounted_deletes() != 0);
    coverage.wide_buckets |= table.shape.beta > NARROW_GROUP_SIZE;
    coverage.narrow_buckets |= table.shape.n != 0 && table.shape.beta <= NARROW_GROUP_SIZE;
    let mut scan = OccupiedIndices::new();
    let mut occupied = 0;
    while scan.step(&table.storage).is_some() {
        occupied += 1;
    }
    assert_eq!(occupied, model.len());
    // The ordered walk over every level the shape has, and the special
    // arrays behind the overflow bit.
    let every_level = if table.shape.n == 0 {
        0
    } else {
        every_level_bit(&table.shape)
    };
    let overflow_start = table
        .shape
        .levels
        .get(OVERFLOW_LEVEL)
        .map_or(table.shape.primary_offset, |level| level.offset);
    for slot in 0..table.shape.primary_offset {
        // SAFETY: `slot` is below the storage capacity.
        let control = unsafe { table.storage.control_at(slot) };
        assert_eq!(
            control == CTRL_PADDING,
            is_padding(table, slot),
            "slot {slot} holds {control:#x}"
        );
    }
    for (key, value) in model {
        let slot = table
            .find(key, key.hash)
            .unwrap_or_else(|| panic!("lost {key:?}"));
        assert_eq!(
            table.find_location_by_walk(key, key.hash, every_level),
            Some(slot),
            "{key:?}"
        );
        assert_eq!(
            table.find_entry(key, key.hash).map(|entry| entry.value),
            Some(*value),
            "{key:?}"
        );
        assert_ne!(
            table.membership_gate(key.hash).levels() & table.level_bit(slot),
            0,
            "{key:?} lost its level bit"
        );
        assert!(!is_padding(table, slot), "{key:?} sits in a padding lane");
        coverage.overflow_entries |= slot >= overflow_start;
        coverage.zero_word_keys |= key.hash == table.prf.zero_word_hash();
    }
    for key in absent {
        if !model.contains_key(key) {
            assert_eq!(table.find(key, key.hash), None, "{key:?}");
            assert_eq!(
                table.find_location_by_walk(key, key.hash, every_level),
                None,
                "{key:?}"
            );
        }
    }
}

fn occupied_controls<K, V, S>(table: &FunnelTable<K, V, S>) -> usize {
    (0..table.shape.slots)
        .filter(|&slot| control::is_occupied(table.storage.checked_control(slot)))
        .count()
}

fn tombstone_controls<K, V, S>(table: &FunnelTable<K, V, S>) -> usize {
    // SAFETY: `slot < slots`, the storage capacity.
    (0..table.shape.slots)
        .filter(|&slot| unsafe { table.storage.control_at(slot) } == CTRL_TOMBSTONE)
        .count()
}

/// Inserts `key`, which the model held `previous` for. Where the placement
/// walk puts an absent key is read off the table before the insert runs,
/// and an insert that keeps the storage must have stored the key there:
/// through the head, whose first free lane is that slot whenever the head
/// has one, or by the walk itself. Returns whether the insert rebuilt the
/// table.
fn insert_checking_the_head_walk(
    table: &mut DifferentialTable,
    key: HashedKey,
    value: u64,
    previous: Option<u64>,
    coverage: &mut DifferentialCoverage,
) -> bool {
    let before = table.membership_gate(key.hash);
    let probe = table.prf.prepare(key.hash);
    let storage = table.storage.ctrl_ptr();
    let below_budget = table.entries() < table.shape.max_insertions;
    let walk = table.search_vacancy(probe);
    // The scalar walk decides both: the slot of a present key, and the
    // vacancy of an absent one. It misses only a key outside its funnel.
    match ordered_walk(table, &key, key.hash) {
        Walked::Hit(slot) => {
            assert!(previous.is_some(), "{key:?}");
            assert_eq!(table.find(&key, key.hash), Some(slot), "{key:?}");
        }
        missed => {
            assert!(previous.is_none() || table.exceptional_placement, "{key:?}");
            if previous.is_none() {
                let vacant = missed.vacant();
                assert_eq!(walk.map(|vacancy| vacancy.slot), vacant, "{key:?}");
            }
        }
    }
    // The head takes an absent key below the budget.
    let head = (previous.is_none() && below_budget && table.shape.n != 0)
        .then(|| table.first_free_in_head(probe))
        .flatten();
    if let Some(head) = &head {
        let slot = table.slot_of(NonNull::new(head.lane).unwrap());
        assert_eq!(
            walk,
            Some(Vacancy {
                slot,
                level_bit: head.level_bit
            }),
            "{key:?}"
        );
        // SAFETY: `slot` is below the storage capacity.
        let control = unsafe { table.storage.control_at(slot) };
        coverage.tombstone_placements += usize::from(control == CTRL_TOMBSTONE);
        coverage.reopened_head_inserts += usize::from(table.head_left == 0);
        coverage.head_placements += 1;
    }
    assert_eq!(table.insert(key, value, key.hash), previous, "{key:?}");
    // A rebuild allocates the new storage before it frees the old.
    let rebuilt = table.storage.ctrl_ptr() != storage;
    if previous.is_none()
        && !rebuilt
        && let Some(vacancy) = walk
    {
        assert_eq!(table.find(&key, key.hash), Some(vacancy.slot), "{key:?}");
        assert_eq!(
            table.membership_gate(key.hash).levels(),
            before.levels() | vacancy.level_bit,
            "{key:?}"
        );
    }
    rebuilt
}

/// Ends a bulk delete, which cleans up when the bound is past the threshold
/// and the tombstones are within a group's share of the slots of it.
/// `true` if it cleaned up.
fn end_bulk_delete_checking_the_cleanup(table: &mut DifferentialTable) -> bool {
    let threshold = capacity::tombstone_cleanup_threshold(table.shape.n);
    let due = table.tombstone_bound() > threshold
        && tombstone_controls(table) + table.shape.slots / GROUP_SIZE > threshold;
    let (slots, prf) = (table.shape.n, table.prf);
    let generation = table.epoch_snapshot().generation;
    map::TableBackend::finish_deferred_removals(table);
    let cleaned = table.epoch_snapshot().generation != generation;
    assert_eq!(cleaned, due);
    if cleaned {
        assert_eq!((table.shape.n, table.prf), (slots, prf));
        assert_eq!(tombstone_controls(table), 0);
    }
    cleaned
}

/// Runs a fixed pseudo-random insert, overwrite, remove, lookup and clear
/// stream against a model map, starting from a table with no storage, and
/// checks a clone of the final table against the model too.
fn run_differential(
    d: u32,
    universe: &[HashedKey],
    stream: DifferentialStream,
    seed: u64,
) -> DifferentialCoverage {
    let reserve = reserve(d);
    let mut table = DifferentialTable::with_capacity_and_reserve_and_hasher_in(
        0,
        reserve,
        IdentityBuildHasher,
        Global,
    );
    assert_eq!(table.shape.n, 0);
    let mut model = alloc::collections::BTreeMap::new();
    let mut coverage = DifferentialCoverage::default();
    let mut next = test_support::xorshift_stream(seed);
    assert_matches_model(&table, &model, universe, &mut coverage);
    let cycle = stream.filling + stream.mixed + stream.draining;
    for step in 0..stream.operations {
        // A filling stretch meets the insertion budget and growth, a mixed
        // one reuses tombstones, and a draining one removes only live keys,
        // so tombstones pass the cleanup threshold; its few inserts draw
        // from the whole universe, and none of them cleans up.
        let (insert_below, draining) = match step % cycle {
            at if at < stream.filling => (85, false),
            at if at < stream.filling + stream.mixed => (50, false),
            _ => (3, true),
        };
        let drawn = universe[usize::try_from(next() % universe.len() as u64).unwrap()];
        let roll = next() % 100;
        let key = if draining && roll >= insert_below {
            model.range(drawn..).next().map_or(drawn, |(key, _)| *key)
        } else {
            drawn
        };
        let slots = table.shape.n;
        let prf = table.prf;
        if roll < 2 {
            assert_eq!(
                table.find_entry(&key, key.hash).map(|entry| entry.value),
                model.get(&key).copied(),
                "step {step} get {key:?}"
            );
        } else if roll < insert_below {
            let value = next();
            // The first insert allocates; only a later one meets a spent budget.
            coverage.full_budget_inserts += usize::from(
                table.shape.max_insertions > 0
                    && table.entries() == table.shape.max_insertions
                    && !model.contains_key(&key),
            );
            let previous = model.insert(key, value);
            coverage.overwrites += usize::from(previous.is_some());
            // The count reads every control byte, so it runs on a sample of
            // the inserts, and only on a table with that many lanes free.
            let threshold = capacity::tombstone_cleanup_threshold(slots);
            let past_threshold = step % 16 == 0
                && slots != 0
                && table.shape.slots - table.entries() > threshold
                && tombstone_controls(&table) > threshold;
            let rebuilt =
                insert_checking_the_head_walk(&mut table, key, value, previous, &mut coverage);
            // Only an absent key's insert rebuilds, and never at the same
            // size under the same seed, which is a cleanup.
            assert!(!(rebuilt && previous.is_some()), "step {step}");
            assert!(
                !(rebuilt && table.shape.n == slots && table.prf == prf),
                "step {step}"
            );
            coverage.past_cleanup_threshold |= past_threshold && !rebuilt;
        } else if step % stream.clear_every == stream.clear_every - 1 {
            table.clear();
            model.clear();
            coverage.clears += 1;
        } else {
            let location = table.find(&key, key.hash);
            let generation = table.epoch_snapshot().generation;
            let removed = location.map(|location| table.remove(location));
            assert_eq!(
                removed,
                model.remove(&key).map(|value| (key, value)),
                "step {step} remove {key:?}"
            );
            // A remove of a live key leaves a tombstone in its lane and
            // never rebuilds.
            if let Some(slot) = location {
                // SAFETY: `find` returns a slot below the storage capacity.
                let control = unsafe { table.storage.control_at(slot) };
                assert_eq!(control, CTRL_TOMBSTONE, "step {step}");
            }
            assert_eq!(table.epoch_snapshot().generation, generation, "step {step}");
        }
        assert!(table.entries() <= table.shape.max_insertions, "step {step}");
        // The first allocation is not a growth.
        coverage.growths += usize::from(slots != 0 && table.shape.n > slots);
        coverage.reseeds += usize::from(table.prf != prf);
        coverage.exceptional |= table.exceptional_placement;
        if step % cycle == cycle - 1 {
            coverage.tombstone_cleanups +=
                usize::from(end_bulk_delete_checking_the_cleanup(&mut table));
        }
        if step % stream.check_every == 0 {
            assert_matches_model(&table, &model, universe, &mut coverage);
        }
    }
    assert_matches_model(&table, &model, universe, &mut coverage);
    assert_matches_model(&table.clone_table(), &model, universe, &mut coverage);
    coverage
}

fn spread_universe(len: u64) -> Vec<HashedKey> {
    // The first key's folded word is zero until a reseed, so it draws
    // bucket zero in every level.
    let zero_word = FunnelPrf::new(FUNNEL_PROBE_SEED).zero_word_hash();
    (0..len)
        .map(|id| HashedKey {
            id,
            hash: if id == 0 { zero_word } else { spread(id) },
        })
        .collect()
}

#[test]
#[cfg_attr(miri, ignore)]
fn operation_streams_agree_with_a_model_map_and_the_ordered_walk() {
    for d in [3, 4] {
        let coverage = run_differential(
            d,
            &spread_universe(6_000),
            DifferentialStream::SMALL,
            0x2545_F491_4F6C_DD1D,
        );
        assert_covered!(
            coverage,
            coverage.narrow_buckets && !coverage.wide_buckets,
            coverage.growths >= 4,
            coverage.full_budget_inserts > 0,
            coverage.clears > 0,
            coverage.overwrites > 0,
            coverage.zero_word_keys,
            !coverage.exceptional,
            coverage.head_placements > 0,
            coverage.tombstone_placements > 0,
            coverage.reopened_head_inserts > 0,
            coverage.uncounted_deletes > 0,
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn operation_streams_agree_with_a_model_map_in_wide_buckets() {
    let large = DifferentialStream {
        operations: 200_000,
        filling: 60_000,
        mixed: 2_000,
        draining: 30_000,
        clear_every: 95_003,
        check_every: 4_099,
    };
    let (wide, _) = smallest_wide_shape();
    for d in [wide, 10] {
        let (keys, stream) = (80_000, large);
        let coverage = run_differential(d, &spread_universe(keys), stream, SPREAD);
        assert_covered!(
            coverage,
            coverage.wide_buckets && !coverage.narrow_buckets,
            coverage.growths > 0,
            coverage.full_budget_inserts > 0,
            coverage.past_cleanup_threshold,
            coverage.tombstone_cleanups > 0,
            coverage.overwrites > 0,
        );
    }
}

/// A few hashes shared by many keys overfill one probe path, which forces
/// the special arrays and placements outside the walk, and no redraw: a new
/// seed cannot separate equal hashes.
#[test]
#[cfg_attr(miri, ignore)]
fn operation_streams_agree_with_a_model_map_under_colliding_hashes() {
    let universe: Vec<HashedKey> = (0..900_u64)
        .map(|id| HashedKey {
            id,
            hash: (id % 3 + 1).wrapping_mul(SPREAD),
        })
        .collect();
    // Buckets narrower and wider than one control group.
    let (wide, wide_shape) = smallest_wide_shape();
    // The keys overfill a probe path only in a shape they outgrow, and the
    // smallest wide shape grows with the group width. The staged test below
    // reseeds that shape at any width.
    let outgrown = universe.len() > wide_shape.max_insertions;
    for d in [3, wide] {
        let coverage = run_differential(
            d,
            &universe,
            DifferentialStream::SMALL,
            0xD1B5_4A32_D192_ED03,
        );
        assert_covered!(
            coverage,
            coverage.wide_buckets == (d == wide),
            coverage.narrow_buckets == (d != wide),
            coverage.overflow_entries,
        );
        if d != wide || outgrown {
            assert_covered!(
                coverage,
                coverage.reseeds == 0,
                coverage.exceptional,
                coverage.past_cleanup_threshold,
                coverage.tombstone_cleanups > 0,
            );
        }
    }
}

/// With a key outside its funnel, the entry search and the insert still
/// find every key of `model` where the lookup does, and a vacant entry
/// stores `absent`.
fn enter_with_a_key_outside_its_funnel(
    table: &mut DifferentialTable,
    model: &mut alloc::collections::BTreeMap<HashedKey, u64>,
    absent: HashedKey,
) {
    assert!(table.exceptional_placement);
    for (key, value) in model.iter_mut() {
        let slot = table.find(key, key.hash);
        assert!(slot.is_some(), "{key:?}");
        assert_eq!(table.find_for_entry(key, key.hash).ok(), slot, "{key:?}");
        assert_eq!(
            table.insert(*key, *value + 1, key.hash),
            Some(*value),
            "{key:?}"
        );
        *value += 1;
        assert_eq!(table.find(key, key.hash), slot, "{key:?}");
    }
    let vacant = table.find_for_entry(&absent, absent.hash).err().unwrap();
    let slot = table.insert_for_vacant(absent, absent.id, vacant);
    assert_eq!(table.find(&absent, absent.hash), Some(slot));
    model.insert(absent, absent.id);
}

/// The smallest shapes on both sides of the group width, from a table without
/// storage through a spent budget, tombstones, a growth, a clear and a
/// reseeding rebuild, with a clone checked at each stage. Miri runs the wide
/// shape only where its budget stays small.
#[test]
fn smallest_shapes_agree_with_a_model_map_through_every_transition() {
    /// Largest budget the staged run fills under Miri.
    const MIRI_BUDGET: usize = 1 << 10;

    let (wide, _) = smallest_wide_shape();
    for d in [3, wide] {
        let budget = budget_shape(1, d).max_insertions;
        if cfg!(miri) && budget > MIRI_BUDGET {
            continue;
        }
        let universe = spread_universe(budget as u64 + 8);
        let mut coverage = DifferentialCoverage::default();
        let mut model = alloc::collections::BTreeMap::new();
        let mut table = DifferentialTable::with_capacity_and_reserve_and_hasher_in(
            0,
            reserve(d),
            IdentityBuildHasher,
            Global,
        );
        let mut check =
            |table: &DifferentialTable, model: &alloc::collections::BTreeMap<HashedKey, u64>| {
                assert_matches_model(table, model, &universe, &mut coverage);
                assert_matches_model(&table.clone_table(), model, &universe, &mut coverage);
            };
        check(&table, &model);

        // The smallest shape, filled to its budget without a tombstone.
        for key in &universe[..budget] {
            assert_eq!(table.insert(*key, key.id, key.hash), None, "d {d} {key:?}");
            model.insert(*key, key.id);
        }
        assert_eq!(table.shape.max_insertions, budget, "d {d}");
        assert_eq!(
            (table.entries(), tombstone_controls(&table)),
            (budget, 0),
            "d {d}"
        );
        check(&table, &model);

        // Tombstones on the walks, then inserts that reuse some of them.
        for key in universe[..budget].iter().step_by(3) {
            let location = table.find(key, key.hash).unwrap();
            assert_eq!(table.remove(location), (*key, key.id), "d {d}");
            model.remove(key);
        }
        assert_ne!(tombstone_controls(&table), 0, "d {d}");
        check(&table, &model);
        for key in universe[..budget].iter().step_by(6) {
            assert_eq!(
                table.insert(*key, key.id + 1, key.hash),
                None,
                "d {d} {key:?}"
            );
            model.insert(*key, key.id + 1);
        }
        check(&table, &model);

        // Inserts past the budget grow the table.
        let slots = table.shape.n;
        for key in &universe {
            assert_eq!(
                table.insert(*key, key.id + 2, key.hash),
                model.insert(*key, key.id + 2),
                "d {d} {key:?}"
            );
        }
        assert!(table.shape.n > slots, "d {d}");
        check(&table, &model);

        table.clear();
        model.clear();
        check(&table, &model);

        // Keys sharing one hash overfill its probe path, which no redraw
        // separates, so the next one goes outside it.
        let prf = table.prf;
        let mut id = 1 << 32;
        while !table.exceptional_placement {
            let key = HashedKey { id, hash: SPREAD };
            assert_eq!(table.insert(key, id, key.hash), None, "d {d} {key:?}");
            model.insert(key, id);
            id += 1;
            assert!(model.len() <= table.shape.max_insertions, "d {d}");
        }
        assert_eq!(table.prf, prf, "d {d}");
        check(&table, &model);

        let absent = HashedKey { id, hash: SPREAD };
        enter_with_a_key_outside_its_funnel(&mut table, &mut model, absent);
        check(&table, &model);
    }
}

/// A recorded unit's leading zeros, as the first-match walk reads them, name
/// the head entry of its bin's shallowest level whatever its membership bits:
/// the level's own for a level with a bit, and the absent one after them for
/// the overflow bit. A unit that records no key is not walked.
#[test]
fn a_wide_bin_leads_with_the_index_of_its_shallowest_level() {
    let lead = |levels: u16| {
        let leads = [1, 1 << (MEMBERSHIP_BITS - 1), (1 << MEMBERSHIP_BITS) - 1].map(|bits| {
            let unit = filter::unit_of(bits, levels);
            assert_eq!(filter::unit_levels(unit), levels);
            WideLevelBin::of_recording_unit(unit, bits)
                .unwrap()
                .get()
                .leading_zeros() as usize
        });
        assert!(leads.iter().all(|&lead| lead == leads[0]));
        leads[0]
    };
    for level in 0..OVERFLOW_LEVEL {
        assert_eq!(lead(filter::level_bit_of(level)), level);
        assert_eq!(
            lead(filter::level_bit_of(level) | OVERFLOW_LEVEL_BIT),
            level
        );
    }
    assert_eq!(lead(OVERFLOW_LEVEL_BIT), OVERFLOW_LEVEL);
    assert!(WideLevelBin::of_recording_unit(filter::unit_of(0, u16::MAX), 1).is_none());
    assert!(WideLevelBin::of_recording_unit(filter::unit_of(1, u16::MAX), 2).is_none());
}

/// The head is the one [`write_head_levels`] derives from the table's own
/// shape and storage.
fn assert_head_addresses_storage<K, V, S>(table: &FunnelTable<K, V, S>) {
    let mut derived = [HeadLevel::UNWRITTEN; HEAD_ENTRIES];
    head::write_head_levels(&mut derived, &table.shape, &table.storage);
    for (index, (head, derived)) in table.head.iter().zip(&derived).enumerate() {
        assert_eq!(head.multiplier, derived.multiplier, "entry {index}");
        assert_eq!(head.buckets, derived.buckets, "entry {index}");
        assert_eq!(head.ctrl, derived.ctrl, "entry {index}");
        assert_eq!(head.lead_origin, derived.lead_origin, "entry {index}");
    }
    assert_eq!(table.last_lanes, table.shape.last_lanes());
    assert_eq!(table.wide_bucket, table.shape.wide_bucket());
    assert_eq!(table.wide_group, table.shape.wide_group());
}

/// Absent keys inserted between the operations that write and clear
/// tombstones land where the placement walk would put them, and the map
/// keeps what a model map keeps: single removals, `retain`, `extract_if`
/// run to its end and dropped part way, a clone, a rebuild, `drain`,
/// `clear`, and churn through growth.
#[test]
#[allow(clippy::too_many_lines)]
fn inserts_place_like_the_placement_walk_around_every_removal() {
    use alloc::collections::BTreeMap;

    type Map = FunnelHashMap<u64, u64, crate::test_support::FixedHashBuilder>;

    fn tombstone_lanes(map: &Map) -> usize {
        tombstone_controls(map.table())
    }
    fn check(map: &Map, model: &BTreeMap<u64, u64>) {
        let table = map.table();
        assert!(table.head_left <= table.shape.max_insertions - map.len());
        assert!(table.tombstone_bound() >= tombstone_lanes(map));
        assert_eq!(map.len(), model.len());
        for (key, value) in model {
            assert_eq!(map.get(key), Some(value), "key {key}");
        }
    }
    // The scan of every lane after each single step, where it is cheap.
    fn check_step(map: &Map, model: &BTreeMap<u64, u64>) {
        if !cfg!(miri) {
            check(map, model);
        }
    }
    // Inserts `count` absent keys, checking each placement against the
    // placement walk's vacancy from before it.
    struct Stream {
        next: u64,
        through_head: usize,
        around_tombstones: usize,
    }
    impl Stream {
        fn insert(&mut self, map: &mut Map, model: &mut BTreeMap<u64, u64>, count: usize) {
            for _ in 0..count {
                let key = spread(self.next);
                self.next += 1;
                let hash = map.hasher().hash_one(key);
                let table = map.table();
                let probe = table.prf.prepare(hash);
                let (storage, walk) = (table.storage.ctrl_ptr(), table.search_vacancy(probe));
                let through_head = table.entries() < table.shape.max_insertions
                    && table.first_free_in_head(probe).is_some();
                let tombstones = tombstone_lanes(map);
                assert_eq!(map.insert(key, self.next), None);
                model.insert(key, self.next);
                let table = map.table();
                if table.storage.ctrl_ptr() == storage {
                    let slot = walk.unwrap().slot;
                    assert_eq!(table.find(&key, hash), Some(slot), "key {key}");
                    self.through_head += usize::from(through_head);
                    self.around_tombstones += usize::from(tombstone_lanes(map) < tombstones);
                } else {
                    assert!(!through_head, "key {key}");
                }
                check_step(map, model);
            }
        }
    }

    let mut map: Map = FunnelHashMap::with_capacity_and_hasher(256, test_support::fixed_hasher());
    let mut model = BTreeMap::new();
    let mut stream = Stream {
        next: 0,
        through_head: 0,
        around_tombstones: 0,
    };
    stream.insert(&mut map, &mut model, 150);

    // Removals, then inserts among their tombstones.
    let removed: Vec<u64> = model.keys().copied().step_by(3).collect();
    for key in removed {
        assert_eq!(map.remove(&key), model.remove(&key));
        check_step(&map, &model);
    }
    check(&map, &model);
    stream.insert(&mut map, &mut model, 20);

    map.retain(|key, _| key % 5 != 0);
    model.retain(|key, _| key % 5 != 0);
    check(&map, &model);
    stream.insert(&mut map, &mut model, 20);

    // An extraction run to its end, and one dropped part way.
    for extracted in map.extract_if(|key, _| key % 7 == 0).collect::<Vec<_>>() {
        assert_eq!(model.remove(&extracted.0), Some(extracted.1));
    }
    check(&map, &model);
    stream.insert(&mut map, &mut model, 20);
    for extracted in map
        .extract_if(|key, _| key % 2 == 0)
        .take(9)
        .collect::<Vec<_>>()
    {
        assert_eq!(model.remove(&extracted.0), Some(extracted.1));
    }
    check(&map, &model);
    stream.insert(&mut map, &mut model, 20);

    // A clone carries the tombstones with it.
    let mut clone = map.clone();
    let mut clone_model = model.clone();
    check(&clone, &clone_model);
    let mut clone_stream = Stream {
        next: 1 << 40,
        through_head: 0,
        around_tombstones: 0,
    };
    clone_stream.insert(&mut clone, &mut clone_model, 20);

    // A rebuild leaves no tombstone.
    assert_ne!(tombstone_lanes(&map), 0);
    map.shrink_to_fit();
    check(&map, &model);
    assert_eq!(tombstone_lanes(&map), 0);
    assert_eq!(
        map.table().head_left,
        map.table().shape.max_insertions - map.len()
    );
    stream.insert(&mut map, &mut model, 20);

    // A drain run to its end, a clear, and a clear after removals.
    for drained in map.drain().collect::<Vec<_>>() {
        assert_eq!(model.remove(&drained.0), Some(drained.1));
    }
    check(&map, &model);
    stream.insert(&mut map, &mut model, 40);
    map.clear();
    model.clear();
    check(&map, &model);
    stream.insert(&mut map, &mut model, 40);
    let removed: Vec<u64> = model.keys().copied().step_by(2).collect();
    for key in removed {
        assert_eq!(map.remove(&key), model.remove(&key));
    }
    map.clear();
    model.clear();
    check(&map, &model);
    assert_ne!(map.table().head_left, 0);

    // Churn through tombstone reuse and growth.
    stream.insert(&mut map, &mut model, 100);
    for _ in 0..if cfg!(miri) { 200 } else { 3_000 } {
        let key = *model.keys().next().unwrap();
        assert_eq!(map.remove(&key), model.remove(&key));
        check_step(&map, &model);
        stream.insert(&mut map, &mut model, 1);
    }
    stream.insert(&mut map, &mut model, 400);
    check(&map, &model);
    check(&clone, &clone_model);
    assert_ne!(stream.through_head, 0);
    assert_ne!(stream.around_tombstones, 0);
    assert_ne!(clone_stream.around_tombstones, 0);
}

/// The head placement copies an absent key and its value into the table,
/// and the insert then gives both up without dropping them: each drops
/// once, with the table.
#[test]
fn head_placement_takes_key_and_value_without_dropping_either() {
    // Counted in a static, not behind a pointer the key or value owns, so
    // a second drop is a wrong count and not a use after free.
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Tracked {
        id: u64,
    }
    impl Drop for Tracked {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl PartialEq for Tracked {
        fn eq(&self, other: &Self) -> bool {
            self.id == other.id
        }
    }
    impl Eq for Tracked {}
    impl Hash for Tracked {
        fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
            self.id.hash(state);
        }
    }

    const ENTRIES: usize = 100;
    let tracked = |id| Tracked { id };
    let mut map = FunnelHashMap::with_capacity_and_hasher(128, test_support::fixed_hasher());
    let open = map.table().head_left;
    for id in 0..ENTRIES as u64 {
        assert!(map.insert(tracked(id), tracked(id)).is_none());
    }
    // Every insert went through the head.
    assert_eq!(map.table().head_left, open - ENTRIES);
    assert_eq!(DROPS.load(Ordering::Relaxed), 0);
    drop(map);
    assert_eq!(DROPS.load(Ordering::Relaxed), 2 * ENTRIES);
}

/// The head placement walks the levels that own a level-bin bit without
/// asking whether each exists, so every shape must have them all, and each
/// head entry the walk reads must address groups of the storage.
#[test]
#[cfg_attr(miri, ignore = "builds a table for each of thousands of shapes")]
fn every_shape_has_the_levels_the_head_placement_walks() {
    for d in geometry::MIN_FUNNEL_RESERVE_EXPONENT..=8 {
        let reserve = reserve(d);
        let levels = 4 * d as usize + 10;
        assert!(levels >= geometry::MIN_FUNNEL_LEVELS);
        let mut shapes = 0;
        for n in (2..4_000).chain((1 << 16)..(1 << 16) + 200) {
            let Ok(shape) = FunnelShape::from_slots(n, reserve) else {
                continue;
            };
            shapes += 1;
            assert_eq!(shape.levels.len(), levels, "d={d} n={n}");
            let table = raw_table(n, d);
            let controls = table.storage.ctrl_ptr() as usize;
            for (index, level) in table.head[..OVERFLOW_LEVEL].iter().enumerate() {
                assert_ne!(level.buckets, 0, "d={d} n={n} entry {index}");
                let first = level.ctrl as usize;
                let end = first + level.buckets * table.shape.bucket_stride();
                assert!(
                    controls <= first && end <= controls + table.shape.primary_offset,
                    "d={d} n={n} entry {index}"
                );
            }
        }
        assert_ne!(shapes, 0, "d={d}");
    }
    // Below the smallest exponent no plan exists, so no shape with fewer
    // levels does.
    let below = reserve(geometry::MIN_FUNNEL_RESERVE_EXPONENT - 1);
    assert!((2..4_000).all(|n| FunnelShape::from_slots(n, below).is_err()));
}

/// Every path that gives a table another storage gives it that storage's
/// head: growth, shrinking, the empty shape, and a clone. A clear keeps
/// both. Lookups, inserts and removals read and write through the head after
/// each.
#[test]
fn head_follows_its_storage_through_every_replacement() {
    let key_of = spread;
    let check = |table: &mut FunnelTable<u64, u64, IdentityBuildHasher>, live: u64| {
        assert_head_addresses_storage(table);
        assert_eq!(table.entries() as u64, live);
        for index in 0..live {
            let key = key_of(index);
            let found = table.find_entry(&key, key).map(|entry| entry.value);
            assert_eq!(found, Some(index), "index {index}");
        }
        // Through the head and back out, where the table has room.
        if table.shape.max_insertions as u64 > live {
            let key = key_of(live);
            assert_eq!(map::TableBackend::insert(table, key, live, key), None);
            assert_eq!(map::TableBackend::take(table, &key, key), Some((key, live)));
        }
        assert_eq!(
            map::TableBackend::take(table, &key_of(live), key_of(live)),
            None
        );
    };

    let mut table = raw_table(144, 3);
    check(&mut table, 0);
    let live = 40;
    for index in 0..live {
        let key = key_of(index);
        assert_eq!(map::TableBackend::insert(&mut table, key, index, key), None);
    }
    check(&mut table, live);

    let grown = budget_shape(256, 3);
    map::TableBackend::try_resize(&mut table, grown.n).unwrap();
    assert_eq!(table.shape.n, grown.n);
    assert_eq!(map::TableBackend::total_slots(&table), grown.n);
    check(&mut table, live);

    map::TableBackend::shrink_to(&mut table, 0);
    assert!(table.shape.n < grown.n);
    check(&mut table, live);

    let mut cloned = map::TableBackend::clone_table(&table);
    assert_ne!(cloned.storage.ctrl_ptr(), table.storage.ctrl_ptr());
    check(&mut cloned, live);
    drop(table);
    check(&mut cloned, live);

    map::TableBackend::clear(&mut cloned);
    check(&mut cloned, 0);

    map::TableBackend::shrink_to(&mut cloned, 0);
    assert_eq!(cloned.shape.n, 0);
    assert_head_addresses_storage(&cloned);
    assert_eq!(
        cloned
            .find_entry(&key_of(1), key_of(1))
            .map(|entry| entry.value),
        None
    );
    assert_eq!(
        map::TableBackend::take(&mut cloned, &key_of(1), key_of(1)),
        None
    );

    // Out of the empty shape again, through the insert's own growth.
    for index in 0..live {
        let key = key_of(index);
        assert_eq!(
            map::TableBackend::insert(&mut cloned, key, index, key),
            None
        );
        assert_head_addresses_storage(&cloned);
    }
    check(&mut cloned, live);
}

/// An empty shape keeps an all-absent head, which no insert walks and which
/// matches nothing in a first-match scan. Any other shape addresses its
/// levels from the head. An entry that is no level points at the group past
/// the slots.
#[test]
fn only_the_empty_shape_keeps_an_absent_head() {
    let past_the_slots = |table: &FunnelTable<u64, u64, IdentityBuildHasher>,
                          head: &HeadLevel<SlotEntry<u64, u64>>| {
        head.buckets == 0 && table.slot_of(NonNull::new(head.ctrl).unwrap()) == table.shape.slots
    };
    let empty = FunnelShape::empty();
    let table = shape_table(empty, 3);
    assert!(table.head.iter().all(HeadLevel::is_absent));
    assert!(table.head.iter().all(|head| past_the_slots(&table, head)));

    let (wide, smallest_wide) = smallest_wide_shape();
    let shapes = [
        (budget_shape(1, 3), 3),
        (budget_shape(1 << 19, 3), 3),
        (smallest_wide, wide),
        (budget_shape(1 << 19, wide), wide),
    ];
    for (shape, d) in shapes {
        let table = shape_table(shape, d);
        let recorded = table.shape.levels.len().min(OVERFLOW_LEVEL);
        for (head, level) in table.head.iter().zip(&table.shape.levels[..recorded]) {
            assert_eq!(head.multiplier, level.multiplier);
            assert_eq!(head.buckets, level.buckets);
            assert_eq!(
                table.slot_of(NonNull::new(head.ctrl).unwrap()),
                level.offset
            );
            // SAFETY: a level starts inside the storage.
            let data = unsafe { table.storage.slot_ptr(level.offset) };
            // SAFETY: slot zero of a level is inside it.
            assert_eq!(unsafe { head.entry(0) }.cast(), data);
        }
        assert!(table.head[recorded..].iter().all(HeadLevel::is_absent));
        assert!(
            table.head[recorded..]
                .iter()
                .all(|head| past_the_slots(&table, head))
        );
    }
}

/// Runs `check` on a full table, then again once every third key has left
/// a tombstone on the walks of the rest. `check` gets the table, the count
/// of keys placed in it, and a label for its messages.
fn check_full_then_tombstoned(
    check: impl Fn(&FunnelTable<u64, u64, IdentityBuildHasher>, u64, &str),
) {
    let mut table = raw_table(5_472, 8);
    let live = table.shape.max_insertions as u64;
    for key in 0..live {
        assert!(!table.place_unique(
            SlotEntry { key, value: key },
            table.hash_builder.hash_one(key)
        ));
    }
    check(&table, live, "clean full table");
    for key in (0..live).step_by(3) {
        let hash = table.hash_builder.hash_one(key);
        let slot = table.find(&key, hash).unwrap();
        map::TableBackend::remove(&mut table, slot);
    }
    assert!(tombstone_controls(&table) > 0);
    check(&table, live, "tombstoned table");
}

/// The placement walk must land where the ordered walk reports `Vacant`
/// for an absent key, on clean epochs and with tombstones on the walk.
#[test]
#[cfg_attr(miri, ignore)]
fn vacancy_walk_matches_the_ordered_walk_for_absent_keys() {
    check_full_then_tombstoned(|table, live, label| {
        let mut vacant = 0_usize;
        for key in live..live + 4_096 {
            let hash = table.hash_builder.hash_one(key);
            let probe = FunnelPrf::new(FUNNEL_PROBE_SEED).prepare(hash);
            let exact = ordered_walk(table, &key, hash);
            assert_eq!(
                table.search_vacancy(probe),
                exact.vacant().map(|slot| table.vacancy_at(slot)),
                "{label} key={key}"
            );
            vacant += usize::from(exact.vacant().is_some());
        }
        assert!(vacant > 0, "{label}: fixture never reached a vacancy");
    });
}

/// With every level bit set, the read-only walk must report exactly the
/// ordered walk's hits, for present and absent keys, on clean epochs and with
/// tombstones on the walk.
#[test]
#[cfg_attr(miri, ignore)]
fn lookup_walk_matches_the_ordered_walk_hits() {
    check_full_then_tombstoned(|table, live, label| {
        let every_level = every_level_bit(&table.shape);
        for key in 0..live + 4_096 {
            let hash = table.hash_builder.hash_one(key);
            let fingerprint = table.prf.prepare(hash).fingerprint();
            let probe = FunnelPrf::new(FUNNEL_PROBE_SEED).prepare(hash);
            let expected = ordered_walk(table, &key, hash).hit();
            assert_eq!(
                table.lookup_recorded_levels(&key, probe, fingerprint, every_level),
                expected,
                "{label} key={key}"
            );
        }
    });
}

#[test]
#[cfg_attr(miri, ignore)]
fn deletes_past_the_threshold_refresh_the_membership_filter() {
    test_support::assert_deletes_past_threshold_refresh_filter::<
        FunnelTable<u64, u64, test_support::FixedHashBuilder>,
    >(
        |table, key| {
            table
                .membership_gate(table.hash_builder.hash_one(key))
                .passes()
        },
        FunnelTable::stale_membership,
        |threshold| threshold + 1,
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn pop_first_churn_restores_paper_placement() {
    test_support::assert_pop_first_churn_restores_paper_placement::<
        FunnelTable<u64, u64, test_support::FixedHashBuilder>,
    >(|table| table.exceptional_placement);
}

#[test]
#[cfg_attr(miri, ignore)]
fn selector_reuses_a_geometry_at_its_reported_capacity() {
    for requested in 1..512 {
        let selected = budget_shape(requested, 3);
        let at_capacity = budget_shape(selected.max_insertions, 3);
        assert_eq!(at_capacity.n, selected.n, "request={requested}");
        assert_eq!(at_capacity.max_insertions, selected.max_insertions);
    }
    let headline = budget_shape(28_672, 3);
    assert_eq!(headline.n, 32_767);
    assert_eq!(headline.max_insertions, 28_672);
}

/// Rebuilds a scalar location's global slot from `shape`, checking each
/// component against the region it names.
fn decompose_scalar_location(shape: &FunnelShape, location: ScalarFunnelLocation) -> usize {
    match location {
        ScalarFunnelLocation::Ordinary {
            level,
            bucket,
            slot_in_bucket,
            ..
        } => {
            assert!(bucket < shape.levels[level].buckets);
            assert!(slot_in_bucket < shape.beta);
            bucket_slots(shape, &shape.levels[level], bucket)
                .nth(slot_in_bucket)
                .unwrap()
        }
        ScalarFunnelLocation::SpecialPrimary { slot, .. } => {
            assert!(slot < shape.primary_len);
            shape.primary_offset + slot
        }
        ScalarFunnelLocation::SpecialFallback {
            bucket,
            slot_in_bucket,
            ..
        } => {
            assert!(bucket < shape.fallback_bucket_count);
            assert!(slot_in_bucket < shape.fallback_bucket_width);
            shape.fallback_offset + bucket * shape.fallback_bucket_width + slot_in_bucket
        }
    }
}

/// The oracle's number for storage slot `slot`. The oracle packs each
/// level's buckets end to end. The storage gives each bucket whole groups,
/// leaving the lanes past its last slot unused. Both lay the special regions
/// after the ordinary levels.
fn scalar_slot_number(config: PaperConfig, slot: usize) -> usize {
    let plan = config.funnel_plan().unwrap();
    let beta = plan.beta();
    let lanes = bucket::group_lanes(beta);
    let stride = beta.div_ceil(lanes) * lanes;
    let mut storage_base = 0;
    let mut oracle_base = 0;
    for buckets in plan.ordinary_bucket_counts() {
        let rel = slot - storage_base;
        if rel < buckets * stride {
            let (bucket, lane) = (rel / stride, rel % stride);
            assert!(lane < beta, "slot {slot} is a padding lane");
            return oracle_base + bucket * beta + lane;
        }
        storage_base += buckets * stride;
        oracle_base += buckets * beta;
    }
    slot - storage_base + oracle_base
}

#[test]
#[cfg_attr(miri, ignore)]
fn funnel_locations_match_the_independent_scalar_oracle() {
    for &(n, d) in &[(144, 3), (344, 4), (1_372, 6), (5_472, 8), (21_856, 10)] {
        let config = PaperConfig::new(n, d).unwrap();
        let mut scalar = ScalarFunnel::new(config, FunnelPrf::new(FUNNEL_PROBE_SEED));
        let mut table = raw_table(n, d);
        let mut locations = Vec::with_capacity(config.max_insertions());
        for identity in 0..config.max_insertions() as u64 {
            let (result, _) = scalar.insert(identity);
            let ScalarFunnelInsert::Inserted(expected) = result else {
                panic!("scalar insertion failed at {identity}");
            };
            assert_eq!(
                map::TableBackend::insert(&mut table, identity, identity ^ 0x55, identity,),
                None
            );
            let actual = table.find(&identity, identity).unwrap();
            // The oracle numbers its slots without the padding lanes.
            assert_eq!(
                scalar_slot_number(config, actual),
                expected.global_slot(),
                "n={n} key={identity}"
            );
            // The shape's regions name the same slot by level, bucket and
            // lane.
            assert_eq!(
                actual,
                decompose_scalar_location(&table.shape, expected),
                "n={n} key={identity}"
            );
            locations.push((
                identity,
                actual,
                table.storage.checked_slot_ptr(actual) as usize,
            ));
            assert_eq!(table.find(&identity, identity), Some(actual));
        }
        assert_eq!(table.entries(), scalar.len());
        assert_eq!(scalar.locations().count(), locations.len());
        for (expected, identity) in scalar.locations() {
            let global_slot = locations[usize::try_from(identity).unwrap()].1;
            assert_eq!(
                decompose_scalar_location(&table.shape, expected),
                global_slot,
                "n={n} key={identity} {expected:?}"
            );
        }
        for &(identity, location, pointer) in &locations {
            assert_eq!(
                table.find(&identity, identity),
                Some(location),
                "moved n={n} key={identity}"
            );
            assert_eq!(table.storage.checked_slot_ptr(location) as usize, pointer);
        }

        let duplicate = config.max_insertions() as u64 / 2;
        let len = table.entries();
        assert_eq!(
            map::TableBackend::insert(&mut table, duplicate, u64::MAX, duplicate,),
            Some(duplicate ^ 0x55)
        );
        assert_eq!(table.entries(), len);
        assert_eq!(
            table.find(&duplicate, duplicate),
            Some(locations[duplicate as usize].1)
        );

        let absent = config.max_insertions() as u64 + 1_000_000;
        assert_eq!(table.find(&absent, absent), None);
    }
}

#[test]
fn funnel_search_reaches_primary_and_alternating_fallback_in_order() {
    type Table = FunnelTable<u64, u64, IdentityBuildHasher>;

    /// The index word `position` of the chain of a key hashing to
    /// `identity` draws from `[0, upper)`.
    fn sample(identity: u64, position: usize, upper: usize) -> usize {
        let position = position as u64;
        let domain = ProbeDomain::FunnelChain { position };
        let word = FunnelPrf::new(FUNNEL_PROBE_SEED).word(identity, domain, 0, 0);
        probe::reduce_word(word, upper)
    }
    /// The ordered walk and the placement walk of a key hashing to
    /// `identity` both end on `slot`.
    fn assert_walks_end_at(table: &Table, identity: u64, slot: usize) {
        assert_eq!(
            ordered_walk(table, &identity, identity),
            Walked::Vacant(slot)
        );
        let placed = table.search_vacancy(table.prf.prepare(identity));
        assert_eq!(placed.map(|vacancy| vacancy.slot), Some(slot));
    }
    fn occupy(table: &mut Table, slot: usize, key: u64, fingerprint: u8) {
        if control::is_free(table.storage.checked_control(slot)) {
            // SAFETY: `checked_control` bounds-checked `slot`.
            unsafe {
                table
                    .storage
                    .write_with_control(slot, SlotEntry { key, value: key }, fingerprint);
            }
            // Placing a slot directly still owes the filter its record.
            let membership = table.membership_slot(key);
            table.record_membership(membership, table.level_bit(slot));
            table.set_entries(table.entries() + 1);
        }
    }

    let mut table = raw_table(32_768, 3);
    let fallback_count = table.shape.fallback_bucket_count;
    let primary_position = table.shape.levels.len();
    let fallback_position = primary_position + table.shape.loglog_ceiling;
    let fallback_buckets = |identity| {
        [fallback_position, fallback_position + 1]
            .map(|position| sample(identity, position, fallback_count))
    };
    let identity = (0..10_000_u64)
        .find(|&identity| {
            let [first, second] = fallback_buckets(identity);
            first != second
        })
        .unwrap();
    let fingerprint = table.prf.prepare(identity).fingerprint();
    let dummy_fingerprint = fingerprint ^ 1;

    for level_index in 0..table.shape.levels.len() {
        let level = table.shape.levels[level_index];
        let bucket = sample(identity, level_index, level.buckets);
        for slot in bucket_slots(&table.shape, &level, bucket) {
            occupy(&mut table, slot, u64::MAX - slot as u64, dummy_fingerprint);
        }
    }

    let primary: Vec<usize> = (0..table.shape.loglog_ceiling)
        .map(|logical| {
            let upper = table.shape.primary_len;
            table.shape.primary_offset + sample(identity, primary_position + logical, upper)
        })
        .collect();
    assert_walks_end_at(&table, identity, primary[0]);
    for &slot in &primary {
        occupy(&mut table, slot, u64::MAX - slot as u64, dummy_fingerprint);
    }

    // The fallback buckets a lane of each in turn.
    let width = table.shape.fallback_bucket_width;
    let [first, second] =
        fallback_buckets(identity).map(|bucket| table.shape.fallback_offset + bucket * width);
    for slot in [first, second, first + 1] {
        assert_walks_end_at(&table, identity, slot);
        occupy(&mut table, slot, u64::MAX - slot as u64, dummy_fingerprint);
    }
    let last = second + 1;
    assert_walks_end_at(&table, identity, last);
    occupy(&mut table, last, identity, fingerprint);
    let found = core::ptr::from_ref(table.find_entry(&identity, identity).unwrap());
    assert_eq!(found, table.storage.checked_slot_ptr(last).cast_const());
}

#[test]
fn level_bits_follow_slot_levels_into_the_special_arrays() {
    let table = raw_table(32_768, 3);
    let levels = &table.shape.levels;
    assert!(
        levels.len() > OVERFLOW_LEVEL,
        "fixture must reach the overflow bit"
    );
    for (index, level) in levels.iter().enumerate() {
        let last = levels
            .get(index + 1)
            .map_or(table.shape.primary_offset, |next| next.offset)
            - 1;
        for slot in [level.offset, last] {
            assert_eq!(
                table.level_bit(slot),
                filter::level_bit_of(index),
                "level {index}"
            );
        }
    }
    for slot in [
        table.shape.primary_offset,
        table.shape.fallback_offset,
        table.shape.slots - 1,
    ] {
        assert_eq!(
            table.level_bit(slot),
            OVERFLOW_LEVEL_BIT,
            "special slot {slot}"
        );
    }
}

#[test]
fn exact_geometry_sums_to_n() {
    let mut table = raw_table(512, 3);
    for key in 0..128_u64 {
        table.insert_for_vacant_by_walk(key, key, key);
    }
    let ordinary_slots = table
        .shape
        .levels
        .iter()
        .map(|level| level.buckets * table.shape.beta)
        .sum::<usize>();
    assert_eq!(
        ordinary_slots
            + table.shape.primary_len
            + table.shape.fallback_bucket_count * table.shape.fallback_bucket_width,
        table.shape.n
    );
    let padding = table
        .shape
        .levels
        .iter()
        .map(|level| level.buckets * (table.shape.bucket_stride() - table.shape.beta))
        .sum::<usize>();
    assert_eq!(table.storage.capacity(), table.shape.n + padding);
    assert_eq!(table.shape.slots, table.shape.n + padding);
}

/// A bulk delete that removes nothing cleans up once the tombstones in
/// place come within a group's share of the slots of the threshold, however
/// many placements took a tombstone's lane since the deletes. One tombstone
/// fewer leaves the table as it is, with the count as the bound.
#[test]
fn bulk_delete_cleans_up_a_group_share_of_the_slots_early() {
    type Map = FunnelHashMap<u64, u64, IdentityBuildHasher>;

    // Each insert below recounts the tombstones, so Miri skips the largest.
    let sizes: &[usize] = if cfg!(miri) {
        &[1, 512]
    } else {
        &[1, 512, 4_096]
    };
    for &requested in sizes {
        for (short, cleans) in [(0, true), (1, false)] {
            let mut map = Map::with_capacity_and_hasher(requested, IdentityBuildHasher);
            let capacity = map.capacity() as u64;
            for index in 0..capacity {
                map.insert(spread(index), index);
            }
            let (n, slots) = (map.table().shape.n, map.table().shape.slots);
            let threshold = capacity::tombstone_cleanup_threshold(n);
            let in_place = threshold + 1 - slots / GROUP_SIZE - short;
            for index in 0..=threshold as u64 {
                assert_eq!(map.remove(&spread(index)), Some(index));
            }
            let mut fresh = capacity;
            while tombstone_controls(map.table()) > in_place {
                assert_eq!(map.insert(spread(fresh), fresh), None);
                fresh += 1;
            }
            assert_eq!(tombstone_controls(map.table()), in_place);
            assert!(map.table().tombstone_bound() > threshold);
            let generation = map.epoch().generation;

            map.retain(|_, _| true);

            let table = map.table();
            let tombstones = if cleans { 0 } else { in_place };
            assert_eq!(tombstone_controls(table), tombstones, "{requested}");
            assert_eq!(table.tombstone_bound(), tombstones, "{requested}");
            assert_eq!(
                map.epoch().generation,
                generation + u64::from(cleans),
                "{requested}"
            );
            for index in threshold as u64 + 1..fresh {
                assert_eq!(map.get(&spread(index)), Some(&index));
            }
        }
    }
}

#[test]
fn tombstone_before_a_duplicate_does_not_hide_the_duplicate() {
    let mut table = raw_table(144, 3);
    let first = table.insert_for_vacant_by_walk(100, 1, 42);
    let second = table.insert_for_vacant_by_walk(200, 2, 42);
    assert_ne!(first, second);
    let _ = map::TableBackend::remove(&mut table, first);

    assert_eq!(map::TableBackend::insert(&mut table, 200, 20, 42), Some(2));
    assert_eq!(table.entries(), 1);
    assert_eq!(tombstone_controls(&table), 1);
    assert_eq!(table.find(&200, 42), Some(second));

    let reused = table.insert_for_vacant_by_walk(300, 3, 42);
    assert_eq!(reused, first);
    assert_eq!(tombstone_controls(&table), 0);
}

#[test]
fn clear_tombstones_each_slot_before_dropping_its_value() {
    test_support::assert_clear_tombstones_each_slot_before_dropping_its_value::<
        FunnelTable<u64, PanicOnFirstDrop, test_support::FixedHashBuilder>,
    >(
        |table| {
            (0..table.shape.slots)
                .map(|slot| table.storage.checked_control(slot))
                .collect()
        },
        |table| assert_eq!(table.entries(), occupied_controls(table)),
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn clear_interrupted_by_a_panicking_drop_keeps_survivors_reachable() {
    use crate::test_support::Deterministic;

    let drops = Arc::new(AtomicUsize::new(0));
    let mut map: FunnelHashMap<u64, PanicOnFirstDrop, test_support::FixedHashBuilder> =
        Deterministic::with_capacity(4_096);
    let keys = 0..map.capacity() as u64;
    for key in keys.clone() {
        map.insert(key, PanicOnFirstDrop(drops.clone()));
    }
    // Tombstones on the survivors' walks.
    // Leaked so the first value drop happens inside `clear`.
    for key in keys.clone().filter(|key| key % 4 == 0) {
        mem::forget(map.remove(&key));
    }

    assert!(catch_unwind(AssertUnwindSafe(|| map.clear())).is_err());
    assert!(map.table().tombstone_bound() >= tombstone_controls(map.table()));
    let reachable = keys.clone().filter(|key| map.get(key).is_some()).count();
    assert_eq!(reachable, map.len(), "every counted survivor is reachable");
    assert!(!map.is_empty(), "the panic interrupted the clear");

    // Reinserting every key must not duplicate a survivor.
    for key in keys.clone() {
        map.insert(key, PanicOnFirstDrop(drops.clone()));
    }
    assert_eq!(map.len(), keys.clone().count());
    assert_eq!(map.iter().count(), map.len());
}

#[test]
fn panicking_hasher_during_resize_keeps_every_entry() {
    test_support::assert_hash_panic_during_resize_keeps_every_entry::<
        FunnelTable<PanicHashKey, CountDrop, test_support::FixedHashBuilder>,
    >(|table| {
        assert_head_addresses_storage(table);
        assert_eq!(table.entries(), occupied_controls(table));
    });
}

/// Deletes the counts have yet to see when a resize starts are settled as the
/// new generation goes in, and must come back out with it when a panicking
/// hasher rolls the resize back.
#[test]
fn panicking_hasher_during_resize_rolls_back_uncounted_deletes() {
    const INSERTED: u64 = 9;
    const REMOVED: u64 = 4;
    let armed = Arc::new(AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut table = raw_table_of::<PanicHashKey, u64>(144, 3);
    let key_of = |id: u64| PanicHashKey {
        id,
        armed: armed.clone(),
        drops: drops.clone(),
    };
    for id in 0..INSERTED {
        assert_eq!(
            map::TableBackend::insert(&mut table, key_of(id), id, id),
            None
        );
    }
    for id in 0..REMOVED {
        let slot = table.find(&key_of(id), id).unwrap();
        map::TableBackend::remove(&mut table, slot);
    }
    assert_ne!(table.uncounted_deletes(), 0, "the deletes were settled");
    let before = map::TableBackend::epoch_snapshot(&table);
    assert_eq!(before.distinct_insertions as u64, INSERTED);
    assert!(before.had_delete);
    let next_shape = budget_shape(256, 3);

    armed.store(true, Ordering::SeqCst);
    let result = catch_unwind(AssertUnwindSafe(|| {
        map::TableBackend::try_resize(&mut table, next_shape.n).unwrap();
    }));
    armed.store(false, Ordering::SeqCst);
    assert!(result.is_err());

    assert_eq!(table.shape.n, 144);
    assert_eq!(table.entries() as u64, INSERTED - REMOVED);
    assert_eq!(tombstone_controls(&table) as u64, REMOVED);
    assert_eq!(table.stale_membership() as u64, REMOVED);
    assert_eq!(map::TableBackend::epoch_snapshot(&table), before);
    assert_eq!(
        table.head_left,
        table.shape.max_insertions.saturating_sub(table.entries())
    );
    for id in 0..INSERTED {
        assert_eq!(
            map::TableBackend::find_entry(&table, &key_of(id), id).map(|entry| entry.value),
            (id >= REMOVED).then_some(id)
        );
    }

    // The counts still drive placement and the next resize.
    for id in 0..REMOVED {
        assert_eq!(
            map::TableBackend::insert(&mut table, key_of(id), id, id),
            None
        );
    }
    assert_eq!(table.entries() as u64, INSERTED);
    map::TableBackend::try_resize(&mut table, next_shape.n).unwrap();
    assert_eq!(table.entries() as u64, INSERTED);
    assert_eq!(tombstone_controls(&table), 0);
    for id in 0..INSERTED {
        assert_eq!(
            map::TableBackend::find_entry(&table, &key_of(id), id).map(|entry| entry.value),
            Some(id)
        );
    }
}

/// A keyed removal whose settling unwinds, on a hasher that panics in the
/// filter refresh, still drops the pair it unlinked, once: the key is gone
/// from the table and nothing is left to drop it later. Once for a key the
/// head finds, and once, on a shape whose buckets span groups, for a key in
/// a level past the head's, which the walk past the head finds.
#[test]
fn panicking_hasher_while_a_keyed_removal_settles_drops_the_removed_pair() {
    let headed = (
        FunnelShape::from_slots(144, reserve(3)).unwrap(),
        3,
        12,
        true,
    );
    // Full, so that some key lands past the head's levels.
    let wide = {
        let (wide, _) = smallest_wide_shape();
        let shape = budget_shape(13, wide);
        let live = shape.max_insertions as u64 - 1;
        (shape, wide, live, false)
    };
    assert!(headed.0.beta <= NARROW_GROUP_SIZE);
    assert!(wide.0.beta > NARROW_GROUP_SIZE);
    // The full shape has to be cycled once per insertion it allows, which
    // the interpreter cannot finish.
    let shapes = if cfg!(miri) {
        vec![headed]
    } else {
        vec![headed, wide]
    };
    for (shape, d, live, fits) in shapes {
        let armed = Arc::new(AtomicBool::new(false));
        let drops = Arc::new(AtomicUsize::new(0));
        let mut table = shape_table::<PanicHashKey, CountDrop>(shape, d);
        let key_of = |id: u64| PanicHashKey {
            id,
            armed: armed.clone(),
            drops: drops.clone(),
        };
        let value_drops = Arc::new(AtomicUsize::new(0));
        for id in 0..=live {
            let value = CountDrop(value_drops.clone());
            assert!(map::TableBackend::insert(&mut table, key_of(id), value, id).is_none());
        }
        // Whether the head finds the cycled key.
        let in_head = |table: &FunnelTable<PanicHashKey, CountDrop, IdentityBuildHasher>,
                       id: u64| {
            let levels = table.membership_gate(id).recorded().unwrap();
            let prepared = table.prf.prepare(id);
            table.first_match(&key_of(id), prepared, levels).is_ok()
        };
        let churn = (0..=live)
            .rev()
            .find(|&id| {
                let ordinary = table
                    .find(&key_of(id), id)
                    .is_some_and(|slot| slot < table.shape.primary_offset);
                ordinary && in_head(&table, id) == fits
            })
            .unwrap();
        // Cycling one key re-takes its tombstone, so only the stale-filter
        // count grows and the delete that passes its threshold refreshes
        // the filter.
        let threshold = membership::refresh_deletes(table.shape.max_insertions);
        let probe = key_of(churn);
        for _ in 0..threshold {
            assert!(map::TableBackend::take(&mut table, &probe, churn).is_some());
            let value = CountDrop(value_drops.clone());
            assert!(map::TableBackend::insert(&mut table, key_of(churn), value, churn).is_none());
        }
        assert_eq!(in_head(&table, churn), fits);
        let (keys_before, values_before) = (
            drops.load(Ordering::SeqCst),
            value_drops.load(Ordering::SeqCst),
        );
        armed.store(true, Ordering::SeqCst);
        let result = catch_unwind(AssertUnwindSafe(|| {
            map::TableBackend::take(&mut table, &probe, churn)
        }));
        armed.store(false, Ordering::SeqCst);
        let panic = result.err().expect("the refresh hashed no key");
        assert!(
            panic
                .downcast_ref::<&str>()
                .is_some_and(|message| message.contains("armed key hash"))
        );
        assert_eq!(drops.load(Ordering::SeqCst), keys_before + 1);
        assert_eq!(value_drops.load(Ordering::SeqCst), values_before + 1);
        assert_eq!(table.entries() as u64, live);
        assert!(map::TableBackend::find_entry(&table, &probe, churn).is_none());
        for id in (0..=live).filter(|&id| id != churn) {
            assert!(map::TableBackend::find_entry(&table, &key_of(id), id).is_some());
        }
        // Only the live pairs are left for the table to drop.
        let (keys_before, values_before) = (
            drops.load(Ordering::SeqCst),
            value_drops.load(Ordering::SeqCst),
        );
        drop(table);
        assert_eq!((drops.load(Ordering::SeqCst) - keys_before) as u64, live);
        assert_eq!(
            (value_drops.load(Ordering::SeqCst) - values_before) as u64,
            live
        );
    }
}

#[test]
fn interrupted_filter_refresh_keeps_every_live_key_reachable() {
    test_support::assert_interrupted_refresh_keeps_live_keys_reachable::<
        FunnelTable<PanicHashKey, u64, test_support::FixedHashBuilder, ToggleAllocator>,
    >(
        |table, hash| table.membership_gate(hash).passes(),
        FunnelTable::stale_membership,
    );
}

#[test]
fn allocator_failure_is_typed_and_leaves_populated_resize_unchanged() {
    let fail = Arc::new(AtomicBool::new(true));
    let allocations = Arc::new(AtomicUsize::new(0));
    let deallocations = Arc::new(AtomicUsize::new(0));
    let alloc = ToggleAllocator {
        fail: fail.clone(),
        allocations: allocations.clone(),
        deallocations: deallocations.clone(),
    };
    let reserve = reserve(3);
    let shape = FunnelShape::from_slots(144, reserve).unwrap();
    assert!(matches!(
        FunnelTable::<u64, u64, IdentityBuildHasher, _>::try_from_shape(
            shape.clone(),
            reserve,
            IdentityBuildHasher,
            alloc.clone(),
        ),
        Err(TryReserveError::AllocError)
    ));
    assert_eq!(allocations.load(Ordering::SeqCst), 0);

    fail.store(false, Ordering::SeqCst);
    let mut table =
        FunnelTable::<u64, u64, _, _>::try_from_shape(shape, reserve, IdentityBuildHasher, alloc)
            .unwrap();
    for key in 0..32_u64 {
        assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
    }
    let arena_bytes = table.arena.layout_size();
    let locations: Vec<_> = (0..32_u64)
        .map(|key| (key, table.find(&key, key).unwrap()))
        .collect();
    let next = budget_shape(512, 3);
    fail.store(true, Ordering::SeqCst);
    assert_eq!(
        map::TableBackend::try_resize(&mut table, next.n),
        Err(TryReserveError::AllocError)
    );
    assert_eq!(table.entries(), 32);
    assert_eq!(table.shape.n, 144);
    assert_eq!(table.arena.layout_size(), arena_bytes);
    for (key, location) in locations {
        assert_eq!(table.find(&key, key), Some(location));
    }

    fail.store(false, Ordering::SeqCst);
    drop(table);
    assert_eq!(allocations.load(Ordering::SeqCst), 1);
    assert_eq!(deallocations.load(Ordering::SeqCst), 1);
}

/// The tombstone-blind scan one control at a time: the result, and the
/// lanes whose keys it compares.
fn scalar_clean_scan(
    controls: &[u8],
    start: usize,
    width: usize,
    fingerprint: u8,
    hit: Option<usize>,
) -> (BucketScanResult<usize>, Vec<usize>) {
    let mut compared = Vec::new();
    for (slot, &control) in controls.iter().enumerate().skip(start).take(width) {
        if control == CTRL_EMPTY {
            return (BucketScanResult::Empty(slot), compared);
        }
        if control == fingerprint {
            compared.push(slot);
            if Some(slot) == hit {
                return (BucketScanResult::Hit(slot), compared);
            }
        }
    }
    (BucketScanResult::Full, compared)
}

/// Holds both vector bucket scans to their scalar order over the bucket
/// `width` lanes wide whose groups, of [`bucket::group_lanes`] lanes, start
/// at group `first` of `controls`, with `hit` the lane of the key. The
/// caller writes [`CTRL_PADDING`] to the bucket's padding lanes.
fn assert_bucket_scans_match_scalar(
    controls: &[u8],
    first: usize,
    width: usize,
    fingerprint: u8,
    hit: Option<usize>,
    label: &str,
) {
    if bucket::group_lanes(width) == NARROW_GROUP_SIZE {
        assert_bucket_scans_match_scalar_in::<NARROW_GROUP_SIZE>(
            controls,
            first,
            width,
            fingerprint,
            hit,
            label,
        );
    } else {
        assert_bucket_scans_match_scalar_in::<GROUP_SIZE>(
            controls,
            first,
            width,
            fingerprint,
            hit,
            label,
        );
    }
}

/// [`assert_bucket_scans_match_scalar`] over groups of `LANES` lanes.
fn assert_bucket_scans_match_scalar_in<const LANES: usize>(
    controls: &[u8],
    first: usize,
    width: usize,
    fingerprint: u8,
    hit: Option<usize>,
    label: &str,
) {
    let start = first * LANES;
    let groups = width.div_ceil(LANES);
    assert!(controls.len() >= start + groups * LANES, "{label}");
    assert!(
        controls[start + width..start + groups * LANES]
            .iter()
            .all(|&control| control == CTRL_PADDING),
        "{label}"
    );
    let (expected, expected_compared) = scalar_clean_scan(controls, start, width, fingerprint, hit);
    let mut compared = Vec::new();
    // SAFETY: the bucket's groups lie inside `controls`, as asserted above;
    // the closure touches no slot data.
    let actual = unsafe {
        bucket::scan_clean_funnel_bucket::<LANES, _>(
            controls.as_ptr(),
            start,
            groups,
            fingerprint,
            |slot| {
                compared.push(slot);
                (Some(slot) == hit).then_some(slot)
            },
        )
    };
    assert_eq!(actual, expected, "{label}");
    assert_eq!(compared, expected_compared, "{label}");

    let first_free = controls[start..start + width]
        .iter()
        .position(|&control| control::is_free(control))
        .map(|lane| start + lane);
    let last = bucket::low_lanes(width - (groups - 1) * LANES);
    assert_eq!(
        // SAFETY: as above.
        unsafe { bucket::first_free_in_bucket::<LANES>(controls.as_ptr(), start, groups, last) },
        first_free,
        "{label}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn vector_bucket_scans_match_scalar_order_for_every_default_pattern() {
    const FP: u8 = control::control_fingerprint_low(7);
    const OTHER: u8 = control::control_fingerprint_low(1);
    const WIDTH: usize = 6;
    const PATTERN_COUNT: usize = 4_usize.pow(6);
    let states = [CTRL_EMPTY, CTRL_TOMBSTONE, OTHER, FP];

    for encoded in 0..PATTERN_COUNT {
        // The group past the bucket holds what a scan must not report.
        for past in [FP, CTRL_EMPTY, CTRL_TOMBSTONE] {
            let mut controls = [past; 2 * NARROW_GROUP_SIZE];
            controls[WIDTH..NARROW_GROUP_SIZE].fill(CTRL_PADDING);
            let mut value = encoded;
            for control in &mut controls[..WIDTH] {
                *control = states[value & 3];
                value >>= 2;
            }
            for hit_lane in 0..=WIDTH {
                assert_bucket_scans_match_scalar(
                    &controls,
                    0,
                    WIDTH,
                    FP,
                    (hit_lane < WIDTH).then_some(hit_lane),
                    &format!("pattern={encoded} past={past:#x} hit={hit_lane}"),
                );
            }
        }
    }
}

#[test]
fn vector_bucket_scans_preserve_order_across_group_boundaries_and_padding() {
    const FP: u8 = control::control_fingerprint_low(7);
    const OTHER: u8 = control::control_fingerprint_low(1);

    // A bucket from its level's second group, so a group of another bucket
    // lies on each side.
    let first = 1;
    for width in [10_usize, 15, 16, 18, 32, 34] {
        let lanes = bucket::group_lanes(width);
        let start = first * lanes;
        let end = start + width.div_ceil(lanes) * lanes;
        let logical_end = start + width;
        let mut controls = vec![OTHER; end + GROUP_SIZE];
        let reset_outside = |controls: &mut Vec<u8>| {
            controls[..start].fill(FP);
            controls[logical_end..end].fill(CTRL_PADDING);
            for (index, control) in controls[end..].iter_mut().enumerate() {
                *control = if index.is_multiple_of(2) {
                    FP
                } else {
                    CTRL_EMPTY
                };
            }
        };
        reset_outside(&mut controls);
        // Nothing free in the bucket: the scans end on its last lane.
        let collision = start + (lanes - 1).min(width - 2);
        let hit = start + lanes.min(width - 2);
        controls[collision] = FP;
        controls[hit] = FP;
        let label = format!("full width={width}");
        assert_bucket_scans_match_scalar(&controls, first, width, FP, Some(hit), &label);
        assert_bucket_scans_match_scalar(&controls, first, width, FP, None, &label);

        // A tombstone before the key, and an EMPTY in the last lane.
        controls[start + width / 4] = CTRL_TOMBSTONE;
        controls[logical_end - 1] = CTRL_EMPTY;
        let label = format!("tombstone width={width}");
        assert_bucket_scans_match_scalar(&controls, first, width, FP, Some(hit), &label);
        assert_bucket_scans_match_scalar(&controls, first, width, FP, None, &label);

        // An EMPTY ahead of the key ends the scan before it.
        controls.fill(OTHER);
        reset_outside(&mut controls);
        controls[start + width / 2] = CTRL_EMPTY;
        controls[logical_end - 1] = FP;
        assert_bucket_scans_match_scalar(
            &controls,
            first,
            width,
            FP,
            Some(logical_end - 1),
            &format!("empty width={width}"),
        );
    }
}

#[test]
fn drop_continues_past_a_panicking_value() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mut map: FunnelHashMap<u64, PanicOnFirstDrop, IdentityBuildHasher> =
        FunnelHashMap::with_capacity_and_hasher(256, IdentityBuildHasher);
    for key in 0..200 {
        map.insert(key, PanicOnFirstDrop(drops.clone()));
    }
    assert!(catch_unwind(AssertUnwindSafe(|| drop(map))).is_err());
    // The panicking value counts too, so every value dropped exactly once.
    assert_eq!(drops.load(Ordering::SeqCst), 200);
}

/// Smallest valid `n` by trying every slot count from 2 upward.
fn for_insert_budget_by_scan(requested: usize, reserve: ReserveFraction) -> usize {
    (2..usize::MAX)
        .find(|&n| {
            FunnelShape::from_slots(n, reserve).is_ok_and(|shape| shape.max_insertions >= requested)
        })
        .unwrap()
}

#[test]
#[cfg_attr(miri, ignore)]
fn for_insert_budget_finds_the_smallest_valid_slot_count() {
    for exponent in 3..=10 {
        let reserve = reserve(exponent);
        for requested in [1, 2, 1_000, 20_000] {
            assert_eq!(
                FunnelShape::for_insert_budget(requested, reserve)
                    .unwrap()
                    .n,
                for_insert_budget_by_scan(requested, reserve),
                "exponent={exponent} requested={requested}"
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn large_reserve_exponent_sizes_without_scanning_every_slot_count() {
    let reserve = reserve(40);
    let shape = FunnelShape::for_insert_budget(1, reserve).unwrap();
    assert!(FunnelShape::from_slots(shape.n - 1, reserve).is_err());
    assert!(crate::FunnelHashMap::<u64, u64>::try_with_capacity_and_reserve(1, reserve).is_err());
}

/// Whatever the first-match lookup answers itself, the ordered walk answers
/// the same; every other lookup is handed to that walk. Covers small and
/// large tables, shared fingerprints, deletes, absent keys,
/// and a bucket wider than one group.
#[test]
#[cfg_attr(miri, ignore = "walks hundreds of thousands of lookups twice")]
fn first_match_lookup_agrees_with_the_ordered_walk_whenever_it_answers() {
    for (at_least, d) in [(600, 3), (6_000, 3), (6_000, 4), (60_000, 9), (300_000, 3)] {
        let n = feasible_slots(at_least, d);
        for shared_fingerprint in [false, true] {
            let mut table = raw_table(n, d);
            let inserted = table.shape.max_insertions as u64;
            // Under the table's first seed, which only a rebuild replaces.
            let prf = table.prf;
            let shared = prf.prepare(0).fingerprint();
            let kept = |key: &u64| !shared_fingerprint || prf.prepare(*key).fingerprint() == shared;
            let keys: Vec<u64> = (0..)
                .map(spread)
                .filter(kept)
                .take(2 * table.shape.max_insertions)
                .collect();
            let key_of = |index: u64| keys[usize::try_from(index).unwrap()];
            for index in 0..inserted {
                let key = key_of(index);
                assert_eq!(map::TableBackend::insert(&mut table, key, index, key), None);
            }
            for index in (0..inserted).step_by(3) {
                let key = key_of(index);
                let slot = table.find(&key, key).unwrap();
                map::TableBackend::remove(&mut table, slot);
            }
            let (mut answered, mut answered_misses) = (0_usize, 0_usize);
            for index in 0..2 * inserted {
                let key = key_of(index);
                let gate = table.membership_gate(key);
                let Some(recorded) = gate.recorded() else {
                    continue;
                };
                let walk = table.find_location_by_walk(&key, key, gate.levels());
                let live = index < inserted && index % 3 != 0;
                assert_eq!(walk.is_some(), live, "n {n} d {d} index {index}");
                // The whole lookup, through whichever path settles it.
                assert_eq!(table.find(&key, key), walk, "n {n} d {d} index {index}");
                let probe = table.prf.prepare(key);
                let scan = table
                    .first_match(&key, probe, recorded)
                    .map(|found| table.slot_of(found.lane));
                let found = scan.ok();
                // The overflow bit alone ends on an absent entry, whatever
                // the membership bits, and finds nothing.
                let overflow_only = |bits: u32| {
                    let unit = WideLevelBin::of_recording_unit(
                        filter::unit_of(bits, OVERFLOW_LEVEL_BIT),
                        bits,
                    )
                    .unwrap();
                    table
                        .first_match(&key, probe, unit)
                        .map(|found| table.slot_of(found.lane))
                };
                for bits in [1, 1 << (MEMBERSHIP_BITS - 1)] {
                    assert!(
                        overflow_only(bits).is_err_and(HeadLevel::is_absent),
                        "n {n} d {d} index {index}"
                    );
                }
                if scan.map_or_else(|last| table.unmatched_is_absent(last), |_| true) {
                    assert_eq!(found, walk, "n {n} d {d} index {index}");
                    answered += 1;
                    answered_misses += usize::from(found.is_none());
                }
            }
            assert_ne!(answered, 0, "n {n} d {d}");
            assert_ne!(answered_misses, 0, "n {n} d {d}");
        }
    }
}

/// The first-match walk takes any unit whose bin is not empty, whatever its
/// membership bits. It ends on the head entry of the bin's lowest set bit; a
/// key it finds is where the ordered walk finds it, and bits added to a
/// key's own unit do not hide the key. On a shape whose buckets fit a group
/// and on one whose buckets span groups.
#[test]
fn first_match_walks_any_half_word_to_the_entry_of_its_lowest_bit() {
    const HALVES: [u32; 8] = [
        0x0001_0001,
        0x0001_8000,
        1 << 16,
        0x0001_FFFF,
        0x8000_0001,
        0x5555_5555,
        0xDEAD_BEEF,
        u32::MAX,
    ];
    let (wide, _) = smallest_wide_shape();
    let headed = shape_table(budget_shape(24, 3), 3);
    let wide = shape_table(budget_shape(24, wide), wide);
    assert!(headed.shape.beta <= NARROW_GROUP_SIZE);
    assert!(wide.shape.beta > NARROW_GROUP_SIZE);
    for mut table in [headed, wide] {
        let inserted = 24;
        assert!(table.shape.max_insertions as u64 >= inserted);
        for key in 0..inserted {
            assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
        }
        let mut found_in_head = 0_usize;
        for key in 0..inserted + 4 {
            let probe = table.prf.prepare(key);
            let walk = table.find_location_by_walk(&key, key, u16::MAX);
            assert_eq!(walk.is_some(), key < inserted, "key {key}");
            let recorded = table.membership_gate(key).recorded();
            let own = recorded.map_or(0, WideLevelBin::get);
            let in_head =
                recorded.is_some_and(|levels| table.first_match(&key, probe, levels).is_ok());
            found_in_head += usize::from(in_head);
            for half in HALVES.into_iter().chain(HALVES.map(|half| half | own)) {
                let lowest = (u32::BITS - 1 - (half & UNIT_BIN_BITS).trailing_zeros()) as usize;
                let unit = WideLevelBin::of_recording_unit(half, half).unwrap();
                match table.first_match(&key, probe, unit) {
                    Ok(found) => {
                        let slot = table.slot_of(found.lane);
                        assert_eq!(Some(slot), walk, "key {key} half {half:#x}");
                    }
                    Err(last) => {
                        assert!(
                            core::ptr::eq(last, &raw const table.head[lowest]),
                            "key {key} half {half:#x}"
                        );
                        assert!(!in_head || half & own != own, "key {key} half {half:#x}");
                    }
                }
            }
        }
        assert_ne!(found_in_head, 0);
    }
}

/// A unit whose bin records the overflow bit ends the first-match walk on
/// an absent head entry, which scans a bucket from the end of the slots. In
/// a shape whose buckets span several groups on every target, that whole
/// bucket is control padding, and a lookup through such a unit finds no
/// key it was not given.
#[test]
fn overflow_bit_scans_a_bucket_of_padding_past_the_slots() {
    const INSERTED: u64 = 8;
    let d = (3..=16)
        .find(|&d| budget_shape(1, d).beta > 2 * NARROW_GROUP_SIZE)
        .unwrap();
    let mut table = shape_table::<u64, u64>(budget_shape(8, d), d);
    assert!(table.shape.max_insertions as u64 >= INSERTED);
    assert!(table.shape.bucket_groups() > 1);
    let bucket_bytes = table.shape.bucket_groups() * table.shape.group_lanes();
    // SAFETY: the arena pads a whole bucket of control bytes past the slots.
    let tail = unsafe {
        core::slice::from_raw_parts(
            table.storage.ctrl_ptr().add(table.shape.slots),
            bucket_bytes,
        )
    };
    assert!(tail.iter().all(|&control| control == CTRL_PADDING));
    for key in 0..INSERTED {
        assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
    }
    let overflow_only =
        WideLevelBin::of_recording_unit(filter::unit_of(1, OVERFLOW_LEVEL_BIT), 1).unwrap();
    for key in 0..8 * INSERTED {
        let membership = table.membership_slot(key);
        table.record_membership(membership, OVERFLOW_LEVEL_BIT);
        let probe = table.prf.prepare(key);
        assert!(
            table
                .first_match(&key, probe, overflow_only)
                .is_err_and(HeadLevel::is_absent),
            "key {key}"
        );
        // SAFETY: `find` returns only occupied in-bounds slots.
        let found = table
            .find(&key, key)
            .map(|slot| unsafe { table.storage.get_ref(slot) }.key);
        assert_eq!(found, (key < INSERTED).then_some(key), "key {key}");
    }
}

/// Removal by key takes each entry a model map holds and nothing else,
/// whichever lookup path finds it: the first-match scan, the walk past the
/// head that a key in a level past the head's is handed to, and both again
/// over the tombstones earlier removals left.
#[test]
#[cfg_attr(miri, ignore = "fills tens of thousands of slots")]
fn removal_by_key_agrees_with_a_model_on_every_lookup_path() {
    let check = |table: &FunnelTable<u64, u64, IdentityBuildHasher>,
                 model: &alloc::collections::BTreeMap<u64, u64>,
                 keys: u64| {
        assert_eq!(table.entries(), model.len());
        for index in 0..keys {
            let key = spread(index);
            let found = table.find_entry(&key, key).map(|entry| entry.value);
            assert_eq!(found, model.get(&key).copied(), "index {index}");
        }
    };
    for (at_least, d) in [(600, 3), (6_000, 4), (60_000, 9)] {
        let n = feasible_slots(at_least, d);
        let mut table = raw_table(n, d);
        let mut model = alloc::collections::BTreeMap::new();
        let inserted = table.shape.max_insertions as u64 - 1;
        for index in 1..inserted {
            let key = spread(index);
            assert_eq!(map::TableBackend::insert(&mut table, key, index, key), None);
            model.insert(key, index);
        }
        let keys = 2 * inserted;
        check(&table, &model, keys);
        // Present and absent keys, interleaved.
        for index in (0..keys).filter(|index| index % 3 != 1) {
            let key = spread(index);
            assert_eq!(
                map::TableBackend::take(&mut table, &key, key),
                model.remove_entry(&key),
                "n {n} d {d} index {index}"
            );
            // A removed key is gone at once.
            assert_eq!(
                map::TableBackend::take(&mut table, &key, key),
                None,
                "n {n} d {d} index {index}"
            );
        }
        assert!(!model.is_empty());
        check(&table, &model, keys);
        // Over tombstones, and into the slots they free.
        for index in (1..inserted).filter(|index| index % 3 == 0) {
            let key = spread(index);
            assert_eq!(
                map::TableBackend::insert(&mut table, key, !index, key),
                None
            );
            model.insert(key, !index);
        }
        check(&table, &model, keys);
        for index in 0..keys {
            let key = spread(index);
            assert_eq!(
                map::TableBackend::take(&mut table, &key, key),
                model.remove_entry(&key),
                "n {n} d {d} index {index}"
            );
        }
        assert!(model.is_empty());
        check(&table, &model, keys);
    }
}

/// Checks that a lookup and an entry search of each of `keys` find the slot
/// the ordered walk ends on. Returns how many of the keys sit in the special
/// arrays and how many in a bucket's groups past its first.
fn assert_keyed_lookups_answer_as_the_walk(
    table: &DifferentialTable,
    keys: impl Iterator<Item = HashedKey>,
) -> (usize, usize) {
    let stride = table.shape.bucket_stride();
    let past_first_group = |level: &LevelShape, slot: usize| {
        (level.offset..level.offset + level.buckets * stride).contains(&slot)
            && (slot - level.offset) % stride >= NARROW_GROUP_SIZE
    };
    let (mut special, mut later_groups) = (0_usize, 0_usize);
    for key in keys {
        let walk = ordered_walk(table, &key, key.hash).hit();
        let levels = table.membership_gate(key.hash).levels();
        assert_eq!(
            table.find_location_by_walk(&key, key.hash, levels),
            walk,
            "{key:?}"
        );
        assert_eq!(table.find(&key, key.hash), walk, "{key:?}");
        assert_eq!(
            table.find_entry(&key, key.hash).map(core::ptr::from_ref),
            // SAFETY: the walk ends on an initialized entry.
            walk.map(|slot| core::ptr::from_ref(unsafe { table.storage.get_ref(slot) })),
            "{key:?}"
        );
        assert_eq!(table.find_for_entry(&key, key.hash).ok(), walk, "{key:?}");
        let Some(slot) = walk else { continue };
        special += usize::from(slot >= table.shape.primary_offset);
        later_groups += usize::from(
            table
                .shape
                .levels
                .iter()
                .any(|level| past_first_group(level, slot)),
        );
    }
    (special, later_groups)
}

/// Every keyed answer is the ordered walk's, for buckets that fit a group
/// and for buckets that span groups: a lookup, an entry search and a removal find
/// the slot the walk ends on, an insert of a present key replaces the value
/// there, and one of an absent key places where the walk ends. The table is
/// full, with a cluster of keys sharing one hash spilling into the special
/// arrays, then thinned to tombstones and partly refilled over them.
#[test]
#[cfg_attr(miri, ignore = "fills tens of thousands of slots")]
fn keyed_operations_answer_as_the_ordered_walk_for_every_bucket_width() {
    // Exponent `NARROW_GROUP_SIZE / 2` gives buckets exactly one group wide.
    let exact = (6_000, u32::try_from(NARROW_GROUP_SIZE / 2).unwrap());
    for (at_least, d) in [(6_000, 3), exact, (6_000, 5), (12_000, 7), (21_856, 10)] {
        let n = feasible_slots(at_least, d);
        let mut table = raw_table_of::<HashedKey, u64>(n, d);
        let budget = table.shape.max_insertions as u64;
        // Two keys past what the cluster's bucket in every level holds.
        let cluster = (table.shape.levels.len() * table.shape.beta + 2) as u64;
        let key_of = |id: u64| HashedKey {
            id,
            hash: if id < cluster { u64::MAX } else { id }.wrapping_mul(SPREAD),
        };
        let check_lookups = |table: &DifferentialTable, keys: u64| {
            assert_keyed_lookups_answer_as_the_walk(table, (0..keys).map(key_of))
        };
        for id in 0..budget {
            let key = key_of(id);
            assert_eq!(table.insert(key, id, key.hash), None, "d {d} id {id}");
        }
        let (special, later_groups) = check_lookups(&table, 2 * budget);
        assert_ne!(special, 0, "d {d}");
        assert_eq!(
            later_groups != 0,
            table.shape.beta > NARROW_GROUP_SIZE,
            "d {d}"
        );
        // Present keys: an insert replaces the value in place.
        for id in (0..budget).step_by(5) {
            let key = key_of(id);
            let slot = ordered_walk(&table, &key, key.hash).hit();
            assert_eq!(table.insert(key, !id, key.hash), Some(id), "d {d} id {id}");
            assert_eq!(table.find(&key, key.hash), slot, "d {d} id {id}");
            assert_eq!(
                table.find_entry(&key, key.hash).map(|entry| entry.value),
                Some(!id)
            );
        }
        // Removals take the slot the walk ends on and leave a tombstone.
        for id in (0..2 * budget).step_by(3) {
            let key = key_of(id);
            let slot = ordered_walk(&table, &key, key.hash).hit();
            let taken = table.take(&key, key.hash);
            assert_eq!(
                taken.map(|(key, _)| key.id),
                slot.map(|_| id),
                "d {d} id {id}"
            );
            if let Some(slot) = slot {
                // SAFETY: `slot` is below the storage capacity.
                let control = unsafe { table.storage.control_at(slot) };
                assert_eq!(control, CTRL_TOMBSTONE, "d {d} id {id}");
            }
        }
        let removed = budget - table.entries() as u64;
        check_lookups(&table, 2 * budget);
        // Absent keys: an insert below the budget places where the walk ends.
        let storage = table.storage.ctrl_ptr();
        let refilled = 2 * budget + removed / 2;
        for id in 2 * budget..refilled {
            let key = key_of(id);
            let Walked::Vacant(slot) = ordered_walk(&table, &key, key.hash) else {
                panic!("d {d} id {id} has no vacancy");
            };
            assert_eq!(table.insert(key, id, key.hash), None, "d {d} id {id}");
            assert_eq!(table.storage.ctrl_ptr(), storage, "d {d} id {id}");
            assert_eq!(table.find(&key, key.hash), Some(slot), "d {d} id {id}");
        }
        check_lookups(&table, refilled);
        assert!(!table.exceptional_placement, "d {d}");
    }
}

#[test]
fn table_keeps_its_prf_while_its_storage_is_detached() {
    let mut table = raw_table(512, 3);
    for key in 0..200_u64 {
        assert_eq!(map::TableBackend::insert(&mut table, key, key, key), None);
    }
    table.resize_with_transition(512, EpochTransition::PlacementRecovery);
    let prf = table.prf;
    assert_ne!(
        prf,
        FunnelPrf::new(FUNNEL_PROBE_SEED),
        "fixture must have reseeded"
    );

    let storage = map::TableBackend::take_storage(&mut table);
    assert_eq!(table.prf, prf);
    map::TableBackend::restore_storage(&mut table, storage);
    assert_eq!(table.prf, prf);
}

#[test]
fn table_is_usable_while_its_storage_is_detached() {
    test_support::assert_usable_while_storage_detached::<
        FunnelTable<u64, String, test_support::FixedHashBuilder>,
    >();
}
