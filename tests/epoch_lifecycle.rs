use std::hash::{BuildHasher, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};

use opthash::{EpochTransition, ReserveFraction};

mod support;
use support::{Deterministic, ElasticHashMap, ElasticHashSet, FunnelHashMap, FunnelHashSet};

#[derive(Clone, Copy, Default)]
struct ConstantBuildHasher;

struct ConstantHasher;

impl Hasher for ConstantHasher {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, _bytes: &[u8]) {}
}

impl BuildHasher for ConstantBuildHasher {
    type Hasher = ConstantHasher;

    fn build_hasher(&self) -> Self::Hasher {
        ConstantHasher
    }
}

/// Inserts `key => key` for every key in `range`, asserting each is new.
macro_rules! fill_identity {
    ($map:expr, $range:expr) => {
        for key in $range {
            assert_eq!($map.insert(key, key), None);
        }
    };
}

/// Fills a fresh map up to its resize threshold and returns that capacity.
macro_rules! fill_to_capacity {
    ($map:expr) => {{
        let capacity = $map.capacity();
        fill_identity!($map, 0..capacity);
        capacity
    }};
}

/// Asserts `key => key` is still readable for every key in `range`.
macro_rules! assert_identity_present {
    ($map:expr, $range:expr) => {
        for key in $range {
            assert_eq!($map.get(&key), Some(&key));
        }
    };
}

#[test]
fn compact_observability_exposes_epoch_and_reserve() {
    let elastic = ElasticHashMap::<usize, usize>::new();
    let funnel = FunnelHashMap::<usize, usize>::new();
    let set = ElasticHashSet::<usize>::new();

    assert_eq!(elastic.reserve_fraction(), ReserveFraction::DEFAULT);
    assert_eq!(funnel.reserve_fraction(), ReserveFraction::DEFAULT);
    assert_eq!(set.reserve_fraction(), ReserveFraction::DEFAULT);
    assert_eq!(elastic.epoch().generation, 0);
    assert_eq!(funnel.epoch().generation, 0);
    assert_eq!(set.epoch().generation, 0);
}

#[test]
fn duplicate_at_capacity_does_not_start_a_new_epoch() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            let capacity = fill_to_capacity!(map);
            let before = map.epoch();

            let duplicate = capacity / 2;
            assert_eq!(map.insert(duplicate, usize::MAX), Some(duplicate));
            assert_eq!(map.len(), capacity);
            assert_eq!(map.capacity(), capacity);
            assert_eq!(map.epoch(), before);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(64));
    check!(FunnelHashMap::<usize, usize>::with_capacity(64));
}

#[test]
fn duplicate_set_insert_at_capacity_does_not_grow() {
    let mut set = ElasticHashSet::<usize>::with_capacity(64);
    let capacity = set.capacity();
    for key in 0..capacity {
        assert!(set.insert(key));
    }
    let before = set.epoch();

    assert!(!set.insert(0));
    assert_eq!(set.capacity(), capacity);
    assert_eq!(set.epoch(), before);
}

#[test]
fn first_absent_insert_beyond_capacity_grows_once() {
    let mut map = FunnelHashMap::<usize, usize>::with_capacity(64);
    let capacity = fill_to_capacity!(map);
    let before = map.epoch();

    map.insert(capacity, capacity);
    let after = map.epoch();
    assert!(map.capacity() > capacity);
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(after.transition, EpochTransition::Growth);
    assert_identity_present!(map, 0..=capacity);
}

#[test]
fn ordinary_delete_marks_the_epoch_without_moving_to_a_new_one() {
    let mut map = ElasticHashMap::<usize, usize>::with_capacity(512);
    fill_identity!(map, 0..100);
    let before = map.epoch();

    assert_eq!(map.remove(&0), Some(0));
    let after = map.epoch();
    assert_eq!(after.generation, before.generation);
    assert!(after.had_delete);
    assert_eq!(after.distinct_insertions, before.distinct_insertions);
    assert_identity_present!(map, 1..100);
}

#[test]
fn insert_after_a_full_epoch_reuses_space_without_an_eager_rebuild() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            let capacity = fill_to_capacity!(map);
            assert_eq!(map.remove(&0), Some(0));
            let before = map.epoch();

            map.insert(capacity, capacity);
            let after = map.epoch();
            assert_eq!(map.capacity(), capacity);
            assert_eq!(after.generation, before.generation);
            assert!(after.had_delete);
            assert_eq!(after.distinct_insertions, before.distinct_insertions + 1);
            assert!(after.distinct_insertions > capacity);
            assert_identity_present!(map, 1..=capacity);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(64));
    check!(FunnelHashMap::<usize, usize>::with_capacity(64));
}

#[test]
#[cfg_attr(miri, ignore)]
fn tombstone_cleanup_is_an_observable_same_size_epoch_boundary() {
    let mut map = ElasticHashMap::<usize, usize>::with_capacity(512);
    let capacity = fill_to_capacity!(map);
    let before = map.epoch();

    // Removals leave tombstones and no rebuild behind them.
    for key in 1..capacity {
        assert_eq!(map.remove(&key), Some(key));
    }
    assert_eq!(map.epoch().generation, before.generation);
    assert!(map.epoch().had_delete);

    // The inserts that reuse them start the cleanup.
    let mut inserted = 0;
    while map.epoch().generation == before.generation {
        inserted += 1;
        assert!(inserted < capacity, "cleanup must occur before the refill");
        assert_eq!(map.insert(inserted, inserted), None);
    }

    let after = map.epoch();
    assert_eq!(map.capacity(), capacity);
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
    assert!(inserted <= 2, "took {inserted} inserts");
    for key in 0..=inserted {
        assert_eq!(map.get(&key), Some(&key));
    }
    assert_eq!(map.len(), inserted + 1);
}

#[test]
#[cfg_attr(miri, ignore)]
fn removals_alone_clean_up_once_per_capacity_of_deletes() {
    let mut map = ElasticHashMap::<usize, usize>::with_capacity(512);
    let capacity = fill_to_capacity!(map);
    let before = map.epoch();

    // Churn on the last key: every insert lands on the tombstone its
    // removal left, so the deletes count and no level passes its threshold.
    let churned = capacity - 1;
    let churns = capacity / 4;
    for _ in 0..churns {
        assert_eq!(map.remove(&churned), Some(churned));
        assert_eq!(map.insert(churned, churned), None);
    }
    assert_eq!(map.epoch().generation, before.generation);

    // The rebuild waits for a capacity's worth of deletes, well past the
    // removal that took a level over its threshold.
    let mut removed = 0;
    while map.epoch().generation == before.generation {
        assert_eq!(map.remove(&removed), Some(removed));
        removed += 1;
        assert!(
            removed < churned,
            "cleanup must occur before the map empties"
        );
    }
    assert_eq!(removed + churns, capacity);
    let after = map.epoch();
    assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
    assert!(!after.had_delete);
    assert_eq!(after.distinct_insertions, map.len());
    assert_eq!(map.capacity(), capacity);
}

/// Drains a full map to one key with single removals, runs `$insert` to add
/// one absent key, and asserts that the insert took a tombstone's slot in
/// the epoch the removals left.
macro_rules! assert_absent_insert_reuses_a_tombstone {
    ($map:expr, |$m:ident, $key:ident| $insert:expr) => {{
        let mut map = $map;
        let capacity = fill_to_capacity!(map);
        let before = map.epoch();
        let kept = capacity - 1;
        for key in 0..kept {
            assert!(map.remove(&key).is_some());
        }
        assert_eq!(map.epoch().generation, before.generation);
        assert!(map.contains_key(&kept));
        assert!(!map.contains_key(&0));

        {
            let $m = &mut map;
            let $key = capacity;
            $insert;
        }
        assert_eq!(map.epoch().generation, before.generation);
        assert_eq!(map.capacity(), capacity);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key(&kept));
        assert!(map.contains_key(&capacity));
        assert!(!map.contains_key(&0));
    }};
}

/// Single removals rebuild nothing, and neither does the insert after them:
/// it places in a slot a removal freed. The bulk removals run the cleanup.
#[test]
#[cfg_attr(miri, ignore)]
fn funnel_absent_insert_reuses_a_tombstone_on_every_insert_path() {
    assert_absent_insert_reuses_a_tombstone!(
        FunnelHashMap::<usize, usize>::with_capacity(512),
        |map, key| {
            // Replacing a value places nothing.
            let kept = key - 1;
            assert_eq!(map.insert(kept, 0), Some(kept));
            assert_eq!(map.insert(key, key), None);
        }
    );
    assert_absent_insert_reuses_a_tombstone!(
        FunnelHashMap::<usize, usize>::with_capacity(512),
        |map, key| {
            assert_eq!(*map.entry(key).or_insert(key), key);
        }
    );
    assert_absent_insert_reuses_a_tombstone!(
        FunnelHashMap::<usize, usize>::with_capacity(512),
        |map, key| {
            assert_eq!(map.try_insert(key, key).ok(), Some(&mut { key }));
        }
    );

    let mut set = FunnelHashSet::<usize>::with_capacity(512);
    let capacity = set.capacity();
    for key in 0..capacity {
        assert!(set.insert(key));
    }
    let before = set.epoch();
    let kept = capacity - 1;
    for key in 0..kept {
        assert!(set.remove(&key));
    }
    assert_eq!(*set.get_or_insert(capacity), capacity);
    assert_eq!(set.epoch().generation, before.generation);
    assert_eq!(set.capacity(), capacity);
    assert_eq!(set.len(), 2);
    assert!(set.contains(&kept) && set.contains(&capacity));
}

/// Removed keys stay counted as distinct insertions of their epoch, and a
/// clone reports the epoch its source does.
#[test]
fn removed_keys_stay_distinct_insertions_and_a_clone_agrees() {
    macro_rules! check {
        ($map:ty) => {{
            let mut map = <$map>::with_capacity(512);
            fill_identity!(map, 0..200);
            for key in 0..10 {
                assert_eq!(map.remove(&key), Some(key));
            }
            let epoch = map.epoch();
            assert_eq!(epoch.distinct_insertions, 200);
            assert!(epoch.had_delete);
            assert_eq!(map.clone().epoch(), epoch);

            fill_identity!(map, 200..210);
            let epoch = map.epoch();
            assert_eq!(epoch.distinct_insertions, 210);
            assert_eq!(map.clone().epoch(), epoch);
        }};
    }
    check!(FunnelHashMap<usize, usize>);
    check!(ElasticHashMap<usize, usize>);
}

#[test]
#[cfg_attr(miri, ignore)]
fn bulk_removal_cleans_tombstones_after_iteration_finishes() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            let capacity = fill_to_capacity!(map);
            let before = map.epoch();

            map.retain(|key, _| *key == capacity - 1);

            let after = map.epoch();
            assert_eq!(map.len(), 1);
            assert_eq!(map.get(&(capacity - 1)), Some(&(capacity - 1)));
            assert_eq!(map.capacity(), capacity);
            assert_eq!(after.generation, before.generation + 1);
            assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(512));
    check!(FunnelHashMap::<usize, usize>::with_capacity(512));
}

#[test]
#[cfg_attr(miri, ignore)]
fn partial_extract_drop_finishes_deferred_tombstone_cleanup() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            let capacity = fill_to_capacity!(map);
            let before = map.epoch();

            {
                let mut extracted = map.extract_if(|_, _| true);
                for _ in 0..capacity - 1 {
                    assert!(extracted.next().is_some());
                }
            }

            let after = map.epoch();
            assert_eq!(map.len(), 1);
            assert_eq!(map.capacity(), capacity);
            assert_eq!(after.generation, before.generation + 1);
            assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(512));
    check!(FunnelHashMap::<usize, usize>::with_capacity(512));
}

/// A shrink that reaches no smaller table is not a resize: the entries stay
/// in the allocation and the epoch they were placed in.
#[test]
fn shrink_that_reaches_no_smaller_table_keeps_the_epoch() {
    macro_rules! check {
        ($Map:ident) => {{
            let mut map = $Map::<usize, usize>::with_capacity(64);
            let capacity = fill_to_capacity!(map);
            let before = map.epoch();

            map.shrink_to_fit();
            map.shrink_to(capacity);
            assert_eq!(map.epoch(), before);
            assert_eq!(map.capacity(), capacity);
            assert_identity_present!(map, 0..capacity);
        }};
    }
    check!(ElasticHashMap);
    check!(FunnelHashMap);
}

/// A map that never allocated has nothing to shrink.
#[test]
fn shrink_of_an_unallocated_map_keeps_the_epoch() {
    macro_rules! check {
        ($Map:ident) => {{
            let mut map = $Map::<usize, usize>::new();
            let before = map.epoch();

            map.shrink_to_fit();
            map.shrink_to(0);
            assert_eq!(map.epoch(), before);
            assert_eq!(map.capacity(), 0);
        }};
    }
    check!(ElasticHashMap);
    check!(FunnelHashMap);
}

/// A bulk removal cleans up the tombstones single removals left, even when
/// it removes nothing itself and even when the single removals have gone on
/// to refresh the filter. It rebuilds nothing once inserts have taken those
/// tombstones back.
#[test]
#[cfg_attr(miri, ignore)]
fn funnel_bulk_removal_cleans_only_the_tombstones_still_in_place() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Then {
        Nothing,
        Refill,
        RefreshFilter,
    }

    for then in [Then::Nothing, Then::Refill, Then::RefreshFilter] {
        let mut map = FunnelHashMap::<usize, usize>::with_capacity(512);
        let capacity = fill_to_capacity!(map);
        let before = map.epoch();
        for key in 1..capacity {
            assert_eq!(map.remove(&key), Some(key));
        }
        match then {
            Then::Nothing => {}
            Then::Refill => {
                for key in 1..capacity {
                    assert_eq!(map.insert(key, key), None);
                }
            }
            // One removal short of a capacity of them so far: these take
            // the count past it.
            Then::RefreshFilter => {
                for key in capacity..capacity + 8 {
                    assert_eq!(map.insert(key, key), None);
                    assert_eq!(map.remove(&key), Some(key));
                }
            }
        }
        assert_eq!(map.epoch().generation, before.generation, "{then:?}");

        map.retain(|_, _| true);

        let after = map.epoch();
        assert_eq!(map.capacity(), capacity, "{then:?}");
        if then == Then::Refill {
            assert_eq!(after.generation, before.generation);
            assert_identity_present!(map, 0..capacity);
        } else {
            assert_eq!(after.generation, before.generation + 1, "{then:?}");
            assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
            assert_eq!(map.len(), 1, "{then:?}");
            assert_eq!(map.get(&0), Some(&0), "{then:?}");
            assert_eq!(map.get(&1), None, "{then:?}");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn extract_drop_after_a_caught_predicate_panic_finishes_cleanup() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            let capacity = fill_to_capacity!(map);
            let before = map.epoch();

            {
                let mut visited = 0;
                let mut extracted = map.extract_if(|_, _| {
                    visited += 1;
                    assert!(visited != 2, "predicate");
                    true
                });
                assert!(extracted.next().is_some());
                assert!(catch_unwind(AssertUnwindSafe(|| extracted.next())).is_err());
                for _ in 0..capacity - 3 {
                    assert!(extracted.next().is_some());
                }
            }

            let after = map.epoch();
            assert_eq!(map.len(), 2);
            assert_eq!(map.capacity(), capacity);
            assert_eq!(after.generation, before.generation + 1);
            assert_eq!(after.transition, EpochTransition::TombstoneCleanup);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(512));
    check!(FunnelHashMap::<usize, usize>::with_capacity(512));
}

#[test]
fn drain_starts_one_clear_epoch_and_returns_the_allocation() {
    macro_rules! check {
        ($map:expr) => {{
            let mut map = $map;
            fill_identity!(map, 0..32);
            assert_eq!(map.remove(&0), Some(0));
            let capacity = map.capacity();
            let before = map.epoch();

            assert_eq!(map.drain().take(4).count(), 4);
            let after = map.epoch();
            assert_eq!(map.capacity(), capacity);
            assert_eq!(after.generation, before.generation + 1);
            assert_eq!(after.transition, EpochTransition::Clear);
            assert_eq!(after.distinct_insertions, 0);
            assert!(!after.had_delete);
        }};
    }

    check!(ElasticHashMap::<usize, usize>::with_capacity(64));
    check!(FunnelHashMap::<usize, usize>::with_capacity(64));
}

#[test]
fn clear_starts_a_fresh_epoch_in_the_same_allocation() {
    let mut map = FunnelHashMap::<usize, usize>::with_capacity(64);
    map.insert(1, 1);
    let capacity = map.capacity();
    let before = map.epoch();

    map.clear();
    let after = map.epoch();
    assert_eq!(map.capacity(), capacity);
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(after.transition, EpochTransition::Clear);
    assert_eq!(after.distinct_insertions, 0);
    assert!(!after.had_delete);
}

#[test]
#[cfg_attr(miri, ignore)]
fn below_capacity_funnel_placement_recovery_is_observable() {
    const FOLLOW_UP_INSERTS: usize = 32;

    let mut map =
        opthash::FunnelHashMap::<usize, usize, ConstantBuildHasher>::with_capacity_and_hasher(
            1_024,
            ConstantBuildHasher,
        );
    let mut next_key = 0;
    let first_recovery = loop {
        assert!(next_key < map.capacity());
        let before = map.epoch();
        assert_eq!(map.insert(next_key, next_key), None);
        next_key += 1;
        let after = map.epoch();
        if after.placement_recoveries > before.placement_recoveries {
            assert_eq!(after.transition, EpochTransition::PlacementRecovery);
            assert_eq!(after.generation, before.generation + 1);
            break after;
        }
    };

    assert!(map.len() + FOLLOW_UP_INSERTS < map.capacity());
    for _ in 0..FOLLOW_UP_INSERTS {
        assert_eq!(map.insert(next_key, next_key), None);
        next_key += 1;
    }
    let after_follow_up = map.epoch();
    assert_eq!(
        after_follow_up.placement_recoveries,
        first_recovery.placement_recoveries + FOLLOW_UP_INSERTS as u64
    );
    assert_eq!(
        after_follow_up.generation,
        first_recovery.generation + FOLLOW_UP_INSERTS as u64
    );
    assert_eq!(
        after_follow_up.transition,
        EpochTransition::PlacementRecovery
    );

    assert_identity_present!(map, 0..next_key);

    let recovered_key = next_key - 1;
    let before_replacement = map.epoch();
    assert_eq!(map.insert(recovered_key, usize::MAX), Some(recovered_key));
    assert_eq!(map.epoch(), before_replacement);

    assert_eq!(map.remove(&recovered_key), Some(usize::MAX));
    assert!(map.epoch().had_delete);

    let mut rebuilt = map.clone();
    assert_eq!(rebuilt.epoch(), map.epoch());
    assert_identity_present!(rebuilt, 0..recovered_key);

    let before_reserve = rebuilt.epoch();
    let old_capacity = rebuilt.capacity();
    let additional = old_capacity - rebuilt.len() + 1;
    rebuilt.reserve(additional);
    let after_reserve = rebuilt.epoch();
    assert!(rebuilt.capacity() > old_capacity);
    assert_eq!(after_reserve.generation, before_reserve.generation + 1);
    assert_eq!(after_reserve.transition, EpochTransition::ExplicitResize);
    assert!(after_reserve.placement_recoveries > before_reserve.placement_recoveries);
    assert!(!after_reserve.had_delete);

    let before_shrink = rebuilt.epoch();
    let old_capacity = rebuilt.capacity();
    rebuilt.shrink_to_fit();
    let after_shrink = rebuilt.epoch();
    assert!(rebuilt.capacity() < old_capacity);
    assert_eq!(after_shrink.generation, before_shrink.generation + 1);
    assert_eq!(after_shrink.transition, EpochTransition::ExplicitResize);
    assert!(after_shrink.placement_recoveries > before_shrink.placement_recoveries);

    assert_identity_present!(rebuilt, 0..recovered_key);
}
