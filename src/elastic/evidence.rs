//! Probe-construction evidence for the crate's randomness rules: per-level
//! occupancy and placement probe lengths, the uniformity of single probes,
//! and how often keys share a level's slot step. Run with
//! `cargo test --release --lib elastic::evidence -- --ignored --nocapture`.

use core::hash::BuildHasher;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use allocator_api2::alloc::Global;

use super::ElasticTable;
use super::route::ELASTIC_PROBE_SEED;
use crate::ReserveFraction;
use crate::exact::probe::{self, CounterPrf, ProbeDomain, ProbeOracle};
use crate::map::TableBackend;
use crate::raw::arena::ArenaSlots;
use crate::test_support::{self, IdentityBuildHasher};

/// A named key family: a hasher choice and the keys it hashes.
type Family = (&'static str, bool, fn(u64) -> u64);

/// A mixing hasher over sequential keys, and keys an identity hasher passes
/// through unmixed.
const FAMILIES: [Family; 6] = [
    ("foldhash seq", true, |k| k),
    ("identity seq", false, |k| k),
    ("identity k*odd", false, |k| {
        k.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }),
    ("identity k<<16", false, |k| k << 16),
    ("identity k<<32", false, |k| k << 32),
    ("identity k rotl 48", false, |k| k.rotate_left(48)),
];

fn hash_of(mixing: bool, key: u64) -> u64 {
    if mixing {
        test_support::fixed_hasher().hash_one(key)
    } else {
        IdentityBuildHasher.hash_one(key)
    }
}

fn percentile(sorted: &[u64], fraction: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let index = ((sorted.len() as f64 * fraction).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[index]
}

#[allow(clippy::cast_precision_loss)]
fn mean(values: &[u64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<u64>() as f64 / values.len() as f64
    }
}

/// A key's hash, level, and one-based placing probe.
type Placed = (u64, usize, u64);

/// A table of `slots` slots holding the first `count` keys of `family`,
/// with each key's `(level, one-based placing probe)`.
fn filled<S: BuildHasher>(
    hasher: S,
    keys: impl Iterator<Item = u64>,
    slots: usize,
    count: usize,
) -> (ElasticTable<u64, u64, S>, Vec<Placed>) {
    let mut table: ElasticTable<u64, u64, S> =
        ElasticTable::try_with_slots_and_reserve_fraction_and_hasher_in(
            slots,
            ReserveFraction::DEFAULT,
            hasher,
            Global,
        )
        .unwrap();
    let keys: Vec<u64> = keys.take(count).collect();
    for &key in &keys {
        let hash = table.hash_builder.hash_one(key);
        assert_eq!(table.insert(key, key, hash), None);
    }
    assert_eq!(table.total_slots, slots, "the evidence table grew");
    let placed = keys
        .iter()
        .map(|&key| {
            let hash = table.hash_builder.hash_one(key);
            let (level, slot) = table.find(&key, hash).expect("every key is found");
            let capacity = table.levels[level].capacity() as u64;
            let probe = (0..capacity)
                .find(|&j| table.route_exact(level, hash, j) == Some(slot))
                .expect("a level's probes reach every one of its slots");
            (hash, level, probe + 1)
        })
        .collect();
    (table, placed)
}

fn report<S>(
    family: &str,
    load: &str,
    table: &ElasticTable<u64, u64, S>,
    placed: &[(u64, usize, u64)],
) {
    let mut per_level: Vec<Vec<u64>> = alloc::vec![Vec::new(); table.levels.len()];
    for &(_, level, probe) in placed {
        per_level[level].push(probe);
    }
    let mut all: Vec<u64> = placed.iter().map(|&(_, _, probe)| probe).collect();
    all.sort_unstable();
    let scheduled: u32 = table
        .levels
        .iter()
        .map(|level| level.scheduled_probes)
        .sum();
    std::println!(
        "| {family} | {load} | all | {} | {:.3} | {} | {} | {scheduled} |",
        all.len(),
        mean(&all),
        percentile(&all, 0.99),
        all.last().copied().unwrap_or(0),
    );
    for (index, probes) in per_level.iter_mut().enumerate() {
        if probes.is_empty() {
            continue;
        }
        probes.sort_unstable();
        std::println!(
            "| {family} | {load} | L{index} ({}/{}) | {} | {:.3} | {} | {} | {} |",
            probes.len(),
            table.levels[index].capacity(),
            probes.len(),
            mean(probes),
            percentile(probes, 0.99),
            probes.last().copied().unwrap_or(0),
            table.levels[index].scheduled_probes,
        );
    }
}

fn run_family<R>(
    (_, mixing, key): Family,
    slots: usize,
    count: usize,
    then: impl FnOnce(&dyn Fn(usize) -> usize, &[(u64, usize, u64)]) -> R,
) -> R {
    let keys = (0_u64..).map(key);
    if mixing {
        let (table, placed) = filled(test_support::fixed_hasher(), keys, slots, count);
        then(&|level| table.levels[level].capacity(), &placed)
    } else {
        let (table, placed) = filled(IdentityBuildHasher, keys, slots, count);
        then(&|level| table.levels[level].capacity(), &placed)
    }
}

/// Per-level occupancy and placing-probe lengths at half and full load.
#[test]
#[ignore = "evidence report; run with --ignored --nocapture"]
fn probe_lengths_by_key_family() {
    for slots in [1 << 15, 1 << 20] {
        let full = slots - ReserveFraction::DEFAULT.floor_reserved(slots);
        std::println!("\n{slots} slots\n");
        std::println!(
            "| family | load | level (live/slots) | keys | mean probe | p99 | max | scheduled probes |"
        );
        std::println!("|---|---|---|---|---|---|---|---|");
        for (load, count) in [("50%", slots / 2), ("full", full)] {
            for (name, mixing, key) in FAMILIES {
                let keys = (0_u64..).map(key);
                if mixing {
                    let (table, placed) = filled(test_support::fixed_hasher(), keys, slots, count);
                    report(name, load, &table, &placed);
                } else {
                    let (table, placed) = filled(IdentityBuildHasher, keys, slots, count);
                    report(name, load, &table, &placed);
                }
            }
        }
    }
}

/// Chi-square of single probes over a level's slots: each probe index on
/// its own, across keys, for each family.
#[test]
#[ignore = "evidence report; run with --ignored --nocapture"]
fn single_probes_are_uniform_over_the_level() {
    const SLOTS: usize = 1 << 10;
    const KEYS: u64 = 1 << 18;
    let oracle = CounterPrf::new(ELASTIC_PROBE_SEED);
    let shift = probe::elastic_index_shift(SLOTS).unwrap();
    std::println!(
        "\n{KEYS} keys over {SLOTS} slots; chi-square has {} degrees of freedom\n",
        SLOTS - 1
    );
    std::println!("| family | level | probe | chi-square | max bucket / mean |");
    std::println!("|---|---|---|---|---|");
    for (name, mixing, key) in FAMILIES {
        for level in [0, 5] {
            for logical in [0, 1, 2, 7, 63, 1_023] {
                let mut counts = alloc::vec![0_u64; SLOTS];
                for index in 0..KEYS {
                    let hash = hash_of(mixing, key(index));
                    let domain = ProbeDomain::ElasticOrdinary {
                        level,
                        slots: SLOTS,
                    };
                    let word = oracle.word(hash, domain, logical, 0);
                    counts[probe::shifted_elastic_index(word, shift)] += 1;
                }
                #[allow(clippy::cast_precision_loss)]
                let expected = KEYS as f64 / SLOTS as f64;
                #[allow(clippy::cast_precision_loss)]
                let chi: f64 = counts
                    .iter()
                    .map(|&count| (count as f64 - expected).powi(2) / expected)
                    .sum();
                #[allow(clippy::cast_precision_loss)]
                let worst = *counts.iter().max().unwrap() as f64 / expected;
                std::println!("| {name} | {level} | {logical} | {chi:.0} | {worst:.3} |");
            }
        }
    }
}

/// The inverse of odd `value` modulo `2^64`.
const fn odd_inverse(value: u64) -> u64 {
    let mut inverse = value;
    let mut round = 0;
    while round < 6 {
        inverse = inverse.wrapping_mul(2_u64.wrapping_sub(value.wrapping_mul(inverse)));
        round += 1;
    }
    inverse
}

/// Keys of one level that share its slot step walk one cycle of its slots.
/// Counts the pairs whose starts lie within `WINDOW` probes along that
/// cycle, against the count independent uniform steps and starts give, the
/// pairs among them that share every probe of the level, and the placing
/// probes of the keys in such pairs against all keys of the level.
#[test]
#[ignore = "evidence report; run with --ignored --nocapture"]
fn slot_step_sharing_by_key_family() {
    const WINDOW: u64 = 32;
    std::println!(
        "\n| slots | family | level (keys/slots) | pairs within {WINDOW} probes | expected | sharing every probe | keys in pairs | their mean probe | level mean probe |"
    );
    std::println!("|---|---|---|---|---|---|---|---|---|");
    for slots in [1 << 15, 1 << 20] {
        let full = slots - ReserveFraction::DEFAULT.floor_reserved(slots);
        for family in FAMILIES {
            run_family(family, slots, full, |capacity, placed| {
                for level in 0..2 {
                    let level_slots = capacity(level) as u64;
                    let mask = level_slots - 1;
                    let shift = probe::elastic_index_shift(capacity(level)).unwrap();
                    let oracle = CounterPrf::new(ELASTIC_PROBE_SEED);
                    let domain = ProbeDomain::ElasticOrdinary {
                        level: level as u64,
                        slots: capacity(level),
                    };
                    let slot_of = |hash, logical| {
                        probe::shifted_elastic_index(oracle.word(hash, domain, logical, 0), shift)
                            as u64
                    };
                    let mut by_step: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
                    let mut probes = Vec::new();
                    for &(hash, placed_level, probe) in placed {
                        if placed_level != level {
                            continue;
                        }
                        let start = slot_of(hash, 0);
                        let step = slot_of(hash, 1).wrapping_sub(start) & mask;
                        by_step.entry(step).or_default().push((start, probe));
                        probes.push(probe);
                    }
                    let keys = probes.len() as u64;
                    let mut pairs = 0_u64;
                    let mut identical = 0_u64;
                    let mut paired = Vec::new();
                    for (step, starts) in &by_step {
                        let inverse = odd_inverse(*step);
                        for (index, &(a, probe_a)) in starts.iter().enumerate() {
                            let mut in_pair = false;
                            for (other, &(b, _)) in starts.iter().enumerate() {
                                if other == index {
                                    continue;
                                }
                                let offset = b.wrapping_sub(a).wrapping_mul(inverse) & mask;
                                if offset.min(level_slots - offset) < WINDOW {
                                    in_pair = true;
                                    pairs += u64::from(other > index);
                                    identical += u64::from(other > index && offset == 0);
                                }
                            }
                            if in_pair {
                                paired.push(probe_a);
                            }
                        }
                    }
                    // Two keys share a step with chance 2 / slots and then
                    // start within the window with chance (2 * WINDOW - 1) /
                    // slots.
                    #[allow(clippy::cast_precision_loss)]
                    let expected = (keys * keys.saturating_sub(1) / 2) as f64 * 2.0
                        / level_slots as f64
                        * (2 * WINDOW - 1) as f64
                        / level_slots as f64;
                    std::println!(
                        "| {slots} | {} | L{level} ({keys}/{level_slots}) | {pairs} | {expected:.1} | {identical} | {} | {:.3} | {:.3} |",
                        family.0,
                        paired.len(),
                        mean(&paired),
                        mean(&probes),
                    );
                }
            });
        }
    }
}
