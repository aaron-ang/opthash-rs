use core::hash::BuildHasher;

use super::*;

const FIXED_SEED: u64 = 0x1234_5678_9abc_def0;
const SAMPLE_KEY: u64 = 0xd1b5_4a32_d192_ed03;
/// Keys at both ends of the word and one mixed key.
const SAMPLE_KEYS: [u64; 4] = [0, 1, u64::MAX, SAMPLE_KEY];
/// Levels whose budgets every free count is checked at.
const EXHAUSTIVE_LEVELS: u32 = if cfg!(miri) { 70 } else { 600 };

/// The oracle of [`FIXED_SEED`] and the two reseeds after it, each a fresh
/// draw that the uniformity checks hold to the first one's standard.
fn redrawn_oracles() -> [FunnelPrf; 3] {
    let first = FunnelPrf::new(FIXED_SEED);
    let second = first.reseeded(WYHASH_DEFAULT_SECRET[0]);
    [first, second, second.reseeded(WYHASH_DEFAULT_SECRET[0])]
}

/// A named way to turn an index into a key hash.
type Family = (&'static str, fn(u64) -> u64);
/// Key families that do not know the seed: a mixing hasher, and keys an
/// identity hasher passes through unmixed.
const SEEDLESS_FAMILIES: [Family; 4] = [
    ("mixed", |index| {
        crate::test_support::fixed_hasher().hash_one(index)
    }),
    ("sequential", |index| index),
    ("multiplicative", |index| {
        index.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }),
    ("shifted", |index| index << 32),
];

/// Free counts at the edges and middle of a level of `level` slots.
fn edge_frees(level: usize) -> [usize; 8] {
    [
        1,
        2,
        3,
        level / 3,
        level / 2,
        level / 2 + 1,
        level - 1,
        level,
    ]
}

/// An image of exactly 128 bits is encoded and inverted; one bit more
/// overflows.
#[test]
fn elastic_phi_encodes_up_to_the_full_wide_word() {
    let j = u128::from(u64::MAX >> 1);
    let widest = elastic_phi(1, j).unwrap();
    assert_eq!(widest.leading_zeros(), 0);
    assert_eq!(elastic_phi_inverse(widest), Some((1, j)));
    assert_eq!(elastic_phi(2, j), Err(PhiError::Overflow));
    assert_eq!(elastic_phi(1, j + 1), Err(PhiError::Overflow));
}

/// Level sizes the Elastic word tests sample: the smallest level, a few in
/// between, and the largest.
const ELASTIC_SLOT_COUNTS: [usize; 5] = [2, 16, 1 << 10, 1 << 20, 1 << 31];

#[test]
fn prepared_elastic_probe_is_bit_identical_to_the_full_counter_prf() {
    let oracle = CounterPrf::new(FIXED_SEED);
    for key in SAMPLE_KEYS {
        let prepared = oracle.prepare_elastic(key);
        for level in [0, 1, 17, ELASTIC_LEVEL_LIMIT - 1] {
            for slots in ELASTIC_SLOT_COUNTS {
                let domain = ProbeDomain::ElasticOrdinary { level, slots };
                let last = slots as u64 - 1;
                for logical_probe in [0, 1, 383, last, last + 1, u64::MAX] {
                    assert_eq!(
                        prepared.word(0, domain, logical_probe, 0),
                        oracle.word(key, domain, logical_probe, 0)
                    );
                }
            }
        }
    }
}

#[test]
fn prepared_power_of_two_reduction_is_bit_identical_to_generic_reduction() {
    let oracle = CounterPrf::new(FIXED_SEED);
    for key in SAMPLE_KEYS {
        let prepared = oracle.prepare_elastic(key);
        for level in [0, 1, 17, ELASTIC_LEVEL_LIMIT - 1] {
            for slots in ELASTIC_SLOT_COUNTS {
                let domain = ProbeDomain::ElasticOrdinary { level, slots };
                let shift = elastic_index_shift(slots).unwrap();
                for logical_probe in [0, 1, 383, 4_095] {
                    let word = prepared.word(0, domain, logical_probe, 0);
                    assert_eq!(
                        Ok(shifted_elastic_index(word, shift)),
                        unbiased_probe_index(&oracle, key, domain, logical_probe, slots, 1)
                            .map(|probe| probe.index)
                    );
                }
            }
        }
    }
}

#[test]
fn elastic_level_runs_step_by_an_odd_number_of_slots() {
    assert_eq!(elastic_level_run(0, 63).0, 0);
    let mut units = alloc::collections::BTreeSet::new();
    for level in 0..ELASTIC_LEVEL_COUNT {
        let (first, unit) = elastic_level_run(level, 0);
        assert_eq!(unit % 2, 1);
        assert!(units.insert(unit), "two levels share a unit");
        for slots in ELASTIC_SLOT_COUNTS {
            let shift = elastic_index_shift(slots).unwrap();
            assert_eq!(elastic_level_run(level, shift), (first, unit << shift));
            assert_eq!(elastic_run_index(elastic_level_run(level, shift), 0), first);
        }
    }
}

/// The slots of a key's first `slots` probes of `level`, in probe order.
fn level_probe_slots(oracle: CounterPrf, key: u64, level: u64, slots: usize) -> Vec<usize> {
    let prepared = oracle.prepare_elastic(key);
    let domain = ProbeDomain::ElasticOrdinary { level, slots };
    let shift = elastic_index_shift(slots).unwrap();
    (0..slots as u64)
        .map(|logical| shifted_elastic_index(prepared.word(0, domain, logical, 0), shift))
        .collect()
}

#[test]
fn elastic_level_probes_are_a_permutation_of_the_level() {
    let oracle = CounterPrf::new(FIXED_SEED);
    let slot_counts: &[usize] = if cfg!(miri) {
        &[2, 16]
    } else {
        &[2, 16, 1 << 10, 1 << 14]
    };
    for key in [
        0,
        1,
        u64::MAX,
        SAMPLE_KEY,
        ELASTIC_FOLD_MULTIPLIER ^ FIXED_SEED,
    ] {
        for level in 0..ELASTIC_LEVEL_LIMIT {
            for &slots in slot_counts {
                let probed = level_probe_slots(oracle, key, level, slots);
                let mut seen = alloc::vec![false; slots];
                for &slot in &probed {
                    assert!(!seen[slot], "key {key:#x} level {level} slots {slots}");
                    seen[slot] = true;
                }
                // The sequence wraps after one pass.
                let domain = ProbeDomain::ElasticOrdinary { level, slots };
                let shift = elastic_index_shift(slots).unwrap();
                let wrapped = oracle.word(key, domain, slots as u64, 0);
                assert_eq!(shifted_elastic_index(wrapped, shift), probed[0]);
            }
        }
    }
}

#[test]
fn elastic_level_words_step_through_the_levels_sequence_indices() {
    let oracle = CounterPrf::new(FIXED_SEED);
    for key in [0, 1, u64::MAX, FIXED_SEED, ELASTIC_FOLD_MULTIPLIER] {
        let sequence = oracle
            .prepare_elastic(key)
            .sequence(ELASTIC_FOLD_MULTIPLIER);
        for level in 0..ELASTIC_LEVEL_COUNT {
            for slots in ELASTIC_SLOT_COUNTS {
                let run = elastic_level_run(level, elastic_index_shift(slots).unwrap());
                let (mut word, step) = sequence.run_words(run);
                for logical in 0..512 {
                    assert_eq!(
                        word,
                        sequence.word(elastic_run_index(run, logical)),
                        "key {key:#x} level {level} probe {logical}"
                    );
                    assert_eq!(
                        word,
                        oracle.specified_word(key, level as u64, slots, logical)
                    );
                    word = word.wrapping_add(step);
                }
            }
        }
    }
}

#[test]
fn elastic_counter_permutation_has_fixed_golden_vectors() {
    let oracle = CounterPrf::new(FIXED_SEED);
    let cases: [(u64, u64, usize, u64, u64); 6] = [
        (0, 0, 2, 0, 0x03dc_8f3b_0012_13da),
        (1, 31, 1 << 31, (1 << 31) - 1, 0xc104_6758_70b5_850c),
        (u64::MAX, 17, 1 << 10, 383, 0x9235_fd37_724d_22df),
        (SAMPLE_KEY, 7, 1 << 20, 7_687, 0x4055_f431_134c_7b92),
        (SAMPLE_KEY, 0, 1 << 15, 1, 0xd001_15e5_7bc1_6cc7),
        (SAMPLE_KEY, 1, 16, 0, 0x1b24_e524_1a24_39a7),
    ];
    for (key, level, slots, logical_probe, word) in cases {
        let domain = ProbeDomain::ElasticOrdinary { level, slots };
        assert_eq!(oracle.word(key, domain, logical_probe, 0), word);
        assert_eq!(
            oracle
                .prepare_elastic(key)
                .word(key, domain, logical_probe, 0),
            word
        );
    }
}

const DISTRIBUTION_SAMPLES: u64 = 1 << 18;
const EXPECTED_PER_BUCKET: usize = 512;

/// Checks `word(key, level)` over `DISTRIBUTION_SAMPLES` keys for balanced
/// bits, single-bit avalanche, and level independence. Every key is also
/// handed to `per_key` so a caller can tally backend-specific statistics
/// over the same sample.
fn assert_fixed_seed_word_distribution(
    word: impl Fn(u64, u64) -> u64,
    mut per_key: impl FnMut(u64),
) {
    const SAMPLES: u64 = DISTRIBUTION_SAMPLES;
    let mut one_counts = [0_u64; u64::BITS as usize];
    let mut avalanche_bits = 0_u64;
    let mut cross_level_equal_bits = 0_u64;

    for key in 0..SAMPLES {
        let ordinary = word(key, 7);
        for bit in 0..u64::BITS {
            one_counts[bit as usize] += (ordinary >> bit) & 1;
        }
        let flipped_key = key ^ (1_u64 << (key % u64::from(u64::BITS)));
        avalanche_bits += u64::from((ordinary ^ word(flipped_key, 7)).count_ones());
        cross_level_equal_bits += u64::from((!(ordinary ^ word(key, 8))).count_ones());
        per_key(key);
    }

    for count in one_counts {
        assert!((SAMPLES * 48 / 100..=SAMPLES * 52 / 100).contains(&count));
    }
    assert!((SAMPLES * 30..=SAMPLES * 34).contains(&avalanche_bits));
    assert!((SAMPLES * 30..=SAMPLES * 34).contains(&cross_level_equal_bits));
}

/// Draws `upper * EXPECTED_PER_BUCKET` samples through `sample(key, upper)`
/// for awkward non-power-of-two ranges and rejects any bucket that lands
/// more than a quarter off its expectation.
fn assert_awkward_ranges_have_no_large_skew(sample: impl Fn(u64, usize) -> usize) {
    for upper in [3, 191, 1_237] {
        let mut counts = alloc::vec![0_u32; upper];
        for key in 0..(upper * EXPECTED_PER_BUCKET) as u64 {
            counts[sample(key, upper)] += 1;
        }
        for count in counts {
            assert!(
                (EXPECTED_PER_BUCKET - 128..=EXPECTED_PER_BUCKET + 128).contains(&(count as usize)),
                "upper={upper} count={count}"
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn elastic_fixed_seed_distribution_smoke() {
    const SLOT_BITS: u32 = 20;
    const SLOTS: usize = 1 << SLOT_BITS;
    const BELOW_SLOT: u64 = (1 << (u64::BITS - SLOT_BITS)) - 1;
    let oracle = CounterPrf::new(FIXED_SEED);
    let word = |key, level| {
        oracle.word(
            key,
            ProbeDomain::ElasticOrdinary {
                level,
                slots: SLOTS,
            },
            3,
            0,
        )
    };
    // Consecutive probes of a level are a whole odd number of slots apart:
    // the bits under the slot index agree, and the slot step is odd. Its
    // other bits are the stride's, which must be balanced.
    let mut step_one_counts = [0_u64; SLOT_BITS as usize];
    assert_fixed_seed_word_distribution(word, |key| {
        let next_probe = oracle.word(
            key,
            ProbeDomain::ElasticOrdinary {
                level: 7,
                slots: SLOTS,
            },
            4,
            0,
        );
        let distance = next_probe.wrapping_sub(word(key, 7));
        assert_eq!(distance & BELOW_SLOT, 0, "key={key}");
        let slot_step = distance >> (u64::BITS - SLOT_BITS);
        assert_eq!(slot_step & 1, 1, "key={key}");
        for (bit, count) in step_one_counts.iter_mut().enumerate() {
            *count += (slot_step >> bit) & 1;
        }
    });
    for &count in &step_one_counts[1..] {
        assert!(
            (DISTRIBUTION_SAMPLES * 48 / 100..=DISTRIBUTION_SAMPLES * 52 / 100).contains(&count),
            "{count}"
        );
    }
}

/// Word `position` of a key's chain, restated without the prepared probe.
/// This pins the formula and is not an independent model: the two halves of
/// the keyed hash's product with the fold constant, xored, times that
/// constant once for each position up to `position`.
#[allow(clippy::cast_possible_truncation)]
fn scalar_chain_word(seed: u64, key: u64, position: u64) -> u64 {
    let keyed = key.wrapping_add(seed).wrapping_add(FUNNEL_SEED_LANE);
    let product = u128::from(keyed) * u128::from(KEY_FOLD);
    let folded = product as u64 ^ (product >> u64::BITS) as u64;
    (0..=position).fold(folded, |word, _| word.wrapping_mul(KEY_FOLD))
}

#[test]
fn funnel_chain_words_and_draws_match_the_scalar_formula() {
    let oracle = FunnelPrf::new(FIXED_SEED);
    for key in SAMPLE_KEYS {
        let prepared = oracle.prepare(key);
        for position in [0, 1, 17, 30, 31, 32, 263] {
            let word = scalar_chain_word(FIXED_SEED, key, position);
            let multiplier = oracle.chain_multiplier(position);
            assert_eq!(prepared.chain_word(multiplier), word);
            assert_eq!(
                oracle.word(key, ProbeDomain::FunnelChain { position }, 0, 0),
                word
            );
            for upper in [1, 2, 3, 16, 191, 1_237, 1 << 20] {
                let expected = (u128::from(word) * upper as u128) >> u64::BITS;
                assert_eq!(reduce_word(word, upper) as u128, expected);
                assert_eq!(
                    ordinary_funnel_bucket(prepared, multiplier, upper) as u128,
                    expected
                );
            }
        }
    }
}

#[test]
fn funnel_chain_has_fixed_golden_vectors() {
    let oracle = FunnelPrf::new(FIXED_SEED);
    let cases = [
        (0, 0, 0xe2a7_e887_3647_55d8),
        (1, 30, 0xd12e_670b_eeb6_3040),
        (u64::MAX, 31, 0xa662_351a_aeb4_fad0),
        (0xd1b5_4a32_d192_ed03, 32, 0x4448_23b0_a86b_a510),
    ];
    for (key, position, word) in cases {
        assert_eq!(
            oracle.word(key, ProbeDomain::FunnelChain { position }, 0, 0),
            word,
            "key {key:#x} position {position}"
        );
    }
}

/// Representative chain positions of a special array, after 26 ordinary
/// levels with four primary probes: the primary probes, then the fallback
/// choices.
const SPECIAL_PRIMARY_POSITIONS: core::ops::Range<u64> = 26..30;
const SPECIAL_FALLBACK_POSITIONS: [u64; 2] = [30, 31];

#[test]
#[cfg_attr(miri, ignore)]
fn funnel_chain_fixed_seed_distribution_smoke() {
    const FALLBACK_BUCKETS: usize = 257;
    let oracle = FunnelPrf::new(FIXED_SEED);
    let mut fallback_same_bucket = 0_u64;
    let mut first_fallback_counts = alloc::vec![0_u32; FALLBACK_BUCKETS];
    let mut second_fallback_counts = alloc::vec![0_u32; FALLBACK_BUCKETS];
    let word = |key, position| oracle.word(key, ProbeDomain::FunnelChain { position }, 0, 0);

    assert_fixed_seed_word_distribution(word, |key| {
        let [a, b] = SPECIAL_FALLBACK_POSITIONS
            .map(|position| reduce_word(word(key, position), FALLBACK_BUCKETS));
        first_fallback_counts[a] += 1;
        second_fallback_counts[b] += 1;
        fallback_same_bucket += u64::from(a == b);
    });

    let expected_bucket_count = DISTRIBUTION_SAMPLES / FALLBACK_BUCKETS as u64;
    let bucket_min = expected_bucket_count * 3 / 4;
    let bucket_max = expected_bucket_count * 5 / 4;
    assert!((bucket_min..=bucket_max).contains(&fallback_same_bucket));
    for count in first_fallback_counts
        .into_iter()
        .chain(second_fallback_counts)
    {
        assert!((bucket_min..=bucket_max).contains(&u64::from(count)));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn funnel_awkward_ranges_have_no_large_fixed_seed_skew() {
    let oracle = FunnelPrf::new(FIXED_SEED);
    let multiplier = oracle.chain_multiplier(SPECIAL_PRIMARY_POSITIONS.start);
    assert_awkward_ranges_have_no_large_skew(|key, upper| {
        reduce_word(oracle.prepare(key).chain_word(multiplier), upper)
    });
}

/// A key's special-array words are successive chain words, so its primary
/// probes and its two fallback choices are related. They still name the
/// same slot or bucket about as often as independent draws would: for a
/// mixing hasher, for the key families an identity hasher passes through
/// unmixed, and after a reseed.
#[test]
#[cfg_attr(miri, ignore = "draws hundreds of thousands of slots")]
fn special_draws_repeat_as_often_as_independent_draws() {
    const KEYS: u64 = 1 << 16;
    const PRIMARY_LEN: usize = 97;
    const FALLBACK_BUCKETS: usize = 31;
    let probes = SPECIAL_PRIMARY_POSITIONS.end - SPECIAL_PRIMARY_POSITIONS.start;
    let primary_pairs = probes * (probes - 1) / 2;
    let within = |count: u64, expected: u64| {
        (expected - expected / 8..=expected + expected / 8).contains(&count)
    };
    for oracle in redrawn_oracles() {
        let primary = SPECIAL_PRIMARY_POSITIONS.map(|position| oracle.chain_multiplier(position));
        let primary = primary.collect::<alloc::vec::Vec<_>>();
        let fallback = SPECIAL_FALLBACK_POSITIONS.map(|position| oracle.chain_multiplier(position));
        for (family, key_of) in SEEDLESS_FAMILIES {
            let (mut repeated_slots, mut shared_buckets) = (0, 0);
            for index in 0..KEYS {
                let probe = oracle.prepare(key_of(index));
                let slots = primary
                    .iter()
                    .map(|&multiplier| reduce_word(probe.chain_word(multiplier), PRIMARY_LEN))
                    .collect::<alloc::vec::Vec<_>>();
                for (later, slot) in slots.iter().enumerate() {
                    repeated_slots += slots[..later]
                        .iter()
                        .filter(|&earlier| earlier == slot)
                        .count();
                }
                let [a, b] = fallback
                    .map(|multiplier| reduce_word(probe.chain_word(multiplier), FALLBACK_BUCKETS));
                shared_buckets += u64::from(a == b);
            }
            let repeated_slots = repeated_slots as u64;
            assert!(
                within(repeated_slots, KEYS * primary_pairs / PRIMARY_LEN as u64),
                "{family}: {repeated_slots} repeated primary slots"
            );
            assert!(
                within(shared_buckets, KEYS / FALLBACK_BUCKETS as u64),
                "{family}: {shared_buckets} shared fallback buckets"
            );
        }
    }
}

/// A walk over consecutive levels multiplies its running word by the step
/// where a lookup of one level multiplies the folded word by that level's
/// multiplier, and both must draw the same bucket.
#[test]
fn stepping_a_level_word_reaches_the_next_level_multiplier() {
    let oracle = FunnelPrf::new(FIXED_SEED);
    for key in [0, 1, u64::MAX, 0x0123_4567_89ab_cdef] {
        let probe = oracle.prepare(key);
        let mut word = probe.chain_word(oracle.level_step());
        for level in 0..4_096_u64 {
            let multiplier = oracle.chain_multiplier(level);
            assert_eq!(word, probe.chain_word(multiplier), "level {level}");
            word = word.wrapping_mul(oracle.level_step());
        }
    }
}

/// Two levels sharing a multiplier would send every key to correlated
/// buckets in both.
#[test]
fn chain_multipliers_are_odd_and_distinct() {
    let levels = 0..4_096_u64;
    for oracle in redrawn_oracles() {
        let multipliers = levels
            .clone()
            .map(|level| oracle.chain_multiplier(level))
            .collect::<alloc::collections::BTreeSet<_>>();
        assert_eq!(multipliers.len() as u64, levels.end);
        assert!(multipliers.iter().all(|multiplier| multiplier % 2 == 1));
    }
}

/// A reseed draws a new fold multiplier as well as a new offset.
#[test]
fn reseeds_draw_distinct_fold_multipliers() {
    let folds = redrawn_oracles().map(FunnelPrf::level_step);
    assert_ne!(folds[0], folds[1]);
    assert_ne!(folds[1], folds[2]);
    assert_ne!(folds[0], folds[2]);
}

/// The fingerprint tells apart the keys sharing a bucket, so two keys of one
/// bucket must share it about once in its number of values, in every level a
/// shape can have.
///
/// A family that does not know the seed stays within an eighth of that rate
/// in each level: a mixing hasher, and the key families an identity hasher
/// passes through unmixed. A family built around the seed, whose folded
/// words are small multiples of a power of two, lines up with single levels;
/// it stays within an eighth over the levels of a walk taken together, and
/// in no level does it lose more than one bit of the fingerprint.
fn assert_fingerprints_stay_spread_within_a_bucket(oracle: FunnelPrf, buckets: usize) {
    const KEYS: u64 = 1 << 17;
    const VALUES: usize = 128;
    // One past the last level of the plan with the largest reserve exponent.
    const LEVELS: u64 = 4 * (u64::BITS as u64 - 1) + 10;
    let zero = oracle.zero_word_hash();
    let stepped: [Family; 2] = [
        ("stepped", |index| index * VALUES as u64),
        ("thousands", |index| index * 1_000),
    ];
    let seedless = SEEDLESS_FAMILIES
        .into_iter()
        .chain(stepped)
        .map(|(family, key_of)| {
            let probes = (0..KEYS).map(|index| oracle.prepare(key_of(index)));
            (family, false, probes.collect::<alloc::vec::Vec<_>>())
        });
    let seedless = seedless.collect::<alloc::vec::Vec<_>>();
    let seed_centred = [0_u32, 7, 18, 19, 20, 21].map(|shift| {
        let probes = (0..KEYS).map(|index| oracle.prepare((index << shift).wrapping_add(zero)));
        ("seed-centred", true, probes.collect::<alloc::vec::Vec<_>>())
    });
    for (_, _, probes) in seedless.iter().chain(&seed_centred) {
        for probe in probes {
            assert!(crate::raw::control::is_occupied(probe.fingerprint()));
        }
    }
    // Pairs of keys sharing a bucket, and those of them sharing a
    // fingerprint as well.
    let pairs = |count: u64| count * count.saturating_sub(1) / 2;
    {
        let mut counts = alloc::vec![[0_u64; VALUES]; buckets];
        for (family, centred, probes) in seedless.iter().chain(&seed_centred) {
            let (mut walk_bucket, mut walk_both) = (0, 0);
            for level in 0..LEVELS {
                let multiplier = oracle.chain_multiplier(level);
                counts.fill([0; VALUES]);
                for &probe in probes {
                    let bucket = ordinary_funnel_bucket(probe, multiplier, buckets);
                    counts[bucket][usize::from(probe.fingerprint()) % VALUES] += 1;
                }
                let sharing_bucket: u64 =
                    counts.iter().map(|bucket| pairs(bucket.iter().sum())).sum();
                let sharing_both: u64 = counts.iter().flatten().copied().map(pairs).sum();
                let even = sharing_bucket / VALUES as u64;
                let allowed = if *centred {
                    0..=2 * even
                } else {
                    even - even / 8..=even + even / 8
                };
                assert!(
                    allowed.contains(&sharing_both),
                    "{family} level {level} buckets {buckets}: {sharing_both} of {sharing_bucket}"
                );
                walk_bucket += sharing_bucket;
                walk_both += sharing_both;
            }
            let even = walk_bucket / VALUES as u64;
            assert!(
                (even - even / 8..=even + even / 8).contains(&walk_both),
                "{family} buckets {buckets}: {walk_both} of {walk_bucket}"
            );
        }
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "counts fingerprints over hundreds of thousands of keys"
)]
fn fingerprints_stay_spread_within_a_bucket_of_few() {
    assert_fingerprints_stay_spread_within_a_bucket(FunnelPrf::new(FIXED_SEED), 8);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "counts fingerprints over hundreds of thousands of keys"
)]
fn fingerprints_stay_spread_within_a_bucket_of_a_ragged_count() {
    assert_fingerprints_stay_spread_within_a_bucket(FunnelPrf::new(FIXED_SEED), 1_000);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "counts fingerprints over hundreds of thousands of keys"
)]
fn fingerprints_stay_spread_within_a_bucket_of_a_power_of_two() {
    assert_fingerprints_stay_spread_within_a_bucket(FunnelPrf::new(FIXED_SEED), 4_096);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "counts fingerprints over hundreds of thousands of keys"
)]
fn fingerprints_stay_spread_within_a_bucket_after_a_reseed() {
    for oracle in &redrawn_oracles()[1..] {
        assert_fingerprints_stay_spread_within_a_bucket(*oracle, 1_000);
    }
}

/// The ordinary draw gives each bucket one run of consecutive words, the
/// runs in bucket order from the first word to the last, and no two runs
/// differ in length by more than one word. A level with no buckets draws
/// bucket zero.
#[test]
fn ordinary_draw_gives_every_bucket_one_even_run_of_words() {
    // Inverse of an odd word modulo 2^64, by Newton's iteration.
    fn inverse(odd: u64) -> u64 {
        let mut inverse = odd;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2_u64.wrapping_sub(odd.wrapping_mul(inverse)));
        }
        assert_eq!(odd.wrapping_mul(inverse), 1);
        inverse
    }
    const WORDS: u128 = 1 << u64::BITS;
    let multiplier = FunnelPrf::new(FIXED_SEED).chain_multiplier(3);
    // A probe whose word in the level is `word`.
    let probe_drawing = |word: u64| PreparedFastFunnelProbe {
        key_out: word.wrapping_mul(inverse(multiplier)),
    };
    for upper in [1_usize, 2, 3, 7, 1_000, (1 << 20) + 1, (1 << 31) - 1] {
        let draw = |word: u64| ordinary_funnel_bucket(probe_drawing(word), multiplier, upper);
        // The word that starts a bucket's run, or the count of words for
        // the bucket past the last.
        let run_start = |bucket: usize| (bucket as u128 * WORDS).div_ceil(upper as u128);
        assert_eq!(draw(0), 0);
        assert_eq!(draw(u64::MAX), upper - 1);
        let even = WORDS / upper as u128;
        let near_ends = (0..upper.min(64)).chain(upper.saturating_sub(64)..upper);
        let spread = (0..1_024_usize).map(|index| index.wrapping_mul(0x9E37_79B9) % upper);
        for bucket in near_ends.chain(spread) {
            let start = run_start(bucket);
            let end = run_start(bucket + 1);
            // Its first and last words draw the bucket, and the words on
            // either side of the run draw its neighbours.
            let first = u64::try_from(start).unwrap();
            let last = u64::try_from(end - 1).unwrap();
            assert_eq!(draw(first), bucket, "upper {upper}");
            assert_eq!(draw(last), bucket, "upper {upper}");
            if bucket != 0 {
                assert_eq!(draw(first - 1), bucket - 1, "upper {upper}");
            }
            if bucket + 1 != upper {
                assert_eq!(draw(last + 1), bucket + 1, "upper {upper}");
            }
            assert!(
                end - start == even || end - start == even + 1,
                "upper {upper} bucket {bucket}"
            );
        }
        // A larger word never draws a lower bucket, so the runs are whole.
        let mut words: Vec<u64> = (0..4_096_u64)
            .map(|index| index.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .collect();
        words.sort_unstable();
        assert!(words.windows(2).all(|pair| draw(pair[0]) <= draw(pair[1])));
    }
    for word in [0, 1, u64::MAX, 0x9E37_79B9_7F4A_7C15] {
        assert_eq!(
            ordinary_funnel_bucket(probe_drawing(word), multiplier, 0),
            0
        );
    }
}

/// Keys spread over an ordinary level's buckets as evenly as uniform draws
/// would: for a mixing hasher, for the key families an identity hasher passes
/// through unmixed, and for bucket counts on both sides of a power of two.
#[test]
#[cfg_attr(miri, ignore = "draws hundreds of thousands of buckets")]
fn ordinary_draws_fill_buckets_evenly_for_every_key_family() {
    for oracle in redrawn_oracles() {
        assert_ordinary_draws_fill_buckets_evenly(oracle);
    }
}

fn assert_ordinary_draws_fill_buckets_evenly(oracle: FunnelPrf) {
    const KEYS: u64 = 1 << 17;
    // Each family's keys, translated by an offset: none, or this oracle's
    // zero-word key.
    let families = SEEDLESS_FAMILIES
        .into_iter()
        .chain([("reversed", u64::reverse_bits as fn(u64) -> u64)])
        .map(|(family, key_of)| (family, key_of, 0))
        .chain([(
            "around the zero word",
            (|index| index) as fn(u64) -> u64,
            oracle.zero_word_hash(),
        )]);
    for buckets in [8_usize, 1_000, 4_096] {
        for (family, key_of, offset) in families.clone() {
            let key_of = |index| key_of(index).wrapping_add(offset);
            for level in [0, 1, 7] {
                let multiplier = oracle.chain_multiplier(level);
                let mut counts = alloc::vec![0_u64; buckets];
                for index in 0..KEYS {
                    let probe = oracle.prepare(key_of(index));
                    counts[ordinary_funnel_bucket(probe, multiplier, buckets)] += 1;
                }
                // Pearson's statistic, scaled by the expected count to stay
                // in integers: uniform draws put it near the bucket count
                // less one, with a deviation of the root of twice that.
                let scaled: u64 = counts
                    .iter()
                    .map(|&count| (count * buckets as u64).abs_diff(KEYS).pow(2))
                    .sum();
                let statistic = scaled / (KEYS * buckets as u64);
                let freedom = buckets as u64 - 1;
                let slack = 6 * (2 * freedom).isqrt().max(1);
                assert!(
                    statistic <= freedom + slack,
                    "{family} level {level} buckets {buckets}: {statistic}"
                );
            }
        }
    }
}

#[test]
fn elastic_probe_budget_matches_the_ceiling_quotient_form() {
    let by_quotient = |free: usize, level: usize, exponent: u32, c: usize| {
        let ratio_ceiling = level.div_ceil(free);
        let log_ceiling = (usize::BITS - (ratio_ceiling - 1).leading_zeros()) as usize;
        c * (log_ceiling * log_ceiling).min(exponent as usize)
    };
    let check = |free: usize, level: usize| {
        for exponent in [1, 3, 4, 64, u32::MAX] {
            for c in [8_u32, 3] {
                let expected = by_quotient(free, level, exponent, c as usize);
                assert_eq!(
                    elastic_dyadic_probe_budget(free, level, exponent, c as usize),
                    Ok(expected),
                    "free {free} of {level}"
                );
                if let (Ok(free), Ok(level)) = (u32::try_from(free), u32::try_from(level)) {
                    assert_eq!(
                        elastic_level_probe_budget(free, level, exponent, c),
                        expected as u64,
                        "free {free} of {level}"
                    );
                }
            }
        }
    };
    for level in 1..=EXHAUSTIVE_LEVELS as usize {
        for free in 1..=level {
            check(free, level);
        }
    }
    for shift in [15, 31, usize::BITS - 2, usize::BITS - 1] {
        let power = 1_usize << shift;
        // `u32::MAX` is the widest level the `u32` form takes.
        for level in [power - 1, power, power + 1, u32::MAX as usize, usize::MAX] {
            for free in edge_frees(level) {
                check(free, level);
            }
        }
    }

    assert!(elastic_dyadic_probe_budget(0, 8, 3, 8).is_err());
    assert!(elastic_dyadic_probe_budget(9, 8, 3, 8).is_err());
    assert!(elastic_dyadic_probe_budget(1, 8, 3, 0).is_err());
}
