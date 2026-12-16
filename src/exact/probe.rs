//! Reproducible probe randomness and exact discrete formula primitives.

/// A domain in which one exact finite probe word is requested.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum ProbeDomain {
    /// An ordinary Elastic level of `slots` slots, by zero-based index;
    /// dev-only scalar oracle.
    ElasticOrdinary { level: u64, slots: usize },
    /// Word `position` of a Funnel key's chain: one word for each ordinary
    /// level in level order, then one for each primary probe of the special
    /// array, then one for each of its two fallback choices.
    FunnelChain { position: u64 },
}

/// Supplies random words to dev-only scalar probe implementations.
///
/// Implementations must be stable functions of the complete input tuple. In the
/// theorem-level random-oracle ideal, words for distinct tuples are independent
/// and uniform, and `key_hash` is a collision-free identity over logical keys;
/// implementing this trait does not itself establish either property.
#[cfg(test)]
pub(crate) trait ProbeOracle {
    /// Returns one word for a fully domain-separated logical counter tuple.
    ///
    /// `rejection_index` starts at zero and advances only when an exact range
    /// reduction needs another word. Such retries do not advance
    /// `logical_probe_index` and therefore remain part of one logical probe.
    fn word(
        &self,
        key_hash: u64,
        domain: ProbeDomain,
        logical_probe_index: u64,
        rejection_index: u32,
    ) -> u64;
}

/// A seeded, copyable probe-word family for reproducible Elastic probing:
/// each key's words are one [`ElasticProbeSequence`]. It is an engineering
/// random-oracle model only: its outputs are not evidence of statistical
/// independence, and the construction is not cryptographic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CounterPrf {
    seed: u64,
}

/// A seeded Funnel probe-word family. Each key's words are one chain: the
/// key's folded word times successive powers of an odd fold multiplier
/// ([`Self::chain_multiplier`]). The ordinary levels take the chain's first
/// words in level order, and the special array the words after them: one
/// for each primary probe, then one for each of the two fallback choices.
/// The construction is deterministic and does not establish the paper's
/// random-oracle assumptions.
///
/// Each seed has its own fold multiplier as well as its own offset, so a
/// [`Self::reseeded`] oracle relates no two keys the way the one before it
/// did: under an offset alone, a reseed would only translate every hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FunnelPrf {
    /// The seed plus [`FUNNEL_SEED_LANE`], so preparing a probe is one add
    /// ahead of the fold.
    lane_seed: u64,
    /// The odd multiplier of the fold and of the level step: [`KEY_FOLD`]
    /// for a new oracle, a fresh draw after each reseed. Held beside the
    /// seed so a probe loads it instead of building it from immediates.
    fold: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PreparedElasticProbe {
    key: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PreparedFastFunnelProbe {
    key_out: u64,
}

// Pinned to wyhash final 4.3's default secrets:
// https://github.com/wangyi-fudan/wyhash/blob/e4764a0b637d34d3421a7760affada9288b625a8/wyhash.h#L144-L145
pub(crate) const WYHASH_DEFAULT_SECRET: [u64; 4] = [
    0x2D35_8DCC_AA6C_78A5,
    0x8BB8_4B93_962E_ACC9,
    0x4B33_A62E_D433_D4A3,
    0x4D5A_2DA5_1DE1_AA47,
];

// Fixed separators from SplitMix64's increment and current upstream constants;
// they do not instantiate either generator.
const INITIAL_LANE: u64 = 0x9e37_79b9_7f4a_7c15;
const KEY_LANE: u64 = WYHASH_DEFAULT_SECRET[0];
const FUNNEL_SEED_LANE: u64 = WYHASH_DEFAULT_SECRET[1];
/// Odd multiplier that folds an Elastic signature into its probe origin.
pub(crate) const ELASTIC_FOLD_MULTIPLIER: u64 = WYHASH_DEFAULT_SECRET[2] | 1;
const ELASTIC_LEVEL_COUNT: usize = 1 << 5;
pub(crate) const ELASTIC_LEVEL_LIMIT: u64 = ELASTIC_LEVEL_COUNT as u64;
/// `(first index, odd unit)` of each level's run of sequence indices; see
/// [`elastic_level_run`]. Both come from the level's own mixed words, so
/// every level starts at its own offset along the sequence and steps
/// through it by its own multiple of the stride. Level zero starts at index
/// zero, so its first probe is the origin.
const ELASTIC_LEVEL_SEEDS: [(u64, u64); ELASTIC_LEVEL_COUNT] = {
    let mut seeds = [(0, 0); ELASTIC_LEVEL_COUNT];
    let mut level = 0;
    while level < seeds.len() {
        let mixed = mix64(level as u64 ^ INITIAL_LANE);
        let first = if level == 0 { 0 } else { mixed };
        seeds[level] = (first, mix64(mixed ^ KEY_LANE) | 1);
        level += 1;
    }
    seeds
};
/// Random words a rejection-sampled probe spends before the
/// deterministic fallback.
#[cfg(test)]
pub(crate) const RANGE_WORD_CAP: u32 = 8;

impl CounterPrf {
    /// Creates a deterministic counter mixer with `seed`.
    #[must_use]
    pub(crate) const fn new(seed: u64) -> Self {
        Self { seed }
    }

    /// Keys the hash without a finaliser: the routing signature is the keyed
    /// hash itself, and the probe words fold it once per operation.
    #[inline]
    pub(crate) const fn prepare_elastic(self, key_hash: u64) -> PreparedElasticProbe {
        PreparedElasticProbe {
            key: key_hash ^ self.seed,
        }
    }
}

impl FunnelPrf {
    /// Creates the deterministic Funnel probe-word family for `seed`.
    #[must_use]
    pub(crate) const fn new(seed: u64) -> Self {
        Self {
            lane_seed: seed.wrapping_add(FUNNEL_SEED_LANE),
            fold: KEY_FOLD,
        }
    }

    /// The oracle for a seed `step` past this one, with a fold multiplier
    /// drawn from the new seed and the old multiplier. The draw is made
    /// 5 modulo 8, which gives it multiplicative order `2^62`, so no two of
    /// its powers a shape uses as chain multipliers coincide.
    #[must_use]
    pub(crate) const fn reseeded(self, step: u64) -> Self {
        let lane_seed = self.lane_seed.wrapping_add(step);
        Self {
            lane_seed,
            fold: (mix64(lane_seed ^ self.fold) & !7) | 5,
        }
    }

    /// The key hash whose folded word is zero, which draws index zero from
    /// every word of its chain.
    #[cfg(test)]
    pub(crate) const fn zero_word_hash(self) -> u64 {
        self.lane_seed.wrapping_neg()
    }

    /// The factor from one chain multiplier to the next, which a walk over
    /// consecutive chain words applies to its running word.
    #[inline]
    pub(crate) const fn level_step(self) -> u64 {
        self.fold
    }

    #[inline]
    pub(crate) fn prepare(self, key_hash: u64) -> PreparedFastFunnelProbe {
        PreparedFastFunnelProbe {
            key_out: folded_multiply(key_hash.wrapping_add(self.lane_seed), self.fold),
        }
    }

    /// Odd multiplier that turns a key's folded word into word `position` of
    /// its chain: the fold multiplier raised to one more than the position,
    /// so each word is the one before times [`Self::level_step`] and the
    /// first is not the folded word the fingerprint is cut from.
    pub(crate) const fn chain_multiplier(self, position: u64) -> u64 {
        let mut multiplier = self.fold;
        let mut square = self.fold;
        let mut exponent = position;
        while exponent != 0 {
            if exponent & 1 == 1 {
                multiplier = multiplier.wrapping_mul(square);
            }
            square = square.wrapping_mul(square);
            exponent >>= 1;
        }
        multiplier
    }
}

#[cfg(test)]
impl ProbeOracle for CounterPrf {
    fn word(
        &self,
        key_hash: u64,
        domain: ProbeDomain,
        logical_probe_index: u64,
        rejection_index: u32,
    ) -> u64 {
        let ProbeDomain::ElasticOrdinary { level, slots } = domain else {
            panic!("Elastic counter permutation used with a different domain");
        };
        assert!(
            level < ELASTIC_LEVEL_LIMIT,
            "Elastic level past the level count"
        );
        assert_eq!(
            rejection_index, 0,
            "an Elastic level is a power of two, whose reduction never rejects"
        );
        self.specified_word(key_hash, level, slots, logical_probe_index)
    }
}

/// The Elastic word family written out from its definition in wide
/// arithmetic, sharing no step with [`PreparedElasticProbe`]'s production
/// words, which the tests hold against it.
#[cfg(test)]
impl CounterPrf {
    pub(crate) fn specified_word(
        self,
        key_hash: u64,
        level: u64,
        slots: usize,
        logical_probe_index: u64,
    ) -> u64 {
        const WORD: u128 = 1 << u64::BITS;
        let mix = |mut mixed: u64| {
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            mixed ^ (mixed >> 31)
        };
        assert!(
            slots.is_power_of_two() && slots > 1,
            "Elastic levels are powers of two of at least two"
        );
        let multiplier = WYHASH_DEFAULT_SECRET[2] | 1;
        let signature = u128::from(key_hash ^ self.seed ^ multiplier);
        let product = signature * u128::from(multiplier);
        let origin = (((product % WORD) ^ (product / WORD)) * u128::from(multiplier)) % WORD;
        let stride = origin | 1;
        let mixed = mix(level ^ 0x9e37_79b9_7f4a_7c15);
        let first_index = if level == 0 { 0 } else { u128::from(mixed) };
        let unit = u128::from(mix(mixed ^ WYHASH_DEFAULT_SECRET[0]) | 1);
        // One probe moves the word by `unit * stride` whole slots of the
        // level, a slot being `WORD / slots` words.
        let step = unit * (WORD / slots as u128) % WORD;
        let sequence_index = (first_index + u128::from(logical_probe_index) * step) % WORD;
        u64::try_from((origin + sequence_index * stride) % WORD).expect("reduced to one word")
    }
}

/// One word per chain position: a Funnel probe has no logical probes past
/// its first and no rejection retries.
#[cfg(test)]
impl ProbeOracle for FunnelPrf {
    fn word(
        &self,
        key_hash: u64,
        domain: ProbeDomain,
        logical_probe_index: u64,
        rejection_index: u32,
    ) -> u64 {
        let ProbeDomain::FunnelChain { position } = domain else {
            panic!("Funnel probe-word family used with a different domain");
        };
        assert_eq!((logical_probe_index, rejection_index), (0, 0));
        self.prepare(key_hash)
            .chain_word(self.chain_multiplier(position))
    }
}

#[cfg(test)]
impl ProbeOracle for PreparedElasticProbe {
    fn word(
        &self,
        _key_hash: u64,
        domain: ProbeDomain,
        logical_probe_index: u64,
        rejection_index: u32,
    ) -> u64 {
        let ProbeDomain::ElasticOrdinary { level, slots } = domain else {
            panic!("prepared Elastic probe used with a different domain");
        };
        assert_eq!(rejection_index, 0, "an Elastic level never rejects a word");
        let index_shift =
            elastic_index_shift(slots).expect("Elastic levels are powers of two of at least two");
        let run = elastic_level_run(usize::try_from(level).expect("level fits"), index_shift);
        self.sequence(ELASTIC_FOLD_MULTIPLIER)
            .word(elastic_run_index(run, logical_probe_index))
    }
}

impl PreparedElasticProbe {
    #[inline]
    pub(crate) const fn routing_signature(self) -> u64 {
        self.key
    }

    /// The key's probe sequence, folding its signature with
    /// `fold_multiplier`, which must be [`ELASTIC_FOLD_MULTIPLIER`]. A table
    /// passes its stored copy so the fold reads the constant instead of
    /// building it.
    ///
    /// The signature is xored with the multiplier before the multiply. A
    /// zero factor folds to a zero origin and a stride of one, whose words
    /// all reduce to slot zero; the xor moves that factor from the zero
    /// signature, which an identity hasher gives the key zero, to the
    /// multiplier's own value.
    ///
    /// The fold is multiplied once more. Both halves of the product are
    /// close to linear in the signature, so signatures in arithmetic
    /// progression, such as keys that differ only in their high bits, would
    /// otherwise start on a lattice of level-zero slots; the second multiply
    /// carries every bit of the fold into the top of the origin.
    #[allow(clippy::cast_possible_truncation)]
    #[inline]
    pub(crate) const fn sequence(self, fold_multiplier: u64) -> ElasticProbeSequence {
        debug_assert!(fold_multiplier == ELASTIC_FOLD_MULTIPLIER);
        let product = (self.key ^ fold_multiplier) as u128 * fold_multiplier as u128;
        let folded = (product as u64) ^ (product >> u64::BITS) as u64;
        let origin = folded.wrapping_mul(fold_multiplier);
        ElasticProbeSequence {
            origin,
            stride: origin | 1,
        }
    }
}

/// One key's Elastic probe words: the double-hashing sequence
/// `origin + index * stride`, which every level reads at its own run of
/// indices ([`elastic_level_run`]).
///
/// A level of `2^k` slots reads the top `k` bits of a word, and its run
/// steps by an odd multiple of `2^(64 - k)`. One probe therefore adds the
/// same odd number of slots modulo `2^k`, with no carry from the bits below
/// the slot, so a level's probes are a permutation of its slots: the first
/// `2^k` visit every slot once.
///
/// The origin and stride are all a key contributes, so its probe words are
/// related in two ways the paper's independent draws are not.
///
/// Within a level, the probes after the first are fixed by the first and
/// the level's slot step, the low `k` bits of the stride times the level's
/// unit. Keys with the same slot step walk one cycle of the level's slots
/// from different starts, so two of them whose starts lie close along that
/// cycle share most of their probes.
///
/// Across levels, every level's slot step comes from the low bits of the
/// one stride, so keys with the same step in one level have the same step
/// in every smaller level. Their first probes differ: a level's first word
/// is the origin plus its own multiple of the stride, whose top bits take
/// every bit of the origin.
///
/// The stride is the origin with its low bit set, so origins `2m` and
/// `2m + 1` share it. Their words then differ by one at every index, which
/// changes a slot only through a carry across the bits below it, so the two
/// keys share every probe in every level but those carries. A pair of keys
/// gives such origins only when their folds differ by the inverse of the
/// fold multiplier and the lower origin is even: about `2^-64` for two
/// independent keys.
/// Two keys with the same origin share every probe too; that takes a
/// collision of the fold.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ElasticProbeSequence {
    /// Word at sequence index zero, the key's level-zero first probe.
    origin: u64,
    /// Odd distance between the words of consecutive indices: the origin
    /// with its low bit set.
    stride: u64,
}

impl ElasticProbeSequence {
    /// The probe word at `sequence_index` ([`elastic_run_index`]).
    #[inline]
    pub(crate) const fn word(self, sequence_index: u64) -> u64 {
        self.origin
            .wrapping_add(sequence_index.wrapping_mul(self.stride))
    }

    /// The word of the first probe of the level whose [`elastic_level_run`]
    /// is `run`, and the distance from each of that level's probes to its
    /// next.
    #[inline]
    pub(crate) const fn run_words(self, (first, step): (u64, u64)) -> (u64, u64) {
        (self.word(first), step.wrapping_mul(self.stride))
    }
}

impl PreparedFastFunnelProbe {
    /// Occupied control byte of the key, from the low bits of its folded
    /// word. A bucket draw reads the top of that word times an odd
    /// multiplier, which leaves these bits uniform among the keys sharing a
    /// bucket. The word follows the seed, so a reseed changes the byte.
    #[inline]
    pub(crate) const fn fingerprint(self) -> u8 {
        crate::raw::control::control_fingerprint_low(self.key_out)
    }

    /// The folded word `fingerprint` reads, for a group compare that forms
    /// the occupied byte in its own lanes.
    #[inline]
    pub(crate) const fn fingerprint_word(self) -> u64 {
        self.key_out
    }

    /// The key's chain word for `multiplier`, one of
    /// [`FunnelPrf::chain_multiplier`]'s.
    #[inline]
    pub(crate) const fn chain_word(self, multiplier: u64) -> u64 {
        self.key_out.wrapping_mul(multiplier)
    }
}

/// `(first index, step)` of the run of sequence indices of `level`, whose
/// [`elastic_index_shift`] is `index_shift`: logical probe `j` of the level
/// reads the key's sequence at `first + j * step`, modulo `2^64`. The step
/// is the level's odd unit times `2^index_shift`, one slot's worth of
/// words, so the level's probes are a permutation of its slots
/// ([`ElasticProbeSequence`]).
#[inline]
pub(crate) const fn elastic_level_run(level: usize, index_shift: u32) -> (u64, u64) {
    debug_assert!(index_shift < u64::BITS);
    let (first, unit) = ELASTIC_LEVEL_SEEDS[level % ELASTIC_LEVEL_COUNT];
    (first, unit << index_shift)
}

/// Position of logical probe `logical_probe_index` in a key's probe
/// sequence, for the level whose [`elastic_level_run`] is `run`.
#[inline]
pub(crate) const fn elastic_run_index((first, step): (u64, u64), logical_probe_index: u64) -> u64 {
    first.wrapping_add(logical_probe_index.wrapping_mul(step))
}

/// One exact range-reduction result: the index in `[0, upper)` and the
/// oracle words its logical probe consumed.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProbeIndex {
    pub index: usize,
    pub random_word_count: u32,
}

/// A failure to reduce oracle words to an exact bounded index.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RangeReductionError {
    /// The requested range `[0, upper)` was empty.
    ZeroUpperBound,
    /// Every permitted oracle word, `random_word_count` of them, fell in the
    /// rejection interval.
    RejectionLimitExceeded { random_word_count: u32 },
}

/// Samples an unbiased index in `[0, upper)` with multiply-high and rejection.
///
/// For a uniform 64-bit word, the high half of `word * upper` supplies the
/// candidate. Rejecting low halves below `2^64 mod upper` removes the short
/// residue classes, leaving exactly the same number of accepted source words
/// for every output index. Exact unbiasedness remains conditional on the
/// oracle supplying uniform words for distinct retry tuples.
///
/// `max_random_words` bounds adversarial rejection; zero is permitted. Callers
/// must surface a rejection-limit error, not recover by modulo reduction, by
/// resetting the retry counter, or by treating the failure as a new logical
/// probe.
///
/// # Errors
///
/// Returns [`RangeReductionError::ZeroUpperBound`] when `upper == 0`, or
/// [`RangeReductionError::RejectionLimitExceeded`] after consuming the allowed
/// number of words without accepting one.
#[cfg(test)]
pub(crate) fn unbiased_probe_index<O: ProbeOracle + ?Sized>(
    oracle: &O,
    key_hash: u64,
    domain: ProbeDomain,
    logical_probe_index: u64,
    upper: usize,
    max_random_words: u32,
) -> Result<ProbeIndex, RangeReductionError> {
    reduce_probe_words(upper, max_random_words, |rejection_index| {
        oracle.word(key_hash, domain, logical_probe_index, rejection_index)
    })
}

/// Shift that reduces a random word to an index in `[0, upper)` by keeping
/// its top bits, or `None` unless `upper` is a power of two of at least two.
/// For a power of two the multiply-high reduction never rejects a word and
/// its high half is exactly those top bits.
pub(crate) const fn elastic_index_shift(upper: usize) -> Option<u32> {
    if upper.is_power_of_two() && upper > 1 {
        Some(u64::BITS - upper.trailing_zeros())
    } else {
        None
    }
}

/// The index of a level whose [`elastic_index_shift`] is `index_shift`
/// that `word`, a probe's random word, draws.
#[allow(clippy::cast_possible_truncation)]
#[inline]
pub(crate) const fn shifted_elastic_index(word: u64, index_shift: u32) -> usize {
    debug_assert!(index_shift < u64::BITS);
    (word >> index_shift) as usize
}

/// [`shifted_elastic_index`] by the low six bits of `index_shift`, for a
/// caller whose shift shares its word with other fields above them.
#[allow(clippy::cast_possible_truncation)]
#[inline]
pub(crate) const fn masked_shift_elastic_index(word: u64, index_shift: u32) -> usize {
    word.wrapping_shr(index_shift) as usize
}

/// The bucket of a key in an ordinary level of `buckets` buckets: the
/// [`reduce_word`] of the key's chain word for the level's
/// [`FunnelPrf::chain_multiplier`].
#[inline]
pub(crate) fn ordinary_funnel_bucket(
    probe: PreparedFastFunnelProbe,
    multiplier: u64,
    buckets: usize,
) -> usize {
    reduce_word(probe.chain_word(multiplier), buckets)
}

/// The index in `[0, upper)` a Funnel chain word draws: the multiply-high
/// reduction, with no rejection test. Consecutive runs of words draw each
/// index, and two runs differ by at most one word, so an index's share of
/// the words departs from an even one by less than `upper` parts in `2^64`.
/// An empty range draws index zero.
#[allow(clippy::cast_possible_truncation)]
#[inline]
pub(crate) const fn reduce_word(word: u64, upper: usize) -> usize {
    ((word as u128 * upper as u128) >> u64::BITS) as usize
}

#[cfg(test)]
// The low-half cast deliberately selects the low 64 bits. The high half is
// strictly below `upper`, a `usize`, so it fits on 32-bit targets.
#[allow(clippy::cast_possible_truncation)]
#[inline]
fn reduce_probe_words(
    upper: usize,
    max_random_words: u32,
    mut word: impl FnMut(u32) -> u64,
) -> Result<ProbeIndex, RangeReductionError> {
    if upper == 0 {
        return Err(RangeReductionError::ZeroUpperBound);
    }
    let upper_word = upper as u64;
    let rejection_threshold = upper_word.wrapping_neg() % upper_word;
    for rejection_index in 0..max_random_words {
        let product = u128::from(word(rejection_index)) * u128::from(upper_word);
        if product as u64 >= rejection_threshold {
            return Ok(ProbeIndex {
                index: (product >> u64::BITS) as usize,
                random_word_count: rejection_index + 1,
            });
        }
    }

    Err(RangeReductionError::RejectionLimitExceeded {
        random_word_count: max_random_words,
    })
}

/// A coordinate rejected by [`elastic_phi`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PhiCoordinate {
    I,
    J,
}

/// A failure to construct the checked paper-style injection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PhiError {
    /// A coordinate was zero; coordinates are positive and one-based.
    ZeroCoordinate { coordinate: PhiCoordinate },
    /// The self-delimiting bit string does not fit in `u128`.
    Overflow,
}

/// Encodes positive one-based coordinates with a paper-style injection.
///
/// From most to least significant, the encoding contains, for each bit of
/// `j`, a marker bit `1` followed by that bit; it then contains a delimiter bit
/// `0` and the ordinary binary representation of `i`. The marker positions
/// make the boundary independently decodable, so the construction is
/// injective.
///
/// If `L(x)` is the positive binary length of `x`, the encoding has
/// `2*L(j) + 1 + L(i)` bits. Since `2^L(x) <= 2*x`, every represented result
/// satisfies `phi(i, j) < 16*i*j^2`.
///
/// # Errors
///
/// Returns [`PhiError::ZeroCoordinate`] for a zero coordinate and
/// [`PhiError::Overflow`] when the complete encoding cannot fit in `u128`.
pub(crate) const fn elastic_phi(i: u128, j: u128) -> Result<u128, PhiError> {
    if i == 0 {
        return Err(PhiError::ZeroCoordinate {
            coordinate: PhiCoordinate::I,
        });
    }
    if j == 0 {
        return Err(PhiError::ZeroCoordinate {
            coordinate: PhiCoordinate::J,
        });
    }

    let j_bits = u128::BITS - j.leading_zeros();
    let i_bits = u128::BITS - i.leading_zeros();
    if 2 * j_bits + 1 + i_bits > u128::BITS {
        return Err(PhiError::Overflow);
    }
    let mut encoded = 0;
    let mut bit_index = j_bits;
    while bit_index > 0 {
        bit_index -= 1;
        encoded = (encoded << 2) | 0b10 | ((j >> bit_index) & 1);
    }
    Ok((encoded << (1 + i_bits)) | i)
}

/// Inverts the exact self-delimiting image produced by [`elastic_phi`].
///
/// Values outside that image return `None`. A syntactically decoded candidate
/// is accepted only when re-encoding it produces `encoded` exactly; this also
/// rejects truncated marker pairs, a missing delimiter, zero coordinates, and
/// leading-zero suffixes.
#[must_use]
#[cfg(test)]
pub(crate) fn elastic_phi_inverse(encoded: u128) -> Option<(u128, u128)> {
    if encoded == 0 {
        return None;
    }

    let mut remaining_bits = u128::BITS - encoded.leading_zeros();
    let mut j = 0_u128;
    loop {
        if remaining_bits == 0 {
            return None;
        }
        remaining_bits -= 1;
        let marker = (encoded >> remaining_bits) & 1;
        if marker == 0 {
            break;
        }
        if remaining_bits == 0 {
            return None;
        }
        remaining_bits -= 1;
        let bit = (encoded >> remaining_bits) & 1;
        j = j.checked_mul(2)?.checked_add(bit)?;
    }

    if remaining_bits == 0 {
        return None;
    }
    let suffix_mask = 1_u128
        .checked_shl(remaining_bits)
        .and_then(|limit| limit.checked_sub(1))?;
    let i = encoded & suffix_mask;
    if elastic_phi(i, j).ok()? == encoded {
        Some((i, j))
    } else {
        None
    }
}

/// A failure to compute the exact discrete Elastic probe budget.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ElasticProbeBudgetError {
    /// `free_slots` was outside `0 < free_slots <= level_slots`.
    InvalidFreeSlots {
        free_slots: usize,
        level_slots: usize,
    },
    /// The caller supplied `c == 0`.
    ZeroConstant,
    /// A checked intermediate or the result did not fit `usize`.
    Overflow,
}

/// Computes the conservative dyadic Elastic probe-budget convention.
///
/// Let `k = ceil(log2(level_slots / free_slots))`, computed without floating
/// point. Returns `c * min(k^2, reserve_exponent)`. The ceiling is taken before
/// squaring, so this is not the exact ceiling of the paper's real-valued
/// formula. The paper leaves finite rounding, logarithm base, and the
/// sufficiently-large constant unspecified; this fixes only the dyadic
/// rounding convention, and callers supply `c` explicitly.
///
/// More precisely, let `L = log2(level_slots / free_slots)`. The dyadic term is
/// always conservative because
/// `min(L^2, reserve_exponent) <= min(ceil(L)^2, reserve_exponent)`. On an actual Elastic
/// state satisfying `L >= 2`, `ceil(L) <= 3*L/2`, so the capped dyadic term is
/// between `1` and `9/4` times the capped real term. There is no global
/// constant-factor relation over every valid free-slot count: as positive `L`
/// approaches zero, `ceil(L)^2 / L^2` is unbounded.
///
/// The result counts logical slot probes, not random words, SIMD groups, or
/// control-byte scans.
///
/// # Errors
///
/// Returns [`ElasticProbeBudgetError::InvalidFreeSlots`] unless
/// `0 < free_slots <= level_slots`,
/// [`ElasticProbeBudgetError::ZeroConstant`] when `c == 0`, and
/// [`ElasticProbeBudgetError::Overflow`] when checked arithmetic cannot
/// represent the exact result.
#[cfg(test)]
pub(crate) const fn elastic_dyadic_probe_budget(
    free_slots: usize,
    level_slots: usize,
    reserve_exponent: u32,
    c: usize,
) -> Result<usize, ElasticProbeBudgetError> {
    if free_slots == 0 || free_slots > level_slots {
        return Err(ElasticProbeBudgetError::InvalidFreeSlots {
            free_slots,
            level_slots,
        });
    }
    if c == 0 {
        return Err(ElasticProbeBudgetError::ZeroConstant);
    }

    let log_ceiling = dyadic_log_ceiling(free_slots as u64, level_slots as u64) as usize;
    let Some(log_squared) = log_ceiling.checked_mul(log_ceiling) else {
        return Err(ElasticProbeBudgetError::Overflow);
    };
    let capped = if log_squared < reserve_exponent as usize {
        log_squared
    } else {
        reserve_exponent as usize
    };
    let Some(budget) = c.checked_mul(capped) else {
        return Err(ElasticProbeBudgetError::Overflow);
    };
    Ok(budget)
}

/// `elastic_dyadic_probe_budget` of a level's own counters, for a caller
/// that holds `0 < free_slots <= level_slots` already and so has no error
/// to handle. Counters outside that range give some budget rather than a
/// failure; the widths rule out overflow.
#[inline]
pub(crate) const fn elastic_level_probe_budget(
    free_slots: u32,
    level_slots: u32,
    reserve_exponent: u32,
    c: u32,
) -> u64 {
    debug_assert!(0 < free_slots && free_slots <= level_slots);
    let log_ceiling = dyadic_log_ceiling(free_slots as u64, level_slots as u64) as u64;
    let log_squared = log_ceiling * log_ceiling;
    let capped = if log_squared < reserve_exponent as u64 {
        log_squared
    } else {
        reserve_exponent as u64
    };
    c as u64 * capped
}

/// `ceil(log2(level_slots / free_slots))` for `0 < free_slots <=
/// level_slots`: the least `k` with `free_slots << k >= level_slots`. The
/// gap between the two bit lengths lines the top bits up, which makes it
/// `k` or one short, and cannot shift `free_slots` out of the word. Other
/// arguments wrap to some value.
#[inline]
const fn dyadic_log_ceiling(free_slots: u64, level_slots: u64) -> u32 {
    let gap = free_slots
        .leading_zeros()
        .wrapping_sub(level_slots.leading_zeros());
    gap.wrapping_add((free_slots.wrapping_shl(gap) < level_slots) as u32)
}

/// Multiplier of the per-key fold in [`FunnelPrf::prepare`] until the first
/// reseed.
const KEY_FOLD: u64 = 0xbf58_476d_1ce4_e5b9;

const fn mix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Both halves of the 128-bit product combined by XOR, so every bit of
/// `value` reaches the high bits the range reduction reads.
#[allow(clippy::cast_possible_truncation)]
#[inline]
const fn folded_multiply(value: u64, multiplier: u64) -> u64 {
    let product = value as u128 * multiplier as u128;
    (product as u64) ^ ((product >> u64::BITS) as u64)
}

#[cfg(test)]
mod tests;
