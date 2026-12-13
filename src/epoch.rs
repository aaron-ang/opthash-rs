const GENERATION_MASK: u64 = u32::MAX as u64;
const RECOVERY_SHIFT: u32 = 32;
const RECOVERY_MASK: u64 = ((1_u64 << 28) - 1) << RECOVERY_SHIFT;
const TRANSITION_SHIFT: u32 = 60;
const TRANSITION_MASK: u64 = 0b111 << TRANSITION_SHIFT;
const HAD_DELETE_MASK: u64 = 1_u64 << 63;

/// Cause of the current allocation epoch.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum EpochTransition {
    /// Initial construction.
    Initial,
    /// Automatic growth after an absent insertion exceeded live capacity.
    Growth,
    /// Same-size rebuild that removed tombstones.
    TombstoneCleanup,
    /// Explicit reserve, shrink, or backend resize.
    ExplicitResize,
    /// `clear` or a draining operation reset the retained allocation.
    Clear,
    /// A placement failure below live capacity forced a recovery: a rebuild
    /// under a fresh probe seed, or a placement outside the key's probe
    /// sequence.
    PlacementRecovery,
}

/// Snapshot of the current allocation epoch.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct EpochSnapshot {
    /// Monotonic epoch number; initial construction is generation zero.
    pub generation: u64,
    /// Distinct insertions represented in this epoch, including survivors
    /// reinserted at its boundary. Deletes do not decrement this count.
    pub distinct_insertions: usize,
    /// Whether this epoch has observed a delete since its last boundary.
    pub had_delete: bool,
    /// Cumulative placement recoveries across the map's lifetime: one for
    /// each rebuild that drew a fresh probe seed or placed an entry outside
    /// its probe sequence, and one for each insertion that placed its key
    /// outside its probe sequence.
    pub placement_recoveries: u64,
    /// Cause of the current epoch.
    pub transition: EpochTransition,
}

/// Compact lifecycle state kept off the lookup path.
///
/// Distinct insertions are derived as `live entries + deletions` so successful
/// inserts add no epoch-specific write to the mutation hot path.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EpochState {
    deletions: usize,
    lifecycle: u64,
}

impl EpochState {
    pub(crate) const fn initial() -> Self {
        Self {
            deletions: 0,
            lifecycle: 0,
        }
    }

    /// Counts `count` deletes at once, for a backend that counts them itself
    /// and reports when the count is read.
    #[inline]
    pub(crate) fn note_deletes(&mut self, count: usize) {
        if count != 0 {
            self.deletions = self.deletions.saturating_add(count);
            self.lifecycle |= HAD_DELETE_MASK;
        }
    }

    pub(crate) fn start(&mut self, transition: EpochTransition) {
        let generation = self.generation().saturating_add(1);
        self.lifecycle = (self.lifecycle & RECOVERY_MASK)
            | u64::from(generation)
            | ((transition as u64) << TRANSITION_SHIFT);
        self.deletions = 0;
    }

    pub(crate) fn start_with_placement_recovery(&mut self, transition: EpochTransition) {
        self.note_placement_recovery();
        self.start(transition);
    }

    /// Counts a placement recovery inside the current epoch. The counter
    /// saturates at its field width.
    pub(crate) fn note_placement_recovery(&mut self) {
        let recoveries =
            (u64::from(self.placement_recoveries()) + 1).min(RECOVERY_MASK >> RECOVERY_SHIFT);
        self.lifecycle = (self.lifecycle & !RECOVERY_MASK) | (recoveries << RECOVERY_SHIFT);
    }

    /// Starts a rebuild epoch, counting one placement recovery if
    /// `recovered`: the rebuild drew a fresh probe seed or placed an entry
    /// outside its probe sequence.
    pub(crate) fn start_epoch(&mut self, transition: EpochTransition, recovered: bool) {
        if recovered {
            self.start_with_placement_recovery(transition);
        } else {
            self.start(transition);
        }
    }

    pub(crate) const fn snapshot(self, live_entries: usize) -> EpochSnapshot {
        EpochSnapshot {
            generation: self.generation() as u64,
            distinct_insertions: live_entries.saturating_add(self.deletions),
            had_delete: self.lifecycle & HAD_DELETE_MASK != 0,
            placement_recoveries: self.placement_recoveries() as u64,
            transition: transition_from_bits(
                (self.lifecycle & TRANSITION_MASK) >> TRANSITION_SHIFT,
            ),
        }
    }

    const fn generation(self) -> u32 {
        (self.lifecycle & GENERATION_MASK) as u32
    }

    const fn placement_recoveries(self) -> u32 {
        ((self.lifecycle & RECOVERY_MASK) >> RECOVERY_SHIFT) as u32
    }
}

// Inverse of `transition as u64`: `EpochTransition` discriminants are the
// lifecycle word's transition-field values.
const fn transition_from_bits(bits: u64) -> EpochTransition {
    match bits {
        1 => EpochTransition::Growth,
        2 => EpochTransition::TombstoneCleanup,
        3 => EpochTransition::ExplicitResize,
        4 => EpochTransition::Clear,
        5 => EpochTransition::PlacementRecovery,
        _ => EpochTransition::Initial,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_bits_round_trip() {
        for transition in [
            EpochTransition::Initial,
            EpochTransition::Growth,
            EpochTransition::TombstoneCleanup,
            EpochTransition::ExplicitResize,
            EpochTransition::Clear,
            EpochTransition::PlacementRecovery,
        ] {
            let bits = transition as u64;
            assert_eq!(bits & !(TRANSITION_MASK >> TRANSITION_SHIFT), 0);
            assert_eq!(transition_from_bits(bits), transition);
        }
    }

    #[test]
    fn placement_recoveries_saturate_without_touching_other_fields() {
        let max = RECOVERY_MASK >> RECOVERY_SHIFT;
        let mut epoch = EpochState {
            deletions: 0,
            lifecycle: (max - 1) << RECOVERY_SHIFT,
        };
        for _ in 0..3 {
            epoch.start_with_placement_recovery(EpochTransition::PlacementRecovery);
        }
        let snapshot = epoch.snapshot(0);
        assert_eq!(snapshot.placement_recoveries, max);
        assert_eq!(snapshot.transition, EpochTransition::PlacementRecovery);
        assert_eq!(snapshot.generation, 3);
    }
}
