//! Paper-exact Funnel placement with explicit dynamic-map epoch extensions.
use core::fmt;
use core::hash::{BuildHasher, Hash};
use core::mem;

use allocator_api2::alloc::{Allocator, Global};
use equivalent::Equivalent;

use crate::ReserveFraction;
use crate::epoch::{EpochSnapshot, EpochState, EpochTransition};
use crate::error::{TryBuildError, TryReserveError};
use crate::exact::probe::FunnelPrf;
use crate::hasher::DefaultHashBuilder;
use crate::raw::arena::{self, Arena, ArenaSlots, SlotEntry};
use crate::raw::config::GROUP_SIZE;
use crate::raw::control::CTRL_TOMBSTONE;
use crate::raw::iter::OccupiedIndices;
use crate::raw::prefetch;
use crate::raw::rebuild::Rebuildable;
use crate::{macros, map};

mod bucket;
mod counts;
mod filter;
mod head;
mod insert;
mod lifecycle;
mod lookup;
mod placement;
mod remove;
mod shape;
mod storage;

use filter::{FilterTail, FilterUnit};
use head::{HEAD_ENTRIES, HeadLevel};
use lookup::{ENTRY_UNSETTLED, Found, FoundEntry, FoundLane, FunnelVacant};
use shape::FunnelShape;
use storage::{DenseScan, FlatStorage, FunnelGeneration, FunnelScan, FunnelScanMode};

/// Paper-exact Funnel hashing within each table epoch. Deletion, growth, and
/// exceptional collision recovery are built-in dynamic-map behavior beyond
/// the paper's fixed-size insertion model.
// Declaration order is layout order: the words the lookup and the common
// insert read, then the head array, then the rest. The allocator comes
// last, so its size moves no other field.
#[repr(C)]
pub struct FunnelTable<K, V, S = DefaultHashBuilder, A: Allocator + Clone = Global> {
    storage: FlatStorage<SlotEntry<K, V>>,
    /// Seeds every probe sequence. Starts at [`FUNNEL_PROBE_SEED`](lifecycle::FUNNEL_PROBE_SEED); a
    /// placement-recovery rebuild advances it, because survivors of slot-order
    /// deletes are skewed toward the buckets the old seed left full.
    prf: FunnelPrf,
    /// Cached location of the membership filter tail. Lookups load one word
    /// from it before probing; see [`crate::membership`].
    membership: FilterTail,
    exceptional_placement: bool,
    /// Whether a key [`Self::first_match`] finds in none of its recorded
    /// levels may still be present: the buckets have tails, which that scan
    /// does not read, or the epoch placed a key outside its funnel. Set with
    /// [`Self::exceptional_placement`], and read alone, by
    /// [`Self::unmatched_is_absent`].
    walk_unmatched: bool,
    /// The lanes of a group that are slots of a head bucket; see
    /// [`FunnelShape::head_lanes`]. Next to [`Self::head_left`], which the
    /// head placement reads with it.
    head_lanes: u64,
    /// Inserts the head placement may still make: no more than the
    /// insertion limit less the entry count. Deletes leave it as it is, and
    /// [`Self::reopen_head`] adds the room they made once it runs out, so
    /// that placement tests and counts with one word.
    head_left: usize,
    /// The levels the first-match lookup and the head placement walk, with
    /// their addresses in [`Self::storage`]; see [`write_head_levels`](head::write_head_levels).
    /// Rewritten whenever the shape or the storage is replaced.
    head: [HeadLevel<SlotEntry<K, V>>; HEAD_ENTRIES],
    /// The entry count plus [`Self::head_left`]; see [`Self::entries`].
    entries_base: usize,
    shape: FunnelShape,
    hash_builder: S,
    reserve_fraction: ReserveFraction,
    arena: Arena,
    epoch: EpochState,
    /// Deletes since the filter last matched the live set, less
    /// [`Self::uncounted_deletes`]; see [`membership::refresh_deletes`](crate::membership::refresh_deletes).
    stale_membership: usize,
    /// What [`Self::stale_membership`] and [`Self::uncounted_deletes`] lack
    /// of a bound on the tombstones, modulo the word: the sum of the three
    /// is the bound. A filter refresh moves its deletes here, a count of the
    /// tombstones sets the sum to the count, and a placement that takes a
    /// tombstone's lane leaves it as it is.
    refreshed_deletes: usize,
    /// Deletes left before one has to look at the counters: a delete only
    /// counts this word down, and the first to exhaust it settles the rest.
    settle_left: usize,
    /// [`Self::settle_left`] as the counts were last settled with it.
    settle_armed: usize,
    alloc: A,
}

// SAFETY: the table uniquely owns its arena and every `K`/`V` in it; no
// shared or thread-local state escapes through the raw pointers.
unsafe impl<K: Send, V: Send, S: Send, A: Allocator + Clone + Send> Send
    for FunnelTable<K, V, S, A>
{
}
// SAFETY: `&FunnelTable` only hands out shared references to its contents
// and has no interior mutability.
unsafe impl<K: Sync, V: Sync, S: Sync, A: Allocator + Clone + Sync> Sync
    for FunnelTable<K, V, S, A>
{
}

impl<K, V, S, A: Allocator + Clone> fmt::Debug for FunnelTable<K, V, S, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunnelTable").finish_non_exhaustive()
    }
}

impl<K, V, S, A: Allocator + Clone> Drop for FunnelTable<K, V, S, A> {
    fn drop(&mut self) {
        let storage = &mut self.storage;
        self.arena.drop_table(&self.alloc, || {
            arena::drop_values(core::slice::from_mut(storage));
        });
    }
}

macros::declare_backend_aliases! {
    table = FunnelTable,
    map_no_lifetime {
        /// Open-addressed hash map using funnel hashing.
        ///
        /// # Examples
        ///
        /// ```
        /// use opthash::FunnelHashMap;
        ///
        /// let mut lengths: FunnelHashMap<&str, usize> = ["alpha", "beta", "gamma"]
        ///     .into_iter()
        ///     .map(|word| (word, word.len()))
        ///     .collect();
        /// lengths.retain(|_, len| *len > 4);
        ///
        /// assert_eq!(lengths.len(), 2);
        /// assert!(!lengths.contains_key("beta"));
        /// ```
        FunnelHashMap => HashMap,
        /// Consuming iterator over owned `(K, V)`.
        FunnelIntoIter => IntoIter,
        /// Owned `K` iterator.
        FunnelIntoKeys => IntoKeys,
        /// Owned `V` iterator.
        FunnelIntoValues => IntoValues,
    },
    map_ref {
        /// A view into a single entry, occupied or vacant.
        FunnelEntry => Entry,
        /// View of an occupied entry.
        FunnelOccupiedEntry => OccupiedEntry,
        /// View of a vacant entry.
        FunnelVacantEntry => VacantEntry,
        /// Error returned by `try_insert` on key collision.
        FunnelOccupiedError => OccupiedError,
        /// Borrowing iterator over `(&K, &V)`.
        FunnelIter => Iter,
        /// Borrowing iterator over `(&K, &mut V)`.
        FunnelIterMut => IterMut,
        /// `&K` iterator.
        FunnelKeys => Keys,
        /// `&V` iterator.
        FunnelValues => Values,
        /// `&mut V` iterator.
        FunnelValuesMut => ValuesMut,
        /// Draining iterator that empties the map.
        FunnelDrain => Drain,
    },
    map_extract_if {
        /// Iterator yielding entries removed by `extract_if`.
        FunnelExtractIf
    },
    set_no_lifetime {
        /// Hash set using funnel hashing.
        ///
        /// # Examples
        ///
        /// ```
        /// use opthash::FunnelHashSet;
        ///
        /// let mut seen = FunnelHashSet::new();
        /// assert!(seen.insert("Paris"));
        /// assert!(!seen.insert("Paris"));
        /// assert!(seen.remove("Paris"));
        /// assert!(seen.is_empty());
        /// ```
        FunnelHashSet => HashSet,
        /// Consuming iterator over set values.
        FunnelSetIntoIter => IntoIter,
    },
    set_ref {
        /// Borrowing iterator over set values.
        FunnelSetIter => Iter,
        /// Draining iterator that empties the set.
        FunnelSetDrain => Drain,
        /// Iterator over values present only in the first set.
        FunnelDifference => Difference,
        /// Iterator over values present in both sets.
        FunnelIntersection => Intersection,
        /// Iterator over values present in exactly one set.
        FunnelSymmetricDifference => SymmetricDifference,
        /// Iterator over values present in either set.
        FunnelUnion => Union,
        /// A view into a single set entry.
        FunnelSetEntry => Entry,
        /// View of an occupied set entry.
        FunnelSetOccupiedEntry => OccupiedEntry,
        /// View of a vacant set entry.
        FunnelSetVacantEntry => VacantEntry,
    },
    set_extract_if {
        /// Iterator yielding values removed by set `extract_if`.
        FunnelSetExtractIf
    },
}

impl<K, V, S, A> Rebuildable for FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    type Key = K;
    type Value = V;
    type Region = FlatStorage<SlotEntry<K, V>>;
    type Generation = FunnelGeneration<K, V>;

    fn swap_generation(&mut self, other: &mut FunnelGeneration<K, V>) {
        mem::swap(&mut self.shape, &mut other.shape);
        mem::swap(&mut self.storage, &mut other.storage);
        head::write_head_levels(&mut self.head, &self.shape, &self.storage);
        self.head_lanes = self.shape.head_lanes();
        // The deletes this generation has yet to count are its own.
        self.settle_counts();
        let entries = mem::replace(&mut other.len, self.entries());
        mem::swap(&mut self.stale_membership, &mut other.stale_membership);
        self.set_entries(entries);
        mem::swap(&mut self.arena, &mut other.arena);
        mem::swap(
            &mut self.exceptional_placement,
            &mut other.exceptional_placement,
        );
        self.set_exceptional_placement(self.exceptional_placement);
        mem::swap(&mut self.prf, &mut other.prf);
        mem::swap(&mut self.membership, &mut other.membership);
    }

    fn regions(generation: &FunnelGeneration<K, V>) -> &[FlatStorage<SlotEntry<K, V>>] {
        core::slice::from_ref(&generation.storage)
    }

    fn release(&self, generation: FunnelGeneration<K, V>) {
        generation.arena.deallocate(&self.alloc);
    }

    fn hash_key(&self, key: &K) -> u64 {
        self.hash_builder.hash_one(key)
    }

    #[inline]
    fn prefetch_placement(&self, key_hash: u64) {
        let membership = self.membership_slot(key_hash);
        if self.membership.region.words != 0 {
            prefetch::prefetch_write(self.membership_ptr().wrapping_add(membership.index));
        }
        let Some(level) = self.shape.levels.first() else {
            return;
        };
        let probe = self.prf.prepare(key_hash);
        let bucket = Self::sample_ordinary(probe, level);
        self.storage
            .prefetch_slot(FunnelShape::head_start(level, bucket));
    }

    /// Inlined into both rebuild loops: outlining it costs a call per entry
    /// on the rebuild hot path.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn place_unique(&mut self, entry: SlotEntry<K, V>, key_hash: u64) -> bool {
        let probe = self.prf.prepare(key_hash);
        let membership = self.membership_slot(key_hash);
        // Until the head placements run out an entry goes where the common
        // insert puts an absent key.
        // SAFETY: the unit is read at the key's slot, with no write since.
        let placed = unsafe {
            let unit = *self.membership_ptr().add(membership.index);
            self.place_through_head(&entry.key, &entry.value, membership, unit, probe)
        };
        if placed.is_some() {
            // The table took both.
            mem::forget(entry);
            return false;
        }
        let key_fingerprint = probe.fingerprint();
        let (vacancy, exceptional) = self.resolve_vacancy(self.search_vacancy(probe));
        self.place_new_entry(vacancy, entry.key, entry.value, membership, key_fingerprint);
        if exceptional {
            self.set_exceptional_placement(true);
        }
        exceptional
    }
}

#[allow(private_interfaces)]
impl<K, V, S, A> map::TableBackend<K, V> for FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    type Location = usize;
    type Vacant = FunnelVacant;
    type Hasher = S;
    type Alloc = A;
    type Scan = FunnelScan;

    const LOOKUP_IN_CALLER: bool = true;

    #[inline]
    fn hasher(&self) -> &S {
        &self.hash_builder
    }

    #[inline]
    fn allocator(&self) -> &A {
        &self.alloc
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries()
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.shape.max_insertions
    }

    #[inline]
    fn total_slots(&self) -> usize {
        self.shape.n
    }

    #[inline]
    fn reserve_config(&self) -> ReserveFraction {
        self.reserve_fraction
    }

    fn epoch_snapshot(&self) -> EpochSnapshot {
        // The epoch has yet to see the uncounted deletes, and the entry
        // count already has.
        let uncounted = self.uncounted_deletes();
        let mut snapshot = self.epoch.snapshot(self.entries() + uncounted);
        snapshot.had_delete |= uncounted != 0;
        snapshot
    }

    #[inline]
    unsafe fn slot_ref(&self, slot: usize) -> &SlotEntry<K, V> {
        // SAFETY: caller passes a live location, so `slot` is occupied.
        unsafe { self.storage.get_ref(slot) }
    }

    #[inline]
    unsafe fn slot_ptr(&self, slot: usize) -> *mut SlotEntry<K, V> {
        // SAFETY: caller passes a live location, so `slot` is in bounds.
        unsafe { self.storage.slot_ptr(slot) }
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find<Q>(&self, key: &Q, hash: u64) -> Option<usize>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.find_live::<Q, FoundLane>(key, hash)
            .map(|lane| self.slot_of(lane))
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find_entry<'a, Q>(&'a self, key: &Q, hash: u64) -> Option<&'a SlotEntry<K, V>>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.find_live::<Q, FoundEntry>(key, hash)
    }

    // The gate settles nearly every absent key, and the first-match scan
    // most of the rest. Only a key that scan leaves open takes the walk past
    // the head.
    //
    // Forced inline with the gate alone: an absent key's search then makes
    // no call and leaves its answer in registers.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find_for_entry<Q>(&self, key: &Q, hash: u64) -> Result<usize, FunnelVacant>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        if let Some(levels) = self.membership_gate(hash).recorded() {
            let found = self.find_recorded_for_entry(key, hash, levels);
            // One test passes every slot: the reserved values are the
            // largest.
            if found < ENTRY_UNSETTLED {
                return Ok(found);
            }
            if found == ENTRY_UNSETTLED
                && let Some(lane) = self.find_past_head::<Q, FoundLane>(key, hash)
            {
                return Ok(self.slot_of(lane));
            }
        }
        Err(FunnelVacant { hash })
    }

    #[inline]
    fn insert_for_vacant(&mut self, key: K, value: V, vacant: FunnelVacant) -> usize {
        // An absent key goes where the insert puts one: the first free lane
        // of the head walk, which is the placement walk's slot, while the
        // head has placements left.
        let membership = self.membership_slot(vacant.hash);
        // SAFETY: as in `membership_gate_at`.
        let unit = unsafe { *self.membership_ptr().add(membership.index) };
        if self.head_left == 0 {
            self.reopen_head();
        }
        let probe = self.prf.prepare(vacant.hash);
        // SAFETY: slot and unit were read just above, with no write since.
        let placed = unsafe { self.place_through_head(&key, &value, membership, unit, probe) };
        if let Some(lane) = placed {
            // The table took both.
            mem::forget(key);
            mem::forget(value);
            return self.slot_of(lane);
        }
        self.insert_for_vacant_by_walk(key, value, vacant.hash)
    }

    // Forced inline with the shell's insert: the common insert then runs in
    // its caller, which makes no call for it.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn insert(&mut self, key: K, value: V, hash: u64) -> Option<V>
    where
        K: Hash + Eq,
    {
        // A key the filter never recorded is absent, so it needs no duplicate
        // search. That common insert calls nothing; every
        // other case is the general insert's.
        let membership = self.membership_slot(hash);
        // SAFETY: as in `membership_gate_at`.
        let unit = unsafe { *self.membership_ptr().add(membership.index) };
        if !filter::unit_records(unit, membership.bits) {
            let probe = self.prf.prepare(hash);
            // SAFETY: slot and unit were read just above, with no write
            // since.
            if unsafe { self.place_through_head(&key, &value, membership, unit, probe) }.is_some() {
                // The table took both.
                mem::forget(key);
                mem::forget(value);
                return None;
            }
        }
        self.insert_general(key, value, hash, membership.index, unit)
    }

    // Forced inline with the shell's removal, as the lookups are.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn take<Q>(&mut self, key: &Q, hash: u64) -> Option<(K, V)>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        let levels = self.membership_gate(hash).recorded()?;
        let probe = self.prf.prepare(hash);
        let unlinked = match self.first_match(key, probe, levels) {
            Ok(Found { lane, entry, .. }) => {
                // SAFETY: the scan found an occupied control byte of this
                // table's storage; `&mut self` makes the write exclusive.
                unsafe { lane.as_ptr().write(CTRL_TOMBSTONE) };
                if !self.count_delete() {
                    // SAFETY: the entry was occupied until its control byte
                    // was tombstoned, which keeps it from being read again.
                    let entry = unsafe { entry.as_ptr().read() };
                    return Some((entry.key, entry.value));
                }
                Some(entry)
            }
            Err(last) if self.unmatched_is_absent(last) => return None,
            Err(_) => None,
        };
        // SAFETY: an entry passed on was tombstoned and counted just above
        // and not read out, so the table still holds the only copy.
        let entry = unsafe { self.finish_removal(key, hash, unlinked) }?;
        // SAFETY: `finish_removal` returns an initialized entry the table
        // has unlinked and no longer owns, whether it was passed in or found
        // by the walk, and no slot has been written since.
        let entry = unsafe { entry.as_ptr().read() };
        Some((entry.key, entry.value))
    }

    fn remove(&mut self, slot: usize) -> (K, V) {
        // SAFETY: a live location names an occupied in-bounds slot; the
        // tombstone written next keeps it from being read again.
        let entry = unsafe { self.storage.take(slot) };
        // SAFETY: a live location names an in-bounds slot.
        unsafe { self.storage.mark_tombstone(slot) };
        if self.count_delete() {
            self.settle_after_delete();
        }
        (entry.key, entry.value)
    }

    #[inline]
    unsafe fn take_next(&mut self, scan: &mut FunnelScan) -> Option<SlotEntry<K, V>> {
        // SAFETY: the caller's scan belongs to this storage.
        unsafe { storage::take_next_in_storage(&mut self.storage, self.shape.slots, scan) }
    }

    #[inline]
    fn extract_finish(&mut self, slot: usize) {
        // SAFETY: a live location names an in-bounds slot.
        unsafe { self.storage.mark_tombstone(slot) };
        if self.count_delete() {
            self.settle_counts();
        }
    }

    fn finish_deferred_removals(&mut self) {
        self.settle_after_deletes();
    }

    #[inline]
    fn scan(&self) -> FunnelScan {
        FunnelScan {
            // Dense scans avoid lane extraction for nearly every slot. Only
            // sparse tables amortize masks over enough empty controls; choose
            // once so draining cannot switch modes midway through a group.
            mode: if self.entries() <= self.shape.slots / 4 {
                FunnelScanMode::Sparse(OccupiedIndices::new())
            } else {
                FunnelScanMode::Dense(
                    if self.shape.beta < GROUP_SIZE && self.shape.primary_offset != 0 {
                        DenseScan {
                            next: 0,
                            lane_end: self.shape.beta,
                            lanes: self.shape.beta,
                            padded_end: self.shape.primary_offset,
                        }
                    } else {
                        DenseScan {
                            next: 0,
                            lane_end: self.shape.slots,
                            lanes: 0,
                            padded_end: 0,
                        }
                    },
                )
            },
        }
    }

    #[inline]
    fn scan_next(&self, scan: &mut FunnelScan) -> Option<(*mut SlotEntry<K, V>, usize)> {
        storage::scan_storage(&self.storage, self.shape.slots, scan)
    }

    type Storage = FunnelGeneration<K, V>;

    fn take_storage(&mut self) -> FunnelGeneration<K, V> {
        let shape = FunnelShape::empty();
        // A shape without slots lays out a zero-size arena, which allocates
        // nothing and so cannot fail.
        let Ok((arena, storage, membership)) = storage::try_allocate_storage(&shape, &self.alloc)
        else {
            unreachable!("an empty Funnel shape allocates nothing");
        };
        let mut detached = FunnelGeneration {
            shape,
            storage,
            len: 0,
            arena,
            exceptional_placement: false,
            prf: self.prf,
            membership,
            stale_membership: 0,
        };
        self.swap_generation(&mut detached);
        self.refreshed_deletes = 0;
        self.epoch.start(EpochTransition::Clear);
        detached
    }

    #[inline]
    fn storage_scan_next(
        storage: &FunnelGeneration<K, V>,
        scan: &mut FunnelScan,
    ) -> Option<(*mut SlotEntry<K, V>, usize)> {
        storage::scan_storage(&storage.storage, storage.shape.slots, scan)
    }

    #[inline]
    unsafe fn storage_take_next(
        storage: &mut FunnelGeneration<K, V>,
        scan: &mut FunnelScan,
    ) -> Option<SlotEntry<K, V>> {
        // SAFETY: the caller's scan belongs to this storage.
        unsafe { storage::take_next_in_storage(&mut storage.storage, storage.shape.slots, scan) }
    }

    #[inline]
    unsafe fn storage_take_fold<B>(
        storage: &mut FunnelGeneration<K, V>,
        scan: &mut FunnelScan,
        init: B,
        mut f: impl FnMut(B, (K, V)) -> B,
    ) -> B {
        if let FunnelScanMode::Dense(_) = scan.mode {
            let mut acc = init;
            // SAFETY: the caller's scan belongs to this storage.
            while let Some(entry) = unsafe { Self::storage_take_next(storage, scan) } {
                acc = f(acc, (entry.key, entry.value));
            }
            return acc;
        }
        // The scan is exhausted up front, so it yields nothing more even if
        // `f` unwinds partway.
        let slots = storage.shape.slots;
        let exhausted = FunnelScanMode::Dense(DenseScan {
            next: slots,
            lane_end: slots,
            lanes: 0,
            padded_end: 0,
        });
        let FunnelScanMode::Sparse(cursor) = mem::replace(&mut scan.mode, exhausted) else {
            unreachable!("a dense scan returned above");
        };
        cursor.fold(&mut storage.storage, init, |acc, region, slot| {
            // SAFETY: the caller's scan belongs to this storage, so `slot`
            // is occupied and in bounds; the entry is read out once and the
            // tombstone keeps the slot from being read or dropped again.
            let entry = unsafe {
                let entry = region.take(slot);
                region.mark_tombstone(slot);
                entry
            };
            f(acc, (entry.key, entry.value))
        })
    }

    fn drop_storage_values(storage: &mut FunnelGeneration<K, V>) {
        arena::RegionSet::drop_all_values(&mut storage.storage);
    }

    fn restore_storage(&mut self, mut storage: FunnelGeneration<K, V>) {
        self.swap_generation(&mut storage);
        self.reset_after_clear();
    }

    fn with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Self {
        Self::try_with_insert_budget(capacity, reserve, hash_builder, alloc)
            .expect("invalid Funnel construction")
    }

    fn try_with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryBuildError> {
        Self::try_with_insert_budget(capacity, reserve, hash_builder, alloc)
    }

    fn grow_capacity_for(&self, needed: usize) -> Option<usize> {
        self.next_growth_slots(needed)
    }

    fn resize(&mut self, new_capacity: usize) {
        self.resize_with_transition(new_capacity, EpochTransition::ExplicitResize);
    }

    fn try_resize(&mut self, new_capacity: usize) -> Result<(), TryReserveError> {
        let shape = FunnelShape::from_slots(new_capacity, self.reserve_fraction)?;
        self.try_resize_to(shape, EpochTransition::ExplicitResize)
    }

    fn shrink_to(&mut self, min_capacity: usize) {
        if self.entries() == 0 && min_capacity == 0 {
            if self.shape.n != 0 {
                self.resize_with_transition(0, EpochTransition::ExplicitResize);
            }
            return;
        }
        let requested = self.entries().max(min_capacity);
        // The insertion limit never falls as slots are added, so a shape
        // for more than this one's limit has no fewer slots.
        if requested > self.shape.max_insertions {
            return;
        }
        let Ok(shape) = FunnelShape::for_insert_budget(requested, self.reserve_fraction) else {
            panic!("capacity overflow");
        };
        if shape.n < self.shape.n {
            self.resize_with_transition(shape.n, EpochTransition::ExplicitResize);
        }
    }

    /// Lookups stop at `EMPTY`, so each value's slot becomes a tombstone
    /// before the value drops, and controls reset only after the last drop.
    /// A panicking `Drop` leaves every undropped entry reachable and counted,
    /// and a later `clear` finishes the job.
    fn clear(&mut self) {
        if mem::needs_drop::<SlotEntry<K, V>>() {
            let mut scan = OccupiedIndices::new();
            while let Some(slot) = scan.step(&self.storage) {
                // SAFETY: `step` yields occupied in-bounds slots; the slot is
                // marked a tombstone before `entry` drops, so it is never read
                // or dropped again.
                let entry = unsafe { self.storage.take(slot) };
                // SAFETY: `slot` is in bounds and its value was moved out.
                unsafe { self.storage.set_control(slot, CTRL_TOMBSTONE) };
                self.refreshed_deletes = self.refreshed_deletes.wrapping_add(1);
                self.set_entries(self.entries() - 1);
                drop(entry);
            }
        }
        self.reset_after_clear();
        self.epoch.start(EpochTransition::Clear);
    }

    fn clone_table(&self) -> Self
    where
        K: Clone,
        V: Clone,
        S: Clone,
    {
        let mut cloned = Self::try_from_shape(
            self.shape.clone(),
            self.reserve_fraction,
            self.hash_builder.clone(),
            self.alloc.clone(),
        )
        .unwrap_or_else(|error| panic!("Funnel clone allocation failed: {error}"));
        cloned.storage.clone_region_from(&self.storage);
        cloned.epoch = self.epoch;
        cloned.stale_membership = self.stale_membership;
        cloned.refreshed_deletes = self.refreshed_deletes;
        // The uncounted deletes come along: counted here, they land in the
        // clone's own counts.
        cloned.settle_left = cloned.settle_armed.wrapping_sub(self.uncounted_deletes());
        cloned.set_entries(self.entries());
        cloned.set_exceptional_placement(self.exceptional_placement);
        cloned.prf = self.prf;
        // Slots are copied rather than reinserted, so the filter comes with them.
        // SAFETY: each region belongs to its own table's arena; the source has
        // the same shape, so equal word counts; distinct arenas never overlap.
        unsafe {
            cloned.membership.region.copy_from::<FilterUnit>(
                cloned.arena.as_ptr(),
                self.membership.region,
                self.arena.as_ptr(),
            );
        };
        cloned
    }
}

#[cfg(test)]
mod tests;
