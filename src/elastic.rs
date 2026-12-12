use core::fmt;
use core::hash::{BuildHasher, Hash};
use core::mem;
use core::ptr;

use allocator_api2::alloc::{Allocator, Global};
use equivalent::Equivalent;

use crate::ReserveFraction;
use crate::epoch::{EpochSnapshot, EpochState, EpochTransition};
use crate::error::{TryBuildError, TryReserveError};
use crate::exact::probe;
use crate::hasher::DefaultHashBuilder;
use crate::macros;
use crate::map;
use crate::membership::MembershipRegion;
use crate::raw::arena::{self, Arena, ArenaSlots, SlotEntry};
use crate::raw::control;
use crate::raw::iter::OccupiedIndices;
use crate::raw::prefetch;
use crate::raw::rebuild::Rebuildable;

mod geometry;
mod insert;
mod level;
mod lifecycle;
mod live_count;
mod lookup;
mod metadata;
mod placement;
mod remove;
mod route;
mod schedule;
mod scheduler;
mod settled;
mod storage;

use geometry::{ElasticGeometry, PlanBuffer};
use level::{Level, LevelCounters, LevelSlice};
use live_count::Uncounted;
use lookup::ScheduleSearch;
use metadata::{MetadataPlace, TailWord};
use route::{PreparedElasticRoute, QUERY_POSITION_CAP};
use schedule::ProbeSchedule;
use scheduler::{BatchScheduler, BatchTarget};
use storage::{ElasticGeneration, ElasticScan, ElasticScanItem};

/// Bit of `probe_high_water` set once this epoch placed an entry outside
/// its probe routes; lookups that miss the schedule then fall back to a full
/// scan.
const EXCEPTIONAL_PLACEMENT_FLAG: u32 = 1 << 30;
/// Top bit of `probe_high_water`: a walk that finds no key leaves it
/// unresolved. Set with [`EXCEPTIONAL_PLACEMENT_FLAG`], and for its whole
/// life on a table that never settles, whose routes probe nothing.
const WALK_UNRESOLVED_FLAG: u32 = 1 << 31;
/// The bits of `probe_high_water` that are not the high-water mark.
const HIGH_WATER_FLAGS: u32 = EXCEPTIONAL_PLACEMENT_FLAG | WALK_UNRESOLVED_FLAG;
const _: () = assert!(QUERY_POSITION_CAP < EXCEPTIONAL_PLACEMENT_FLAG as u128);

/// `probe_high_water` of a table that has placed nothing, under a scheduler
/// with `settled_limit`.
const fn empty_high_water(settled_limit: usize) -> u32 {
    if settled_limit == 0 {
        WALK_UNRESOLVED_FLAG
    } else {
        0
    }
}

/// Open-addressed elastic-hashing backend for the generic [`map::HashMap`]
/// shell. See [`ElasticHashMap`] for the public map type.
///
/// Splits capacity across geometrically shrinking `levels` and routes inserts
/// through a `batch_plan`: early batches concentrate on level 0; later
/// batches push toward deeper levels. Lookups walk a precomputed probe
/// schedule, skipping levels the route summary rules out.
///
/// Placement uses the paper's exact level schedule and uniform per-level
/// probes. Query positions are compressed without changing their order.
///
/// `repr(C)` fixes the field order, which puts words an operation reads or
/// writes together next to each other so one paired access covers both: the
/// settled level and the fold multiplier, the fold multiplier and the
/// schedule's direct route, the filter's word count and its first word, the
/// placed count and the settled bound.
#[repr(C)]
pub struct ElasticTable<K, V, S = DefaultHashBuilder, A: Allocator + Clone = Global> {
    /// `ctrl_L0|ctrl_L1|...`, padding, then `slots_L0|slots_L1|...`.
    arena: Arena,
    /// The level a settled insert searches, with that level's settled
    /// budget, while the scheduler's gate is open; [`Self::reopen_settled`]
    /// sets both as it opens the gate. Not read while the gate is closed.
    /// It is [`Levels::level_ptr`](level::Levels::level_ptr) of the level, so borrows of the levels
    /// leave it good to read through.
    settled_level: *mut Level<SlotEntry<K, V>>,
    /// [`probe::ELASTIC_FOLD_MULTIPLIER`], kept in the table so the hot
    /// paths load it rather than build it.
    fold_multiplier: u64,
    probe_schedule: ProbeSchedule,
    /// The level a settled insert searches after `settled_level`, with its
    /// own settled budget, or null where the plan has no such level. Set
    /// and read as `settled_level` is.
    settled_fallback: *mut Level<SlotEntry<K, V>>,
    /// Cached location of the metadata tail. See [`MembershipRegion`].
    membership: MembershipRegion,
    /// [`MetadataPlace::scale`] of the tail's word count, so the gate reads
    /// its multiplier ready made.
    metadata_scale: u64,
    /// First word of the metadata tail, so the gate's address needs one load;
    /// `geometry::NO_METADATA` while `membership` has no words.
    metadata_words: *mut TailWord,
    /// Live entries plus the removals the scheduler's countdown has counted,
    /// so a removal moves the countdown alone. [`Self::live`] is the live
    /// count.
    placed: usize,
    /// Schedule batch progression and epoch boundaries.
    scheduler: BatchScheduler,
    levels: LevelSlice<K, V>,
    total_slots: usize,
    /// Fixed for the allocation. The scheduler's settled limit is taken from
    /// it once, when the two are built ([`settled_limit`](settled::settled_limit)).
    max_insertions: usize,
    epoch: EpochState,
    reserve_fraction: ReserveFraction,
    probe_high_water: u32,
    /// Levels the schedule holds routes for: every level up to the deepest
    /// one a placement of this epoch chose. A deeper level holds no entry, so
    /// lookups have nothing to visit there.
    scheduled_levels: u32,
    /// The settled inserts `settled_level`'s stored live count lacks.
    uncounted: Uncounted,
    hash_builder: S,
    alloc: A,
}

const _: () = {
    type Table = ElasticTable<(), ()>;
    let word = size_of::<usize>();
    assert!(
        mem::offset_of!(Table, fold_multiplier) == mem::offset_of!(Table, settled_level) + word
            && mem::offset_of!(Table, probe_schedule)
                == mem::offset_of!(Table, fold_multiplier) + size_of::<u64>()
            && mem::offset_of!(Table, metadata_words)
                == mem::offset_of!(Table, metadata_scale) + size_of::<u64>()
            && mem::offset_of!(Table, scheduler) == mem::offset_of!(Table, placed) + word
    );
};

// SAFETY: the table uniquely owns its arena and every entry in it, like
// `Box<[SlotEntry<K, V>]>`. Its raw pointers address that arena, except:
// the schedule's walk starts, which address the routes the schedule owns
// and the table of them it owns;
// `settled_level` and `settled_fallback`, which address the table's own
// levels and are read only through an exclusive borrow of the table;
// the schedule's sentinel route and, in a table without a metadata tail,
// `metadata_words`, which address the immutable statics `SENTINEL_CONTROL`
// and `NO_METADATA` and are only read; and the schedule's entry origin,
// which is an address to offset from and is never read: it lies outside
// the arena, and is null without levels.
unsafe impl<K: Send, V: Send, S: Send, A: Allocator + Clone + Send> Send
    for ElasticTable<K, V, S, A>
{
}
// SAFETY: as above; slots are mutated only under an exclusive borrow of the
// owning map, so `&ElasticTable` only reads.
unsafe impl<K: Sync, V: Sync, S: Sync, A: Allocator + Clone + Sync> Sync
    for ElasticTable<K, V, S, A>
{
}

impl<K, V, S, A: Allocator + Clone> fmt::Debug for ElasticTable<K, V, S, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElasticTable").finish_non_exhaustive()
    }
}

impl<K, V, S, A: Allocator + Clone> Drop for ElasticTable<K, V, S, A> {
    fn drop(&mut self) {
        let levels = &mut self.levels;
        self.arena
            .drop_table(&self.alloc, || arena::RegionSet::drop_all_values(levels));
    }
}

macros::declare_backend_aliases! {
    table = ElasticTable,
    map_no_lifetime {
        /// Open-addressed hash map using elastic hashing.
        ///
        /// # Examples
        ///
        /// ```
        /// use opthash::ElasticHashMap;
        ///
        /// let mut stock = ElasticHashMap::with_capacity(16);
        /// stock.insert("apples", 3);
        /// *stock.entry("pears").or_insert(0) += 5;
        ///
        /// assert_eq!(stock.get("apples"), Some(&3));
        /// assert_eq!(stock.remove("pears"), Some(5));
        /// assert_eq!(stock.len(), 1);
        /// ```
        ElasticHashMap => HashMap,
        /// Consuming iterator over owned `(K, V)`.
        ElasticIntoIter => IntoIter,
        /// Owned `K` iterator.
        ElasticIntoKeys => IntoKeys,
        /// Owned `V` iterator.
        ElasticIntoValues => IntoValues,
    },
    map_ref {
        /// A view into a single entry, occupied or vacant.
        ElasticEntry => Entry,
        /// View of an occupied entry.
        ElasticOccupiedEntry => OccupiedEntry,
        /// View of a vacant entry.
        ElasticVacantEntry => VacantEntry,
        /// Error returned by `try_insert` on key collision.
        ElasticOccupiedError => OccupiedError,
        /// Borrowing iterator over `(&K, &V)`.
        ElasticIter => Iter,
        /// Borrowing iterator over `(&K, &mut V)`.
        ElasticIterMut => IterMut,
        /// `&K` iterator.
        ElasticKeys => Keys,
        /// `&V` iterator.
        ElasticValues => Values,
        /// `&mut V` iterator.
        ElasticValuesMut => ValuesMut,
        /// Draining iterator that empties the map.
        ElasticDrain => Drain,
    },
    map_extract_if {
        /// Iterator yielding entries removed by `extract_if`.
        ElasticExtractIf
    },
    set_no_lifetime {
        /// Hash set using elastic hashing.
        ///
        /// # Examples
        ///
        /// ```
        /// use opthash::ElasticHashSet;
        ///
        /// let evens: ElasticHashSet<u32> = (0..10).step_by(2).collect();
        /// let small: ElasticHashSet<u32> = (0..5).collect();
        ///
        /// let mut both: Vec<_> = evens.intersection(&small).copied().collect();
        /// both.sort_unstable();
        /// assert_eq!(both, [0, 2, 4]);
        /// ```
        ElasticHashSet => HashSet,
        /// Consuming iterator over set values.
        ElasticSetIntoIter => IntoIter,
    },
    set_ref {
        /// Borrowing iterator over set values.
        ElasticSetIter => Iter,
        /// Draining iterator that empties the set.
        ElasticSetDrain => Drain,
        /// Iterator over values present only in the first set.
        ElasticDifference => Difference,
        /// Iterator over values present in both sets.
        ElasticIntersection => Intersection,
        /// Iterator over values present in exactly one set.
        ElasticSymmetricDifference => SymmetricDifference,
        /// Iterator over values present in either set.
        ElasticUnion => Union,
        /// A view into a single set entry.
        ElasticSetEntry => Entry,
        /// View of an occupied set entry.
        ElasticSetOccupiedEntry => OccupiedEntry,
        /// View of a vacant set entry.
        ElasticSetVacantEntry => VacantEntry,
    },
    set_extract_if {
        /// Iterator yielding values removed by set `extract_if`.
        ElasticSetExtractIf
    },
}

#[allow(private_interfaces)]
impl<K, V, S, A> map::TableBackend<K, V> for ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    type Location = (usize, usize);
    type Vacant = u64;
    type Hasher = S;
    type Alloc = A;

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
        self.live()
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.max_insertions
    }

    #[inline]
    fn total_slots(&self) -> usize {
        self.total_slots
    }

    #[inline]
    fn reserve_config(&self) -> ReserveFraction {
        self.reserve_fraction
    }

    fn epoch_snapshot(&self) -> EpochSnapshot {
        let mut epoch = self.epoch;
        epoch.note_deletes(self.stale_membership());
        epoch.snapshot(self.live())
    }

    #[inline]
    unsafe fn slot_ref(&self, (level_idx, slot_idx): (usize, usize)) -> &SlotEntry<K, V> {
        // SAFETY: caller passes a live location: occupied and in bounds.
        unsafe { self.levels[level_idx].get_ref(slot_idx) }
    }

    /// Projects through raw pointers from `&self.levels`, forming no
    /// intermediate `&mut Level`, so distinct locations yield non-aliasing
    /// `*mut`.
    #[inline]
    unsafe fn slot_ptr(&self, (level_idx, slot_idx): (usize, usize)) -> *mut SlotEntry<K, V> {
        let levels_ptr: *const Level<SlotEntry<K, V>> = self.levels.as_ptr();
        // SAFETY: shared `&Level` only — never `&mut` — so no aliasing tag.
        let level = unsafe { &*levels_ptr.add(level_idx) };
        // SAFETY: caller passes a live location, so `slot_idx` is in bounds.
        unsafe { level.slot_ptr(slot_idx) }
    }

    #[inline]
    fn find<Q>(&self, key: &Q, hash: u64) -> Option<(usize, usize)>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.find_by_exact_schedule(
            key,
            PreparedElasticRoute::new(hash),
            |route| control::control_fingerprint_low(route.key_hash()),
            |level, slot, _entry| (level, slot),
        )
    }

    #[inline]
    fn find_entry<'a, Q>(&'a self, key: &Q, hash: u64) -> Option<&'a SlotEntry<K, V>>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.find_by_exact_schedule(
            key,
            PreparedElasticRoute::new(hash),
            |route| control::control_fingerprint_low(route.key_hash()),
            |_level, _slot, entry| entry,
        )
    }

    /// [`Self::find_by_exact_schedule`] with the walk and the lookup off
    /// the schedule each handing on the value, where
    /// [`Self::find_after_filter`] hands both an entry.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find_value<'a, Q>(&'a self, key: &Q, hash: u64) -> Option<&'a V>
    where
        Q: Hash + Equivalent<K> + ?Sized,
        K: 'a,
    {
        let prepared = PreparedElasticRoute::new(hash);
        let filter = self.route_filter(prepared);
        if !filter.maybe_present {
            return None;
        }
        let key_fingerprint = control::control_fingerprint_low(hash);
        // Every way to an answer ends on the value itself, so the lookup
        // off the schedule returns in this one's place.
        let walked =
            self.walk_schedule(key, prepared, key_fingerprint, filter, |_, _, entry, _| {
                // SAFETY: the walk hands on an occupied slot of this table,
                // which `&'a self` keeps from changing.
                unsafe { &(*entry).value }
            });
        match walked {
            ScheduleSearch::Hit(value) => Some(value),
            ScheduleSearch::Absent => None,
            ScheduleSearch::Unresolved => {
                self.find_unresolved(key, prepared, key_fingerprint, filter, |_, _, entry| {
                    &entry.value
                })
            }
        }
    }

    #[inline]
    fn find_for_entry<Q>(&self, key: &Q, hash: u64) -> Result<Self::Location, u64>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.find(key, hash).ok_or(hash)
    }

    #[inline]
    fn insert_for_vacant(&mut self, key: K, value: V, hash: u64) -> (usize, usize) {
        self.insert_for_vacant_entry(key, value, hash)
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn insert(&mut self, key: K, value: V, hash: u64) -> Option<V>
    where
        K: Hash + Eq,
    {
        let prepared = PreparedElasticRoute::new(hash);
        let key_fingerprint = control::control_fingerprint_low(hash);
        // Every way off the common path meets in one call, which tells them
        // apart itself.
        'common: {
            let filter = self.route_filter(prepared);
            let mut read = filter.read;
            if filter.maybe_present {
                let walked = self.walk_schedule(
                    &key,
                    prepared,
                    key_fingerprint,
                    filter,
                    |_, _, entry, _| entry,
                );
                match walked {
                    ScheduleSearch::Hit(entry) => {
                        // SAFETY: the walk hands on an occupied slot of this
                        // table, which `&mut self` borrows alone.
                        let slot: &mut SlotEntry<K, V> = unsafe { &mut *entry };
                        return Some(mem::replace(&mut slot.value, value));
                    }
                    // The lane holds the key's bit, so the insert marks
                    // its pair.
                    ScheduleSearch::Absent => read.bits = read.place.bits_with_pair(),
                    ScheduleSearch::Unresolved => break 'common,
                }
            }
            // A closed gate leaves the insert to the call below, which
            // reopens it where it may open.
            if self.scheduler.settles(self.placed) {
                // SAFETY: the gate is open.
                let Some(found) = (unsafe { self.settled_level_slot(prepared.probe) }) else {
                    // SAFETY: the gate is open.
                    unsafe { self.insert_unsettled(key, value, prepared, key_fingerprint) };
                    return None;
                };
                // SAFETY: the settled search returns one of this table's
                // levels with its words, and a free slot of it with its
                // control byte.
                unsafe {
                    self.write_new_entry_at::<true>(key, value, key_fingerprint, found, read);
                }
                return None;
            }
        }
        self.insert_slow(key, value, prepared, key_fingerprint)
    }

    fn remove(&mut self, (level_idx, slot_idx): (usize, usize)) -> (K, V) {
        // SAFETY: `TableBackend::Location` contract: a live location from
        // this table names an occupied in-bounds slot of one of its levels.
        let removed = unsafe { self.levels.get_unchecked_mut(level_idx).take(slot_idx) };
        self.extract_finish((level_idx, slot_idx));
        if self.maintenance_is_due() {
            self.maintain_after_deletes();
        }
        (removed.key, removed.value)
    }

    #[inline]
    fn take<Q>(&mut self, key: &Q, hash: u64) -> Option<(K, V)>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.take_as(key, hash, |key, value| (key, value))
    }

    // Forced inline, as `take_as` is: the shell's removal is the one
    // function boundary a removal has.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn take_value<Q>(&mut self, key: &Q, hash: u64) -> Option<V>
    where
        Q: Hash + Equivalent<K> + ?Sized,
    {
        self.take_as(key, hash, |_, value| value)
    }

    #[inline]
    unsafe fn take_next(&mut self, scan: &mut ElasticScan) -> Option<SlotEntry<K, V>> {
        // SAFETY: the caller's scan belongs to these levels.
        unsafe { storage::take_next_in_levels(&mut self.levels, scan) }
    }

    #[inline]
    fn extract_finish(&mut self, (level_idx, slot_idx): (usize, usize)) {
        {
            // SAFETY: a live location names one of this table's levels.
            let level = unsafe { self.levels.get_unchecked_mut(level_idx) };
            // SAFETY: and an in-bounds slot of it.
            unsafe { level.mark_tombstone(slot_idx) };
            level.counters_mut().remove_one();
            debug_assert!(
                level.tombstones() <= level.capacity,
                "a level counts more tombstones than it has slots"
            );
        }
        self.scheduler.note_removal();
    }

    fn finish_deferred_removals(&mut self) {
        if self.maintenance_is_due() || self.levels.iter().any(Level::needs_cleanup) {
            self.maintain_after_deletes();
        }
    }

    type Scan = ElasticScan;

    #[inline]
    fn scan(&self) -> ElasticScan {
        ElasticScan {
            level_idx: 0,
            slots: OccupiedIndices::new(),
        }
    }

    #[inline]
    fn scan_next(&self, scan: &mut ElasticScan) -> Option<ElasticScanItem<K, V>> {
        storage::scan_levels(&self.levels, scan)
    }

    type Storage = ElasticGeneration<K, V>;

    fn take_storage(&mut self) -> ElasticGeneration<K, V> {
        let mut storage = ElasticGeneration::empty();
        self.swap_generation(&mut storage);
        self.epoch.start(EpochTransition::Clear);
        storage
    }

    #[inline]
    fn storage_scan_next(
        storage: &ElasticGeneration<K, V>,
        scan: &mut ElasticScan,
    ) -> Option<ElasticScanItem<K, V>> {
        storage::scan_levels(&storage.levels, scan)
    }

    #[inline]
    unsafe fn storage_take_next(
        storage: &mut ElasticGeneration<K, V>,
        scan: &mut ElasticScan,
    ) -> Option<SlotEntry<K, V>> {
        // SAFETY: the caller's scan belongs to these levels.
        unsafe { storage::take_next_in_levels(&mut storage.levels, scan) }
    }

    fn drop_storage_values(storage: &mut ElasticGeneration<K, V>) {
        arena::RegionSet::drop_all_values(&mut storage.levels);
    }

    fn restore_storage(&mut self, mut storage: ElasticGeneration<K, V>) {
        self.swap_generation(&mut storage);
        for level in &mut self.levels {
            level.clear_all_controls();
            *level.counters_mut() = LevelCounters::default();
        }
        self.placed = self.stale_membership();
        self.uncounted = Uncounted::none_at(self.placed);
        self.reset_after_clear();
    }

    #[inline]
    fn with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Self {
        Self::with_capacity_and_reserve_and_hasher_in(
            capacity,
            reserve_fraction,
            hash_builder,
            alloc,
        )
    }

    #[inline]
    fn try_with_capacity_and_reserve_and_hasher_in(
        capacity: usize,
        reserve_fraction: ReserveFraction,
        hash_builder: S,
        alloc: A,
    ) -> Result<Self, TryBuildError> {
        Self::try_with_capacity_and_reserve_and_hasher_in(
            capacity,
            reserve_fraction,
            hash_builder,
            alloc,
        )
    }

    fn resize(&mut self, new_capacity: usize) {
        self.resize_with_transition(new_capacity, EpochTransition::ExplicitResize);
    }

    fn try_resize(&mut self, new_capacity: usize) -> Result<(), TryReserveError> {
        let geometry = ElasticGeometry::for_slots(new_capacity, self.reserve_fraction)
            .ok_or(TryReserveError::CapacityOverflow)?;
        self.try_resize_to(&geometry, EpochTransition::ExplicitResize)
    }

    fn clear(&mut self) {
        self.count_settled();
        for level in &mut self.levels {
            level.drain_reset(|entry| {
                self.placed -= 1;
                self.uncounted.uncover_one();
                // Before the drop: one that panics leaves the table live
                // with this count.
                self.scheduler.close();
                drop(entry);
            });
        }
        debug_assert_eq!(self.live(), 0);
        self.reset_after_clear();
        self.epoch.start(EpochTransition::Clear);
    }

    fn clone_table(&self) -> Self
    where
        K: Clone,
        V: Clone,
        S: Clone,
    {
        let scheduler = self.scheduler.clone();
        let hash_builder = self.hash_builder.clone();
        let alloc = self.alloc.clone();
        let level_capacities = PlanBuffer::from_iter(self.levels.iter().map(ArenaSlots::capacity));
        let (arena, levels, membership) = geometry::try_alloc_elastic_arena(
            &level_capacities,
            self.reserve_fraction,
            &self.alloc,
        )
        .unwrap_or_else(|_| geometry::handle_elastic_alloc_error::<K, V>(&level_capacities));

        // If a user `K::clone` / `V::clone` panics, the guard drops the
        // already-cloned values and frees the arena; see `ArenaDropGuard`.
        let mut guard = arena::ArenaDropGuard::new(arena, levels, self.alloc.clone());

        for (dst, src_lvl) in guard.regions_mut().iter_mut().zip(self.levels.iter()) {
            dst.clone_region_from(src_lvl);
            *dst.counters_mut() = *src_lvl.counters();
            dst.scheduled_probes = src_lvl.scheduled_probes;
        }

        let regions = guard.regions_mut();
        let probe_schedule = self.probe_schedule.clone_onto(regions);

        // Success: reclaim arena + levels so the guard's Drop no-ops.
        let (arena, levels) = guard.disarm();

        let mut cloned = Self {
            levels,
            placed: self.placed,
            total_slots: self.total_slots,
            max_insertions: self.max_insertions,
            reserve_fraction: self.reserve_fraction,
            scheduler,
            hash_builder,
            alloc,
            metadata_scale: MetadataPlace::scale(membership.words),
            metadata_words: geometry::metadata_words(&arena, membership),
            arena,
            epoch: self.epoch,
            probe_high_water: self.probe_high_water,
            scheduled_levels: self.scheduled_levels,
            uncounted: self.uncounted,
            probe_schedule,
            settled_level: ptr::null_mut(),
            settled_fallback: ptr::null_mut(),
            fold_multiplier: probe::ELASTIC_FOLD_MULTIPLIER,
            membership,
        };
        // The copied gate is open on the source's settled level, whose
        // uncounted inserts the copy counts.
        cloned.scheduler.close();
        if self.uncounted.pending(self.placed) != 0 {
            // SAFETY: an uncounted insert went into the settled level, one
            // of the levels, and the copy has the same levels.
            let settled = unsafe {
                self.settled_level
                    .offset_from_unsigned(self.levels.as_ptr())
            };
            cloned.uncounted.count_into(
                cloned.placed,
                &mut cloned.levels[settled].counters_mut().len,
            );
        }
        cloned.copy_membership_from(self);
        cloned
    }
}

impl<K, V, S, A> Rebuildable for ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    type Key = K;
    type Value = V;
    type Region = Level<SlotEntry<K, V>>;
    type Generation = ElasticGeneration<K, V>;

    fn swap_generation(&mut self, other: &mut ElasticGeneration<K, V>) {
        mem::swap(&mut self.levels, &mut other.levels);
        mem::swap(&mut self.placed, &mut other.placed);
        // The uncounted inserts go with the levels they went into, and
        // `settled_level` stays on those: a rebuild places by the general
        // insert, which sets no settled level, so levels put back find it
        // where they left it.
        mem::swap(&mut self.uncounted, &mut other.uncounted);
        debug_assert!(
            self.uncounted.pending(self.placed) == 0
                || self
                    .levels
                    .as_ptr_range()
                    .contains(&self.settled_level.cast_const())
        );
        mem::swap(&mut self.total_slots, &mut other.total_slots);
        mem::swap(&mut self.max_insertions, &mut other.max_insertions);
        mem::swap(&mut self.scheduler, &mut other.scheduler);
        // An open gate goes with the settled level of the levels it left.
        self.scheduler.close();
        other.scheduler.close();
        mem::swap(&mut self.arena, &mut other.arena);
        mem::swap(&mut self.probe_high_water, &mut other.probe_high_water);
        mem::swap(&mut self.scheduled_levels, &mut other.scheduled_levels);
        mem::swap(&mut self.probe_schedule, &mut other.probe_schedule);
        mem::swap(&mut self.membership, &mut other.membership);
        mem::swap(&mut self.metadata_scale, &mut other.metadata_scale);
        mem::swap(&mut self.metadata_words, &mut other.metadata_words);
    }

    fn regions(generation: &ElasticGeneration<K, V>) -> &[Level<SlotEntry<K, V>>] {
        &generation.levels
    }

    fn release(&self, generation: ElasticGeneration<K, V>) {
        generation.arena.deallocate(&self.alloc);
    }

    fn hash_key(&self, key: &K) -> u64 {
        self.hash_builder.hash_one(key)
    }

    #[inline]
    fn prefetch_placement(&self, key_hash: u64) {
        let prepared = PreparedElasticRoute::new(key_hash);
        if self.metadata_scale != 0 {
            let place = MetadataPlace::new(prepared.signature(), self.metadata_scale);
            prefetch::prefetch_write(self.membership_ptr().wrapping_add(place.word()));
        }
        // The level whose first probe `choose_slot` reads, judged
        // from the cached batch; a stale batch only misdirects the hint.
        let level = match self.scheduler.cached_target() {
            BatchTarget::Bootstrap => 0,
            BatchTarget::LevelPair(current) => {
                let Some(current_level) = self.levels.get(current) else {
                    return;
                };
                if current_level.low(self.live_in(current_level)) {
                    current + 1
                } else {
                    current
                }
            }
        };
        if let (Some(region), Some(slot)) = (
            self.levels.get(level),
            self.route_prepared(level, prepared.probe, 0),
        ) {
            region.prefetch_slot(slot);
        }
    }

    /// Skips the existence and capacity checks in `insert`: the new
    /// generation starts all-EMPTY, so neither can succeed. Never sets
    /// `settled_level` ([`Self::reopen_settled`]), which
    /// [`Self::swap_generation`] leaves on the levels a rollback puts back.
    ///
    /// A key its batch's target has no slot for goes to another target, as
    /// an insert's does, and off its probes only when none has one: a key
    /// placed there leaves every walk of the epoch unresolved.
    #[inline]
    fn place_unique(&mut self, entry: SlotEntry<K, V>, key_hash: u64) -> bool {
        let prepared = PreparedElasticRoute::new(key_hash);
        let key_fingerprint = control::control_fingerprint_low(key_hash);
        let target = self.scheduler.target(self.live());
        if let Some(placement) = self.choose_slot::<false>(prepared.probe, target) {
            self.place_new_entry(entry.key, entry.value, prepared, key_fingerprint, placement);
            false
        } else {
            self.place_unique_off_target(entry, key_hash)
        }
    }
}

#[cfg(test)]
mod tests;
