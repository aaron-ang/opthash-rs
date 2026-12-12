//! Lookups along the probe schedule, the general schedule, and the full scan.

use core::hash::{BuildHasher, Hash};

use allocator_api2::alloc::Allocator;
use equivalent::Equivalent;

use crate::exact::probe;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::control::CTRL_EMPTY;

use super::metadata::ElasticRouteFilter;
use super::route::{H11_COUNTER_BASE, PreparedElasticRoute};
use super::schedule::{self, PhiRoute, ProbeSchedule, SENTINEL_BIT};
use super::{EXCEPTIONAL_PLACEMENT_FLAG, ElasticTable, WALK_UNRESOLVED_FLAG};

/// Marks the path that reaches it as the unlikely one of its branch.
#[cold]
#[inline]
pub(super) const fn unlikely_path() {}

/// The key of the entry a walk found at `entry`, read as an address that is
/// not zero, so a caller that hands the entry on tests it for nothing.
///
/// # Safety
///
/// `entry` is an occupied slot of a live level, and nothing writes its key
/// while the borrow lasts.
#[inline]
unsafe fn found_key<'k, K, V>(entry: *mut SlotEntry<K, V>) -> &'k K {
    // SAFETY: a slot of an allocation is not at address zero, and the
    // caller's contract covers the read.
    unsafe {
        core::hint::assert_unchecked(!entry.is_null());
        &(*entry).key
    }
}

/// Outcome of [`ElasticTable::walk_schedule`].
pub(super) enum ScheduleSearch<R> {
    Hit(R),
    Absent,
    /// The walk could not decide: the key is where
    /// [`ElasticTable::find_by_general_schedule`] finds it, or absent.
    Unresolved,
}

impl<K, V, S, A> ElasticTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    #[cfg(test)]
    pub(super) fn find_slot_indices_prepared<Q>(
        &self,
        key: &Q,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> Option<(usize, usize)>
    where
        Q: Equivalent<K> + ?Sized,
    {
        self.find_by_exact_schedule(
            key,
            prepared,
            |_| key_fingerprint,
            |level, slot, _entry| (level, slot),
        )
    }

    #[cfg(test)]
    pub(super) fn find_entry_prepared<'a, Q>(
        &'a self,
        key: &Q,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
    ) -> Option<&'a SlotEntry<K, V>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        self.find_by_exact_schedule(
            key,
            prepared,
            |_| key_fingerprint,
            |_level, _slot, entry| entry,
        )
    }

    /// Looks the key up along its schedule. The filter is tested where the
    /// caller is, so a key it rejects costs no call and derives no
    /// fingerprint.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn find_by_exact_schedule<'a, Q, R>(
        &'a self,
        key: &Q,
        prepared: PreparedElasticRoute,
        key_fingerprint: impl FnOnce(PreparedElasticRoute) -> u8,
        on_hit: impl FnMut(usize, usize, &'a SlotEntry<K, V>) -> R,
    ) -> Option<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        // A key the filter does not pass is absent, so neither the
        // candidates nor the exceptional full scan can hold it.
        let filter = self.route_filter(prepared);
        if !filter.maybe_present {
            return None;
        }
        self.find_after_filter(key, prepared, key_fingerprint, filter, on_hit)
    }

    /// The lookup of a key that passed `filter`: the schedule walk, then the
    /// general schedule for a walk that ends unresolved.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn find_after_filter<'a, Q, R>(
        &'a self,
        key: &Q,
        route: PreparedElasticRoute,
        key_fingerprint: impl FnOnce(PreparedElasticRoute) -> u8,
        filter: ElasticRouteFilter<'_>,
        mut on_hit: impl FnMut(usize, usize, &'a SlotEntry<K, V>) -> R,
    ) -> Option<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let key_fingerprint = key_fingerprint(route);
        let walked = self.walk_schedule(
            key,
            route,
            key_fingerprint,
            filter,
            |level, slot, entry, _| (level, slot, entry),
        );
        match walked {
            ScheduleSearch::Hit((level, slot, entry)) => {
                // SAFETY: the walk hands on an occupied slot of this table,
                // which `&'a self` keeps from changing.
                Some(on_hit(level, slot, unsafe { &*entry }))
            }
            ScheduleSearch::Absent => None,
            ScheduleSearch::Unresolved => {
                self.find_unresolved(key, route, key_fingerprint, filter, on_hit)
            }
        }
    }

    /// [`Self::find_by_general_schedule`] for a table whose walk can end
    /// unresolved ([`Self::walk_ends_unresolved`]). Out of line with the
    /// filter, so the summary is read here and the walk keeps no copy of it
    /// for this path.
    #[inline(never)]
    pub(super) fn find_unresolved<'a, Q, R>(
        &'a self,
        key: &Q,
        route: PreparedElasticRoute,
        key_fingerprint: u8,
        filter: ElasticRouteFilter<'_>,
        on_hit: impl FnMut(usize, usize, &'a SlotEntry<K, V>) -> R,
    ) -> Option<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        self.find_by_general_schedule(
            key,
            route,
            filter.expanded_level_mask(),
            key_fingerprint,
            on_hit,
        )
    }

    /// Whether a walk that finds no key leaves it unresolved: a table that
    /// needs the general reduction has routes that probe nothing, and one
    /// that placed a key exceptionally holds it off the schedule.
    #[inline]
    pub(super) fn walk_ends_unresolved(&self) -> bool {
        self.probe_high_water & WALK_UNRESOLVED_FLAG != 0
    }

    /// Walks the candidates of a key that passed `filter` in schedule order
    /// and hands `on_hit` the level and slot that hold the key, the entry,
    /// and the level's control bytes. A table that needs the general
    /// reduction has routes that probe nothing, so its walk ends unresolved.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    pub(super) fn walk_schedule<Q, R>(
        &self,
        key: &Q,
        prepared: PreparedElasticRoute,
        key_fingerprint: u8,
        filter: ElasticRouteFilter<'_>,
        mut on_hit: impl FnMut(usize, usize, *mut SlotEntry<K, V>, *const u8) -> R,
    ) -> ScheduleSearch<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let sequence = prepared.probe.sequence(self.fold_multiplier);
        let (index_shift, direct_control, direct_entries) = self.probe_schedule.direct_reach();
        let h11_slot = probe::masked_shift_elastic_index(sequence.word(0), index_shift);
        // SAFETY: the direct route's shifted index maps into the control
        // bytes it holds.
        if unsafe { *direct_control.add(h11_slot) } == key_fingerprint {
            let entry: *mut SlotEntry<K, V> = ProbeSchedule::direct_entry(direct_entries, h11_slot);
            // SAFETY: only a level's own control bytes hold a fingerprint,
            // and one marks an occupied slot, so the slot holds an entry,
            // level zero's at the slot's index.
            if key.equivalent(unsafe { found_key(entry) }) {
                return ScheduleSearch::Hit(on_hit(0, h11_slot, entry, direct_control));
            }
        }

        let summary = filter.summary();
        let (entry_origin, start) = self.probe_schedule.walk_reach(summary);
        // Return a hit directly from the walk. Each cursor handles an empty
        // slot according to the levels it still has to visit.
        macro_rules! probe_empty_or_return_hit {
            ($route:expr, $index:expr) => {{
                let route = $route;
                // SAFETY: both cursors step within the schedule through its sentinel.
                let (index_shift, level_control) = unsafe { PhiRoute::reach(route) };
                let slot = probe::masked_shift_elastic_index(sequence.word_at($index), index_shift);
                // SAFETY: the shifted index maps into the route's control bytes.
                let control = unsafe { *level_control.add(slot) };
                if control == key_fingerprint {
                    let entry: *mut SlotEntry<K, V> =
                        ProbeSchedule::entry_at(entry_origin, level_control, slot);
                    // SAFETY: the sentinel matches no fingerprint. A match names
                    // an occupied slot of the real level that owns the route.
                    if key.equivalent(unsafe { found_key(entry) }) {
                        // SAFETY: the cursor points to that level's route.
                        let level = unsafe { (*route).level() };
                        return ScheduleSearch::Hit(on_hit(
                            level as usize,
                            slot,
                            entry,
                            level_control,
                        ));
                    }
                    unlikely_path();
                    false
                } else {
                    control == CTRL_EMPTY
                }
            }};
        }
        match start.run() {
            Ok(mut run) => loop {
                // SAFETY: a sentinel closes the run, and the walk cannot
                // pass it: its probe reads `EMPTY` and ends the walk below.
                // So the walk is ahead of that sentinel here.
                let sequence_index = unsafe { run.step() };
                if probe_empty_or_return_hit!(run.route(), sequence_index) {
                    // The run's level has no later probe to hold the key,
                    // as below, and the walk has no other level to visit.
                    break;
                }
            },
            Err(direct) => {
                let mut closed_levels = schedule::closed_levels(summary);
                let mut route = direct;
                loop {
                    // SAFETY: a sentinel closes the routes after the direct
                    // route, and the walk cannot pass it: the sentinel's
                    // level stays open until its own probe, which reads
                    // `EMPTY` and ends the walk below. So `route` is ahead
                    // of that sentinel here.
                    let step = unsafe { PhiRoute::step(&mut route) };
                    if step.is_closed(closed_levels) {
                        continue;
                    }
                    if probe_empty_or_return_hit!(route, step.sequence_index()) {
                        // A key takes its level's first free probe, and a
                        // slot returns to `EMPTY` only when its whole level
                        // is reset: a removal leaves a tombstone, and so
                        // does a `clear` until its last entry is out, even
                        // one a panicking drop interrupts. So the key cannot
                        // sit at a later probe of this level.
                        closed_levels = step.close(closed_levels);
                        // Either this was the sentinel, or no real level is
                        // left open.
                        if closed_levels & SENTINEL_BIT != 0 || closed_levels == !SENTINEL_BIT {
                            break;
                        }
                    }
                }
            }
        }
        if self.walk_ends_unresolved() {
            ScheduleSearch::Unresolved
        } else {
            ScheduleSearch::Absent
        }
    }

    /// The schedule walk from the first candidate, for a key that passed the
    /// filter and that [`Self::walk_schedule`] left unresolved: the table
    /// needs the general range reduction or placed an entry outside its
    /// probe routes.
    #[inline(never)]
    pub(super) fn find_by_general_schedule<'a, Q, R>(
        &'a self,
        key: &Q,
        prepared: PreparedElasticRoute,
        level_mask: u64,
        key_fingerprint: u8,
        mut on_hit: impl FnMut(usize, usize, &'a SlotEntry<K, V>) -> R,
    ) -> Option<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let Some(h11_slot) = self.route_prepared_counter(0, prepared.probe, H11_COUNTER_BASE)
        else {
            return self.find_by_full_scan(key, key_fingerprint, on_hit);
        };
        // SAFETY: the counter route maps into level zero's capacity.
        if let Some(entry) = unsafe { self.entry_if_match(0, h11_slot, key_fingerprint, key) } {
            return Some(on_hit(0, h11_slot, entry));
        }

        for route in self.probe_schedule.routes() {
            let level = route.level() as usize;
            if level_mask & (1_u64 << level) == 0 {
                continue;
            }
            let Some(slot) =
                self.route_prepared_counter(level, prepared.probe, route.counter_base())
            else {
                return self.find_by_full_scan(key, key_fingerprint, on_hit);
            };
            // SAFETY: schedule routes name real levels and the counter route
            // maps into that level's capacity.
            if let Some(entry) = unsafe { self.entry_if_match(level, slot, key_fingerprint, key) } {
                return Some(on_hit(level, slot, entry));
            }
        }
        if self.probe_high_water & EXCEPTIONAL_PLACEMENT_FLAG != 0 {
            self.find_by_full_scan(key, key_fingerprint, on_hit)
        } else {
            None
        }
    }

    pub(super) fn find_by_full_scan<'a, Q, R>(
        &'a self,
        key: &Q,
        key_fingerprint: u8,
        mut on_hit: impl FnMut(usize, usize, &'a SlotEntry<K, V>) -> R,
    ) -> Option<R>
    where
        Q: Equivalent<K> + ?Sized,
    {
        for (level_index, level) in self.levels.iter().enumerate() {
            for slot in 0..level.capacity() {
                if let Some(entry) =
                    // SAFETY: both indices come from iterating the levels.
                    unsafe { self.entry_if_match(level_index, slot, key_fingerprint, key) }
                {
                    return Some(on_hit(level_index, slot, entry));
                }
            }
        }
        None
    }

    /// # Safety
    ///
    /// `level < self.levels.len()` and `slot` is within that level's capacity.
    #[inline]
    unsafe fn entry_if_match<'a, Q>(
        &'a self,
        level: usize,
        slot: usize,
        key_fingerprint: u8,
        key: &Q,
    ) -> Option<&'a SlotEntry<K, V>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        debug_assert!(level < self.levels.len());
        // SAFETY: caller keeps `level` and `slot` in bounds; a fingerprint
        // match means the slot is occupied.
        unsafe {
            let level = self.levels.get_unchecked(level);
            if level.control_at(slot) != key_fingerprint {
                return None;
            }
            let entry = level.get_ref(slot);
            key.equivalent(&entry.key).then_some(entry)
        }
    }
}
