//! The lookup schedule: one route per `(level, probe)` pair a lookup may
//! visit, in query-position order, plus a run per level and per set of the
//! first few levels for a lookup with only that level or set left to visit.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::{self, NonNull};

use super::level::{Level, MAX_LEVELS};
use super::metadata::{self, NO_LEVELS_OCCUPIED, SummaryBin};
use crate::error::TryReserveError;
use crate::exact::probe;
use crate::raw::control::CTRL_EMPTY;

/// One lookup probe, carrying what the walk reads from its level so a step
/// touches the route alone.
///
/// `repr(C)` keeps the two words a step tests and multiplies adjacent, and
/// the two a probe reduces and reads through adjacent, so a target with a
/// paired load takes each pair in one.
///
/// Its alignment leaves the low bits of a route's address clear, which a
/// [`WalkStart`] marks a run's lead in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C, align(32))]
pub(super) struct PhiRoute {
    /// The level's bit of a closed-level set, so a step tests and closes the
    /// level with it as is.
    level_bit: u64,
    /// [`probe::elastic_run_index`] of the probe, as wide as the
    /// multiply that takes it.
    sequence_index: u64,
    /// The index shift in the low byte, the level in the next and the
    /// logical probe above them. The shift is below the word width, so the
    /// word's low six bits are the shift amount.
    reduction: u64,
    control: *const u8,
}

const LEVEL_BIT: u32 = u8::BITS;
const LOGICAL_BIT: u32 = 2 * u8::BITS;

const fn reduction(level: u8, index_shift: u8, logical_probe_index: u64) -> u64 {
    assert!(level <= SENTINEL_LEVEL && (index_shift as u32) < u64::BITS);
    assert!(logical_probe_index <= u32::MAX as u64);
    index_shift as u64 | (level as u64) << LEVEL_BIT | logical_probe_index << LOGICAL_BIT
}

impl PhiRoute {
    /// The route of `level`'s logical probe `logical_probe_index`.
    fn new<T>(level: usize, region: &Level<T>, logical_probe_index: u64) -> Self {
        let index_shift = u8::try_from(region.index_shift()).expect("Elastic index shift fits u8");
        let control = region.ctrl_ptr.cast_const();
        let level = u8::try_from(level).expect("Elastic level count fits u8");
        Self {
            level_bit: 1 << level_bit(level),
            sequence_index: probe::elastic_run_index(region.sequence_run, logical_probe_index),
            reduction: reduction(level, index_shift, logical_probe_index),
            control,
        }
    }

    /// The direct route: level zero's first probe, or the sentinel's control
    /// bytes for a table without levels. No walk steps onto it.
    fn direct<T>(levels: &[Level<T>]) -> Self {
        let Some(region) = levels.first() else {
            return SENTINEL;
        };
        Self::new(0, region, 0)
    }

    /// Steps `route` to the next route and reads its [`RouteStep`].
    ///
    /// # Safety
    ///
    /// `route` addresses a route of a [`ProbeSchedule`] ahead of the
    /// sentinel that closes its list.
    #[inline]
    pub(super) unsafe fn step(route: &mut *const Self) -> RouteStep {
        // SAFETY: the caller's contract.
        *route = unsafe { route.add(1) };
        // SAFETY: as above.
        unsafe { (**route).as_step() }
    }

    /// What [`Self::step`] reads of this route.
    pub(super) fn as_step(&self) -> RouteStep {
        RouteStep {
            level_bit: self.level_bit,
            sequence_index: self.sequence_index,
        }
    }

    /// The index shift and control bytes a walk's probe reads at `route`.
    ///
    /// # Safety
    ///
    /// `route` addresses a route of a [`ProbeSchedule`].
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) unsafe fn reach(route: *const Self) -> (u32, *const u8) {
        // SAFETY: the caller's contract.
        unsafe { ((*route).reduction as u32, (*route).control) }
    }

    /// Level the route probes; [`SENTINEL_LEVEL`] for the sentinel.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) fn level(&self) -> u8 {
        (self.reduction >> LEVEL_BIT) as u8
    }

    /// Logical probe of its level the route stands for.
    #[cfg(test)]
    fn logical_probe(&self) -> u64 {
        self.reduction >> LOGICAL_BIT
    }

    /// Shift that reduces a probe word to a slot of the route's level.
    #[cfg(test)]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) fn index_shift(&self) -> u32 {
        u32::from(self.reduction as u8)
    }

    /// The route's [`probe::elastic_run_index`].
    #[cfg(test)]
    pub(super) fn sequence_index(&self) -> u64 {
        self.sequence_index
    }

    /// Control bytes of the route's level.
    #[inline]
    pub(super) fn control(&self) -> *const u8 {
        self.control
    }

    /// `(level, logical probe)` the route stands for.
    #[cfg(test)]
    pub(super) fn coordinates(&self) -> (u32, u64) {
        (u32::from(self.level()), self.logical_probe())
    }
}

const _: () = assert!(
    core::mem::offset_of!(PhiRoute, level_bit) == 0
        && core::mem::offset_of!(PhiRoute, sequence_index) == size_of::<u64>()
);

/// Where a walk steps on from: the slot ahead of routes of several levels
/// (the direct route or a group's run lead), or the lead of one level's run
/// for a walk with that level alone, or none, to visit.
///
/// It addresses the word the step reads in the next route: the first word,
/// or, for a level's run lead, the sequence index, which no route's own
/// address is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub(super) struct WalkStart(*const u8);

/// Offset in a route of the one word a walk of a run steps on.
const RUN_STEP_WORD: usize = core::mem::offset_of!(PhiRoute, sequence_index);
const _: () = assert!(RUN_STEP_WORD.is_power_of_two() && RUN_STEP_WORD < align_of::<PhiRoute>());

impl WalkStart {
    const fn at_list(ahead: *const PhiRoute) -> Self {
        Self(ahead.cast())
    }

    const fn at_run(lead: *const PhiRoute) -> Self {
        Self(lead.cast::<u8>().wrapping_add(RUN_STEP_WORD))
    }

    /// The start as the lead of a level's run, or as the slot ahead of
    /// routes of several levels.
    #[inline]
    pub(super) fn run(self) -> Result<RunWalk, *const PhiRoute> {
        if self.0.addr() & RUN_STEP_WORD == 0 {
            Err(self.0.cast())
        } else {
            Ok(RunWalk(self.0.cast()))
        }
    }
}

/// A walk of one run: the sequence index of the route it is at, which starts
/// as the run's lead.
#[derive(Clone, Copy)]
pub(super) struct RunWalk(*const u64);

impl RunWalk {
    /// Steps to the route after and reads its sequence index, the one word
    /// a step takes where no other level is left to skip.
    ///
    /// # Safety
    ///
    /// The walk is ahead of the sentinel that closes its run.
    #[inline]
    pub(super) unsafe fn step(&mut self) -> u64 {
        // SAFETY: the caller's contract.
        self.0 = unsafe { self.0.byte_add(size_of::<PhiRoute>()) };
        // SAFETY: as above.
        unsafe { *self.0 }
    }

    /// The route the walk is at, once it has stepped.
    #[inline]
    pub(super) fn route(self) -> *const PhiRoute {
        self.0.wrapping_byte_sub(RUN_STEP_WORD).cast()
    }
}

/// What a walk's step reads of a route.
#[derive(Clone, Copy)]
pub(super) struct RouteStep {
    level_bit: u64,
    sequence_index: u64,
}

impl RouteStep {
    /// Whether `closed_levels` holds the route's level.
    #[inline]
    pub(super) fn is_closed(self, closed_levels: u64) -> bool {
        closed_levels & self.level_bit != 0
    }

    /// `closed_levels` with the route's level.
    #[inline]
    pub(super) fn close(self, closed_levels: u64) -> u64 {
        closed_levels | self.level_bit
    }

    /// The route's [`probe::elastic_run_index`].
    #[inline]
    pub(super) fn sequence_index(self) -> u64 {
        self.sequence_index
    }
}

/// Control bytes the sentinel route probes: its shift leaves one index bit.
static SENTINEL_CONTROL: [u8; 2] = [CTRL_EMPTY; 2];

/// Level of the sentinel route, above every real level.
pub(super) const SENTINEL_LEVEL: u8 = 63;
const _: () = assert!(SENTINEL_LEVEL as u32 == u64::BITS - 1);

/// The sentinel's bit of a closed-level set, the lowest: a stored route
/// summary keeps it clear, so a walk always stops at the sentinel.
pub(super) const SENTINEL_BIT: u64 = 1;

/// Bit position of `level` in a closed-level set: one above the level for a
/// real level, the lowest for the sentinel.
const fn level_bit(level: u8) -> u8 {
    level.wrapping_add(1) & SENTINEL_LEVEL
}

const SENTINEL: PhiRoute = PhiRoute {
    level_bit: SENTINEL_BIT,
    sequence_index: 0,
    reduction: reduction(SENTINEL_LEVEL, SENTINEL_LEVEL, 0),
    control: SENTINEL_CONTROL.as_ptr(),
};
const _: () = assert!(SENTINEL_BIT == 1 << level_bit(SENTINEL_LEVEL));

/// A stored route summary as a walk's closed-level set: bit zero, the
/// sentinel's, is clear, and bit `i + 1` is set for a level `i` the summary
/// rules out. The summary keeps the levels it rules out set and its last bit
/// is its sign, so sign extension alone gives every deeper level its own bit
/// and leaves the sentinel open.
#[inline]
pub(super) const fn closed_levels(summary: SummaryBin) -> u64 {
    (summary.cast_signed() as i64).cast_unsigned()
}

/// Storage reserved for a [`ProbeSchedule`], taken before the levels it
/// will address exist.
pub(super) struct ProbeScheduleRoom {
    slots: Vec<MaybeUninit<PhiRoute>>,
    book: Vec<ScheduleBook>,
    levels: usize,
}

impl ProbeScheduleRoom {
    /// Room for the schedule of `levels` levels that holds no route.
    pub(super) fn try_for_levels(levels: usize) -> Result<Self, TryReserveError> {
        let (slot_room, book_room) = Self::room(levels);
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slot_room)
            .map_err(|_| TryReserveError::AllocError)?;
        let mut book = Vec::new();
        book.try_reserve_exact(book_room)
            .map_err(|_| TryReserveError::AllocError)?;
        Ok(Self {
            slots,
            book,
            levels,
        })
    }

    pub(super) fn for_levels(levels: usize) -> Self {
        let (slot_room, book_room) = Self::room(levels);
        Self {
            slots: Vec::with_capacity(slot_room),
            book: Vec::with_capacity(book_room),
            levels,
        }
    }

    /// Slots and books the schedule of `levels` levels owns while it holds
    /// no route: none for no levels, whose schedule shares
    /// [`LEVELLESS_SLOTS`] and [`LEVELLESS_BOOK`].
    const fn room(levels: usize) -> (usize, usize) {
        if levels == 0 {
            (0, 0)
        } else {
            (named_levels(levels) + FIXED_ROUTES, 1)
        }
    }

    /// The schedule of `levels`, the levels the room was taken for, holding
    /// each level's [`Level::scheduled_probes`].
    pub(super) fn schedule<T>(self, levels: &[Level<T>]) -> ProbeSchedule {
        assert_eq!(levels.len(), self.levels);
        let Self {
            slots,
            mut book,
            levels: level_count,
        } = self;
        if level_count == 0 {
            return ProbeSchedule::levelless();
        }
        let direct = PhiRoute::direct(levels);
        book.push(ScheduleBook {
            starts: [WalkStart::at_list(slots.as_ptr().cast()); WALK_STARTS],
            routes: 0,
            levels: level_count,
            layout: Layout::EMPTY,
            allocated: book.capacity(),
        });
        let mut schedule = ProbeSchedule {
            direct_reduction: direct.reduction,
            direct_control: direct.control(),
            direct_entries: levels
                .first()
                .map_or(ptr::null_mut(), |level| level.data_ptr.cast()),
            entry_origin: entry_origin(levels),
            book: OwnedBook::new(book),
            slots,
        };
        schedule.rebuild(levels);
        schedule
    }
}

/// Entries of a schedule's table of walk starts: one per summary value.
const WALK_STARTS: usize = 1 << SummaryBin::BITS;

/// The summary that leaves level zero alone open.
const LEVEL_ZERO_ALONE: SummaryBin = NO_LEVELS_OCCUPIED & !(1 << level_bit(0));

/// Levels a schedule holds routes of while a walk speculates on
/// [`LEVEL_ZERO_ALONE`]. The paper's first two batches fill only levels zero
/// and one, so until a deeper level holds an entry that is the commonest
/// summary; after, summaries spread and a branch on one would mispredict.
const SPECULATED_LEVELS: usize = 2;
const _: () = assert!(SPECULATED_LEVELS < GROUPED_LEVELS);

/// A value no summary takes as a signed byte.
const NO_SPECULATION: i64 = i8::MAX as i64 + 1;

/// Where [`ProbeSchedule::direct_reduction`] holds the summary a walk
/// speculates on, as a signed value one bit wider than a summary so that it
/// can also be [`NO_SPECULATION`]: its top bits, above the direct route's
/// shift and level.
const SPECULATED_SHIFT: u32 = u64::BITS - SummaryBin::BITS - 1;
const _: () = assert!(LEVEL_BIT + u8::BITS <= SPECULATED_SHIFT);

/// What a schedule keeps besides its slots, which only building it reads
/// past the walk starts.
#[repr(C)]
struct ScheduleBook {
    /// For each summary value, the slot a walk under it steps on from, with
    /// the summaries that are negative as signed bytes first.
    starts: [WalkStart; WALK_STARTS],
    /// Routes the schedule holds in query-position order.
    routes: usize,
    levels: usize,
    layout: Layout,
    /// Books the allocation has room for, which freeing it takes, or zero
    /// for [`LEVELLESS_BOOK`].
    allocated: usize,
}

/// Where a schedule's runs lie: after the routes in query-position order
/// and their sentinel, each named level's run, then each group's where the
/// schedule has groups' runs. Each run is the slot ahead of it, its lead,
/// then its routes; the slot after them is the next run's lead, or the
/// last slot, and holds a sentinel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Layout {
    /// The lead of each named level's run.
    run_leads: [usize; MAX_LEVELS],
    /// The lead of each group's run, in a schedule that has them.
    group_leads: Option<[usize; GROUPS]>,
    /// The last slot, a sentinel.
    last: usize,
}

impl Layout {
    /// The layout of a schedule without levels: the direct route, which is
    /// the sentinel, and the last slot.
    const EMPTY: Self = Self {
        run_leads: [0; MAX_LEVELS],
        group_leads: None,
        last: FIXED_ROUTES - 1,
    };

    /// The layout of the schedule of `levels` levels that holds `routes[i]`
    /// routes of level `i`, with groups' runs where `grouped`.
    fn new(levels: usize, routes: &[usize; MAX_LEVELS], grouped: bool) -> Self {
        let mut lead = routes.iter().sum::<usize>() + 1;
        let mut run_leads = [0; MAX_LEVELS];
        for (level, run_lead) in run_leads.iter_mut().enumerate().take(named_levels(levels)) {
            *run_lead = lead;
            lead += routes[level] + 1;
        }
        let group_leads = grouped.then(|| {
            core::array::from_fn(|group| {
                let group_lead = lead;
                lead += (0..GROUPED_LEVELS)
                    .filter(|&level| in_group(group, level))
                    .map(|level| routes[level])
                    .sum::<usize>()
                    + 1;
                group_lead
            })
        });
        Self {
            run_leads,
            group_leads,
            last: lead,
        }
    }
}

/// A value in a static that nothing writes, without interior mutability,
/// whose pointers address only such statics.
struct Shared<T>(T);

// SAFETY: the two statics below hold the only values of this type. Neither
// has interior mutability, and nothing writes them or what their pointers
// address.
unsafe impl<T> Sync for Shared<T> {}

/// The slots of every schedule of no levels: the direct route, which is the
/// sentinel, and the last slot.
static LEVELLESS_SLOTS: Shared<[MaybeUninit<PhiRoute>; FIXED_ROUTES]> =
    Shared([MaybeUninit::new(SENTINEL); FIXED_ROUTES]);

/// The book of every schedule of no levels: no route, and every walk start
/// at the direct route, the one for no open level as a run's lead. It is
/// in no allocation.
static LEVELLESS_BOOK: Shared<ScheduleBook> = Shared({
    let first = (&raw const LEVELLESS_SLOTS.0).cast::<PhiRoute>();
    let mut starts = [WalkStart::at_list(first); WALK_STARTS];
    starts[start_entry(NO_LEVELS_OCCUPIED)] = WalkStart::at_run(first);
    ScheduleBook {
        starts,
        routes: 0,
        levels: 0,
        layout: Layout::EMPTY,
        allocated: 0,
    }
});

/// The entry of a book's walk starts that `summary` has.
const fn start_entry(summary: SummaryBin) -> usize {
    (WALK_STARTS / 2 + summary as usize) % WALK_STARTS
}

/// `reduction` with its top bits ([`SPECULATED_SHIFT`]) set for a schedule
/// that holds routes of the first `after` levels.
const fn speculating(reduction: u64, after: usize) -> u64 {
    let speculated = if after <= SPECULATED_LEVELS {
        LEVEL_ZERO_ALONE.cast_signed() as i64
    } else {
        NO_SPECULATION
    };
    reduction & !(u64::MAX << SPECULATED_SHIFT) | speculated.cast_unsigned() << SPECULATED_SHIFT
}

const _: () = assert!(core::mem::offset_of!(ScheduleBook, starts) == 0);

/// Slots a schedule holds besides its routes and its runs: the direct
/// route and the last slot.
const FIXED_ROUTES: usize = 2;

/// Levels of a table of `levels` levels that a summary can leave open
/// alone: the first ones, each with a summary bit of its own. Only these
/// have runs.
const fn named_levels(levels: usize) -> usize {
    let mut named = 0;
    while named < levels && lone_level_summary(levels, named).is_some() {
        named += 1;
    }
    named
}

/// Levels whose routes the schedule also holds together: one run per set of
/// two or more of them, a group, for the summary that leaves that set open.
pub(super) const GROUPED_LEVELS: usize = 3;
const GROUPS: usize = (1 << GROUPED_LEVELS) - 1 - GROUPED_LEVELS;

/// Each group's levels, bit `i` for level `i`, in the order the groups'
/// runs lie in the schedule.
const GROUP_LEVELS: [u8; GROUPS] = [0b111, 0b110, 0b101, 0b011];

const _: () = {
    let mut group = 0;
    while group < GROUPS {
        let levels = GROUP_LEVELS[group];
        assert!(levels.count_ones() >= 2 && levels >> GROUPED_LEVELS == 0);
        let mut other = 0;
        while other < group {
            assert!(GROUP_LEVELS[other] != levels);
            other += 1;
        }
        group += 1;
    }
    assert!(GROUPED_LEVELS <= named_levels(MAX_LEVELS) && GROUPS <= u8::BITS as usize);
    assert!(GROUP_LEVELS[0].count_ones() as usize == GROUPED_LEVELS);
};

/// Whether `level` is one of `group`'s.
const fn in_group(group: usize, level: usize) -> bool {
    level < GROUPED_LEVELS && GROUP_LEVELS[group] >> level & 1 != 0
}

/// Whether a schedule of `levels` levels that holds routes of the first
/// `after` gives its groups runs. A table whose levels are all named has
/// none, and a walk of a group's levels has no route to skip until every
/// grouped level holds routes.
const fn has_group_runs(levels: usize, after: usize) -> bool {
    let named = named_levels(levels);
    named != levels && named >= GROUPED_LEVELS && after >= GROUPED_LEVELS
}

/// The summary that leaves `group`'s levels open and no other.
const fn group_summary(group: usize) -> SummaryBin {
    let mut summary = NO_LEVELS_OCCUPIED;
    let mut level = 0;
    while level < GROUPED_LEVELS {
        if in_group(group, level) {
            #[allow(clippy::cast_possible_truncation)]
            {
                summary &= !(1 << level_bit(level as u8));
            }
        }
        level += 1;
    }
    summary
}

/// The summary that leaves `level` alone open in a table of `levels`
/// levels, if one does: a level past the summary's width shares its bit
/// with every other such level.
const fn lone_level_summary(levels: usize, level: usize) -> Option<SummaryBin> {
    let bit = metadata::summary_level(level);
    let shared = bit != level || (metadata::summary_level(level + 1) == bit && levels > level + 1);
    if shared {
        None
    } else {
        #[allow(clippy::cast_possible_truncation)]
        Some(NO_LEVELS_OCCUPIED & !(1 << level_bit(bit as u8)))
    }
}

/// The direct route, then the lookup routes in query-position order, closed
/// by a sentinel route so a walk needs no end test: the sentinel's level is
/// open in every walk and its probe reads an `EMPTY` control byte, which is
/// where a walk stops. Each named level's routes are held again in probe
/// order as a run closed by its own sentinel, and each group's in
/// query-position order likewise ([`Layout`]).
///
/// The routes are each level's first [`Level::scheduled_probes`] probes,
/// less level zero's first, which is the direct route. Every route
/// addresses a level of the slice its schedule was built for:
/// [`ProbeScheduleRoom::schedule`] and [`Self::rebuild`] each take that
/// slice, and a route holds only what [`PhiRoute::new`] derives from one of
/// its levels.
///
/// `repr(C)` keeps the words a direct probe reads adjacent and ahead of the
/// address only a walk needs, so a lookup the direct probe answers never
/// loads a route.
#[repr(C)]
pub(super) struct ProbeSchedule {
    /// The direct route's reduction word and control bytes, held beside its
    /// level's entries and written by [`ProbeScheduleRoom::schedule`]. The
    /// word's top bits ([`SPECULATED_SHIFT`]), which a shift by it does not
    /// read, hold the summary a walk speculates on, set by [`speculating`]
    /// as [`Self::rebuild`] writes the routes.
    direct_reduction: u64,
    direct_control: *const u8,
    /// Level zero's first entry, or null for a table without levels.
    direct_entries: *mut u8,
    /// See [`entry_origin`].
    entry_origin: *mut u8,
    book: OwnedBook,
    /// Every slot of the schedule, laid out by the book's [`Layout`]. Each
    /// holds a route or the sentinel.
    ///
    /// A schedule of no levels owns none: its slots are
    /// [`LEVELLESS_SLOTS`].
    slots: Vec<MaybeUninit<PhiRoute>>,
}
/// A [`ScheduleBook`] owned through the address of its walk start for
/// summary zero, so a walk indexes the starts by the signed summary from
/// the one word the schedule holds. A schedule of no levels holds
/// [`LEVELLESS_BOOK`] this way instead, which it neither writes nor frees.
struct OwnedBook {
    zero_start: NonNull<WalkStart>,
}

impl OwnedBook {
    /// Owns `book`, which holds one book and its own capacity in it.
    fn new(book: Vec<ScheduleBook>) -> Self {
        assert!(book.len() == 1 && book[0].allocated == book.capacity());
        let starts = ManuallyDrop::new(book).as_mut_ptr().cast::<WalkStart>();
        // SAFETY: the book begins with its `WALK_STARTS` starts, so the
        // entry is in the allocation, which is not at address zero.
        let zero_start = unsafe { NonNull::new_unchecked(starts.add(WALK_STARTS / 2)) };
        Self { zero_start }
    }

    /// [`LEVELLESS_BOOK`].
    fn levelless() -> Self {
        let starts = (&raw const LEVELLESS_BOOK.0).cast::<WalkStart>().cast_mut();
        // SAFETY: as in `new`, of a static.
        let zero_start = unsafe { NonNull::new_unchecked(starts.add(WALK_STARTS / 2)) };
        Self { zero_start }
    }

    /// The book, with the provenance of the vector or static it came in.
    fn as_ptr(&self) -> *mut ScheduleBook {
        // SAFETY: `new` stepped this far into the book.
        unsafe { self.zero_start.as_ptr().sub(WALK_STARTS / 2).cast() }
    }
}

impl core::ops::Deref for OwnedBook {
    type Target = ScheduleBook;

    fn deref(&self) -> &ScheduleBook {
        // SAFETY: the book is live until `drop`, and only `self` reaches it.
        unsafe { &*self.as_ptr() }
    }
}

impl core::ops::DerefMut for OwnedBook {
    fn deref_mut(&mut self) -> &mut ScheduleBook {
        debug_assert_ne!(self.allocated, 0, "a schedule of no levels writes no book");
        // SAFETY: as in `deref`, and `&mut self` borrows the book alone: it
        // is not the shared one. `ProbeSchedule::rebuild` returns before it
        // writes a schedule of no levels, and nothing else writes a book.
        unsafe { &mut *self.as_ptr() }
    }
}

impl Drop for OwnedBook {
    fn drop(&mut self) {
        let allocated = self.allocated;
        if allocated != 0 {
            // SAFETY: `new` took the book out of a vector of this length
            // and capacity, and nothing else frees it.
            drop(unsafe { Vec::from_raw_parts(self.as_ptr(), 1, allocated) });
        }
    }
}

/// Where the entry of a control byte at address zero would lie. The arena
/// lays the levels' control bytes and their entries out in the same order
/// and leaves the same number of slots between two levels in both, so an
/// entry is at this plus its control byte's address times the entry size.
fn entry_origin<T>(levels: &[Level<T>]) -> *mut u8 {
    let origin_of = |region: &Level<T>| {
        region
            .data_ptr
            .cast::<u8>()
            .wrapping_sub(region.ctrl_ptr.addr().wrapping_mul(size_of::<T>()))
    };
    let origin = levels.first().map_or(core::ptr::null_mut(), origin_of);
    debug_assert!(levels.iter().all(|region| origin_of(region) == origin));
    origin
}

impl ProbeSchedule {
    /// The schedule of no levels: every walk reads the sentinel's control
    /// bytes and steps onto a sentinel.
    fn levelless() -> Self {
        Self {
            direct_reduction: speculating(SENTINEL.reduction, 0),
            direct_control: SENTINEL.control,
            direct_entries: ptr::null_mut(),
            entry_origin: ptr::null_mut(),
            book: OwnedBook::levelless(),
            slots: Vec::new(),
        }
    }

    /// The index shift and [`PhiRoute::control`] of the direct
    /// route, without reading the route, and the entries of its level as
    /// [`Self::direct_entry`] takes them.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) fn direct_reach(&self) -> (u32, *const u8, *mut u8) {
        (
            self.direct_reduction as u32,
            self.direct_control,
            self.direct_entries,
        )
    }

    /// What a walk past the direct route reads of the schedule: the entry
    /// origin [`Self::entry_at`] adds to, and where a walk under `summary`
    /// steps on from.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) fn walk_reach(&self, summary: SummaryBin) -> (*mut u8, WalkStart) {
        let (entry_origin, zero_start) = (self.entry_origin, self.book.zero_start.as_ptr());
        let summary = summary.cast_signed();
        // The top bits, sign-extended as the summary is. They fit an `i32`,
        // so on every target the compare takes one register a side.
        let speculated = (self.direct_reduction.cast_signed() >> SPECULATED_SHIFT) as i32;
        let start = if i32::from(summary) == speculated {
            // The summary is `LEVEL_ZERO_ALONE`, the one summary the top
            // bits hold. Its entry is read at an address that does not wait
            // for the summary: on the branch's predicted path the walk's
            // first control-byte read is issued while the summary is still on
            // its way. A volatile read keeps the two reads apart, so they do
            // not merge into one read at a selected address.
            // SAFETY: `starts` has an entry at every signed byte's distance.
            unsafe {
                zero_start
                    .offset(isize::from(LEVEL_ZERO_ALONE.cast_signed()))
                    .read_volatile()
            }
        } else {
            // SAFETY: as above.
            unsafe { *zero_start.offset(isize::from(summary)) }
        };
        (entry_origin, start)
    }

    /// The entry beside control byte `slot` of the level at `control`, from
    /// the `entry_origin` [`Self::walk_reach`] gives. Valid when `control`
    /// is a level of this schedule, `slot` one of its slots and `T` its
    /// entry type.
    #[inline]
    pub(super) fn entry_at<T>(entry_origin: *mut u8, control: *const u8, slot: usize) -> *mut T {
        entry_origin
            .wrapping_add(control.addr().wrapping_mul(size_of::<T>()))
            .cast::<T>()
            .wrapping_add(slot)
    }

    /// Entry `slot` of level zero, from the `direct_entries`
    /// [`Self::direct_reach`] gives. Valid when `slot` is a level-zero slot
    /// and `T` the entry type.
    #[inline]
    pub(super) fn direct_entry<T>(direct_entries: *mut u8, slot: usize) -> *mut T {
        direct_entries.cast::<T>().wrapping_add(slot)
    }

    /// A copy of `self` for `levels`, whose scheduled probes are those of
    /// the levels `self` was built for: each route addresses its level
    /// there.
    pub(super) fn clone_onto<T>(&self, levels: &[Level<T>]) -> Self {
        let copy = ProbeScheduleRoom::for_levels(levels.len()).schedule(levels);
        debug_assert_eq!(copy.book.routes, self.book.routes);
        copy
    }

    #[cfg(test)]
    fn slots(&self) -> &[MaybeUninit<PhiRoute>] {
        if self.book.levels == 0 {
            &LEVELLESS_SLOTS.0
        } else {
            &self.slots
        }
    }

    /// The routes in query-position order.
    #[cfg(test)]
    pub(super) fn routes(&self) -> &[PhiRoute] {
        // A schedule of no levels owns no slot and holds no route.
        let routes = self.slots.get(1..=self.book.routes).unwrap_or_default();
        // SAFETY: the slots after the direct route hold its routes, and a
        // slot that holds a route is laid out as one.
        unsafe { &*(ptr::from_ref(routes) as *const [PhiRoute]) }
    }

    /// Where a walk under `summary` steps on from. Every route after it up
    /// to and including a sentinel, whose level is [`SENTINEL_LEVEL`], may
    /// be read. Between the two lie, in query-position order, the routes of
    /// every level `summary` leaves open, and none but the schedule's
    /// routes; after the lead of a level's run, no other route at all.
    #[cfg(test)]
    pub(super) fn walk_start(&self, summary: SummaryBin) -> WalkStart {
        self.walk_reach(summary).1
    }

    #[cfg(test)]
    pub(super) fn entry_origin(&self) -> *mut u8 {
        self.entry_origin
    }

    /// Writes each level's first [`Level::scheduled_probes`] probes of
    /// `levels`, the slice the schedule was built for, as its routes, in
    /// storage it reuses where that has room.
    pub(super) fn rebuild<T>(&mut self, levels: &[Level<T>]) {
        let Ok(()) = self.write_routes(levels, |slots, len| {
            slots.reserve(len);
            Ok::<(), Infallible>(())
        });
    }

    /// [`Self::rebuild`] that returns `Err` where it would take more storage
    /// than the allocator gives. The schedule then holds no usable routes
    /// and must be dropped or rebuilt.
    pub(super) fn try_rebuild<T>(&mut self, levels: &[Level<T>]) -> Result<(), TryReserveError> {
        self.write_routes(levels, |slots, len| {
            slots
                .try_reserve(len)
                .map_err(|_| TryReserveError::AllocError)
        })
    }

    /// [`Self::rebuild`] with the slots, emptied, grown by `reserve` to the
    /// routes' length before any is written.
    fn write_routes<T, E>(
        &mut self,
        levels: &[Level<T>],
        reserve: impl FnOnce(&mut Vec<MaybeUninit<PhiRoute>>, usize) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.book.levels == 0 {
            // No route to write, and the book and slots are shared.
            return Ok(());
        }
        assert_eq!(levels.len(), self.book.levels);
        // Each level offers its next probe's position, `u128::MAX` once it
        // has none left; positions grow with the probe, so the lowest offer
        // is the next route in position order.
        let position = |level: usize, logical_probe_index: u64| {
            probe::elastic_phi(level as u128 + 1, u128::from(logical_probe_index) + 1)
                .expect("an Elastic route has a query position")
        };
        let mut routes = [0; MAX_LEVELS];
        let mut next = [0_u64; MAX_LEVELS];
        let mut offers = [u128::MAX; MAX_LEVELS];
        for (level, region) in levels.iter().enumerate() {
            // Level zero's first probe is the direct route.
            next[level] = u64::from(level == 0);
            let probes = u64::from(region.scheduled_probes);
            if next[level] < probes {
                offers[level] = position(level, next[level]);
            }
            routes[level] = usize::try_from(probes.saturating_sub(next[level]))
                .expect("a level's routes fit its slots");
        }
        let total: usize = routes.iter().sum();
        let after = levels
            .iter()
            .rposition(|region| region.scheduled_probes != 0)
            .map_or(0, |level| level + 1);
        let named = named_levels(levels.len());
        let layout = Layout::new(levels.len(), &routes, has_group_runs(levels.len(), after));
        self.slots.clear();
        reserve(&mut self.slots, layout.last + 1)?;
        self.slots
            .resize(layout.last + 1, MaybeUninit::new(SENTINEL));
        let direct = PhiRoute::direct(levels);
        self.slots[0].write(direct);
        let mut run_next = layout.run_leads.map(|lead| lead + 1);
        let mut group_next = layout.group_leads.map(|leads| leads.map(|lead| lead + 1));
        for index in 0..total {
            let (level, _) = offers[..levels.len()]
                .iter()
                .enumerate()
                .min_by_key(|&(_, &offer)| offer)
                .expect("a schedule has levels");
            let logical_probe_index = next[level];
            next[level] += 1;
            offers[level] = if next[level] < u64::from(levels[level].scheduled_probes) {
                position(level, next[level])
            } else {
                u128::MAX
            };
            let route = PhiRoute::new(level, &levels[level], logical_probe_index);
            self.slots[1 + index].write(route);
            if level < named {
                self.slots[run_next[level]].write(route);
                run_next[level] += 1;
            }
            for (group, next) in group_next.iter_mut().flatten().enumerate() {
                if in_group(group, level) {
                    self.slots[*next].write(route);
                    *next += 1;
                }
            }
        }
        let book = &mut *self.book;
        book.routes = total;
        book.layout = layout;
        self.direct_reduction = speculating(direct.reduction, after);
        self.fill_starts();
        Ok(())
    }

    /// Points every walk start at a slot the walk may step on from: the
    /// lead of the run of the one level or group its summary leaves open,
    /// the slot ahead of the last (a sentinel) where it leaves none, and the
    /// direct route otherwise. Each probes what a walk from the direct route
    /// would, less the steps it skips over closed levels.
    fn fill_starts(&mut self) {
        let first = self.slots.as_ptr().cast::<PhiRoute>();
        let book = &mut *self.book;
        let layout = book.layout;
        let slot = |slot: usize| first.wrapping_add(slot);
        book.starts = [WalkStart::at_list(first); WALK_STARTS];
        book.starts[start_entry(NO_LEVELS_OCCUPIED)] = WalkStart::at_run(slot(layout.last - 1));
        let named = named_levels(book.levels);
        for (level, &lead) in layout.run_leads[..named].iter().enumerate() {
            if let Some(summary) = lone_level_summary(book.levels, level) {
                book.starts[start_entry(summary)] = WalkStart::at_run(slot(lead));
            }
        }
        for (group, &lead) in layout.group_leads.iter().flatten().enumerate() {
            book.starts[start_entry(group_summary(group))] = WalkStart::at_list(slot(lead));
        }
    }

    /// The direct route, which a walk under a summary that names no run
    /// steps on from.
    #[cfg(test)]
    pub(super) fn direct(&self) -> *const PhiRoute {
        self.slots().as_ptr().cast()
    }

    /// The routes a walk under `summary` steps over before its sentinel.
    #[cfg(test)]
    pub(super) fn walk_routes(&self, summary: SummaryBin) -> Vec<PhiRoute> {
        let mut route = match self.walk_start(summary).run() {
            Ok(run) => run.route(),
            Err(direct) => direct,
        };
        let mut routes = Vec::new();
        loop {
            // SAFETY: a sentinel follows every walk start, and the walk
            // stops at it.
            route = unsafe { route.add(1) };
            // SAFETY: as above.
            let held = unsafe { *route };
            if held == SENTINEL {
                return routes;
            }
            routes.push(held);
        }
    }

    /// Starts every walk at the direct route, as a schedule without runs
    /// would, until it is rebuilt.
    #[cfg(test)]
    pub(super) fn start_walks_at_the_direct_route(&mut self) {
        let direct = self.direct();
        self.book.starts = [WalkStart::at_list(direct); WALK_STARTS];
    }

    /// Whether the routes are each level's scheduled probes of `levels` in
    /// query-position order, every run holds its routes in order, and every
    /// walk start is where [`Self::fill_starts`] puts it.
    #[cfg(test)]
    pub(super) fn addresses<T>(&self, levels: &[Level<T>]) -> bool {
        let book = &*self.book;
        // SAFETY: only called on slots the schedule's invariant initializes.
        let slot = |slot: usize| unsafe { self.slots()[slot].assume_init() };
        let of = |keep: &dyn Fn(usize) -> bool| -> Vec<PhiRoute> {
            self.routes()
                .iter()
                .filter(|route| keep(usize::from(route.level())))
                .copied()
                .collect()
        };
        let holds = |lead: usize, routes: &[PhiRoute]| {
            (lead + 1..)
                .zip(routes)
                .all(|(run, route)| slot(run) == *route)
                && slot(lead + 1 + routes.len()) == SENTINEL
        };
        let expected: Vec<(u128, u32, u64)> = {
            let mut expected: Vec<_> = levels
                .iter()
                .enumerate()
                .flat_map(|(level, region)| {
                    let level = u32::try_from(level).unwrap();
                    (u64::from(level == 0)..u64::from(region.scheduled_probes)).map(move |probe| {
                        let position =
                            probe::elastic_phi(u128::from(level) + 1, u128::from(probe) + 1)
                                .unwrap();
                        (position, level, probe)
                    })
                })
                .collect();
            expected.sort_unstable();
            expected
        };
        let start_of = |summary: SummaryBin| {
            let at = |slot: usize| self.slots()[slot].as_ptr().cast::<PhiRoute>();
            let group = book.layout.group_leads.and_then(|leads| {
                (0..GROUPS)
                    .find(|&group| summary == group_summary(group))
                    .map(|group| leads[group])
            });
            let level = (0..named_levels(book.levels))
                .find(|&level| lone_level_summary(book.levels, level) == Some(summary));
            if let Some(lead) = group {
                WalkStart::at_list(at(lead))
            } else if let Some(level) = level {
                WalkStart::at_run(at(book.layout.run_leads[level]))
            } else if summary == NO_LEVELS_OCCUPIED {
                WalkStart::at_run(at(book.layout.last - 1))
            } else {
                WalkStart::at_list(self.direct())
            }
        };
        book.levels == levels.len()
            && self.slots().len() == book.layout.last + 1
            && slot(0) == PhiRoute::direct(levels)
            && u64::from(self.direct_reach().0) == slot(0).reduction & u64::from(u32::MAX)
            && self.direct_reach().1 == slot(0).control()
            && self.direct_reach().2
                == levels
                    .first()
                    .map_or(ptr::null_mut(), |level| level.data_ptr.cast())
            && self.entry_origin == entry_origin(levels)
            && self.walk_reach(0).0 == self.entry_origin
            && self
                .routes()
                .iter()
                .map(|route| {
                    let (level, logical_probe_index) = route.coordinates();
                    let region = &levels[level as usize];
                    (*route == PhiRoute::new(level as usize, region, logical_probe_index))
                        .then_some((level, logical_probe_index))
                })
                .eq(expected
                    .iter()
                    .map(|&(_, level, probe)| Some((level, probe))))
            && holds(0, self.routes())
            && slot(book.layout.last) == SENTINEL
            && (0..named_levels(book.levels))
                .all(|level| holds(book.layout.run_leads[level], &of(&|of| of == level)))
            && book.layout.group_leads.is_none_or(|leads| {
                (0..GROUPS).all(|group| holds(leads[group], &of(&|of| in_group(group, of))))
            })
            && (SummaryBin::MIN..=SummaryBin::MAX)
                .all(|summary| self.walk_start(summary) == start_of(summary))
    }

    /// Whether a walk under the summary that leaves level zero alone open
    /// takes its start before its summary arrives.
    #[cfg(test)]
    pub(super) fn speculates(&self) -> bool {
        self.direct_reduction.cast_signed() >> SPECULATED_SHIFT
            == i64::from(LEVEL_ZERO_ALONE.cast_signed())
    }

    /// Levels that have runs.
    #[cfg(test)]
    pub(super) fn named_levels(&self) -> usize {
        named_levels(self.book.levels)
    }

    /// Whether the schedule gives its groups runs.
    #[cfg(test)]
    pub(super) fn has_group_runs(&self) -> bool {
        self.book.layout.group_leads.is_some()
    }
}
