use core::fmt;
use core::hash::Hash;
use core::iter::{Chain, FusedIterator};
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Sub, SubAssign};

use allocator_api2::alloc::Global;
use equivalent::Equivalent;

use crate::error::{TryBuildError, TryReserveError};
#[cfg(feature = "default-hasher")]
use crate::hasher::DefaultHashBuilder;
use crate::map::{self, TableBackend};
use crate::{EpochSnapshot, ReserveFraction};

/// Forward a family of [`HashSet`] constructors to the same-named
/// [`map::HashMap`] constructor. `-> Self` items wrap the map directly;
/// `-> Result<Self, TryBuildError>` items wrap the `Ok` value.
macro_rules! forward_constructors {
    () => {};
    (
        $(#[$attr:meta])*
        pub fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> Self;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        pub fn $name($($arg: $ty),*) -> Self {
            Self {
                map: map::HashMap::$name($($arg),*),
            }
        }
        forward_constructors! { $($rest)* }
    };
    (
        $(#[$attr:meta])*
        pub fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> Result<Self, TryBuildError>;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        pub fn $name($($arg: $ty),*) -> Result<Self, TryBuildError> {
            map::HashMap::$name($($arg),*).map(|map| Self { map })
        }
        forward_constructors! { $($rest)* }
    };
}

/// Declare a [`HashSet`] iterator that wraps map-level iterators.
///
/// Emits the struct, its `Iterator` impl from the given `next` and
/// `size_hint` bodies, and `FusedIterator`. An `@fold(self, init, f)` body
/// overrides `Iterator::fold`. `bounds [..]` lists extra
/// `where` clauses shared by every `Iterator`-dependent impl. Trailing flags
/// add `exact_size` (`len` forwards to the first field), `clone` (fieldwise,
/// requiring `P::Scan: Clone`), and either `debug_list` (prints the
/// remaining values from a clone) or `debug_view` (prints the remaining
/// values of the inner map iterator's `view`).
macro_rules! set_iter {
    (
        $(#[$attr:meta])*
        pub struct $name:ident<$($lt:lifetime,)? T, P> { $($field:ident: $fty:ty),+ $(,)? }
        $(bounds [$($bound:tt)*])?
        type Item = $item:ty;
        fn next(&mut $this:ident) $next:block
        fn size_hint(&$this_ref:ident) $size_hint:block
        $(@fold($fold_this:ident, $init:ident, $f:ident) $fold:block)?
        $($flag:ident)*
    ) => {
        $(#[$attr])*
        pub struct $name<$($lt,)? T, P: TableBackend<T, ()>> {
            $($field: $fty),+
        }

        impl<$($lt,)? T, P> Iterator for $name<$($lt,)? T, P>
        where
            P: TableBackend<T, ()>,
            $($($bound)*)?
        {
            type Item = $item;
            fn next(&mut $this) -> Option<$item> $next
            fn size_hint(&$this_ref) -> (usize, Option<usize>) $size_hint
            $(
                fn fold<B, F>($fold_this, $init: B, mut $f: F) -> B
                where
                    F: FnMut(B, $item) -> B,
                $fold
            )?
        }

        impl<$($lt,)? T, P> FusedIterator for $name<$($lt,)? T, P>
        where
            P: TableBackend<T, ()>,
            $($($bound)*)?
        {
        }

        set_iter!(@flags [$($flag)*] $name<$($lt,)? T, P> [$($($bound)*)?] { $($field),+ });
    };
    (@flags [] $($rest:tt)*) => {};
    (
        @flags [$flag:ident $($more:ident)*]
        $name:ident<$($lt:lifetime,)? T, P> [$($bound:tt)*] { $($field:ident),+ }
    ) => {
        set_iter!(@$flag $name<$($lt,)? T, P> [$($bound)*] { $($field),+ });
        set_iter!(@flags [$($more)*] $name<$($lt,)? T, P> [$($bound)*] { $($field),+ });
    };
    (@exact_size $name:ident<$($lt:lifetime,)? T, P> [$($bound:tt)*] { $first:ident $(, $rest:ident)* }) => {
        impl<$($lt,)? T, P> ExactSizeIterator for $name<$($lt,)? T, P>
        where
            P: TableBackend<T, ()>,
            $($bound)*
        {
            fn len(&self) -> usize {
                self.$first.len()
            }
        }
    };
    (@clone $name:ident<$($lt:lifetime,)? T, P> [$($bound:tt)*] { $($field:ident),+ }) => {
        impl<$($lt,)? T, P> Clone for $name<$($lt,)? T, P>
        where
            P: TableBackend<T, ()>,
            P::Scan: Clone,
        {
            fn clone(&self) -> Self {
                Self {
                    $($field: self.$field.clone()),+
                }
            }
        }
    };
    (@debug_list $name:ident<$($lt:lifetime,)? T, P> [$($bound:tt)*] { $($field:ident),+ }) => {
        impl<$($lt,)? T, P> fmt::Debug for $name<$($lt,)? T, P>
        where
            T: fmt::Debug,
            P: TableBackend<T, ()>,
            P::Scan: Clone,
            $($bound)*
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list().entries(self.clone()).finish()
            }
        }
    };
    (@debug_view $name:ident<$($lt:lifetime,)? T, P> [$($bound:tt)*] { $first:ident $(, $rest:ident)* }) => {
        impl<$($lt,)? T, P> fmt::Debug for $name<$($lt,)? T, P>
        where
            T: fmt::Debug,
            P: TableBackend<T, ()>,
            P::Scan: Clone,
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list()
                    .entries(self.$first.view().map(|(value, ())| value))
                    .finish()
            }
        }
    };
}

/// Use a table backend to store unique values.
pub struct HashSet<T, P: TableBackend<T, ()>> {
    map: map::HashMap<T, (), P>,
}

#[cfg(feature = "default-hasher")]
impl<T, P> HashSet<T, P>
where
    P: TableBackend<T, (), Hasher = DefaultHashBuilder, Alloc = Global>,
{
    forward_constructors! {
        /// Creates an empty set.
        #[must_use]
        pub fn new() -> Self;

        /// Creates an empty set with at least `capacity` slots.
        #[must_use]
        pub fn with_capacity(capacity: usize) -> Self;

        /// Creates an empty set with the exact dyadic `reserve`.
        ///
        /// # Panics
        /// Panics if the backend rejects `reserve` or allocation fails.
        #[must_use]
        pub fn with_reserve(reserve: ReserveFraction) -> Self;

        /// Creates an empty set with `capacity` and the exact dyadic `reserve`.
        ///
        /// # Panics
        /// Panics if the backend rejects the inputs or allocation fails.
        #[must_use]
        pub fn with_capacity_and_reserve(capacity: usize, reserve: ReserveFraction) -> Self;

        /// Fallible exact-reserve constructor.
        ///
        /// # Errors
        /// Returns [`TryBuildError`] for policy, capacity, or allocation failures.
        pub fn try_with_capacity_and_reserve(
            capacity: usize,
            reserve: ReserveFraction,
        ) -> Result<Self, TryBuildError>;

        /// Compatibility constructor for an exact dyadic `f64` reserve.
        ///
        /// # Panics
        /// Panics for non-dyadic input, unsupported reserve, or allocation failure.
        #[must_use]
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `with_reserve`"
        )]
        #[allow(deprecated)]
        pub fn with_reserve_fraction(reserve_fraction: f64) -> Self;

        /// Compatibility constructor for capacity and an exact dyadic `f64` reserve.
        ///
        /// # Panics
        /// Panics for non-dyadic input, unsupported reserve, or construction failure.
        #[must_use]
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `with_capacity_and_reserve`"
        )]
        #[allow(deprecated)]
        pub fn with_capacity_and_reserve_fraction(capacity: usize, reserve_fraction: f64) -> Self;

        /// Fallible compatibility constructor for an exact dyadic `f64` reserve.
        ///
        /// # Errors
        /// Returns [`TryBuildError`] for invalid input or construction failure.
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `try_with_capacity_and_reserve`"
        )]
        #[allow(deprecated)]
        pub fn try_with_capacity_and_reserve_fraction(
            capacity: usize,
            reserve_fraction: f64,
        ) -> Result<Self, TryBuildError>;
    }
}

impl<T, P> HashSet<T, P>
where
    P: TableBackend<T, (), Alloc = Global>,
{
    forward_constructors! {
        /// Creates an empty set that uses `hash_builder` to hash values.
        #[must_use]
        pub fn with_hasher(hash_builder: P::Hasher) -> Self;

        /// Creates an empty set with the given capacity and hasher.
        #[must_use]
        pub fn with_capacity_and_hasher(capacity: usize, hash_builder: P::Hasher) -> Self;

        /// Compatibility constructor for an exact dyadic `f64` reserve and hasher.
        ///
        /// # Panics
        /// Panics for non-dyadic input, unsupported reserve, or construction failure.
        #[must_use]
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `with_capacity_and_reserve_and_hasher`"
        )]
        #[allow(deprecated)]
        pub fn with_reserve_fraction_and_hasher(
            reserve_fraction: f64,
            hash_builder: P::Hasher,
        ) -> Self;

        /// Compatibility constructor for capacity, exact dyadic reserve, and hasher.
        ///
        /// # Panics
        /// Panics for non-dyadic input, unsupported reserve, or construction failure.
        #[must_use]
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `with_capacity_and_reserve_and_hasher`"
        )]
        #[allow(deprecated)]
        pub fn with_capacity_and_reserve_fraction_and_hasher(
            capacity: usize,
            reserve_fraction: f64,
            hash_builder: P::Hasher,
        ) -> Self;

        /// Creates an empty set with exact reserve and custom hasher.
        ///
        /// # Panics
        /// Panics if the backend rejects the inputs or allocation fails.
        #[must_use]
        pub fn with_capacity_and_reserve_and_hasher(
            capacity: usize,
            reserve: ReserveFraction,
            hash_builder: P::Hasher,
        ) -> Self;
    }
}

#[cfg(feature = "default-hasher")]
impl<T, P> HashSet<T, P>
where
    P: TableBackend<T, (), Hasher = DefaultHashBuilder>,
{
    forward_constructors! {
        /// Creates an empty set in the given allocator.
        #[must_use]
        pub fn new_in(alloc: P::Alloc) -> Self;

        /// Creates an empty set with the given capacity in the given allocator.
        #[must_use]
        pub fn with_capacity_in(capacity: usize, alloc: P::Alloc) -> Self;
    }
}

impl<T, P> HashSet<T, P>
where
    P: TableBackend<T, ()>,
{
    forward_constructors! {
        /// Compatibility constructor accepting an exact dyadic `f64` reserve.
        ///
        /// # Panics
        /// Panics for non-dyadic input, unsupported reserve, or construction failure.
        #[must_use]
        #[deprecated(
            since = "0.12.0",
            note = "convert with `ReserveFraction::try_from` and call `with_capacity_and_reserve_and_hasher_in`"
        )]
        #[allow(deprecated)]
        pub fn with_capacity_and_reserve_fraction_and_hasher_in(
            capacity: usize,
            reserve_fraction: f64,
            hash_builder: P::Hasher,
            alloc: P::Alloc,
        ) -> Self;

        /// Full exact constructor: capacity, reserve, hasher, and allocator.
        ///
        /// # Panics
        /// Panics if the backend rejects the inputs or allocation fails.
        #[must_use]
        pub fn with_capacity_and_reserve_and_hasher_in(
            capacity: usize,
            reserve: ReserveFraction,
            hash_builder: P::Hasher,
            alloc: P::Alloc,
        ) -> Self;

        /// Fallible full exact constructor.
        ///
        /// # Errors
        /// Returns [`TryBuildError`] for policy, capacity, or allocation failures.
        pub fn try_with_capacity_and_reserve_and_hasher_in(
            capacity: usize,
            reserve: ReserveFraction,
            hash_builder: P::Hasher,
            alloc: P::Alloc,
        ) -> Result<Self, TryBuildError>;
    }

    /// Reference to the set's allocator.
    #[must_use]
    pub fn allocator(&self) -> &P::Alloc {
        self.map.allocator()
    }

    /// Reference to the set's [`core::hash::BuildHasher`].
    #[must_use]
    pub fn hasher(&self) -> &P::Hasher {
        self.map.hasher()
    }

    /// Number of values in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the set contains no values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Maximum values before the next automatic resize.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.map.capacity()
    }

    /// Returns the exact reserve fraction fixed for the current epoch.
    #[must_use]
    pub fn reserve_fraction(&self) -> ReserveFraction {
        self.map.reserve_fraction()
    }

    /// Returns the current allocation epoch.
    #[must_use]
    pub fn epoch(&self) -> EpochSnapshot {
        self.map.epoch()
    }

    /// Reserves room for at least `additional` more values.
    ///
    /// # Panics
    ///
    /// Panics if the new capacity overflows `usize`.
    pub fn reserve(&mut self, additional: usize) {
        self.map.reserve(additional);
    }

    /// Fallible [`reserve`](Self::reserve).
    ///
    /// # Errors
    ///
    /// Returns [`TryReserveError`] on capacity overflow or allocator failure.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.map.try_reserve(additional)
    }

    /// Shrinks capacity to fit the current length.
    pub fn shrink_to_fit(&mut self) {
        self.map.shrink_to_fit();
    }

    /// Shrinks capacity toward `min_capacity`.
    pub fn shrink_to(&mut self, min_capacity: usize) {
        self.map.shrink_to(min_capacity);
    }

    /// Removes all values, keeping allocated capacity.
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// Borrowing iterator over the set's values, in arbitrary order.
    pub fn iter(&self) -> Iter<'_, T, P> {
        Iter {
            inner: self.map.keys(),
        }
    }

    /// Clears the set, returning every value as an iterator. Keeps the
    /// allocated memory for reuse.
    ///
    /// The set is empty as soon as this returns. Dropping the iterator drops
    /// the values it has not yielded; leaking it leaks them and the
    /// allocation, and leaves the set empty and usable.
    pub fn drain(&mut self) -> Drain<'_, T, P> {
        Drain {
            inner: self.map.drain(),
        }
    }

    /// Removes and yields values for which `f` returns `true`. Retains the
    /// rest, and retains any unvisited values if the iterator is dropped early.
    pub fn extract_if<F>(&mut self, f: F) -> ExtractIf<'_, T, P, F>
    where
        F: FnMut(&T) -> bool,
    {
        ExtractIf {
            scan: map::ExtractScan::new(&mut self.map),
            pred: f,
        }
    }
}

#[allow(clippy::inline_always)]
impl<T, P> HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    // `contains`, `get`, `insert`, `remove` and `take` are each three
    // functions, as the map's keyed methods are: the body in a forced-inline
    // `*_in_place`, that body as a function to call in `*_by_call`, and the
    // public function, forced inline, picking by the backend's
    // `LOOKUP_IN_CALLER`. A backend that looks up in the caller then does
    // so through the set as well.

    /// Returns `true` if the set contains a value equal to `value`.
    #[must_use]
    #[inline(always)]
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        if P::LOOKUP_IN_CALLER {
            self.contains_in_place(value)
        } else {
            self.contains_by_call(value)
        }
    }

    #[inline(always)]
    fn contains_in_place<Q>(&self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.map.contains_key(value)
    }

    fn contains_by_call<Q>(&self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.contains_in_place(value)
    }

    /// Returns a reference to the value equal to `value`, if any.
    #[must_use]
    #[inline(always)]
    pub fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        if P::LOOKUP_IN_CALLER {
            self.get_in_place(value)
        } else {
            self.get_by_call(value)
        }
    }

    #[inline(always)]
    fn get_in_place<Q>(&self, value: &Q) -> Option<&T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.map.get_key_value(value).map(|(k, ())| k)
    }

    fn get_by_call<Q>(&self, value: &Q) -> Option<&T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.get_in_place(value)
    }

    /// Inserts `value` if absent, then returns a reference to the stored value.
    pub fn get_or_insert(&mut self, value: T) -> &T {
        match self.map.entry(value) {
            map::Entry::Occupied(entry) => entry.into_key(),
            map::Entry::Vacant(entry) => entry.insert_entry(()).into_key(),
        }
    }

    /// Returns the stored value equal to `value`, inserting `f(value)`
    /// first if absent.
    pub fn get_or_insert_with<Q, F>(&mut self, value: &Q, f: F) -> &T
    where
        Q: Hash + Equivalent<T> + ?Sized,
        F: FnOnce(&Q) -> T,
    {
        self.map.get_or_insert_key_with(value, (), f)
    }

    /// Inserts `value`. Returns `true` if it was newly added.
    #[inline(always)]
    pub fn insert(&mut self, value: T) -> bool {
        if P::LOOKUP_IN_CALLER {
            self.insert_in_place(value)
        } else {
            self.insert_by_call(value)
        }
    }

    #[inline(always)]
    fn insert_in_place(&mut self, value: T) -> bool {
        self.map.insert(value, ()).is_none()
    }

    fn insert_by_call(&mut self, value: T) -> bool {
        self.insert_in_place(value)
    }

    /// Inserts `value`, replacing and returning any equal existing value.
    pub fn replace(&mut self, value: T) -> Option<T> {
        self.map.replace_key(value, ())
    }

    /// Removes the value equal to `value`. Returns whether it was present.
    #[inline(always)]
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        if P::LOOKUP_IN_CALLER {
            self.remove_in_place(value)
        } else {
            self.remove_by_call(value)
        }
    }

    #[inline(always)]
    fn remove_in_place<Q>(&mut self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.map.remove(value).is_some()
    }

    fn remove_by_call<Q>(&mut self, value: &Q) -> bool
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.remove_in_place(value)
    }

    /// Removes and returns the value equal to `value`, if any.
    #[inline(always)]
    pub fn take<Q>(&mut self, value: &Q) -> Option<T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        if P::LOOKUP_IN_CALLER {
            self.take_in_place(value)
        } else {
            self.take_by_call(value)
        }
    }

    #[inline(always)]
    fn take_in_place<Q>(&mut self, value: &Q) -> Option<T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.map.remove_entry(value).map(|(k, ())| k)
    }

    fn take_by_call<Q>(&mut self, value: &Q) -> Option<T>
    where
        Q: Hash + Equivalent<T> + ?Sized,
    {
        self.take_in_place(value)
    }

    /// Retains only the values for which `f` returns `true`.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&T) -> bool,
    {
        self.map.retain(|value, ()| f(value));
    }

    /// Gets the [`Entry`] for `value` for in-place manipulation.
    pub fn entry(&mut self, value: T) -> Entry<'_, T, P> {
        match self.map.entry(value) {
            map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry { inner: entry }),
            map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry { inner: entry }),
        }
    }

    /// Visits the values present in `self` but not in `other`.
    pub fn difference<'a>(&'a self, other: &'a Self) -> Difference<'a, T, P> {
        Difference {
            iter: self.iter(),
            other,
        }
    }

    /// Visits the values present in either `self` or `other` but not both.
    pub fn symmetric_difference<'a>(&'a self, other: &'a Self) -> SymmetricDifference<'a, T, P> {
        SymmetricDifference {
            iter: self.difference(other).chain(other.difference(self)),
        }
    }

    /// Visits the values present in both `self` and `other`.
    pub fn intersection<'a>(&'a self, other: &'a Self) -> Intersection<'a, T, P> {
        // Iterate the smaller set and probe the larger, minimizing membership
        // lookups when sizes differ.
        let (smaller, larger) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };
        Intersection {
            iter: smaller.iter(),
            other: larger,
        }
    }

    /// Visits the values present in either `self` or `other`.
    pub fn union<'a>(&'a self, other: &'a Self) -> Union<'a, T, P> {
        // Iterate the larger set in full and only the difference of the
        // smaller one, minimizing membership lookups.
        let (smaller, larger) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };
        Union {
            iter: larger.iter().chain(smaller.difference(larger)),
        }
    }

    /// Returns `true` if `self` and `other` share no values.
    #[must_use]
    pub fn is_disjoint(&self, other: &Self) -> bool {
        self.intersection(other).next().is_none()
    }

    /// Returns `true` if every value in `self` is also in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.len() <= other.len() && self.iter().all(|value| other.contains(value))
    }

    /// Returns `true` if every value in `other` is also in `self`.
    #[must_use]
    pub fn is_superset(&self, other: &Self) -> bool {
        other.is_subset(self)
    }
}

impl<T, P> Default for HashSet<T, P>
where
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    fn default() -> Self {
        Self::with_hasher(P::Hasher::default())
    }
}

impl<T, P> Clone for HashSet<T, P>
where
    T: Clone,
    P: TableBackend<T, ()>,
    P::Hasher: Clone,
{
    fn clone(&self) -> Self {
        Self {
            map: self.map.clone(),
        }
    }
}

impl<T, P> fmt::Debug for HashSet<T, P>
where
    T: fmt::Debug,
    P: TableBackend<T, ()>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<T, P> PartialEq for HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|value| other.contains(value))
    }
}

impl<T, P> Eq for HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
}

impl<T, P> FromIterator<T> for HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut set = Self::with_hasher(P::Hasher::default());
        set.extend(iter);
        set
    }
}

impl<T, P, const N: usize> From<[T; N]> for HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    fn from(arr: [T; N]) -> Self {
        arr.into_iter().collect()
    }
}

impl<T, P> Extend<T> for HashSet<T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        self.map.extend(iter.into_iter().map(|value| (value, ())));
    }
}

impl<'a, T, P> Extend<&'a T> for HashSet<T, P>
where
    T: 'a + Eq + Hash + Copy,
    P: TableBackend<T, ()>,
{
    fn extend<I: IntoIterator<Item = &'a T>>(&mut self, iter: I) {
        self.extend(iter.into_iter().copied());
    }
}

impl<'a, T, P> IntoIterator for &'a HashSet<T, P>
where
    P: TableBackend<T, ()>,
{
    type Item = &'a T;
    type IntoIter = Iter<'a, T, P>;
    fn into_iter(self) -> Iter<'a, T, P> {
        self.iter()
    }
}

impl<T, P> IntoIterator for HashSet<T, P>
where
    P: TableBackend<T, ()>,
{
    type Item = T;
    type IntoIter = IntoIter<T, P>;
    fn into_iter(self) -> IntoIter<T, P> {
        IntoIter {
            inner: self.map.into_iter(),
        }
    }
}

impl<T, P> BitOr<&HashSet<T, P>> for &HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    type Output = HashSet<T, P>;
    fn bitor(self, rhs: &HashSet<T, P>) -> HashSet<T, P> {
        self.union(rhs).cloned().collect()
    }
}

impl<T, P> BitAnd<&HashSet<T, P>> for &HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    type Output = HashSet<T, P>;
    fn bitand(self, rhs: &HashSet<T, P>) -> HashSet<T, P> {
        self.intersection(rhs).cloned().collect()
    }
}

impl<T, P> BitXor<&HashSet<T, P>> for &HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    type Output = HashSet<T, P>;
    fn bitxor(self, rhs: &HashSet<T, P>) -> HashSet<T, P> {
        self.symmetric_difference(rhs).cloned().collect()
    }
}

impl<T, P> Sub<&HashSet<T, P>> for &HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, (), Alloc = Global>,
    P::Hasher: Default,
{
    type Output = HashSet<T, P>;
    fn sub(self, rhs: &HashSet<T, P>) -> HashSet<T, P> {
        self.difference(rhs).cloned().collect()
    }
}

impl<T, P> BitOrAssign<&HashSet<T, P>> for HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, ()>,
{
    fn bitor_assign(&mut self, rhs: &HashSet<T, P>) {
        for value in rhs {
            self.get_or_insert_with(value, T::clone);
        }
    }
}

impl<T, P> BitAndAssign<&HashSet<T, P>> for HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, ()>,
{
    fn bitand_assign(&mut self, rhs: &HashSet<T, P>) {
        self.retain(|value| rhs.contains(value));
    }
}

impl<T, P> BitXorAssign<&HashSet<T, P>> for HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, ()>,
{
    fn bitxor_assign(&mut self, rhs: &HashSet<T, P>) {
        for value in rhs {
            if !self.remove(value) {
                self.insert(value.clone());
            }
        }
    }
}

impl<T, P> SubAssign<&HashSet<T, P>> for HashSet<T, P>
where
    T: Eq + Hash + Clone,
    P: TableBackend<T, ()>,
{
    fn sub_assign(&mut self, rhs: &HashSet<T, P>) {
        if rhs.len() < self.len() {
            for value in rhs {
                self.remove(value);
            }
        } else {
            self.retain(|value| !rhs.contains(value));
        }
    }
}

// ---------------------------------------------------------------------------
// Iterators
// ---------------------------------------------------------------------------

set_iter! {
    /// Borrowing iterator over [`HashSet`] values.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct Iter<'a, T, P> { inner: map::Keys<'a, T, (), P> }
    type Item = &'a T;
    fn next(&mut self) {
        self.inner.next()
    }
    fn size_hint(&self) {
        self.inner.size_hint()
    }
    exact_size clone debug_list
}

set_iter! {
    /// Consuming iterator over [`HashSet`] values.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct IntoIter<T, P> { inner: map::IntoIter<T, (), P> }
    type Item = T;
    fn next(&mut self) {
        self.inner.next().map(|(value, ())| value)
    }
    fn size_hint(&self) {
        self.inner.size_hint()
    }
    exact_size debug_view
}

set_iter! {
    /// Draining iterator over [`HashSet`] values.
    pub struct Drain<'a, T, P> { inner: map::Drain<'a, T, (), P> }
    type Item = T;
    fn next(&mut self) {
        self.inner.next().map(|(value, ())| value)
    }
    fn size_hint(&self) {
        self.inner.size_hint()
    }
    @fold(self, init, f) {
        self.inner.fold(init, |acc, (value, ())| f(acc, value))
    }
    exact_size debug_view
}

/// Iterator yielding the extracted values of a [`HashSet`].
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct ExtractIf<'a, T, P: TableBackend<T, ()>, F> {
    scan: map::ExtractScan<'a, T, (), P>,
    pred: F,
}

impl<T, P, F> Iterator for ExtractIf<'_, T, P, F>
where
    P: TableBackend<T, ()>,
    F: FnMut(&T) -> bool,
{
    type Item = T;
    fn next(&mut self) -> Option<T> {
        let pred = &mut self.pred;
        self.scan
            .next_matching(|value, ()| pred(value))
            .map(|(value, ())| value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, None)
    }
}

impl<T, P, F> FusedIterator for ExtractIf<'_, T, P, F>
where
    P: TableBackend<T, ()>,
    F: FnMut(&T) -> bool,
{
}

impl<T, P: TableBackend<T, ()>, F> fmt::Debug for ExtractIf<'_, T, P, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractIf").finish_non_exhaustive()
    }
}

/// Advances `iter` to the next value whose membership in `other` equals
/// `present`. Shared filter behind [`Difference`] and [`Intersection`].
fn next_by_membership<'a, T, P>(
    iter: &mut Iter<'a, T, P>,
    other: &HashSet<T, P>,
    present: bool,
) -> Option<&'a T>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    iter.find(|value| other.contains(*value) == present)
}

set_iter! {
    /// Iterator over the difference of two [`HashSet`]s.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct Difference<'a, T, P> { iter: Iter<'a, T, P>, other: &'a HashSet<T, P> }
    bounds [T: Eq + Hash]
    type Item = &'a T;
    fn next(&mut self) {
        next_by_membership(&mut self.iter, self.other, false)
    }
    fn size_hint(&self) {
        (0, self.iter.size_hint().1)
    }
    clone debug_list
}

set_iter! {
    /// Iterator over the intersection of two [`HashSet`]s.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct Intersection<'a, T, P> { iter: Iter<'a, T, P>, other: &'a HashSet<T, P> }
    bounds [T: Eq + Hash]
    type Item = &'a T;
    fn next(&mut self) {
        next_by_membership(&mut self.iter, self.other, true)
    }
    fn size_hint(&self) {
        (0, self.iter.size_hint().1)
    }
    clone debug_list
}

set_iter! {
    /// Iterator over the symmetric difference of two [`HashSet`]s.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct SymmetricDifference<'a, T, P> {
        iter: Chain<Difference<'a, T, P>, Difference<'a, T, P>>,
    }
    bounds [T: Eq + Hash]
    type Item = &'a T;
    fn next(&mut self) {
        self.iter.next()
    }
    fn size_hint(&self) {
        self.iter.size_hint()
    }
    clone debug_list
}

set_iter! {
    /// Iterator over the union of two [`HashSet`]s.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub struct Union<'a, T, P> { iter: Chain<Iter<'a, T, P>, Difference<'a, T, P>> }
    bounds [T: Eq + Hash]
    type Item = &'a T;
    fn next(&mut self) {
        self.iter.next()
    }
    fn size_hint(&self) {
        self.iter.size_hint()
    }
    clone debug_list
}

// ---------------------------------------------------------------------------
// Entry API
// ---------------------------------------------------------------------------

/// A view into a single [`HashSet`] entry.
pub enum Entry<'a, T, P: TableBackend<T, ()>> {
    /// Value already present.
    Occupied(OccupiedEntry<'a, T, P>),
    /// Value absent.
    Vacant(VacantEntry<'a, T, P>),
}

/// View of an occupied [`HashSet`] entry.
pub struct OccupiedEntry<'a, T, P: TableBackend<T, ()>> {
    inner: map::OccupiedEntry<'a, T, (), P>,
}

/// View of a vacant [`HashSet`] entry.
pub struct VacantEntry<'a, T, P: TableBackend<T, ()>> {
    inner: map::VacantEntry<'a, T, (), P>,
}

impl<'a, T, P> Entry<'a, T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    /// Ensures the value is present, returning the occupied entry.
    pub fn insert(self) -> OccupiedEntry<'a, T, P> {
        match self {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(entry) => entry.insert(),
        }
    }

    /// Ensures the value is present.
    pub fn or_insert(self) {
        if let Entry::Vacant(entry) = self {
            entry.insert();
        }
    }

    /// Reference to the entry's value.
    #[must_use]
    pub fn get(&self) -> &T {
        match self {
            Entry::Occupied(entry) => entry.get(),
            Entry::Vacant(entry) => entry.get(),
        }
    }
}

impl<T, P> OccupiedEntry<'_, T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    /// Reference to the value in the entry.
    #[must_use]
    pub fn get(&self) -> &T {
        self.inner.key()
    }

    /// Removes the value from the set and returns it.
    pub fn remove(self) -> T {
        self.inner.remove_entry().0
    }
}

impl<'a, T, P> VacantEntry<'a, T, P>
where
    T: Eq + Hash,
    P: TableBackend<T, ()>,
{
    /// Reference to the value that would be inserted.
    #[must_use]
    pub fn get(&self) -> &T {
        self.inner.key()
    }

    /// Takes ownership of the value without inserting it.
    pub fn into_value(self) -> T {
        self.inner.into_key()
    }

    /// Inserts the value and returns the resulting occupied entry.
    pub fn insert(self) -> OccupiedEntry<'a, T, P> {
        OccupiedEntry {
            inner: self.inner.insert_entry(()),
        }
    }
}

impl<T, P> fmt::Debug for OccupiedEntry<'_, T, P>
where
    T: fmt::Debug + Eq + Hash,
    P: TableBackend<T, ()>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OccupiedEntry")
            .field("value", self.get())
            .finish()
    }
}

impl<T, P> fmt::Debug for VacantEntry<'_, T, P>
where
    T: fmt::Debug + Eq + Hash,
    P: TableBackend<T, ()>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VacantEntry").field(self.get()).finish()
    }
}

impl<T, P> fmt::Debug for Entry<'_, T, P>
where
    T: fmt::Debug + Eq + Hash,
    P: TableBackend<T, ()>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Occupied(entry) => f.debug_tuple("Entry").field(entry).finish(),
            Entry::Vacant(entry) => f.debug_tuple("Entry").field(entry).finish(),
        }
    }
}

#[cfg(test)]
mod tests;
