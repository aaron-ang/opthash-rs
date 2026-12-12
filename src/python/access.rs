//! Access to a collection's table across Python calls: critical sections,
//! borrows given up before Python code runs, and the search that settles a
//! comparison a table left undecided.

use std::iter;

use pyo3::PyClass;
use pyo3::prelude::*;
use pyo3::pyclass::boolean_struct::False;
use pyo3::type_object::PyTypeCheck;
use pyo3::types::PyDict;

use super::interop;
use super::key::{self, HashKind, HashedAny, ProbeKey, Quiet, SameObject};
use crate::map::{HashMap, TableBackend};
use crate::set::HashSet;

/// The `HashedAny` tables behind the Python collections.
pub(super) trait StoredKey {
    /// The stored key a lookup of `key` matches.
    fn stored_key(&self, key: &HashedAny) -> Option<&HashedAny>;
    /// Whether a lookup of `key` matches a stored key.
    fn contains(&self, key: &HashedAny) -> bool;
    /// Whether `key`'s very object is stored.
    fn holds(&self, key: &HashedAny) -> bool;
    fn keys(&self) -> impl Iterator<Item = &HashedAny>;
    /// Clone every entry into the empty `dst`. The keys are distinct, so
    /// comparisons left undecided read correctly as unequal.
    fn copy_into(&self, dst: &mut Self, py: Python);
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
}

pub(super) type MapTable<P> = HashMap<HashedAny, Py<PyAny>, P>;

pub(super) type SetTable<P> = HashSet<HashedAny, P>;

impl<P: TableBackend<HashedAny, Py<PyAny>>> StoredKey for MapTable<P> {
    fn stored_key(&self, key: &HashedAny) -> Option<&HashedAny> {
        self.get_key_value(key).map(|(k, _)| k)
    }

    fn contains(&self, key: &HashedAny) -> bool {
        self.contains_key(key)
    }

    fn holds(&self, key: &HashedAny) -> bool {
        self.contains_key(&SameObject(key))
    }

    fn keys(&self) -> impl Iterator<Item = &HashedAny> {
        self.keys()
    }

    fn copy_into(&self, dst: &mut Self, py: Python) {
        for (k, v) in self {
            dst.insert(k.clone_with_py(py), v.clone_ref(py));
        }
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}

impl<P: TableBackend<HashedAny, ()>> StoredKey for SetTable<P> {
    fn stored_key(&self, key: &HashedAny) -> Option<&HashedAny> {
        self.get(key)
    }

    fn contains(&self, key: &HashedAny) -> bool {
        self.contains(key)
    }

    fn holds(&self, key: &HashedAny) -> bool {
        self.contains(&SameObject(key))
    }

    fn keys(&self) -> impl Iterator<Item = &HashedAny> {
        self.iter()
    }

    fn copy_into(&self, dst: &mut Self, py: Python) {
        for value in self {
            dst.insert(value.clone_with_py(py));
        }
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}

/// A map pyclass whose key set and values are both versioned.
pub(super) trait VersionedMap: Keyed {
    /// Changes whenever a key is added or removed or a value replaced.
    fn version(&self) -> (u64, u64);
}

/// A Python collection's state: its table and the generation counter that
/// changes with its key set. Implemented by `define_collection!`.
pub(super) trait Keyed {
    type Table: StoredKey;
    fn table(&self) -> &Self::Table;
    fn table_mut(&mut self) -> &mut Self::Table;
    fn generation(&self) -> u64;
    /// Invalidate active iterator snapshots. Call after every change to the
    /// key set.
    fn bump(&mut self);
}

/// Run `f` inside `ob`'s critical section. A free-threaded build serializes
/// operations on one collection this way, as it does for `dict`, so threads
/// sharing it wait for each other instead of failing to borrow it. A no-op
/// on a GIL build.
///
/// Take it before any borrow: a thread that blocks inside a critical section
/// suspends it, and a borrow held across that would fail in the next thread.
pub(super) fn locked<T, R>(ob: &Bound<'_, T>, f: impl FnOnce() -> R) -> R {
    pyo3::sync::critical_section::with_critical_section(ob.as_any(), f)
}

/// Whether an operation on a `T` holds `other`'s lock while it reads it:
/// another `T`, which it borrows, or a `dict`, `set` or `frozenset`, whose
/// table it walks as `dict.update` and `set.update` walk one. Any other
/// operand locks itself as each call reads it.
///
/// The operand's lock is taken in one section with the receiver's, never
/// nested in it: a nested section that blocks resumes without the outer
/// one, which would leave the receiver unlocked while it is borrowed.
pub(super) fn shares_lock<T: PyTypeCheck>(other: &Bound<'_, PyAny>) -> bool {
    other.is_instance_of::<T>() || other.is_instance_of::<PyDict>() || interop::is_any_set(other)
}

/// [`locked`] over `slf` and, if it [shares the lock](shares_lock),
/// `other`, for an operation reading both.
pub(super) fn locked_with<T: PyTypeCheck, R>(
    slf: &Bound<'_, T>,
    other: &Bound<'_, PyAny>,
    f: impl FnOnce() -> R,
) -> R {
    if shares_lock::<T>(other) {
        pyo3::sync::critical_section::with_critical_section2(slf.as_any(), other, f)
    } else {
        locked(slf, f)
    }
}

/// [`locked`] on `other` if it [shares the lock](shares_lock) of a `T`,
/// else `f()`, for an operation reading it into a collection no other
/// thread can reach.
pub(super) fn locked_peer<T: PyTypeCheck, R>(other: &Bound<'_, PyAny>, f: impl FnOnce() -> R) -> R {
    if shares_lock::<T>(other) {
        locked(other, f)
    } else {
        f()
    }
}

/// `len(ob)`, read inside its critical section.
pub(super) fn locked_len<C: PyClass + Keyed>(ob: &Bound<C>) -> PyResult<usize> {
    locked(ob, || Ok(ob.try_borrow()?.table().len()))
}

/// Empty `ob` with `drain`. Dropping an entry can run `__del__`, so the
/// drained entries drop with the borrow released.
pub(super) fn locked_clear<C: PyClass<Frozen = False> + Keyed, E>(
    ob: &Bound<C>,
    drain: impl FnOnce(&mut C) -> E,
) -> PyResult<()> {
    locked(ob, || {
        let mut me = ob.try_borrow_mut()?;
        let entries = drain(&mut me);
        me.bump();
        drop(me);
        drop(entries);
        Ok(())
    })
}

/// Hash `key`, then run `op` on `ob` through a [`Reader`] inside `ob`'s
/// critical section.
pub(super) fn read_key<C: PyClass + Keyed, R>(
    ob: &Bound<C>,
    key: &Bound<PyAny>,
    op: impl FnOnce(&mut Reader<'_, '_, C>, &HashedAny, Python) -> PyResult<R>,
) -> PyResult<R> {
    let probe = ProbeKey::from_bound(key)?;
    locked(ob, || op(&mut Reader::new(ob), probe.as_key(), key.py()))
}

/// [`read_key`] through a [`Writer`].
pub(super) fn write_key<C: PyClass<Frozen = False> + Keyed, R>(
    ob: &Bound<C>,
    key: &Bound<PyAny>,
    op: impl FnOnce(&mut Writer<'_, '_, C>, &HashedAny, Python) -> PyResult<R>,
) -> PyResult<R> {
    let probe = ProbeKey::from_bound(key)?;
    locked(ob, || op(&mut Writer::new(ob), probe.as_key(), key.py()))
}

/// Read access to the collection an operation works on, for an operation
/// that may run Python code between table accesses.
pub(super) trait Read {
    type Coll: Keyed;
    fn read<R>(&mut self, f: impl FnOnce(&Self::Coll) -> R) -> PyResult<R>;
    /// Give up any borrow before running Python code, which may touch the
    /// collection.
    fn release(&mut self);
}

/// [`Read`] plus write access.
pub(super) trait Write: Read {
    fn write<R>(&mut self, f: impl FnOnce(&mut Self::Coll) -> R) -> PyResult<R>;
}

/// Shared access to a Python collection, borrowed on first use and held
/// until [`Read::release`] or drop.
pub(super) struct Reader<'a, 'py, C: PyClass> {
    obj: &'a Bound<'py, C>,
    guard: Option<PyRef<'py, C>>,
}

impl<'a, 'py, C: PyClass> Reader<'a, 'py, C> {
    pub(super) fn new(obj: &'a Bound<'py, C>) -> Self {
        Self { obj, guard: None }
    }
}

impl<C: PyClass + Keyed> Read for Reader<'_, '_, C> {
    type Coll = C;

    #[inline]
    fn read<R>(&mut self, f: impl FnOnce(&C) -> R) -> PyResult<R> {
        if self.guard.is_none() {
            self.guard = Some(self.obj.try_borrow()?);
        }
        Ok(f(self.guard.as_ref().expect("borrowed above")))
    }

    #[inline]
    fn release(&mut self) {
        self.guard = None;
    }
}

/// Exclusive access to a Python collection, borrowed on first use and held
/// until [`Read::release`] or drop.
pub(super) struct Writer<'a, 'py, C: PyClass<Frozen = False>> {
    obj: &'a Bound<'py, C>,
    guard: Option<PyRefMut<'py, C>>,
}

impl<'a, 'py, C: PyClass<Frozen = False>> Writer<'a, 'py, C> {
    pub(super) fn new(obj: &'a Bound<'py, C>) -> Self {
        Self { obj, guard: None }
    }

    #[inline]
    pub(super) fn guard(&mut self) -> PyResult<&mut PyRefMut<'py, C>> {
        if self.guard.is_none() {
            self.guard = Some(self.obj.try_borrow_mut()?);
        }
        Ok(self.guard.as_mut().expect("borrowed above"))
    }
}

impl<C: PyClass<Frozen = False> + Keyed> Read for Writer<'_, '_, C> {
    type Coll = C;

    #[inline]
    fn read<R>(&mut self, f: impl FnOnce(&C) -> R) -> PyResult<R> {
        Ok(f(self.guard()?))
    }

    #[inline]
    fn release(&mut self) {
        self.guard = None;
    }
}

impl<C: PyClass<Frozen = False> + Keyed> Write for Writer<'_, '_, C> {
    #[inline]
    fn write<R>(&mut self, f: impl FnOnce(&mut C) -> R) -> PyResult<R> {
        Ok(f(self.guard()?))
    }
}

/// Access to a collection no Python code can reach, such as one being built
/// for a result.
pub(super) struct Private<'a, C>(pub(super) &'a mut C);

impl<C: Keyed> Read for Private<'_, C> {
    type Coll = C;

    #[inline]
    fn read<R>(&mut self, f: impl FnOnce(&C) -> R) -> PyResult<R> {
        Ok(f(self.0))
    }

    #[inline]
    fn release(&mut self) {}
}

impl<C: Keyed> Write for Private<'_, C> {
    #[inline]
    fn write<R>(&mut self, f: impl FnOnce(&mut C) -> R) -> PyResult<R> {
        Ok(f(self.0))
    }
}

/// Hash `ob` for an operation on the collection behind `acc`, giving up its
/// borrow first unless hashing `ob` runs no Python code.
#[inline]
pub(super) fn probe_key<'a>(acc: &mut impl Read, ob: &'a Bound<PyAny>) -> PyResult<ProbeKey<'a>> {
    // `str` and `int` keys are the common case; skip the full type scan.
    let common = matches!(HashedAny::detect_kind(ob), HashKind::Str | HashKind::Int);
    if !common && !key::is_quiet(ob, key::QUIET_DEPTH) {
        acc.release();
    }
    ProbeKey::from_bound(ob)
}

/// The key of the collection behind `acc` equal to `probe`, found as `dict`
/// finds it: each stored key a lookup of `probe` compares, in lookup order,
/// by identity and then `stored == probe`. Those comparisons run with no
/// borrow held. The search restarts from the beginning when a comparison
/// removes the key it compared; keys a comparison adds are compared after
/// the rest, so a key added equal to `probe` is still found. Unlike `dict`,
/// a comparison that only rebuilds the table does not restart the search.
#[cold]
pub(super) fn resolve<A: Read>(
    acc: &mut A,
    probe: &HashedAny,
    py: Python,
) -> PyResult<Option<HashedAny>> {
    resolve_with(acc, probe, py, false)
}

/// [`resolve`], except that with `equal_wins` a key found equal is the
/// answer even if its comparison removed it, as `set.add` decides.
#[cold]
pub(super) fn resolve_with<A: Read>(
    acc: &mut A,
    probe: &HashedAny,
    py: Python,
    equal_wins: bool,
) -> PyResult<Option<HashedAny>> {
    // Keys found unequal since the last restart, held so no new key reuses
    // their address.
    let mut unequal: Vec<Bound<PyAny>> = Vec::new();
    'search: loop {
        let stored = acc.read(|c| key::candidates(py, probe, || c.table().stored_key(probe)))?;
        acc.release();
        let fresh: Vec<Py<PyAny>> = stored
            .into_iter()
            .filter(|key| unequal.iter().all(|seen| seen.as_ptr() != key.as_ptr()))
            .collect();
        if fresh.is_empty() {
            return Ok(None);
        }
        for key in fresh {
            let equal = key::same_or_equal(key.bind(py), &probe.obj_borrowed(py))?;
            // A candidate has `probe`'s hash: only equal hashes are compared.
            let key = probe.with_same_hash(key.into_bound(py));
            if equal && equal_wins {
                return Ok(Some(key));
            }
            let held = acc.read(|c| c.table().holds(&key))?;
            acc.release();
            if !held {
                unequal.clear();
                continue 'search;
            }
            if equal {
                return Ok(Some(key));
            }
            unequal.push(key.obj_borrowed(py).to_owned());
        }
    }
}

/// Run `op` with the stored key [`resolve`] finds for `probe`, searching
/// again if that key is gone by the time `op` runs.
#[cold]
pub(super) fn read_resolved<A: Read, R>(
    acc: &mut A,
    probe: &HashedAny,
    py: Python,
    mut op: impl FnMut(&A::Coll, Option<&HashedAny>) -> R,
) -> PyResult<R> {
    loop {
        let found = resolve(acc, probe, py)?;
        let done = acc.read(|c| match &found {
            Some(key) if !c.table().holds(key) => None,
            found => Some(op(c, found.as_ref())),
        })?;
        if let Some(done) = done {
            return Ok(done);
        }
    }
}

/// [`read_resolved`] for an `op` that changes the collection.
#[cold]
pub(super) fn write_resolved<A: Write, R>(
    acc: &mut A,
    probe: &HashedAny,
    py: Python,
    mut op: impl FnMut(&mut A::Coll, Option<&HashedAny>) -> R,
) -> PyResult<R> {
    loop {
        let found = resolve(acc, probe, py)?;
        let done = acc.write(|c| match &found {
            Some(key) if !c.table().holds(key) => None,
            found => Some(op(c, found.as_ref())),
        })?;
        if let Some(done) = done {
            return Ok(done);
        }
    }
}

/// Apply `settle` to each of `items` until one returns `false`, which means
/// it left a comparison undecided and changed nothing; return that item and
/// the rest, owned by `own`, for the caller to finish with no borrow held.
pub(super) fn settle_prefix<T, O>(
    mut items: impl Iterator<Item = T>,
    mut settle: impl FnMut(&T) -> bool,
    own: impl FnMut(T) -> O,
) -> Vec<O> {
    while let Some(item) = items.next() {
        if !settle(&item) {
            return iter::once(item).chain(items).map(own).collect();
        }
    }
    Vec::new()
}

/// Whether the collection behind `acc` holds `key`.
pub(super) fn contains<A: Read>(acc: &mut A, key: &HashedAny, py: Python) -> PyResult<bool> {
    let quiet = Quiet::begin();
    let found = acc.read(|c| c.table().contains(key))?;
    if !quiet.undecided() {
        return Ok(found);
    }
    Ok(resolve(acc, key, py)?.is_some())
}

/// Copies keys that are already distinct, such as a `dict`'s, into an empty
/// collection without comparing them. That holds only while the collection
/// has no keys but the copied ones; once Python code has changed it, each
/// key must go through the full insert instead.
pub(super) struct DistinctCopy(Option<u64>);

impl DistinctCopy {
    /// Start a copy into `c`, which takes the fast path only while empty.
    pub(super) fn start<C: Keyed>(c: &C) -> Self {
        Self(c.table().is_empty().then(|| c.generation()))
    }

    /// Copy one key into `c` with `insert` and return `true`, or return
    /// `false` if `c` has changed since and the key needs a full insert.
    pub(super) fn insert<C: Keyed>(
        &mut self,
        c: &mut C,
        insert: impl FnOnce(&mut C::Table),
    ) -> bool {
        if self.0 != Some(c.generation()) {
            self.0 = None;
            return false;
        }
        insert(c.table_mut());
        c.bump();
        self.0 = Some(c.generation());
        true
    }
}
