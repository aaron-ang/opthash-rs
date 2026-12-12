#![cfg(feature = "python")]
// Raw-pointer casts in pyo3 macro expansions. Per-fn `#[allow]` doesn't reach
// the generated wrapper, so suppression must be file-level.
#![allow(clippy::ptr_as_ptr, clippy::borrow_as_ptr, clippy::ref_as_ptr)]

use std::cell::RefCell;
use std::hash::{Hash, Hasher};
use std::iter;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicUsize, Ordering};

use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::pyclass::boolean_struct::False;
use pyo3::sync::PyOnceLock;
use pyo3::type_object::PyTypeCheck;
use pyo3::types::{
    PyBool, PyDict, PyFrozenSet, PyIterator, PyList, PySet, PyString, PyTuple, PyType,
};
use pyo3::{Borrowed, PyClass};

use crate::map::{HashMap, TableBackend};
use crate::set::HashSet;
use crate::{
    ElasticHashMap, ElasticHashSet, Equivalent, FunnelHashMap, FunnelHashSet, ReserveFraction,
};

fn parse_reserve(reserve_exponent: Option<u32>) -> PyResult<ReserveFraction> {
    if let Some(reserve_exponent) = reserve_exponent {
        return ReserveFraction::from_exponent(reserve_exponent)
            .map_err(|error| PyValueError::new_err(error.to_string()));
    }
    Ok(ReserveFraction::DEFAULT)
}

fn validate_funnel_reserve(reserve_exponent: Option<u32>) -> PyResult<ReserveFraction> {
    let reserve = parse_reserve(reserve_exponent)?;
    if reserve.exponent() < 3 {
        return Err(PyValueError::new_err(
            "Funnel reserve must be at most 1/8 (reserve_exponent >= 3)",
        ));
    }
    Ok(reserve)
}

fn missing_key(key: &Bound<PyAny>) -> PyErr {
    PyKeyError::new_err(key.clone().unbind())
}

/// Type tag packed into `HashedAny::tagged`'s low bits so `PartialEq` skips
/// `Py_TYPE` re-dispatch for str/str and int/int compares.
#[derive(Debug, PartialEq, Eq)]
#[repr(usize)]
enum HashKind {
    Other = 0,
    Str = 1,
    Int = 2,
}

/// Tag mask packing a [`HashKind`] into a `PyObject*` pointer. `CPython`
/// aligns object headers to at least 8 bytes, so the low 3 bits are
/// reliably zero — we use 2 of them.
const KIND_MASK: usize = 0b11;

/// Owning hashable wrapper for a `Py<PyAny>` map key. Caches `__hash__`
/// and tag-packs `HashKind` into the pointer's low 2 bits; 16B on 64-bit.
struct HashedAny {
    /// `PyObject*` OR'd with `HashKind`. `Drop` calls `Py_DECREF` on the masked pointer.
    tagged: NonNull<ffi::PyObject>,
    /// Cached `__hash__` result.
    hash: isize,
}

// SAFETY: matches `Py<PyAny>` — atomic refcount, derefs only under `Python::attach`.
unsafe impl Send for HashedAny {}
// SAFETY: as above; `&HashedAny` derefs the object only under `Python::attach`.
unsafe impl Sync for HashedAny {}

const _: () = assert!(std::mem::size_of::<HashedAny>() == 2 * std::mem::size_of::<usize>());

impl HashedAny {
    /// Tag-pack `obj` with `kind`. No refcount change. Panics on null `obj` or
    /// non-zero `KIND_MASK` bits — both guaranteed by `CPython` for any
    /// `PyObject*` sourced from a live `Bound::as_ptr()`.
    #[inline]
    fn pack(obj: *mut ffi::PyObject, kind: HashKind) -> NonNull<ffi::PyObject> {
        assert!(!obj.is_null(), "PyObject pointer must be non-null");
        // Runtime (not debug) assert: silent pointer corruption is worse than
        // one extra cmp+jne in this cold path.
        assert_eq!(
            obj as usize & KIND_MASK,
            0,
            "PyObject* low bits must be zero for tag packing"
        );
        // `obj` non-null (asserted above) + ORing tag bits keeps it non-null.
        NonNull::new(((obj as usize) | (kind as usize)) as *mut ffi::PyObject)
            .expect("tagged PyObject* non-null")
    }

    #[inline]
    fn detect_kind(ob: &Bound<PyAny>) -> HashKind {
        // SAFETY: `Bound` always holds a valid `PyObject*`.
        unsafe {
            let ty = ffi::Py_TYPE(ob.as_ptr());
            if ty == &raw mut ffi::PyUnicode_Type {
                HashKind::Str
            } else if ty == &raw mut ffi::PyLong_Type {
                HashKind::Int
            } else {
                HashKind::Other
            }
        }
    }

    /// Take over `ob` as a key whose `__hash__` is known to be `hash`.
    fn with_hash(ob: Bound<PyAny>, hash: isize) -> Self {
        let kind = Self::detect_kind(&ob);
        Self {
            tagged: Self::pack(ob.into_ptr(), kind),
            hash,
        }
    }

    /// Refcount-bumping clone. Reuses cached hash and tag.
    fn clone_with_py(&self, _py: Python) -> Self {
        // SAFETY: we hold a strong ref to `obj_ptr()`; GIL held.
        unsafe { ffi::Py_INCREF(self.obj_ptr()) };
        Self {
            tagged: self.tagged,
            hash: self.hash,
        }
    }

    /// The key object, taking over this wrapper's strong ref.
    fn into_obj(self, py: Python) -> Py<PyAny> {
        let this = ManuallyDrop::new(self);
        // SAFETY: we own one strong ref, which `ManuallyDrop` keeps `Drop`
        // from releasing, so the new `Py` takes it over.
        unsafe { Bound::from_owned_ptr(py, this.obj_ptr()) }.unbind()
    }

    /// Object pointer with tag bits stripped.
    #[inline]
    fn obj_ptr(&self) -> *mut ffi::PyObject {
        ((self.tagged.as_ptr() as usize) & !KIND_MASK) as *mut ffi::PyObject
    }

    /// Decoded `HashKind`. Exhaustive arms (not catch-all) so a new variant
    /// can't silently alias `Other`.
    #[inline]
    fn kind(&self) -> HashKind {
        match (self.tagged.as_ptr() as usize) & KIND_MASK {
            x if x == HashKind::Other as usize => HashKind::Other,
            x if x == HashKind::Str as usize => HashKind::Str,
            x if x == HashKind::Int as usize => HashKind::Int,
            // SAFETY: `KIND_MASK == 0b11` and every `HashKind` discriminant
            // in [0, 3] has an arm above. A new variant overlapping the
            // mask must add an arm here.
            _ => unsafe { std::hint::unreachable_unchecked() },
        }
    }

    /// Borrowed handle (no refcount bump).
    #[inline]
    fn obj_borrowed<'a, 'py>(&'a self, py: Python<'py>) -> Borrowed<'a, 'py, PyAny> {
        // SAFETY: we own a strong ref; `'a` keeps it live.
        unsafe { Borrowed::from_ptr(py, self.obj_ptr()) }
    }

    /// Fresh owned `Py<PyAny>` (bumps refcount).
    #[inline]
    fn obj_clone_ref(&self, py: Python) -> Py<PyAny> {
        // SAFETY: we own a strong ref; `to_owned()` bumps it.
        unsafe { Borrowed::from_ptr(py, self.obj_ptr()) }
            .to_owned()
            .unbind()
    }
}

impl Drop for HashedAny {
    fn drop(&mut self) {
        // `Py_DECREF` needs the GIL — per-slot attach matches `Py<T>::drop`.
        Python::attach(|_py| {
            // SAFETY: we own one strong ref to the masked pointer.
            unsafe { ffi::Py_DECREF(self.obj_ptr()) };
        });
    }
}

/// Borrow-only key wrapper for non-owning lookups. Wraps a `HashedAny` in
/// `ManuallyDrop` so no refcount bump or `Py_DECREF` happens; the `'a` borrow
/// of the source `Bound` keeps the object live for the probe's lifetime.
struct ProbeKey<'a> {
    inner: ManuallyDrop<HashedAny>,
    _borrow: PhantomData<&'a PyAny>,
}

impl<'a> ProbeKey<'a> {
    /// Borrow `ob`'s `PyObject*` and cached hash without bumping refcount.
    /// The probe borrows `ob`, so the borrow checker keeps it from outliving
    /// the live object — no `unsafe` at the call site.
    fn from_bound(ob: &'a Bound<PyAny>) -> PyResult<Self> {
        let hash = ob.hash()?;
        let kind = HashedAny::detect_kind(ob);
        let tagged = HashedAny::pack(ob.as_ptr(), kind);
        Ok(Self {
            inner: ManuallyDrop::new(HashedAny { tagged, hash }),
            _borrow: PhantomData,
        })
    }

    fn as_key(&self) -> &HashedAny {
        &self.inner
    }
}

impl Hash for HashedAny {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_isize(self.hash);
    }
}

impl PartialEq for HashedAny {
    /// Decides equality without running Python code: hash mismatch, pointer
    /// identity, a kind-tagged fast path (str/str via UTF-8 bytes, int/int via
    /// `PyLong_AsLongLongAndOverflow`), then a rich compare of two
    /// [quiet](is_quiet) objects. Any other pair is left [undecided](Quiet)
    /// and reads as unequal; [`resolve`] compares such pairs with no borrow
    /// held.
    fn eq(&self, other: &Self) -> bool {
        if self.hash != other.hash {
            return false;
        }
        if self.obj_ptr() == other.obj_ptr() {
            return true;
        }
        let sk = self.kind();
        let ok = other.kind();
        Python::attach(|py| {
            // Direct UTF-8 compare bypasses PyObject_RichCompareBool dispatch.
            if sk == HashKind::Str
                && ok == HashKind::Str
                && let Ok(sa) = self.obj_borrowed(py).cast::<PyString>()
                && let Ok(sb) = other.obj_borrowed(py).cast::<PyString>()
                && let Ok(x) = sa.to_str()
                && let Ok(y) = sb.to_str()
            {
                return x == y;
            }
            // Int/int: try `c_longlong` direct compare; fall through to rich
            // compare only when both sides overflow in the same direction.
            if sk == HashKind::Int && ok == HashKind::Int {
                let mut ovf_a: std::ffi::c_int = 0;
                let mut ovf_b: std::ffi::c_int = 0;
                // SAFETY: kind tag guarantees both are PyLong.
                let a =
                    unsafe { ffi::PyLong_AsLongLongAndOverflow(self.obj_ptr(), &raw mut ovf_a) };
                // SAFETY: as above.
                let b =
                    unsafe { ffi::PyLong_AsLongLongAndOverflow(other.obj_ptr(), &raw mut ovf_b) };
                if ovf_a == 0 && ovf_b == 0 {
                    return a == b;
                }
                if ovf_a != ovf_b {
                    return false;
                }
            }
            let (a, b) = (self.obj_borrowed(py), other.obj_borrowed(py));
            if is_quiet(&a, QUIET_DEPTH)
                && is_quiet(&b, QUIET_DEPTH)
                && let Ok(equal) = same_or_equal(&a, &b)
            {
                return equal;
            }
            undecided(self, other);
            false
        })
    }
}

impl Eq for HashedAny {}

/// Nesting depth to which [`is_quiet`] looks into tuples.
const QUIET_DEPTH: u32 = 2;

/// `true` if hashing `ob`, or comparing it with another quiet object, runs no
/// Python code: `ob` is a [plain scalar](is_plain_scalar), or an exact
/// `tuple` of quiet objects nested at most `depth` deep.
fn is_quiet(ob: &Bound<PyAny>, depth: u32) -> bool {
    is_plain_scalar(ob)
        || (depth > 0
            && ob
                .cast_exact::<PyTuple>()
                .is_ok_and(|t| t.iter_borrowed().all(|item| is_quiet(&item, depth - 1))))
}

/// Count of key comparisons left undecided because deciding them would run
/// Python code. Bumps from other threads cost only a needless slow path.
static UNDECIDED: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// While [`candidates`] runs a lookup on this thread, both objects of
    /// each comparison it leaves undecided.
    static COLLECTING: RefCell<Option<Vec<*mut ffi::PyObject>>> = const { RefCell::new(None) };
}

#[cold]
fn undecided(a: &HashedAny, b: &HashedAny) {
    UNDECIDED.fetch_add(1, Ordering::Relaxed);
    COLLECTING.with_borrow_mut(|objs| {
        if let Some(objs) = objs {
            objs.extend([a.obj_ptr(), b.obj_ptr()]);
        }
    });
}

/// Whether a table operation left a comparison undecided: `begin` before it,
/// `undecided` after. An undecided operation is undone and retried through
/// [`resolve`], which runs those comparisons in Python.
#[derive(Clone, Copy)]
struct Quiet(usize);

impl Quiet {
    #[inline]
    fn begin() -> Self {
        Self(UNDECIDED.load(Ordering::Relaxed))
    }

    #[inline]
    fn undecided(self) -> bool {
        UNDECIDED.load(Ordering::Relaxed) != self.0
    }
}

/// The stored keys a lookup of `probe` left undecided, in lookup order, then
/// the key it matched. `lookup` runs the lookup on a borrowed table, which
/// keeps every key it reaches alive until the references are taken here.
fn candidates<'t>(
    py: Python,
    probe: &HashedAny,
    lookup: impl FnOnce() -> Option<&'t HashedAny>,
) -> Vec<Py<PyAny>> {
    COLLECTING.set(Some(Vec::new()));
    let matched = lookup();
    let undecided = COLLECTING.take().unwrap_or_default();
    let mut keys: Vec<Py<PyAny>> = Vec::new();
    let stored = undecided.into_iter().filter(|&obj| obj != probe.obj_ptr());
    for obj in stored.chain(matched.map(HashedAny::obj_ptr)) {
        if keys.iter().all(|key| key.as_ptr() != obj) {
            // SAFETY: `obj` is a key of the table `lookup` searched, which
            // is still borrowed, so it is alive; the GIL is held.
            keys.push(unsafe { Borrowed::from_ptr(py, obj) }.to_owned().unbind());
        }
    }
    keys
}

/// A lookup key that matches only the stored key that is this very object,
/// so finding it compares no keys.
struct SameObject<'a>(&'a HashedAny);

impl Hash for SameObject<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Equivalent<HashedAny> for SameObject<'_> {
    fn equivalent(&self, key: &HashedAny) -> bool {
        key.obj_ptr() == self.0.obj_ptr()
    }
}

/// The `HashedAny` tables behind the Python collections.
trait StoredKey {
    /// The stored key a lookup of `key` matches.
    fn stored_key(&self, key: &HashedAny) -> Option<&HashedAny>;
    /// Whether `key`'s very object is stored.
    fn holds(&self, key: &HashedAny) -> bool;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
}

type MapTable<P> = HashMap<HashedAny, Py<PyAny>, P>;
type SetTable<P> = HashSet<HashedAny, P>;

impl<P: TableBackend<HashedAny, Py<PyAny>>> StoredKey for MapTable<P> {
    fn stored_key(&self, key: &HashedAny) -> Option<&HashedAny> {
        self.get_key_value(key).map(|(k, _)| k)
    }

    fn holds(&self, key: &HashedAny) -> bool {
        self.contains_key(&SameObject(key))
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

    fn holds(&self, key: &HashedAny) -> bool {
        self.contains(&SameObject(key))
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}

/// A map pyclass whose key set and values are both versioned.
trait VersionedMap: Keyed {
    /// Changes whenever a key is added or removed or a value replaced.
    fn version(&self) -> (u64, u64);
}

/// A Python collection's state: its table and the generation counter that
/// changes with its key set. Implemented by [`define_pyclass_state!`].
trait Keyed {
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
fn locked<T, R>(ob: &Bound<'_, T>, f: impl FnOnce() -> R) -> R {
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
fn shares_lock<T: PyTypeCheck>(other: &Bound<'_, PyAny>) -> bool {
    other.is_instance_of::<T>()
        || other.is_instance_of::<PyDict>()
        || other.is_instance_of::<PySet>()
        || other.is_instance_of::<PyFrozenSet>()
}

/// [`locked`] over `slf` and, if it [shares the lock](shares_lock),
/// `other`, for an operation reading both.
fn locked_with<T: PyTypeCheck, R>(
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
fn locked_peer<T: PyTypeCheck, R>(other: &Bound<'_, PyAny>, f: impl FnOnce() -> R) -> R {
    if shares_lock::<T>(other) {
        locked(other, f)
    } else {
        f()
    }
}

/// Read access to the collection an operation works on, for an operation
/// that may run Python code between table accesses.
trait Read {
    type Coll: Keyed;
    fn read<R>(&mut self, f: impl FnOnce(&Self::Coll) -> R) -> PyResult<R>;
    /// Give up any borrow before running Python code, which may touch the
    /// collection.
    fn release(&mut self);
}

/// [`Read`] plus write access.
trait Write: Read {
    fn write<R>(&mut self, f: impl FnOnce(&mut Self::Coll) -> R) -> PyResult<R>;
}

/// Shared access to a Python collection, borrowed on first use and held
/// until [`Read::release`] or drop.
struct Reader<'a, 'py, C: PyClass> {
    obj: &'a Bound<'py, C>,
    guard: Option<PyRef<'py, C>>,
}

impl<'a, 'py, C: PyClass> Reader<'a, 'py, C> {
    fn new(obj: &'a Bound<'py, C>) -> Self {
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
struct Writer<'a, 'py, C: PyClass<Frozen = False>> {
    obj: &'a Bound<'py, C>,
    guard: Option<PyRefMut<'py, C>>,
}

impl<'a, 'py, C: PyClass<Frozen = False>> Writer<'a, 'py, C> {
    fn new(obj: &'a Bound<'py, C>) -> Self {
        Self { obj, guard: None }
    }

    #[inline]
    fn guard(&mut self) -> PyResult<&mut PyRefMut<'py, C>> {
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
struct Private<'a, C>(&'a mut C);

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
fn probe_key<'a>(acc: &mut impl Read, ob: &'a Bound<PyAny>) -> PyResult<ProbeKey<'a>> {
    // `str` and `int` keys are the common case; skip the full type scan.
    let common = matches!(HashedAny::detect_kind(ob), HashKind::Str | HashKind::Int);
    if !common && !is_quiet(ob, QUIET_DEPTH) {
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
fn resolve<A: Read>(acc: &mut A, probe: &HashedAny, py: Python) -> PyResult<Option<HashedAny>> {
    resolve_with(acc, probe, py, false)
}

/// [`resolve`], except that with `equal_wins` a key found equal is the
/// answer even if its comparison removed it, as `set.add` decides.
#[cold]
fn resolve_with<A: Read>(
    acc: &mut A,
    probe: &HashedAny,
    py: Python,
    equal_wins: bool,
) -> PyResult<Option<HashedAny>> {
    // Keys found unequal since the last restart, held so no new key reuses
    // their address.
    let mut unequal: Vec<Bound<PyAny>> = Vec::new();
    'search: loop {
        let stored = acc.read(|c| candidates(py, probe, || c.table().stored_key(probe)))?;
        acc.release();
        let fresh: Vec<Py<PyAny>> = stored
            .into_iter()
            .filter(|key| unequal.iter().all(|seen| seen.as_ptr() != key.as_ptr()))
            .collect();
        if fresh.is_empty() {
            return Ok(None);
        }
        for key in fresh {
            let equal = same_or_equal(key.bind(py), &probe.obj_borrowed(py))?;
            // A candidate has `probe`'s hash: only equal hashes are compared.
            let key = HashedAny::with_hash(key.into_bound(py), probe.hash);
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
fn read_resolved<A: Read, R>(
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
fn write_resolved<A: Write, R>(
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
fn settle_prefix<T, O>(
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

// Single-key map operations, as `dict` performs them. Each first runs on the
// table without running Python code; if that leaves a comparison undecided it
// changes nothing, and the operation runs again through `resolve`.

/// Whether the map behind `acc` holds `key`.
fn map_contains<P, A>(acc: &mut A, key: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Read<Coll: Keyed<Table = MapTable<P>>>,
{
    let quiet = Quiet::begin();
    let found = acc.read(|m| m.table().contains_key(key))?;
    if !quiet.undecided() {
        return Ok(found);
    }
    Ok(resolve(acc, key, py)?.is_some())
}

/// The value the map behind `acc` holds for `key`.
fn map_get<P, A>(acc: &mut A, key: &HashedAny, py: Python) -> PyResult<Option<Py<PyAny>>>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Read<Coll: Keyed<Table = MapTable<P>>>,
{
    let quiet = Quiet::begin();
    let found = acc.read(|m| m.table().get(key).map(|v| v.clone_ref(py)))?;
    if !quiet.undecided() {
        return Ok(found);
    }
    read_resolved(acc, key, py, |m, stored| {
        m.table().get(&SameObject(stored?)).map(|v| v.clone_ref(py))
    })
}

/// [`map_insert`] without running Python code; `None` if that would.
#[inline]
fn map_insert_quiet<P, M>(m: &mut M, key: &HashedAny, value: &Bound<PyAny>) -> Option<bool>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    M: Keyed<Table = MapTable<P>>,
{
    let quiet = Quiet::begin();
    let replaced = m
        .table_mut()
        .insert(key.clone_with_py(value.py()), value.clone().unbind());
    if quiet.undecided() {
        undo_insert(m.table_mut(), key, replaced);
        return None;
    }
    let new = replaced.is_none();
    if new {
        m.bump();
    }
    Some(new)
}

/// Undo an insert of `key` that left a comparison undecided: remove the entry
/// it added, or restore the value it replaced. Looking `key` up repeats the
/// insert's comparisons, which run no Python code, so it reaches the entry the
/// insert replaced.
#[cold]
fn undo_insert<P: TableBackend<HashedAny, Py<PyAny>>>(
    table: &mut MapTable<P>,
    key: &HashedAny,
    replaced: Option<Py<PyAny>>,
) {
    match replaced {
        None => drop(table.remove(&SameObject(key))),
        Some(old) => {
            if let Some(value) = table.get_mut(key) {
                *value = old;
            }
        }
    }
}

/// Map `key` to `value` in the map behind `acc`: replace the value of the
/// stored key equal to `key`, else insert a clone of `key`. Returns whether
/// the key was new.
fn map_insert<P, A>(acc: &mut A, key: &HashedAny, value: &Bound<PyAny>) -> PyResult<bool>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    if let Some(new) = acc.write(|m| map_insert_quiet(m, key, value))? {
        return Ok(new);
    }
    let py = value.py();
    write_resolved(acc, key, py, |m, stored| {
        if let Some(stored) = stored {
            if let Some(slot) = m.table_mut().get_mut(&SameObject(stored)) {
                *slot = value.clone().unbind();
            }
            return false;
        }
        // The stored keys the insert compares were found unequal to `key`.
        m.table_mut()
            .insert(key.clone_with_py(py), value.clone().unbind());
        m.bump();
        true
    })
}

/// Remove `key`'s entry from the map behind `acc` and return its value.
fn map_remove<P, A>(acc: &mut A, key: &HashedAny, py: Python) -> PyResult<Option<Py<PyAny>>>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let quiet = acc.write(|m| {
        let quiet = Quiet::begin();
        let removed = m
            .table_mut()
            .remove_entry_confirmed(key, || !quiet.undecided())
            .ok()?;
        if removed.is_some() {
            m.bump();
        }
        Some(removed.map(|(_, value)| value))
    })?;
    if let Some(removed) = quiet {
        return Ok(removed);
    }
    write_resolved(acc, key, py, |m, stored| {
        let (_, value) = m.table_mut().remove_entry(&SameObject(stored?))?;
        m.bump();
        Some(value)
    })
}

/// `key`'s value in the map behind `acc`, first inserting `key` with
/// `default` if absent.
fn map_setdefault<P, A>(acc: &mut A, key: &HashedAny, default: &Bound<PyAny>) -> PyResult<Py<PyAny>>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let py = default.py();
    let insert = |m: &mut A::Coll| {
        m.table_mut()
            .insert(key.clone_with_py(py), default.clone().unbind());
        m.bump();
        default.clone().unbind()
    };
    let quiet = acc.write(|m| {
        let quiet = Quiet::begin();
        let current = m.table().get(key).map(|v| v.clone_ref(py));
        if quiet.undecided() {
            return None;
        }
        Some(current.unwrap_or_else(|| insert(m)))
    })?;
    if let Some(value) = quiet {
        return Ok(value);
    }
    write_resolved(acc, key, py, |m, stored| {
        match stored.and_then(|stored| m.table().get(&SameObject(stored))) {
            Some(value) => value.clone_ref(py),
            None => insert(m),
        }
    })
}

// Single-key set operations, structured like the map operations above.

/// Whether the set behind `acc` holds `value`.
fn set_contains<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Read<Coll: Keyed<Table = SetTable<P>>>,
{
    let quiet = Quiet::begin();
    let found = acc.read(|s| s.table().contains(value))?;
    if !quiet.undecided() {
        return Ok(found);
    }
    Ok(resolve(acc, value, py)?.is_some())
}

/// [`set_add`] without running Python code; `None` if that would.
#[inline]
fn set_add_quiet<P, S>(s: &mut S, value: &HashedAny, py: Python) -> Option<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>>,
{
    let quiet = Quiet::begin();
    let inserted = s.table_mut().insert(value.clone_with_py(py));
    if quiet.undecided() {
        if inserted {
            s.table_mut().remove(&SameObject(value));
        }
        return None;
    }
    if inserted {
        s.bump();
    }
    Some(inserted)
}

/// Insert a clone of `value` into the set behind `acc` unless it holds an
/// equal element; return whether it was inserted.
fn set_add<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>>>,
{
    if let Some(inserted) = acc.write(|s| set_add_quiet(s, value, py))? {
        return Ok(inserted);
    }
    if resolve_with(acc, value, py, true)?.is_some() {
        return Ok(false);
    }
    acc.write(|s| {
        s.table_mut().insert(value.clone_with_py(py));
        s.bump();
        true
    })
}

/// [`set_discard`] without running Python code; `None` if that would.
#[inline]
fn set_discard_quiet<P, S>(s: &mut S, value: &HashedAny) -> Option<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>>,
{
    let quiet = Quiet::begin();
    let removed = s
        .table_mut()
        .take_confirmed(value, || !quiet.undecided())
        .ok()?
        .is_some();
    if removed {
        s.bump();
    }
    Some(removed)
}

/// Remove the element equal to `value` from the set behind `acc`; return
/// whether there was one.
fn set_discard<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>>>,
{
    if let Some(removed) = acc.write(|s| set_discard_quiet(s, value))? {
        return Ok(removed);
    }
    write_resolved(acc, value, py, |s, stored| {
        let removed =
            stored.is_some_and(|stored| s.table_mut().take(&SameObject(stored)).is_some());
        if removed {
            s.bump();
        }
        removed
    })
}

// Backend-generic map operations, over any `Write` access to a map.

/// Clone every entry of `src` into the empty `dst`. Its keys are distinct,
/// so comparisons left undecided read correctly as unequal.
fn map_copy_into<P: TableBackend<HashedAny, Py<PyAny>>>(
    dst: &mut MapTable<P>,
    src: &MapTable<P>,
    py: Python,
) {
    for (k, v) in src {
        dst.insert(k.clone_with_py(py), v.clone_ref(py));
    }
}

/// Insert every entry of the map `peer` into the map behind `acc`, which must
/// not be `peer`.
fn map_merge<P, A>(acc: &mut A, peer: &Bound<A::Coll>, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>> + PyClass>,
{
    let rest = {
        let peer = peer.try_borrow()?;
        let src = peer.table();
        acc.write(|m| {
            if m.table().is_empty() {
                map_copy_into(m.table_mut(), src, py);
                if !src.is_empty() {
                    m.bump();
                }
                return Vec::new();
            }
            m.table_mut().reserve(src.len());
            settle_prefix(
                src.iter(),
                |(k, v)| map_insert_quiet(m, k, v.bind(py)).is_some(),
                |(k, v)| (k.clone_with_py(py), v.clone_ref(py)),
            )
        })?
    };
    for (k, v) in rest {
        map_insert(acc, &k, v.bind(py))?;
    }
    Ok(())
}

/// Copies keys that are already distinct, such as a `dict`'s, into an empty
/// collection without comparing them. That holds only while the collection
/// has no keys but the copied ones; once Python code has changed it, each
/// key must go through the full insert instead.
struct DistinctCopy(Option<u64>);

impl DistinctCopy {
    /// Start a copy into `c`, which takes the fast path only while empty.
    fn start<C: Keyed>(c: &C) -> Self {
        Self(c.table().is_empty().then(|| c.generation()))
    }

    /// Copy one key into `c` with `insert` and return `true`, or return
    /// `false` if `c` has changed since and the key needs a full insert.
    fn insert<C: Keyed>(&mut self, c: &mut C, insert: impl FnOnce(&mut C::Table)) -> bool {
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

/// Insert `k: v` into the map behind `acc`, hashing `k` first.
fn map_put<P, A>(acc: &mut A, k: &Bound<PyAny>, v: &Bound<PyAny>) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let key = probe_key(acc, k)?;
    map_insert(acc, key.as_key(), v).map(drop)
}

/// Insert every entry of `dict` into the map behind `acc`. Like
/// `dict.update`, raises if a comparison changes `dict`: from 3.13 its size,
/// before that [an added entry](update_stops_at_added).
fn map_put_dict<P, A>(acc: &mut A, dict: &LockedDict) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let len = dict.0.len();
    // Before 3.13, `dict.update` raises once an entry is added to `dict`;
    // from 3.13, once its size changes.
    let end = update_stops_at_added(dict.0.py()).then(|| dict.end());
    let mut copy = acc.write(|m| {
        m.table_mut().reserve(len);
        DistinctCopy::start(m)
    })?;
    let mut pos = 0;
    while let Some((k, v)) = dict.next(&mut pos) {
        let key = probe_key(acc, &k)?;
        let copied = acc.write(|m| {
            copy.insert(m, |table| {
                table.insert(key.as_key().clone_with_py(v.py()), v.clone().unbind());
            })
        })?;
        if !copied {
            map_insert(acc, key.as_key(), &v)?;
        }
        let mutated = match end {
            Some(end) => dict.has_entry_from(end),
            None => dict.0.len() != len,
        };
        if mutated {
            return Err(PyRuntimeError::new_err("dict mutated during update"));
        }
    }
    Ok(())
}

/// Whether the running interpreter is at least `version`. The version is
/// cached in a std `OnceLock`: a `PyOnceLock` would detach the thread on
/// first use, suspending the caller's critical sections while a borrow is
/// held, and reading the version runs no Python code.
fn python_at_least(py: Python, version: (u8, u8, u8)) -> bool {
    static RUNNING: std::sync::OnceLock<(u8, u8, u8)> = std::sync::OnceLock::new();
    *RUNNING.get_or_init(|| {
        let v = py.version_info();
        (v.major, v.minor, v.patch)
    }) >= version
}

/// Whether this Python's `dict.update` stops at an entry added to its
/// operand, as before 3.13, rather than at a change in its size. Those
/// versions compare its entry count, which the limited API hides, so an
/// entry past the old end stands in for it. The two disagree once entries
/// are deleted or the table rebuilt: a key added then removed goes unseen,
/// and a rebuild can move an entry past the old end without a new one.
fn update_stops_at_added(py: Python) -> bool {
    !python_at_least(py, (3, 13, 0))
}

/// `other` as a `dict` if `dict.update` reads its table: a `dict` whose
/// type keeps `dict`'s `__iter__`. Any other mapping is read through
/// `keys()`.
fn plain_dict<'a, 'py>(other: &'a Bound<'py, PyAny>) -> Option<&'a Bound<'py, PyDict>> {
    let dict = other.cast::<PyDict>().ok()?;
    if dict.is_exact_instance_of::<PyDict>() {
        return Some(dict);
    }
    // SAFETY: both types are live, and `Py_tp_iter` is a valid slot.
    let same_iter = unsafe {
        ffi::PyType_GetSlot(dict.get_type().as_type_ptr(), ffi::Py_tp_iter)
            == ffi::PyType_GetSlot(&raw mut ffi::PyDict_Type, ffi::Py_tp_iter)
    };
    same_iter.then_some(dict)
}

/// Apply `dict.update` semantics to the map behind `acc`: a map of its own
/// type, then `PyDict`, `keys()` mapping, `(k, v)` iterable, and `kwargs`.
/// `other` must not be the map itself.
fn map_update<P, A>(
    acc: &mut A,
    other: Option<&Bound<PyAny>>,
    kwargs: Option<&Bound<PyDict>>,
    py: Python,
) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>> + PyClass>,
{
    if let Some(other) = other {
        if let Ok(peer) = other.cast::<A::Coll>() {
            map_merge(acc, peer, py)?;
        } else if let Some(dict) = plain_dict(other) {
            map_put_dict(acc, &LockedDict(dict))?;
        } else if other.hasattr("keys")? {
            if let Ok(hint) = other.len() {
                acc.write(|m| m.table_mut().reserve(hint))?;
            }
            acc.release();
            for k in other.call_method0("keys")?.try_iter()? {
                let k = k?;
                let v = other.get_item(&k)?;
                map_put(acc, &k, &v)?;
                acc.release();
            }
        } else {
            // A `set` iterator's lock could suspend the receiver's, so the
            // borrow is given up before each item.
            let per_item = locks_per_item(other);
            if let Ok(hint) = other.len() {
                acc.write(|m| m.table_mut().reserve(hint))?;
            }
            let mut items = other.try_iter()?;
            loop {
                if per_item {
                    acc.release();
                }
                let Some(item) = items.next() else { break };
                let item = item?;
                if !item.is_exact_instance_of::<PyTuple>() {
                    acc.release();
                }
                let len = item.len().map_err(|_| {
                    PyValueError::new_err("update sequence elements must be 2-tuples")
                })?;
                if len != 2 {
                    return Err(PyValueError::new_err(
                        "update sequence elements must be 2-tuples",
                    ));
                }
                map_put(acc, &item.get_item(0)?, &item.get_item(1)?)?;
            }
        }
    }
    if let Some(kwargs) = kwargs {
        map_put_dict(acc, &LockedDict(kwargs))?;
    }
    Ok(())
}

/// `map == other` as `dict` compares, for `other` of `map`'s type, a `dict`,
/// or any `keys()` mapping: equal lengths, then each entry's current value
/// against `other`'s value for its key, identity first. A key lookup in
/// `other` or a value comparison that may run Python code runs after `map`'s
/// borrow is released, so it may read or change either side.
fn map_eq<'py, M, P>(map: &Bound<'py, M>, other: &Bound<'py, PyAny>) -> PyResult<bool>
where
    M: PyClass + VersionedMap<Table = MapTable<P>>,
    P: TableBackend<HashedAny, Py<PyAny>>,
{
    let py = map.py();
    let peer = other.cast::<M>().ok();
    let dict = other.cast::<PyDict>().ok();
    let other_len = if let Some(peer) = peer {
        peer.try_borrow()?.table().len()
    } else if let Some(dict) = dict {
        dict.len()
    } else if other.hasattr("keys").unwrap_or(false)
        && let Ok(len) = other.len()
    {
        len
    } else {
        return Ok(false);
    };
    let lookup = |key: &HashedAny| -> PyResult<Option<Bound<'py, PyAny>>> {
        if let Some(peer) = peer {
            return Ok(map_get(&mut Reader::new(peer), key, py)?.map(|v| v.into_bound(py)));
        }
        if let Some(dict) = dict {
            return dict_item(dict, key);
        }
        match other.get_item(key.obj_borrowed(py)) {
            Ok(value) => Ok(Some(value)),
            Err(err) if err.is_instance_of::<PyKeyError>(py) => Ok(None),
            Err(err) => Err(err),
        }
    };
    // With only plain keys in the `dict`, looking an exact `str` or `int` up
    // in it runs no Python code; otherwise a colliding key's `__eq__` could
    // run, so the entries are compared from a snapshot once the borrow ends.
    if map.try_borrow()?.table().len() != other_len {
        return Ok(false);
    }
    let snapshot_dict = dict.filter(|dict| !dict_keys_plain(&LockedDict(dict)));
    let (snapshot, version, deferred) = {
        let m = map.try_borrow()?;
        let entries = m.table();
        if entries.len() != other_len {
            return Ok(false);
        }
        if snapshot_dict.is_some() {
            let snapshot: Vec<_> = entries
                .iter()
                .map(|(k, v)| (k.clone_with_py(py), v.clone_ref(py)))
                .collect();
            (snapshot, m.version(), Vec::new())
        } else {
            let Some(deferred) = map_eq_settle(entries, peer, dict, py)? else {
                return Ok(false);
            };
            (Vec::new(), (0, 0), deferred)
        }
    };
    map_eq_rest(map, snapshot_dict, snapshot, version, deferred, lookup)
}

/// The entries of `map` whose comparison with `peer` or `dict` needs no
/// Python code, settled with the map borrowed: `None` if one differs, else
/// the keys left to compare.
fn map_eq_settle<M, P>(
    entries: &MapTable<P>,
    peer: Option<&Bound<M>>,
    dict: Option<&Bound<PyDict>>,
    py: Python,
) -> PyResult<Option<Vec<HashedAny>>>
where
    M: PyClass + Keyed<Table = MapTable<P>>,
    P: TableBackend<HashedAny, Py<PyAny>>,
{
    let peer_ref = peer.map(Bound::try_borrow).transpose()?;
    let mut deferred = Vec::new();
    for (k, v) in entries {
        // Looking a key up in a table by its cached hash runs no Python
        // code unless `other` holds a different key of equal hash.
        let settled = if let Some(peer) = &peer_ref {
            let quiet = Quiet::begin();
            let found = peer.table().get(k);
            if quiet.undecided() {
                None
            } else {
                match found {
                    Some(ov) => quiet_eq(v.bind(py), ov.bind(py))?,
                    None => return Ok(None),
                }
            }
        } else if let Some(dict) = dict
            && k.kind() != HashKind::Other
        {
            match dict_item(dict, k)? {
                Some(ov) => quiet_eq(v.bind(py), &ov)?,
                None => return Ok(None),
            }
        } else {
            None
        };
        match settled {
            Some(true) => {}
            Some(false) => return Ok(None),
            None => deferred.push(k.clone_with_py(py)),
        }
    }
    Ok(Some(deferred))
}

/// The comparisons of [`map_eq`] that may run Python code, with no borrow
/// held: the `snapshot` against `snapshot_dict`, then the `deferred` keys
/// and any key a comparison adds.
fn map_eq_rest<'py, M, P>(
    map: &Bound<'py, M>,
    snapshot_dict: Option<&Bound<'py, PyDict>>,
    snapshot: Vec<(HashedAny, Py<PyAny>)>,
    version: (u64, u64),
    mut deferred: Vec<HashedAny>,
    lookup: impl Fn(&HashedAny) -> PyResult<Option<Bound<'py, PyAny>>>,
) -> PyResult<bool>
where
    M: PyClass + VersionedMap<Table = MapTable<P>>,
    P: TableBackend<HashedAny, Py<PyAny>>,
{
    let py = map.py();
    let mut changed = false;
    if let Some(dict) = snapshot_dict {
        let Some(rest) = map_eq_snapshot(map, dict, &snapshot, version)? else {
            return Ok(false);
        };
        changed = map.try_borrow()?.version() != version;
        deferred.extend(rest);
    }
    if deferred.is_empty() && !changed {
        return Ok(true);
    }
    // Like `dict`, which walks its live entries, also check each key a
    // comparison adds, and skip each one it removes. `seen` starts from the
    // keys as of the borrow and holds each key, so no new key can reuse a
    // seen key's address.
    let seen = if snapshot_dict.is_some() {
        snapshot
            .into_iter()
            .map(|(k, _)| (k.obj_ptr(), k))
            .collect()
    } else {
        map.try_borrow()?
            .table()
            .keys()
            .map(|k| (k.obj_ptr(), k.clone_with_py(py)))
            .collect()
    };
    map_eq_live(map, deferred, seen, lookup)
}

/// Compare `map`'s entries as of `snapshot` with `dict` while `map` stays at
/// `version`. `None` if one differs, else the keys left when `map` changed.
fn map_eq_snapshot<M: PyClass + VersionedMap>(
    map: &Bound<M>,
    dict: &Bound<PyDict>,
    snapshot: &[(HashedAny, Py<PyAny>)],
    version: (u64, u64),
) -> PyResult<Option<Vec<HashedAny>>> {
    let py = map.py();
    for (i, (k, v)) in snapshot.iter().enumerate() {
        if map.try_borrow()?.version() != version {
            return Ok(Some(
                snapshot[i..]
                    .iter()
                    .map(|(k, _)| k.clone_with_py(py))
                    .collect(),
            ));
        }
        match dict_item(dict, k)? {
            Some(ov) if same_or_equal(v.bind(py), &ov)? => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(Vec::new()))
}

/// The rest of [`map_eq`]: each of the `pending` keys still in `map`, then
/// each key a comparison adds, compared with its value under `lookup`. `seen`
/// holds every key already handled.
fn map_eq_live<'py, M, P>(
    map: &Bound<'py, M>,
    mut pending: Vec<HashedAny>,
    mut seen: std::collections::HashMap<*mut ffi::PyObject, HashedAny>,
    lookup: impl Fn(&HashedAny) -> PyResult<Option<Bound<'py, PyAny>>>,
) -> PyResult<bool>
where
    M: PyClass + VersionedMap<Table = MapTable<P>>,
    P: TableBackend<HashedAny, Py<PyAny>>,
{
    let py = map.py();
    loop {
        for k in pending {
            let value = map
                .try_borrow()?
                .table()
                .get(&SameObject(&k))
                .map(|v| v.clone_ref(py));
            let Some(value) = value else { continue };
            match lookup(&k)? {
                Some(ov) if same_or_equal(value.bind(py), &ov)? => {}
                _ => return Ok(false),
            }
        }
        pending = map
            .try_borrow()?
            .table()
            .keys()
            .filter(|k| !seen.contains_key(&k.obj_ptr()))
            .map(|k| k.clone_with_py(py))
            .collect();
        if pending.is_empty() {
            return Ok(true);
        }
        for k in &pending {
            seen.insert(k.obj_ptr(), k.clone_with_py(py));
        }
    }
}

/// A `dict` this thread holds the lock of, through [`locked_with`] or
/// [`locked_peer`], or that no other thread can reach. Python code run
/// meanwhile can still change it.
struct LockedDict<'a, 'py>(&'a Bound<'py, PyDict>);

impl<'py> LockedDict<'_, 'py> {
    /// The position past the last entry, from which [`Self::has_entry_from`]
    /// sees only entries added since.
    fn end(&self) -> ffi::Py_ssize_t {
        let mut pos = 0;
        // SAFETY: `dict` is live and, inside its critical section,
        // unchanged during each call; null key and value outputs are allowed.
        while unsafe {
            ffi::PyDict_Next(self.0.as_ptr(), &mut pos, ptr::null_mut(), ptr::null_mut())
        } != 0
        {}
        pos
    }

    /// Whether an entry sits at or after `pos`.
    fn has_entry_from(&self, mut pos: ffi::Py_ssize_t) -> bool {
        // SAFETY: as in `end`.
        unsafe {
            ffi::PyDict_Next(self.0.as_ptr(), &mut pos, ptr::null_mut(), ptr::null_mut()) != 0
        }
    }

    /// The entry at or after `pos`, advancing `pos` past it. Like
    /// `dict.update`'s walk, an entry index stays valid when Python code
    /// changes the dict between calls.
    fn next(&self, pos: &mut ffi::Py_ssize_t) -> Option<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
        let (dict, py) = (self.0, self.0.py());
        let (mut key, mut value) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: `dict` is live and, inside its critical section, unchanged
        // during the call; the borrowed `key` and `value` are owned at once.
        unsafe {
            (ffi::PyDict_Next(dict.as_ptr(), pos, &mut key, &mut value) != 0).then(|| {
                (
                    Borrowed::from_ptr(py, key).to_owned(),
                    Borrowed::from_ptr(py, value).to_owned(),
                )
            })
        }
    }
}

/// Whether every key of `dict` is a [plain scalar](is_plain_scalar).
fn dict_keys_plain(dict: &LockedDict) -> bool {
    let (dict, mut pos, mut key, mut value) = (dict.0, 0, ptr::null_mut(), ptr::null_mut());
    // SAFETY: `dict` is live and, inside its critical section, unchanged;
    // `PyDict_Next` lends references that live as long as the entry.
    while unsafe { ffi::PyDict_Next(dict.as_ptr(), &mut pos, &mut key, &mut value) } != 0 {
        // SAFETY: as above, `key` is a live borrowed reference.
        if !is_plain_scalar(&*unsafe { Borrowed::from_ptr(dict.py(), key) }) {
            return false;
        }
    }
    true
}

/// `dict`'s own value for `key`, without `__missing__`, as `dict.__eq__`
/// looks it up.
fn dict_item<'py>(
    dict: &Bound<'py, PyDict>,
    key: &HashedAny,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let py = dict.py();
    let mut value = ptr::null_mut();
    // SAFETY: `dict` and `key` are live objects.
    match unsafe { ffi::compat::PyDict_GetItemRef(dict.as_ptr(), key.obj_ptr(), &mut value) } {
        0 => Ok(None),
        // SAFETY: a positive return hands over a strong reference in `value`.
        found if found > 0 => Ok(Some(unsafe { Bound::from_owned_ptr(py, value) })),
        _ => Err(PyErr::fetch(py)),
    }
}

/// `Name({item, ...})` for container `ob` holding `items`, `Name()` when
/// empty, and `Name(...)` when `ob` is reached again while its own repr runs,
/// as `set` subclasses print. `write_item` appends one item's repr.
fn container_repr<T>(
    ob: &Bound<PyAny>,
    items: Vec<T>,
    mut write_item: impl FnMut(&mut String, T) -> PyResult<()>,
) -> PyResult<String> {
    /// Leaves the `Py_ReprEnter` recursion guard of the object it holds.
    struct ReprGuard<'a, 'py>(&'a Bound<'py, PyAny>);
    impl Drop for ReprGuard<'_, '_> {
        fn drop(&mut self) {
            // SAFETY: the guard exists only after `Py_ReprEnter` returned 0
            // for this object, with the interpreter attached.
            unsafe { ffi::Py_ReprLeave(self.0.as_ptr()) };
        }
    }

    let name = ob.get_type().name()?;
    if items.is_empty() {
        return Ok(format!("{name}()"));
    }
    // SAFETY: `ob` is a live object and the interpreter is attached.
    match unsafe { ffi::Py_ReprEnter(ob.as_ptr()) } {
        0 => {}
        entered if entered > 0 => return Ok(format!("{name}(...)")),
        _ => return Err(PyErr::fetch(ob.py())),
    }
    let _guard = ReprGuard(ob);
    let mut out = format!("{name}({{");
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write_item(&mut out, item)?;
    }
    out.push_str("})");
    Ok(out)
}

/// A read-only proxy of `map`, as a `dict` view's `mapping` is.
fn mapping_proxy<'py>(map: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    static PROXY: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    PROXY
        .import(map.py(), "types", "MappingProxyType")?
        .call1((map,))
}

/// A `kind` view of `map`: `opthash._views` subclasses the Rust view type `V`
/// once, caching the subclass in `class`.
fn map_view<'py, V: pyo3::PyTypeInfo>(
    map: &Bound<'py, PyAny>,
    class: &PyOnceLock<Py<PyType>>,
    kind: &str,
) -> PyResult<Bound<'py, PyAny>> {
    let py = map.py();
    class
        .get_or_try_init(py, || {
            let class = py
                .import("opthash._views")?
                .getattr("view_class")?
                .call1((py.get_type::<V>(), kind))?;
            Ok::<_, PyErr>(class.cast_into::<PyType>()?.unbind())
        })?
        .bind(py)
        .call1((map,))
}

/// An in-place operand that is safe to read while the receiver is mutably
/// borrowed, plus any error raised while collecting it.
type Detached<'py> = (Bound<'py, PyAny>, Option<PyErr>);

/// `other` in a form an in-place op can read while its receiver is mutably
/// borrowed. Builtin containers and same-type collections (`same_type`) pass
/// through, since iterating them runs no user code; their elements are hashed
/// and compared with the borrow released. For a set operation (`set_op`), so
/// does a `set` or `frozenset` subclass, whose table [`elements`] reads.
/// Anything else (a view or iterator over the receiver, a generator) is
/// collected into a list first. Items yielded before an iteration error are
/// kept, and the error is returned with them so the caller decides whether to
/// apply them.
fn detach<'py>(
    other: &Bound<'py, PyAny>,
    same_type: bool,
    set_op: bool,
) -> PyResult<Detached<'py>> {
    if same_type
        || is_builtin_container(other)
        || (set_op && (other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>()))
    {
        return Ok((other.clone(), None));
    }
    let items = PyList::empty(other.py());
    for item in other.try_iter()? {
        match item {
            Ok(item) => items.append(item)?,
            Err(err) => return Ok((items.into_any(), Some(err))),
        }
    }
    Ok((items.into_any(), None))
}

/// [`detach`] for a `dict.update` operand: a [`plain_dict`] passes through,
/// and any other mapping is read through `keys()` and `__getitem__` into
/// `(key, value)` pairs, which [`map_update`] accepts as an iterable.
fn detach_mapping<'py>(other: &Bound<'py, PyAny>, same_type: bool) -> PyResult<Detached<'py>> {
    if plain_dict(other).is_some() {
        return Ok((other.clone(), None));
    }
    if same_type || !other.hasattr("keys")? {
        return detach(other, same_type, false);
    }
    let py = other.py();
    // Like `dict.update`, read every key before any value, so a failing
    // `keys()` changes nothing.
    let keys = other
        .call_method0("keys")?
        .try_iter()?
        .collect::<PyResult<Vec<_>>>()?;
    let pairs = PyList::empty(py);
    for key in keys {
        let pair = other
            .get_item(&key)
            .and_then(|value| PyTuple::new(py, [key, value]));
        match pair {
            Ok(pair) => pairs.append(pair)?,
            Err(err) => return Ok((pairs.into_any(), Some(err))),
        }
    }
    Ok((pairs.into_any(), None))
}

/// `Cls[...]` at runtime: a `types.GenericAlias`, matching the generic stubs.
fn generic_alias<'py>(
    cls: &Bound<'py, PyType>,
    item: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    cls.py()
        .import("types")?
        .getattr("GenericAlias")?
        .call1((cls, item))
}

/// Emits the pyclass state struct and its [`Keyed`] impl, shared by
/// the map and set surfaces. `PyO3` can't `#[pyclass]` over a generic, hence
/// the macro. The `#[pymethods]` the two kinds share (`with_options`,
/// `__len__`, `capacity`, `__repr__`, `clear`, `__class_getitem__`) stay in
/// each kind's single block: pyo3 allows one block per class unless the
/// `multiple-pymethods` feature is on, and that feature's `inventory`
/// constructors break `cargo test --features python` linking.
macro_rules! define_pyclass_state {
    (
        py = $Py:ident,
        py_name = $py_name:literal,
        inner = $Inner:ty,
        $(extra = { $($(#[$field_doc:meta])* $field:ident: $field_ty:ty),* },)?
    ) => {
        /// `PyO3` wrapper around the Rust collection.
        #[pyclass(name = $py_name, module = "opthash")]
        struct $Py {
            inner: $Inner,
            /// Key-set change counter snapshotted by iterators; mismatch on
            /// `__next__` raises `RuntimeError`. Replacing a value keeps it,
            /// as replacing a value keeps a `dict` iterator valid.
            generation: u64,
            $($($(#[$field_doc])* $field: $field_ty,)*)?
        }

        impl $Py {
            fn from_inner(inner: $Inner) -> Self {
                Self {
                    inner,
                    generation: 0,
                    $($($field: Default::default(),)*)?
                }
            }
        }

        impl Keyed for $Py {
            type Table = $Inner;

            #[inline]
            fn table(&self) -> &$Inner {
                &self.inner
            }

            #[inline]
            fn table_mut(&mut self) -> &mut $Inner {
                &mut self.inner
            }

            #[inline]
            fn generation(&self) -> u64 {
                self.generation
            }

            #[inline]
            fn bump(&mut self) {
                self.generation = self.generation.wrapping_add(1);
            }
        }
    };
}

/// Emits one Python-facing map surface (class + iterators + views) per
/// backend; invoked once each for `Elastic` and `Funnel` to keep behavior in
/// sync. State and bump helpers come from [`define_pyclass_state!`].
macro_rules! define_map_classes {
    (
        py_map = $PyMap:ident,
        py_map_name = $py_map_name:literal,
        inner = $Inner:ident,
        validate_rf = $validate_rf:ident,
        key_iter = $KeyIter:ident,
        key_iter_name = $key_iter_name:literal,
        value_iter = $ValueIter:ident,
        value_iter_name = $value_iter_name:literal,
        item_iter = $ItemIter:ident,
        item_iter_name = $item_iter_name:literal,
        keys_view = $KeysView:ident,
        keys_view_name = $keys_view_name:literal,
        values_view = $ValuesView:ident,
        values_view_name = $values_view_name:literal,
        items_view = $ItemsView:ident,
        items_view_name = $items_view_name:literal,
    ) => {
        define_pyclass_state! {
            py = $PyMap,
            py_name = $py_map_name,
            inner = $Inner<HashedAny, Py<PyAny>>,
            extra = {
                /// Value-replacement counter: value and item iterators that
                /// see it move read each later value from the map, as a
                /// `dict` iterator reads the live value.
                value_writes: u64
            },
        }

        impl VersionedMap for $PyMap {
            fn version(&self) -> (u64, u64) {
                (self.generation, self.value_writes)
            }
        }

        impl $PyMap {
            /// Fresh map holding `slf` and `other`. The side inserted last
            /// wins duplicate keys, so `other_first` selects `other | slf`.
            fn merged(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
                other_first: bool,
                py: Python,
            ) -> PyResult<Self> {
                locked_with(slf, other, || {
                    // A peer is already locked; its `__len__` would lock it again.
                    let other_len = match other.cast::<Self>() {
                        Ok(peer) => peer.try_borrow()?.inner.len(),
                        Err(_) => other.len().unwrap_or(0),
                    };
                    let cap = slf.try_borrow()?.inner.len().saturating_add(other_len);
                    let mut new = Self::from_inner($Inner::with_capacity(cap));
                    let mut acc = Private(&mut new);
                    if other_first {
                        map_update(&mut acc, Some(other), None, py)?;
                        map_merge(&mut acc, slf, py)?;
                    } else {
                        map_merge(&mut acc, slf, py)?;
                        map_update(&mut acc, Some(other), None, py)?;
                    }
                    Ok(new)
                })
            }

            /// `value`, a snapshot of `key`'s value, or the map's current
            /// value for `key` once a value has been replaced since the
            /// snapshot read `writes`. `key` is the stored key itself, so the
            /// lookup compares no keys.
            fn current_value(
                &self,
                key: &HashedAny,
                value: Py<PyAny>,
                writes: u64,
                py: Python,
            ) -> Py<PyAny> {
                if self.value_writes == writes {
                    return value;
                }
                self.inner
                    .get(&SameObject(key))
                    .map_or(value, |live| live.clone_ref(py))
            }

            /// [`map_update`] on `slf`, from an `other` that is not `slf`.
            fn update_from(
                slf: &Bound<Self>,
                other: Option<&Bound<PyAny>>,
                kwargs: Option<&Bound<PyDict>>,
                py: Python,
            ) -> PyResult<()> {
                let mut me = Writer::new(slf);
                me.write(|m| m.value_writes = m.value_writes.wrapping_add(1))?;
                map_update(&mut me, other, kwargs, py)
            }
        }

        #[pymethods]
        impl $PyMap {
            #[new]
            #[pyo3(signature = (other = None, *, capacity = 0, **kwargs))]
            fn new(
                other: Option<&Bound<PyAny>>,
                capacity: usize,
                kwargs: Option<&Bound<PyDict>>,
                py: Python,
            ) -> PyResult<Self> {
                let mut me = Self::from_inner($Inner::with_capacity(capacity));
                let mut fill = || map_update(&mut Private(&mut me), other, kwargs, py);
                match other {
                    Some(o) => locked_peer::<Self, _>(o, fill)?,
                    None => fill()?,
                }
                Ok(me)
            }

            #[classmethod]
            #[pyo3(signature = (capacity = 0, reserve_exponent = None))]
            fn with_options(
                _cls: &Bound<PyType>,
                capacity: usize,
                reserve_exponent: Option<u32>,
            ) -> PyResult<Self> {
                let reserve = $validate_rf(reserve_exponent)?;
                Ok(Self::from_inner($Inner::with_capacity_and_reserve(
                    capacity, reserve,
                )))
            }

            #[classmethod]
            #[pyo3(signature = (iterable, value = None))]
            fn fromkeys(
                _cls: &Bound<PyType>,
                iterable: &Bound<PyAny>,
                value: Option<Py<PyAny>>,
                py: Python,
            ) -> PyResult<Self> {
                let cap = iterable.len().unwrap_or(0);
                let mut me = Self::from_inner($Inner::with_capacity(cap));
                let value = value.unwrap_or_else(|| py.None()).into_bound(py);
                for k in iterable.try_iter()? {
                    map_put(&mut Private(&mut me), &k?, &value)?;
                }
                Ok(me)
            }

            /// Runtime support for `Cls[K, V]` syntax via `types.GenericAlias`
            /// — parity with the `Generic[K, V]` typing stub.
            #[classmethod]
            fn __class_getitem__<'py>(
                cls: &Bound<'py, PyType>,
                item: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                generic_alias(cls, item)
            }

            fn __len__(slf: &Bound<Self>) -> PyResult<usize> {
                locked(slf, || Ok(slf.try_borrow()?.inner.len()))
            }

            #[getter]
            fn capacity(slf: &Bound<Self>) -> PyResult<usize> {
                locked(slf, || Ok(slf.try_borrow()?.inner.capacity()))
            }

            fn __contains__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(key)?;
                locked(slf, || {
                    map_contains(&mut Reader::new(slf), probe.as_key(), key.py())
                })
            }

            fn __getitem__(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                py: Python,
            ) -> PyResult<Py<PyAny>> {
                let probe = ProbeKey::from_bound(key)?;
                locked(slf, || map_get(&mut Reader::new(slf), probe.as_key(), py))?
                    .ok_or_else(|| missing_key(key))
            }

            fn __setitem__(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                value: &Bound<PyAny>,
            ) -> PyResult<()> {
                let probe = ProbeKey::from_bound(key)?;
                locked(slf, || {
                    let mut me = Writer::new(slf);
                    if !map_insert(&mut me, probe.as_key(), value)? {
                        me.write(|m| m.value_writes = m.value_writes.wrapping_add(1))?;
                    }
                    Ok(())
                })
            }

            fn __delitem__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(key)?;
                let removed = locked(slf, || {
                    map_remove(&mut Writer::new(slf), probe.as_key(), key.py())
                })?;
                match removed {
                    Some(_) => Ok(()),
                    None => Err(missing_key(key)),
                }
            }

            #[pyo3(signature = (key, default = None))]
            fn get(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                default: Option<Py<PyAny>>,
                py: Python,
            ) -> PyResult<Py<PyAny>> {
                let probe = ProbeKey::from_bound(key)?;
                Ok(
                    locked(slf, || map_get(&mut Reader::new(slf), probe.as_key(), py))?
                        .unwrap_or_else(|| default.unwrap_or_else(|| py.None())),
                )
            }

            fn clear(slf: &Bound<Self>) -> PyResult<()> {
                locked(slf, || {
                    let mut me = slf.try_borrow_mut()?;
                    // Dropping an entry can run `__del__`, so drop them with
                    // the borrow released.
                    let entries: Vec<_> = me.inner.drain().collect();
                    me.bump();
                    drop(me);
                    drop(entries);
                    Ok(())
                })
            }

            /// `Name({k: v, ...})`, as a `dict` subclass names itself.
            fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                let py = slf.py();
                let entries: Vec<(Py<PyAny>, Py<PyAny>)> = locked(slf, || {
                    let me = slf.try_borrow()?;
                    PyResult::Ok(
                        me.inner
                            .iter()
                            .map(|(k, v)| (k.obj_clone_ref(py), v.clone_ref(py)))
                            .collect(),
                    )
                })?;
                container_repr(slf.as_any(), entries, |out, (k, v)| {
                    out.push_str(&k.bind(py).repr()?.to_cow()?);
                    out.push_str(": ");
                    out.push_str(&v.bind(py).repr()?.to_cow()?);
                    Ok(())
                })
            }

            fn __iter__(slf: &Bound<Self>) -> PyResult<$KeyIter> {
                let py = slf.py();
                locked(slf, || {
                    let snapshot = slf
                        .try_borrow()?
                        .inner
                        .iter()
                        .map(|(k, _)| Some(k.obj_clone_ref(py)))
                        .collect();
                    $KeyIter::new(slf, snapshot)
                })
            }

            fn keys<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                map_view::<$KeysView>(slf.as_any(), &CLASS, "keys")
            }

            fn values<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                map_view::<$ValuesView>(slf.as_any(), &CLASS, "values")
            }

            fn items<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                map_view::<$ItemsView>(slf.as_any(), &CLASS, "items")
            }

            /// Mirror of `dict.update`; see [`map_update`] for the branch logic.
            /// Bumps only on a new key, so an `update()` that only replaces
            /// values keeps iterators valid.
            #[pyo3(signature = (other = None, **kwargs))]
            fn update(
                slf: &Bound<Self>,
                other: Option<&Bound<PyAny>>,
                kwargs: Option<&Bound<PyDict>>,
                py: Python,
            ) -> PyResult<()> {
                // Updating from itself only adds `kwargs`; `slf` can't be
                // borrowed as `other` while it is mutably borrowed.
                let other = other.filter(|o| !o.is(slf));
                let update = || {
                    let (other, pending) = match other {
                        Some(o) => {
                            let (o, pending) = detach_mapping(o, o.is_instance_of::<Self>())?;
                            (Some(o), pending)
                        }
                        None => (None, None),
                    };
                    // Like `dict.update`, keyword arguments apply only once
                    // `other` has been read in full.
                    let kwargs = kwargs.filter(|_| pending.is_none());
                    Self::update_from(slf, other.as_ref(), kwargs, py)?;
                    pending.map_or(Ok(()), Err)
                };
                match other {
                    Some(o) => locked_with(slf, o, update),
                    None => locked(slf, update),
                }
            }

            /// `default` is variadic, as in `dict.pop`, so an explicit `None`
            /// default is told apart from none given.
            #[pyo3(signature = (key, *default))]
            fn pop(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                default: &Bound<PyTuple>,
            ) -> PyResult<Py<PyAny>> {
                if default.len() > 1 {
                    return Err(PyTypeError::new_err(format!(
                        "pop expected at most 2 arguments, got {}",
                        default.len() + 1
                    )));
                }
                let probe = ProbeKey::from_bound(key)?;
                let removed = locked(slf, || {
                    map_remove(&mut Writer::new(slf), probe.as_key(), key.py())
                })?;
                match removed {
                    Some(v) => Ok(v),
                    None => match default.get_borrowed_item(0) {
                        Ok(default) => Ok(default.to_owned().unbind()),
                        Err(_) => Err(missing_key(key)),
                    },
                }
            }

            fn popitem<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyTuple>> {
                let py = slf.py();
                let (k, v) = locked(slf, || {
                    let mut me = slf.try_borrow_mut()?;
                    let Some(entry) = me.inner.extract_if(|_, _| true).next() else {
                        return Err(PyKeyError::new_err("popitem(): map is empty"));
                    };
                    me.bump();
                    Ok(entry)
                })?;
                PyTuple::new(py, [k.obj_clone_ref(py), v])
            }

            #[pyo3(signature = (key, default = None))]
            fn setdefault(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                default: Option<Py<PyAny>>,
                py: Python,
            ) -> PyResult<Py<PyAny>> {
                let probe = ProbeKey::from_bound(key)?;
                let default = default.unwrap_or_else(|| py.None()).into_bound(py);
                locked(slf, || {
                    map_setdefault(&mut Writer::new(slf), probe.as_key(), &default)
                })
            }

            fn copy(slf: &Bound<Self>) -> PyResult<Self> {
                locked(slf, || {
                    let me = slf.try_borrow()?;
                    let mut new = $Inner::with_capacity(me.inner.len());
                    map_copy_into(&mut new, &me.inner, slf.py());
                    Ok(Self::from_inner(new))
                })
            }

            fn __eq__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                locked_with(slf, other, || map_eq(slf, other))
            }

            fn __or__(slf: &Bound<Self>, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                Self::merged(slf, other, false, py)
            }

            fn __ror__(slf: &Bound<Self>, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                Self::merged(slf, other, true, py)
            }

            fn __ior__(slf: &Bound<Self>, other: &Bound<PyAny>, py: Python) -> PyResult<()> {
                Self::update(slf, Some(other), None, py)
            }
        }

        define_iter!($KeyIter, $key_iter_name, $PyMap);
        define_entry_iter!($ValueIter, $value_iter_name, $PyMap, |_py, _k, v| Ok(v));
        define_entry_iter!($ItemIter, $item_iter_name, $PyMap, |py, k, v| {
            Ok(PyTuple::new(py, [k, v])?.into_any().unbind())
        });

        /// Live view over keys (mirrors `dict.keys()`): the length,
        /// membership, and iteration of a view `opthash._views` completes.
        #[pyclass(name = $keys_view_name, module = "opthash", subclass)]
        struct $KeysView {
            map: Py<$PyMap>,
        }

        #[pymethods]
        impl $KeysView {
            #[new]
            fn new(map: Py<$PyMap>) -> Self {
                Self { map }
            }
            #[getter]
            fn mapping<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
                mapping_proxy(self.map.bind(py).as_any())
            }
            fn __iter__(&self, py: Python) -> PyResult<$KeyIter> {
                $PyMap::__iter__(self.map.bind(py))
            }
            fn __len__(&self, py: Python) -> PyResult<usize> {
                let map = self.map.bind(py);
                locked(map, || Ok(map.try_borrow()?.inner.len()))
            }
            fn __contains__(&self, key: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(key)?;
                let map = self.map.bind(py);
                locked(map, || {
                    map_contains(&mut Reader::new(map), probe.as_key(), py)
                })
            }
        }

        /// Live view over values (mirrors `dict.values()`), completed like
        /// the keys view.
        #[pyclass(name = $values_view_name, module = "opthash", subclass)]
        struct $ValuesView {
            map: Py<$PyMap>,
        }

        #[pymethods]
        impl $ValuesView {
            #[new]
            fn new(map: Py<$PyMap>) -> Self {
                Self { map }
            }
            #[getter]
            fn mapping<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
                mapping_proxy(self.map.bind(py).as_any())
            }
            fn __iter__(&self, py: Python) -> PyResult<$ValueIter> {
                $ValueIter::new(self.map.bind(py))
            }
            fn __len__(&self, py: Python) -> PyResult<usize> {
                let map = self.map.bind(py);
                locked(map, || Ok(map.try_borrow()?.inner.len()))
            }
            /// Searches as `dict` does, comparing each current value in turn.
            /// A comparison that may run Python code runs after the borrow is
            /// released, over the entries not yet compared, and like `dict`
            /// iteration it raises if the keys change before the next one.
            fn __contains__(&self, value: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                let map = self.map.bind(py);
                locked(map, || self.contains(map, value, py))
            }
        }

        impl $ValuesView {
            fn contains(
                &self,
                map: &Bound<$PyMap>,
                value: &Bound<PyAny>,
                py: Python,
            ) -> PyResult<bool> {
                let plain_value = is_plain_scalar(value);
                let (rest, generation, writes) = {
                    let m = map.try_borrow()?;
                    let mut entries = m.inner.iter();
                    loop {
                        let Some((k, v)) = entries.next() else {
                            return Ok(false);
                        };
                        if !(plain_value && is_plain_scalar(v.bind(py))) {
                            let rest: Vec<(HashedAny, Py<PyAny>)> = iter::once((k, v))
                                .chain(entries)
                                .map(|(k, v)| (k.clone_with_py(py), v.clone_ref(py)))
                                .collect();
                            break (rest, m.generation, m.value_writes);
                        }
                        if same_or_equal(v.bind(py), value)? {
                            return Ok(true);
                        }
                    }
                };
                let unchanged = || -> PyResult<()> {
                    if map.try_borrow()?.generation == generation {
                        Ok(())
                    } else {
                        Err(PyRuntimeError::new_err(
                            "dictionary changed size during iteration",
                        ))
                    }
                };
                for (k, v) in rest {
                    let v = map.try_borrow()?.current_value(&k, v, writes, py);
                    if same_or_equal(v.bind(py), value)? {
                        return Ok(true);
                    }
                    unchanged()?;
                }
                Ok(false)
            }
        }

        /// Live view over `(key, value)` pairs (mirrors `dict.items()`),
        /// completed like the keys view.
        #[pyclass(name = $items_view_name, module = "opthash", subclass)]
        struct $ItemsView {
            map: Py<$PyMap>,
        }

        #[pymethods]
        impl $ItemsView {
            #[new]
            fn new(map: Py<$PyMap>) -> Self {
                Self { map }
            }
            #[getter]
            fn mapping<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
                mapping_proxy(self.map.bind(py).as_any())
            }
            fn __iter__(&self, py: Python) -> PyResult<$ItemIter> {
                $ItemIter::new(self.map.bind(py))
            }
            fn __len__(&self, py: Python) -> PyResult<usize> {
                let map = self.map.bind(py);
                locked(map, || Ok(map.try_borrow()?.inner.len()))
            }
            fn __contains__(&self, item: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                let Ok(tup) = item.cast::<PyTuple>() else {
                    return Ok(false);
                };
                if tup.len() != 2 {
                    return Ok(false);
                }
                let k = tup.get_item(0)?;
                let v = tup.get_item(1)?;
                let probe = ProbeKey::from_bound(&k)?;
                // Bound first, so the map's borrow ends before `==` runs.
                let map = self.map.bind(py);
                let stored = locked(map, || map_get(&mut Reader::new(map), probe.as_key(), py))?;
                match stored {
                    Some(stored_v) => same_or_equal(stored_v.bind(py), &v),
                    None => Ok(false),
                }
            }
        }
    };
}

/// One iterator pyclass. `snapshot` is materialized eagerly at `__iter__`
/// (trades memory for no self-referencing borrow). `__next__` checks
/// `expected_gen` against the map's `generation` and raises on mismatch.
///
/// Slot type is `Option<Py<PyAny>>` (niche-packed, same size as `Py`); each
/// `__next__` `.take()`s the slot rather than cloning — saves one atomic
/// refcount bump per yield.
macro_rules! define_iter {
    ($Iter:ident, $iter_name:literal, $PyMap:ident) => {
        #[pyclass(name = $iter_name, module = "opthash")]
        struct $Iter {
            map: Py<$PyMap>,
            snapshot: Vec<Option<Py<PyAny>>>,
            expected_gen: u64,
            pos: usize,
        }

        impl $Iter {
            /// Pin `snapshot` to `owner`'s current generation.
            fn new(owner: &Bound<$PyMap>, snapshot: Vec<Option<Py<PyAny>>>) -> PyResult<Self> {
                Ok(Self {
                    map: owner.clone().unbind(),
                    snapshot,
                    expected_gen: owner.try_borrow()?.generation,
                    pos: 0,
                })
            }
        }

        #[pymethods]
        impl $Iter {
            fn __iter__(slf: PyRef<Self>) -> PyRef<Self> {
                slf
            }
            fn __next__(&mut self, py: Python) -> PyResult<Option<Py<PyAny>>> {
                let map = self.map.bind(py);
                if locked(map, || map.try_borrow().map(|m| m.generation))? != self.expected_gen {
                    return Err(PyRuntimeError::new_err(
                        "dictionary changed size during iteration",
                    ));
                }
                let Some(slot) = self.snapshot.get_mut(self.pos) else {
                    return Ok(None);
                };
                self.pos += 1;
                Ok(slot.take())
            }
        }
    };
}

/// `a is b or a == b`, as `dict` compares a value in a search.
#[inline]
fn same_or_equal(a: &Bound<PyAny>, b: &Bound<PyAny>) -> PyResult<bool> {
    // SAFETY: both pointers come from live `Bound`s, and the GIL is held.
    match unsafe { ffi::PyObject_RichCompareBool(a.as_ptr(), b.as_ptr(), ffi::Py_EQ) } {
        -1 => Err(PyErr::fetch(a.py())),
        found => Ok(found == 1),
    }
}

/// A map iterator yielding `yield_entry(py, key, value)` per entry. Like
/// [`define_iter!`] it walks a snapshot taken at `__iter__` and raises once
/// the map's keys change. Once a value is replaced, it reads each later
/// value from the map by its key, so it yields current values as a `dict`
/// iterator does.
macro_rules! define_entry_iter {
    ($Iter:ident, $iter_name:literal, $PyMap:ident, |$py:ident, $k:ident, $v:ident| $yield_entry:expr) => {
        #[pyclass(name = $iter_name, module = "opthash")]
        struct $Iter {
            map: Py<$PyMap>,
            snapshot: Vec<Option<(HashedAny, Py<PyAny>)>>,
            expected_gen: u64,
            expected_writes: u64,
            pos: usize,
        }

        impl $Iter {
            fn new(owner: &Bound<$PyMap>) -> PyResult<Self> {
                locked(owner, || Self::new_locked(owner))
            }

            fn new_locked(owner: &Bound<$PyMap>) -> PyResult<Self> {
                let py = owner.py();
                let map = owner.try_borrow()?;
                Ok(Self {
                    map: owner.clone().unbind(),
                    snapshot: map
                        .inner
                        .iter()
                        .map(|(k, v)| Some((k.clone_with_py(py), v.clone_ref(py))))
                        .collect(),
                    expected_gen: map.generation,
                    expected_writes: map.value_writes,
                    pos: 0,
                })
            }
        }

        #[pymethods]
        impl $Iter {
            fn __iter__(slf: PyRef<Self>) -> PyRef<Self> {
                slf
            }
            fn __next__(&mut self, py: Python) -> PyResult<Option<Py<PyAny>>> {
                let owner = self.map.clone_ref(py).into_bound(py);
                let next = locked(&owner, || {
                    let map = owner.try_borrow()?;
                    if map.generation != self.expected_gen {
                        return Err(PyRuntimeError::new_err(
                            "dictionary changed size during iteration",
                        ));
                    }
                    let Some((key, value)) = self.snapshot.get_mut(self.pos).and_then(Option::take)
                    else {
                        return Ok(None);
                    };
                    self.pos += 1;
                    let value = map.current_value(&key, value, self.expected_writes, py);
                    Ok(Some((key, value)))
                })?;
                let Some((key, value)) = next else {
                    return Ok(None);
                };
                let ($py, $k, $v) = (py, key.into_obj(py), value);
                $yield_entry.map(Some)
            }
        }
    };
}

/// `a == b` when comparing them runs no Python code: they are the same
/// object, or both [plain scalars](is_plain_scalar). `None` otherwise.
fn quiet_eq(a: &Bound<PyAny>, b: &Bound<PyAny>) -> PyResult<Option<bool>> {
    if a.is(b) {
        Ok(Some(true))
    } else if is_plain_scalar(a) && is_plain_scalar(b) {
        same_or_equal(a, b).map(Some)
    } else {
        Ok(None)
    }
}

/// `true` if `ob` is an exact `int`, `str`, `float`, `bool`, `None`, or bare
/// `object`, whose comparison with another such object runs no Python code.
fn is_plain_scalar(ob: &Bound<PyAny>) -> bool {
    // SAFETY: `Bound` always holds a valid `PyObject*`.
    let ty = unsafe { ffi::Py_TYPE(ob.as_ptr()) };
    // `str` and `int` are the common case; test them before the rest.
    if ty == &raw mut ffi::PyUnicode_Type || ty == &raw mut ffi::PyLong_Type {
        return true;
    }
    [
        &raw mut ffi::PyFloat_Type,
        &raw mut ffi::PyBool_Type,
        &raw mut ffi::PyBaseObject_Type,
    ]
    .contains(&ty)
        || ob.is_none()
}

/// `true` if `other` is set-like (builtin `set`/`frozenset`, an opthash set,
/// or anything registered with `collections.abc.Set`). Used by `__eq__` so a
/// set never compares equal to a non-set (e.g. a list with the same elements).
fn is_set_like(other: &Bound<PyAny>) -> PyResult<bool> {
    if other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>() {
        return Ok(true);
    }
    let set_abc = other.py().import("collections.abc")?.getattr("Set")?;
    other.is_instance(&set_abc)
}

// Backend-generic set operations, over any `Read` or `Write` access to a set.

/// Clone every element of `src` into the empty `dst`. Its elements are
/// distinct, so comparisons left undecided read correctly as unequal.
fn set_copy_into<P: TableBackend<HashedAny, ()>>(
    dst: &mut SetTable<P>,
    src: &SetTable<P>,
    py: Python,
) {
    for value in src {
        dst.insert(value.clone_with_py(py));
    }
}

/// `op`'s result if it left no comparison undecided.
fn quietly<R>(op: impl FnOnce() -> PyResult<R>) -> PyResult<Option<R>> {
    let quiet = Quiet::begin();
    let result = op()?;
    Ok((!quiet.undecided()).then_some(result))
}

/// `true` if iterating `ob` runs no Python code.
fn is_builtin_container(ob: &Bound<PyAny>) -> bool {
    ob.is_exact_instance_of::<PyList>()
        || ob.is_exact_instance_of::<PyTuple>()
        || ob.is_exact_instance_of::<PySet>()
        || ob.is_exact_instance_of::<PyFrozenSet>()
        || ob.is_exact_instance_of::<PyDict>()
}

/// An iterator over `other`. A `set` or `frozenset` subclass yields its own
/// elements whatever its `__iter__` does, as builtin set operations read
/// such a set's table.
fn elements<'py>(other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyIterator>> {
    let base =
        if other.is_exact_instance_of::<PySet>() || other.is_exact_instance_of::<PyFrozenSet>() {
            return other.try_iter();
        } else if other.is_instance_of::<PySet>() {
            &raw mut ffi::PySet_Type
        } else if other.is_instance_of::<PyFrozenSet>() {
            &raw mut ffi::PyFrozenSet_Type
        } else {
            return other.try_iter();
        };
    // SAFETY: `base` is a live static type whose `tp_iter` slot is set, and
    // `other` is an instance of it.
    unsafe {
        let iter = std::mem::transmute::<*mut std::ffi::c_void, ffi::getiterfunc>(
            ffi::PyType_GetSlot(base, ffi::Py_tp_iter),
        );
        Bound::from_owned_ptr_or_err(other.py(), iter(other.as_ptr()))?
            .cast_into::<PyIterator>()
            .map_err(Into::into)
    }
}

/// Whether `other` is a `set` or `frozenset` whose iterator could suspend a
/// two-object section holding it: free-threaded Python before 3.14.4 skips
/// the iterator's nested lock only for the section's first object, and
/// otherwise suspends the receiver's lock too. A GIL build takes no locks.
#[cfg(Py_GIL_DISABLED)]
fn locks_per_item(other: &Bound<PyAny>) -> bool {
    (other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>())
        && !python_at_least(other.py(), (3, 14, 4))
}

#[cfg(not(Py_GIL_DISABLED))]
fn locks_per_item(_: &Bound<PyAny>) -> bool {
    false
}

/// Run `op` on each hashed element of `other` until it returns `true`;
/// return whether one did. The borrow behind `acc` is given up before any
/// Python code runs. A `dict` or `set` operand must be held through
/// [`locked_with`] or [`locked_peer`].
fn for_each_key<A: Read>(
    acc: &mut A,
    other: &Bound<PyAny>,
    mut op: impl FnMut(&mut A, &HashedAny) -> PyResult<bool>,
) -> PyResult<bool> {
    acc.release();
    if let Ok(dict) = other.cast_exact::<PyDict>() {
        let (dict, len, mut pos) = (LockedDict(dict), dict.len(), 0);
        while let Some((k, _)) = dict.next(&mut pos) {
            let key = probe_key(acc, &k)?;
            if op(acc, key.as_key())? {
                return Ok(true);
            }
            if dict.0.len() != len {
                return Err(PyRuntimeError::new_err(
                    "dictionary changed size during iteration",
                ));
            }
        }
        return Ok(false);
    }
    // A copy takes the lock once, before any borrow, and sees one state.
    let copy;
    let other = if locks_per_item(other) {
        // SAFETY: `other` is a live set; the new reference is owned at once.
        copy = unsafe {
            Bound::from_owned_ptr_or_err(other.py(), ffi::PyFrozenSet_New(other.as_ptr()))?
        };
        &copy
    } else {
        other
    };
    // Iterating a builtin container runs no Python code, so the borrow can
    // stay held.
    let builtin = is_builtin_container(other)
        || other.is_instance_of::<PySet>()
        || other.is_instance_of::<PyFrozenSet>();
    let mut items = elements(other)?;
    loop {
        if !builtin {
            acc.release();
        }
        let Some(item) = items.next() else {
            return Ok(false);
        };
        let item = item?;
        let key = probe_key(acc, &item)?;
        if op(acc, key.as_key())? {
            return Ok(true);
        }
    }
}

/// Apply an operation to the set behind `acc` with each element of the set
/// `peer`, which must not be that set: `settle` without running Python code
/// while `peer` is borrowed, then `finish` on each element `settle` could not
/// settle, with `peer` released. With `copy_if_empty`, an empty receiver
/// takes a copy of `peer` instead.
fn set_merge<P, A>(
    acc: &mut A,
    peer: &Bound<A::Coll>,
    copy_if_empty: bool,
    mut settle: impl FnMut(&mut A::Coll, &HashedAny) -> bool,
    mut finish: impl FnMut(&mut A, &HashedAny) -> PyResult<()>,
) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>> + PyClass>,
{
    let py = peer.py();
    let rest = {
        let peer = peer.try_borrow()?;
        let src = peer.table();
        acc.write(|s| {
            if copy_if_empty && s.table().is_empty() {
                set_copy_into(s.table_mut(), src, py);
                if !src.is_empty() {
                    s.bump();
                }
                return Vec::new();
            }
            settle_prefix(src.iter(), |v| settle(s, v), |v| v.clone_with_py(py))
        })?
    };
    for value in &rest {
        finish(acc, value)?;
    }
    Ok(())
}

/// Insert every element of `other` into the set behind `acc`.
fn set_add_all<P, A>(acc: &mut A, other: &Bound<PyAny>, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>> + PyClass>,
{
    if let Ok(peer) = other.cast::<A::Coll>() {
        return set_merge(
            acc,
            peer,
            true,
            |s, v| set_add_quiet(s, v, py).is_some(),
            |acc, v| set_add(acc, v, py).map(drop),
        );
    }
    let hint = set_len_of(other).unwrap_or(0);
    let mut copy = acc.write(|s| {
        s.table_mut().reserve(hint);
        DistinctCopy::start(s)
    })?;
    let distinct = other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>();
    for_each_key(acc, other, |acc, v| {
        let copied = distinct
            && acc.write(|s| {
                copy.insert(s, |table| {
                    table.insert(v.clone_with_py(py));
                })
            })?;
        if !copied {
            set_add(acc, v, py)?;
        }
        Ok(false)
    })
    .map(drop)
}

/// Remove every element of `other` from the set behind `acc`.
fn set_remove_all<P, A>(acc: &mut A, other: &Bound<PyAny>, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>> + PyClass>,
{
    if let Ok(peer) = other.cast::<A::Coll>() {
        return set_merge(
            acc,
            peer,
            false,
            |s, v| set_discard_quiet(s, v).is_some(),
            |acc, v| set_discard(acc, v, py).map(drop),
        );
    }
    for_each_key(acc, other, |acc, v| set_discard(acc, v, py).map(|_| false)).map(drop)
}

/// Remove `value` from the set behind `acc` if present, else insert it.
fn set_toggle<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>>>,
{
    if !set_discard(acc, value, py)? {
        set_add(acc, value, py)?;
    }
    Ok(())
}

/// [`set_toggle`] without running Python code; `false` if that would.
fn set_toggle_quiet<P, S>(s: &mut S, value: &HashedAny, py: Python) -> bool
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>>,
{
    match set_discard_quiet(s, value) {
        Some(true) => true,
        Some(false) => set_add_quiet(s, value, py).is_some(),
        None => false,
    }
}

/// Symmetric-difference the set behind `acc` with `other` in place. Like
/// `set.symmetric_difference_update`, an `other` that is not a set is first
/// collected into one.
fn set_symmetric_difference_with<P, A>(
    acc: &mut A,
    other: &Bound<PyAny>,
    py: Python,
) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>> + PyClass>,
{
    if let Ok(peer) = other.cast::<A::Coll>() {
        return set_merge(
            acc,
            peer,
            false,
            |s, v| set_toggle_quiet(s, v, py),
            |acc, v| set_toggle(acc, v, py),
        );
    }
    acc.release();
    let other = lookup_set(other, py)?;
    for_each_key(acc, &other, |acc, v| set_toggle(acc, v, py).map(|()| false)).map(drop)
}

/// `other` itself if it is exactly a `set` or `frozenset`, else its elements
/// collected into a new `set`. Subclasses are copied: they may override
/// `__contains__`, which builtin set operations ignore.
fn lookup_set<'py>(other: &Bound<'py, PyAny>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if other.is_exact_instance_of::<PySet>() || other.is_exact_instance_of::<PyFrozenSet>() {
        return Ok(other.clone());
    }
    let set = PySet::empty(py)?;
    for item in elements(other)? {
        set.add(item?)?;
    }
    Ok(set.into_any())
}

/// The size of `other` if `set` operations look elements up in it directly:
/// a set of type `S`, a builtin set, or with `dicts` an exact `dict`.
fn lookup_size<S: PyClass + Keyed>(other: &Bound<PyAny>, dicts: bool) -> PyResult<Option<usize>> {
    if let Ok(peer) = other.cast::<S>() {
        return Ok(Some(peer.try_borrow()?.table().len()));
    }
    if other.is_instance_of::<PySet>()
        || other.is_instance_of::<PyFrozenSet>()
        || (dicts && other.is_exact_instance_of::<PyDict>())
    {
        return Ok(Some(set_len_of(other)?));
    }
    Ok(None)
}

/// Keep the elements of the private set `s` whose membership in `other`, a
/// collection [`lookup_size`] accepts, is `keep`. Each element is looked up
/// in `other` as `set` looks it up: `other`'s stored element compared first.
fn set_retain_by_lookup<P, S>(
    s: &mut S,
    other: &Bound<PyAny>,
    keep: bool,
    py: Python,
) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    let mut peer = other.cast::<S>().ok().map(Reader::new);
    let mut err = None;
    s.table_mut().retain(|value| {
        if err.is_some() {
            return true;
        }
        let found = match &mut peer {
            Some(peer) => set_contains(peer, value, py),
            None => set_contains_in(other, value.obj_borrowed(py)),
        };
        match found {
            Ok(found) => found == keep,
            Err(e) => {
                err = Some(e);
                true
            }
        }
    });
    err.map_or(Ok(()), Err)
}

/// `set - other` as `set.difference` computes it, on `out`, a private copy of
/// `set`: unless `set` is much larger than a set or `dict` `other`, each
/// element is looked up in `other`; otherwise each element of `other` is
/// removed.
fn set_difference_into<P, S>(out: &mut S, other: &Bound<PyAny>, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    match lookup_size::<S>(other, true)? {
        Some(size) if out.table().len() >> 2 <= size => set_retain_by_lookup(out, other, false, py),
        _ => set_remove_all(&mut Private(out), other, py),
    }
}

/// `set & other` as `set.intersection` computes it, into the empty private
/// `out`: when `other` is a larger set, each element of `set` is looked up in
/// `other`; otherwise each element of `other` is looked up in `set`. The
/// elements looked up are the ones `out` keeps.
fn set_intersection_into<P, S, A>(
    out: &mut S,
    set: &mut A,
    other: &Bound<PyAny>,
    py: Python,
) -> PyResult<()>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
    A: Read<Coll = S>,
{
    let other_len = lookup_size::<S>(other, false)?;
    let set_len = set.read(|s| s.table().len())?;
    if let Some(other_len) = other_len
        && other_len > set_len
    {
        set.read(|s| set_copy_into(out.table_mut(), s.table(), py))?;
        set.release();
        return set_retain_by_lookup(out, other, true, py);
    }
    out.table_mut().reserve(other_len.unwrap_or(0).min(set_len));
    if let Ok(peer) = other.cast::<S>() {
        let rest = {
            let peer = peer.try_borrow()?;
            set.read(|s| {
                settle_prefix(
                    peer.table().iter(),
                    |value| {
                        let quiet = Quiet::begin();
                        let found = s.table().contains(*value);
                        !quiet.undecided() && (!found || set_add_quiet(out, value, py).is_some())
                    },
                    |value| value.clone_with_py(py),
                )
            })?
        };
        set.release();
        for value in &rest {
            if set_contains(set, value, py)? {
                set_add(&mut Private(&mut *out), value, py)?;
            }
        }
        return Ok(());
    }
    for_each_key(set, other, |set, value| {
        if set_contains(set, value, py)? {
            set_add(&mut Private(&mut *out), value, py)?;
        }
        Ok(false)
    })
    .map(drop)
}

/// Whether some element of `other` has membership `present` in the set
/// behind `acc`.
fn set_any_item<P, A>(
    acc: &mut A,
    other: &Bound<PyAny>,
    present: bool,
    py: Python,
) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Read<Coll: Keyed<Table = SetTable<P>>>,
{
    for_each_key(
        acc,
        other,
        |acc, v| Ok(set_contains(acc, v, py)? == present),
    )
}

/// `op` on the tables of `set` and the set `peer`, if it leaves no comparison
/// undecided.
fn quietly_with_peer<P, S, R>(
    set: &Bound<S>,
    peer: &Bound<S>,
    op: impl FnOnce(&SetTable<P>, &SetTable<P>) -> R,
) -> PyResult<Option<R>>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    quietly(|| Ok(op(set.try_borrow()?.table(), peer.try_borrow()?.table())))
}

/// `len(other)` as `set`'s own operations read it: for a `set` or
/// `frozenset`, subclass or not, the size of its table.
fn set_len_of(other: &Bound<PyAny>) -> PyResult<usize> {
    if other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>() {
        // SAFETY: `other` is a live `set` or `frozenset`.
        let len = unsafe { ffi::PySet_Size(other.as_ptr()) };
        return usize::try_from(len).map_err(|_| PyErr::fetch(other.py()));
    }
    other.len()
}

/// `value in other` as `set`'s own operations decide it: for a `set` or
/// `frozenset`, subclass or not, a lookup in its table.
fn set_contains_in(other: &Bound<PyAny>, value: Borrowed<PyAny>) -> PyResult<bool> {
    if other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>() {
        // SAFETY: `other` is a live `set` or `frozenset`; `value` is live.
        return match unsafe { ffi::PySet_Contains(other.as_ptr(), value.as_ptr()) } {
            found if found >= 0 => Ok(found == 1),
            _ => Err(PyErr::fetch(other.py())),
        };
    }
    other.contains(value)
}

/// Whether `set` and `other` share no elements.
fn set_isdisjoint<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    if let Ok(peer) = other.cast::<S>()
        && let Some(disjoint) = quietly_with_peer(set, peer, SetTable::is_disjoint)?
    {
        return Ok(disjoint);
    }
    // Unlike the other set operations, `set.isdisjoint` reads a `set`
    // subclass through its `__iter__`.
    let iterated;
    let other = if !is_builtin_container(other)
        && (other.is_instance_of::<PySet>() || other.is_instance_of::<PyFrozenSet>())
    {
        iterated = other.try_iter()?.into_any();
        &iterated
    } else {
        other
    };
    Ok(!set_any_item(&mut Reader::new(set), other, true, py)?)
}

/// Whether every element of `set` is in `other`.
fn set_issubset<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    if let Ok(peer) = other.cast::<S>() {
        if let Some(subset) = quietly_with_peer(set, peer, SetTable::is_subset)? {
            return Ok(subset);
        }
        let mine: Vec<HashedAny> = set
            .try_borrow()?
            .table()
            .iter()
            .map(|v| v.clone_with_py(py))
            .collect();
        let mut peer = Reader::new(peer);
        for value in &mine {
            if !set_contains(&mut peer, value, py)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let other = lookup_set(other, py)?;
    let mine: Vec<Py<PyAny>> = {
        let me = set.try_borrow()?;
        // A set cannot be a subset of a smaller collection.
        if set_len_of(&other)? < me.table().len() {
            return Ok(false);
        }
        me.table().iter().map(|v| v.obj_clone_ref(py)).collect()
    };
    for value in mine {
        if !set_contains_in(&other, value.bind_borrowed(py))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether every element of `other` is in `set`.
fn set_issuperset<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    if let Ok(peer) = other.cast::<S>()
        && let Some(superset) = quietly_with_peer(set, peer, SetTable::is_superset)?
    {
        return Ok(superset);
    }
    Ok(!set_any_item(&mut Reader::new(set), other, false, py)?)
}

/// Whether `other` is a `dict` keys or items view, which a `set` orders
/// against: the view's own comparison accepts only builtin sets.
fn is_dict_set_view(other: &Bound<PyAny>) -> PyResult<bool> {
    static TYPES: PyOnceLock<[Py<PyType>; 2]> = PyOnceLock::new();
    let py = other.py();
    let types = TYPES.get_or_try_init(py, || -> PyResult<_> {
        let dict = PyDict::new(py);
        Ok([
            dict.call_method0("keys")?.get_type().unbind(),
            dict.call_method0("items")?.get_type().unbind(),
        ])
    })?;
    let ty = other.get_type();
    for view in types {
        if ty.is_subclass(view.bind(py))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `set`'s `<=` (`subset`) or `>=` comparison with `other`, or `<` or `>`
/// with `strict`. As with `set`, an `other` that is neither a set nor a
/// `dict` keys or items view gets `NotImplemented`, so its own reflected
/// method decides.
fn set_order<'py, P, S>(
    set: &Bound<'py, S>,
    other: &Bound<'py, PyAny>,
    subset: bool,
    strict: bool,
) -> PyResult<Bound<'py, PyAny>>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    let py = set.py();
    if is_dict_set_view(other)? {
        let ordered = locked(set, || set_order_view(set, other, subset, strict))?;
        return Ok(PyBool::new(py, ordered).to_owned().into_any());
    }
    if !(other.is_instance_of::<PySet>()
        || other.is_instance_of::<PyFrozenSet>()
        || other.is_instance_of::<PyElasticHashSet>()
        || other.is_instance_of::<PyFunnelHashSet>())
    {
        return Ok(py.NotImplemented().into_bound(py));
    }
    let ordered = locked_with(set, other, || {
        if strict {
            let mine = set.try_borrow()?.table().len();
            let theirs = match lookup_size::<S>(other, false)? {
                Some(len) => len,
                None => other.len()?,
            };
            if (subset && mine >= theirs) || (!subset && mine <= theirs) {
                return Ok(false);
            }
        }
        if subset {
            set_issubset(set, other, py)
        } else {
            set_issuperset(set, other, py)
        }
    })?;
    Ok(PyBool::new(py, ordered).to_owned().into_any())
}

/// [`set_order`] against a `dict` keys or items view, as the view orders
/// itself against a `set`: sizes first, then each element of the smaller
/// side looked up in the other, so a subset test hashes no item of the view.
fn set_order_view<P, S>(
    set: &Bound<S>,
    view: &Bound<PyAny>,
    subset: bool,
    strict: bool,
) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    let py = set.py();
    let (mine, theirs) = (set.try_borrow()?.table().len(), view.len()?);
    let (small, large) = if subset {
        (mine, theirs)
    } else {
        (theirs, mine)
    };
    if small > large || (strict && small == large) {
        return Ok(false);
    }
    if !subset {
        return Ok(!set_any_item(&mut Reader::new(set), view, false, py)?);
    }
    let elements: Vec<Py<PyAny>> = set
        .try_borrow()?
        .table()
        .iter()
        .map(|x| x.obj_clone_ref(py))
        .collect();
    for x in elements {
        if !view.contains(x)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `set` equals `other`: same length and membership. A non-set-like
/// `other` is unequal.
fn set_eq<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    if let Ok(peer) = other.cast::<S>()
        && let Some(equal) = quietly_with_peer(set, peer, |a, b| a == b)?
    {
        return Ok(equal);
    }
    let builtin = other.cast::<S>().is_ok()
        || other.is_instance_of::<PySet>()
        || other.is_instance_of::<PyFrozenSet>();
    if !builtin && !is_set_like(other)? {
        return Ok(false);
    }
    let Ok(other_len) = set_len_of(other) else {
        return Ok(false);
    };
    if other_len != set.try_borrow()?.table().len() {
        return Ok(false);
    }
    // Like `set.__eq__`, look each element of `set` up in another set; a
    // `collections.abc.Set` instead looks each of its own up in `set`.
    if builtin {
        set_issubset(set, other, py)
    } else {
        Ok(!set_any_item(&mut Reader::new(set), other, false, py)?)
    }
}

/// Emits one Python-facing set surface (class + element iterator) per backend.
/// Mirrors `define_map_classes!`: invoked once each for `Elastic` and `Funnel`;
/// state and bump helpers come from [`define_pyclass_state!`].
macro_rules! define_set_classes {
    (
        py_set = $PySet:ident,
        py_set_name = $py_set_name:literal,
        inner = $Inner:ident,
        validate_rf = $validate_rf:ident,
        key_iter = $KeyIter:ident,
        key_iter_name = $key_iter_name:literal,
    ) => {
        define_pyclass_state! {
            py = $PySet,
            py_name = $py_set_name,
            inner = $Inner<HashedAny>,
        }

        impl $PySet {
            /// Apply the in-place `op` to `slf` with [`detach`]ed `other`. On
            /// an error while reading `other`, `keeps_prefix` applies the
            /// items read before it, as `set.update` and
            /// `set.difference_update` do; otherwise nothing changes, as in
            /// `set.symmetric_difference_update`. A raising comparison keeps
            /// the changes made before it, as the builtins do. When `other`
            /// is `slf`, difference ops (`clears_self`) clear the set and the
            /// rest leave it unchanged.
            fn apply_in_place(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
                clears_self: bool,
                keeps_prefix: bool,
                op: impl FnOnce(&mut Writer<'_, '_, Self>, &Bound<PyAny>) -> PyResult<()>,
            ) -> PyResult<()> {
                locked_with(slf, other, || {
                    Self::apply_in_place_locked(slf, other, clears_self, keeps_prefix, op)
                })
            }

            fn apply_in_place_locked(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
                clears_self: bool,
                keeps_prefix: bool,
                op: impl FnOnce(&mut Writer<'_, '_, Self>, &Bound<PyAny>) -> PyResult<()>,
            ) -> PyResult<()> {
                let mut me = Writer::new(slf);
                if other.as_ptr() == slf.as_ptr() {
                    if clears_self {
                        let elements = me.write(|s| {
                            let elements: Vec<_> = s.inner.drain().collect();
                            if !elements.is_empty() {
                                s.bump();
                            }
                            elements
                        })?;
                        drop(me);
                        drop(elements);
                    }
                    return Ok(());
                }
                let (other, pending) = match detach(other, other.is_instance_of::<Self>(), true)? {
                    (_, Some(err)) if !keeps_prefix => return Err(err),
                    detached => detached,
                };
                op(&mut me, &other)?;
                pending.map_or(Ok(()), Err)
            }

            /// An empty set with `self`'s options.
            fn empty_like(&self) -> Self {
                Self::from_inner($Inner::with_capacity_and_reserve(
                    0,
                    self.inner.reserve_fraction(),
                ))
            }

            /// [`set_intersection_into`] a new set with `set`'s options.
            fn intersect_with<A: Read<Coll = Self>>(
                set: &mut A,
                other: &Bound<PyAny>,
                py: Python,
            ) -> PyResult<Self> {
                let mut out = set.read(Self::empty_like)?;
                set_intersection_into(&mut out, set, other, py)?;
                Ok(out)
            }

            /// `slf & others[0] & ...`, each step intersecting the previous
            /// result, as `set.intersection` chains them.
            fn intersect_all<'py>(
                slf: &Bound<'py, Self>,
                others: impl IntoIterator<Item = Bound<'py, PyAny>>,
                py: Python<'py>,
            ) -> PyResult<Self> {
                let copy = || -> PyResult<Self> {
                    locked(slf, || {
                        let me = slf.try_borrow()?;
                        let mut copy = me.empty_like();
                        copy.inner.reserve(me.inner.len());
                        set_copy_into(&mut copy.inner, &me.inner, py);
                        Ok(copy)
                    })
                };
                let mut result: Option<Self> = None;
                for other in others {
                    result = Some(match &mut result {
                        None if other.as_ptr() == slf.as_ptr() => copy()?,
                        None => locked_with(slf, &other, || {
                            Self::intersect_with(&mut Reader::new(slf), &other, py)
                        })?,
                        Some(prev) => locked_peer::<Self, _>(&other, || {
                            Self::intersect_with(&mut Private(prev), &other, py)
                        })?,
                    });
                }
                result.map_or_else(copy, Ok)
            }

            /// `set.intersection_update` with `others`: the result is built
            /// aside, so every operand sees the unchanged set and an error
            /// changes nothing, then replaces `slf`'s elements. `slf` keeps its
            /// own options.
            fn intersect_in_place<'py>(
                slf: &Bound<'py, Self>,
                others: impl IntoIterator<Item = Bound<'py, PyAny>>,
                py: Python<'py>,
            ) -> PyResult<()> {
                let result = Self::intersect_all(slf, others, py)?;
                locked(slf, || Self::replace_elements(slf, result))
            }

            /// Replace `slf`'s elements with `result`'s; `slf` keeps its own
            /// options.
            fn replace_elements(slf: &Bound<Self>, mut result: Self) -> PyResult<()> {
                let mut me = slf.try_borrow_mut()?;
                if me.inner.len() != result.inner.len() {
                    me.bump();
                }
                std::mem::swap(&mut me.inner, &mut result.inner);
                drop(me);
                drop(result);
                Ok(())
            }

            /// [`Self::apply_in_place`] with each of `others` in turn, keeping
            /// the prefix on error. Each operand sees the set as left by the
            /// ones before it, as in `set.update` and `set.difference_update`.
            fn fold_in_place(
                slf: &Bound<Self>,
                others: &Bound<PyTuple>,
                clears_self: bool,
                mut op: impl FnMut(&mut Writer<'_, '_, Self>, &Bound<PyAny>) -> PyResult<()>,
            ) -> PyResult<()> {
                for other in others {
                    Self::apply_in_place(slf, &other, clears_self, true, &mut op)?;
                }
                Ok(())
            }

            /// A copy of `slf` with `op` applied to it with each of `others`.
            fn fold_copy<'py>(
                slf: &Bound<'py, Self>,
                others: impl IntoIterator<Item = Bound<'py, PyAny>>,
                mut op: impl FnMut(&mut Private<'_, Self>, &Bound<PyAny>) -> PyResult<()>,
            ) -> PyResult<Self> {
                let mut new = Self::copy(slf)?;
                for other in others {
                    locked_peer::<Self, _>(&other, || op(&mut Private(&mut new), &other))?;
                }
                Ok(new)
            }
        }

        #[pymethods]
        impl $PySet {
            #[new]
            #[pyo3(signature = (iterable = None, *, capacity = 0))]
            fn new(iterable: Option<&Bound<PyAny>>, capacity: usize, py: Python) -> PyResult<Self> {
                let mut me = Self::from_inner($Inner::with_capacity(capacity));
                if let Some(iterable) = iterable {
                    locked_peer::<Self, _>(iterable, || {
                        set_add_all(&mut Private(&mut me), iterable, py)
                    })?;
                }
                Ok(me)
            }

            #[classmethod]
            #[pyo3(signature = (capacity = 0, reserve_exponent = None))]
            fn with_options(
                _cls: &Bound<PyType>,
                capacity: usize,
                reserve_exponent: Option<u32>,
            ) -> PyResult<Self> {
                let reserve = $validate_rf(reserve_exponent)?;
                Ok(Self::from_inner($Inner::with_capacity_and_reserve(
                    capacity, reserve,
                )))
            }

            /// Runtime support for `Cls[T]` via `types.GenericAlias`.
            #[classmethod]
            fn __class_getitem__<'py>(
                cls: &Bound<'py, PyType>,
                item: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                generic_alias(cls, item)
            }

            fn __len__(slf: &Bound<Self>) -> PyResult<usize> {
                locked(slf, || Ok(slf.try_borrow()?.inner.len()))
            }

            #[getter]
            fn capacity(slf: &Bound<Self>) -> PyResult<usize> {
                locked(slf, || Ok(slf.try_borrow()?.inner.capacity()))
            }

            fn __contains__(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(value)?;
                locked(slf, || {
                    set_contains(&mut Reader::new(slf), probe.as_key(), value.py())
                })
            }

            fn __iter__(slf: &Bound<Self>) -> PyResult<$KeyIter> {
                let py = slf.py();
                locked(slf, || {
                    let snapshot = slf
                        .try_borrow()?
                        .inner
                        .iter()
                        .map(|k| Some(k.obj_clone_ref(py)))
                        .collect();
                    $KeyIter::new(slf, snapshot)
                })
            }

            /// `Name({x, ...})`, as a `set` subclass names itself.
            fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                let py = slf.py();
                let elements: Vec<Py<PyAny>> = locked(slf, || {
                    let me = slf.try_borrow()?;
                    PyResult::Ok(me.inner.iter().map(|x| x.obj_clone_ref(py)).collect())
                })?;
                container_repr(slf.as_any(), elements, |out, x| {
                    out.push_str(&x.bind(py).repr()?.to_cow()?);
                    Ok(())
                })
            }

            fn copy(slf: &Bound<Self>) -> PyResult<Self> {
                locked(slf, || {
                    let me = slf.try_borrow()?;
                    let mut new = $Inner::with_capacity(me.inner.len());
                    set_copy_into(&mut new, &me.inner, slf.py());
                    Ok(Self::from_inner(new))
                })
            }

            fn add(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                locked(slf, || {
                    set_add(&mut Writer::new(slf), probe.as_key(), value.py())
                })
                .map(drop)
            }

            fn discard(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                locked(slf, || {
                    set_discard(&mut Writer::new(slf), probe.as_key(), value.py())
                })
                .map(drop)
            }

            fn remove(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                let removed = locked(slf, || {
                    set_discard(&mut Writer::new(slf), probe.as_key(), value.py())
                })?;
                if removed {
                    Ok(())
                } else {
                    Err(missing_key(value))
                }
            }

            fn pop(slf: &Bound<Self>) -> PyResult<Py<PyAny>> {
                let value = locked(slf, || {
                    let mut me = slf.try_borrow_mut()?;
                    // `extract_if` removes only the elements it yields, so
                    // taking one leaves the rest intact.
                    let Some(value) = me.inner.extract_if(|_| true).next() else {
                        return Err(PyKeyError::new_err("pop from an empty set"));
                    };
                    me.bump();
                    Ok(value)
                })?;
                Ok(value.obj_clone_ref(slf.py()))
            }

            fn clear(slf: &Bound<Self>) -> PyResult<()> {
                locked(slf, || {
                    let mut me = slf.try_borrow_mut()?;
                    // Dropping an entry can run `__del__`, so drop them with
                    // the borrow released.
                    let entries: Vec<_> = me.inner.drain().collect();
                    me.bump();
                    drop(me);
                    drop(entries);
                    Ok(())
                })
            }

            fn isdisjoint(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                locked_with(slf, other, || set_isdisjoint(slf, other, slf.py()))
            }

            fn issubset(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                locked_with(slf, other, || set_issubset(slf, other, slf.py()))
            }

            fn issuperset(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                locked_with(slf, other, || set_issuperset(slf, other, slf.py()))
            }

            #[pyo3(signature = (*others))]
            fn union(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<Self> {
                Self::fold_copy(slf, others, |s, o| set_add_all(s, o, o.py()))
            }

            #[pyo3(signature = (*others))]
            fn intersection(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<Self> {
                Self::intersect_all(slf, others, slf.py())
            }

            /// Like `set.difference`, the first operand is taken by
            /// [`set_difference_into`] and the rest removed element by element.
            #[pyo3(signature = (*others))]
            fn difference(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<Self> {
                let mut first = true;
                Self::fold_copy(slf, others, |s, o| {
                    if std::mem::take(&mut first) {
                        set_difference_into(s.0, o, o.py())
                    } else {
                        set_remove_all(s, o, o.py())
                    }
                })
            }

            fn symmetric_difference(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::fold_copy(slf, [other.clone()], |s, o| {
                    set_symmetric_difference_with(s, o, o.py())
                })
            }

            #[pyo3(signature = (*others))]
            fn update(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<()> {
                Self::fold_in_place(slf, others, false, |s, o| set_add_all(s, o, o.py()))
            }

            #[pyo3(signature = (*others))]
            fn intersection_update(
                slf: &Bound<Self>,
                others: &Bound<PyTuple>,
                py: Python,
            ) -> PyResult<()> {
                if others.len() == 1 {
                    Self::__iand__(slf, &others.get_item(0)?, py)
                } else {
                    Self::intersect_in_place(slf, others, py)
                }
            }

            #[pyo3(signature = (*others))]
            fn difference_update(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<()> {
                Self::fold_in_place(slf, others, true, |s, o| set_remove_all(s, o, o.py()))
            }

            fn symmetric_difference_update(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
            ) -> PyResult<()> {
                Self::apply_in_place(slf, other, true, false, |s, o| {
                    set_symmetric_difference_with(s, o, o.py())
                })
            }

            fn __eq__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                locked_with(slf, other, || set_eq(slf, other, slf.py()))
            }

            fn __le__<'py>(
                slf: &Bound<'py, Self>,
                other: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                set_order(slf, other, true, false)
            }

            fn __lt__<'py>(
                slf: &Bound<'py, Self>,
                other: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                set_order(slf, other, true, true)
            }

            fn __ge__<'py>(
                slf: &Bound<'py, Self>,
                other: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                set_order(slf, other, false, false)
            }

            fn __gt__<'py>(
                slf: &Bound<'py, Self>,
                other: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                set_order(slf, other, false, true)
            }

            fn __or__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::fold_copy(slf, [other.clone()], |s, o| set_add_all(s, o, o.py()))
            }

            fn __ror__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                // Union is commutative for membership; result keeps this backend.
                Self::__or__(slf, other)
            }

            fn __and__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::intersect_all(slf, [other.clone()], slf.py())
            }

            fn __rand__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::__and__(slf, other)
            }

            fn __sub__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::fold_copy(slf, [other.clone()], |s, o| {
                    set_difference_into(s.0, o, o.py())
                })
            }

            /// `other - slf`: fill a fresh set of this backend from `other`,
            /// then drop every element of `slf`.
            fn __rsub__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                let py = slf.py();
                let mut new = Self::from_inner($Inner::new());
                let mut acc = Private(&mut new);
                locked_peer::<Self, _>(other, || set_add_all(&mut acc, other, py))?;
                locked(slf, || set_remove_all(&mut acc, slf.as_any(), py))?;
                Ok(new)
            }

            fn __xor__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::symmetric_difference(slf, other)
            }

            fn __rxor__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<Self> {
                Self::symmetric_difference(slf, other)
            }

            fn __ior__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<()> {
                Self::apply_in_place(slf, other, false, true, |s, o| set_add_all(s, o, o.py()))
            }

            /// Holds the lock from the first read to the swap, as
            /// `set.__iand__` does. Python code run meanwhile can suspend it,
            /// as it can `set`'s.
            fn __iand__(slf: &Bound<Self>, other: &Bound<PyAny>, py: Python) -> PyResult<()> {
                locked_with(slf, other, || {
                    if other.is(slf) {
                        return Ok(());
                    }
                    let result = Self::intersect_with(&mut Reader::new(slf), other, py)?;
                    Self::replace_elements(slf, result)
                })
            }

            fn __isub__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<()> {
                Self::apply_in_place(slf, other, true, true, |s, o| set_remove_all(s, o, o.py()))
            }

            fn __ixor__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<()> {
                Self::symmetric_difference_update(slf, other)
            }
        }

        define_iter!($KeyIter, $key_iter_name, $PySet);
    };
}

define_set_classes! {
    py_set = PyElasticHashSet,
    py_set_name = "ElasticHashSet",
    inner = ElasticHashSet,
    validate_rf = parse_reserve,
    key_iter = PyElasticSetIter,
    key_iter_name = "_ElasticSetIter",
}

define_set_classes! {
    py_set = PyFunnelHashSet,
    py_set_name = "FunnelHashSet",
    inner = FunnelHashSet,
    validate_rf = validate_funnel_reserve,
    key_iter = PyFunnelSetIter,
    key_iter_name = "_FunnelSetIter",
}

define_map_classes! {
    py_map = PyElasticHashMap,
    py_map_name = "ElasticHashMap",
    inner = ElasticHashMap,
    validate_rf = parse_reserve,
    key_iter = PyElasticKeyIter,
    key_iter_name = "_ElasticKeyIter",
    value_iter = PyElasticValueIter,
    value_iter_name = "_ElasticValueIter",
    item_iter = PyElasticItemIter,
    item_iter_name = "_ElasticItemIter",
    keys_view = PyElasticKeysView,
    keys_view_name = "elastic_keys",
    values_view = PyElasticValuesView,
    values_view_name = "elastic_values",
    items_view = PyElasticItemsView,
    items_view_name = "elastic_items",
}

define_map_classes! {
    py_map = PyFunnelHashMap,
    py_map_name = "FunnelHashMap",
    inner = FunnelHashMap,
    validate_rf = validate_funnel_reserve,
    key_iter = PyFunnelKeyIter,
    key_iter_name = "_FunnelKeyIter",
    value_iter = PyFunnelValueIter,
    value_iter_name = "_FunnelValueIter",
    item_iter = PyFunnelItemIter,
    item_iter_name = "_FunnelItemIter",
    keys_view = PyFunnelKeysView,
    keys_view_name = "funnel_keys",
    values_view = PyFunnelValuesView,
    values_view_name = "funnel_values",
    items_view = PyFunnelItemsView,
    items_view_name = "funnel_items",
}

/// Register the four public collections and their `collections.abc`
/// membership. Iterator pyclasses are implementation types: instances flow
/// out of `__iter__` without being module attributes.
#[pymodule]
fn opthash(m: &Bound<PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<PyElasticHashMap>()?;
    m.add_class::<PyFunnelHashMap>()?;
    m.add_class::<PyElasticHashSet>()?;
    m.add_class::<PyFunnelHashSet>()?;

    let abc = py.import("collections.abc")?;
    let registrations: [(&str, Bound<PyType>); 4] = [
        ("MutableMapping", py.get_type::<PyElasticHashMap>()),
        ("MutableMapping", py.get_type::<PyFunnelHashMap>()),
        ("MutableSet", py.get_type::<PyElasticHashSet>()),
        ("MutableSet", py.get_type::<PyFunnelHashSet>()),
    ];
    for (abc_name, ty) in registrations {
        abc.getattr(abc_name)?.call_method1("register", (ty,))?;
    }
    Ok(())
}
