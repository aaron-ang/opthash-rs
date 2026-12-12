#![cfg(feature = "python")]
// Raw-pointer casts in pyo3 macro expansions. Per-fn `#[allow]` doesn't reach
// the generated wrapper, so suppression must be file-level.
#![allow(clippy::ptr_as_ptr, clippy::borrow_as_ptr, clippy::ref_as_ptr)]

use std::hash::{Hash, Hasher};
use std::iter;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicUsize, Ordering};

use pyo3::Borrowed;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyFrozenSet, PyList, PySet, PyString, PyTuple, PyType};

use crate::map::{HashMap, TableBackend};
use crate::set::HashSet;
use crate::{ElasticHashMap, ElasticHashSet, FunnelHashMap, FunnelHashSet, ReserveFraction};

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

    /// Compute `__hash__` once and take a strong ref. See
    /// [`ProbeKey::into_owned`] for why the refcount bump is a raw `Py_INCREF`.
    fn from_bound(ob: &Bound<PyAny>) -> PyResult<Self> {
        Ok(ProbeKey::from_bound(ob)?.into_owned())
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

    /// Upgrade to an owning [`HashedAny`], reusing the cached hash and tag so
    /// `__hash__` runs once per key even on a probe-then-insert path. Uses raw
    /// `Py_INCREF` rather than `Bound::clone().unbind() + forget` to avoid
    /// `Py<PyAny>` moves the optimizer doesn't always elide.
    fn into_owned(self) -> HashedAny {
        // SAFETY: the `'a` borrow keeps the object live and the GIL held.
        unsafe { ffi::Py_INCREF(self.inner.obj_ptr()) };
        ManuallyDrop::into_inner(self.inner)
    }
}

impl Hash for HashedAny {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_isize(self.hash);
    }
}

impl PartialEq for HashedAny {
    /// Short-circuits before falling back to Python rich compare: hash
    /// mismatch, pointer identity, then a kind-tagged fast path —
    /// str/str via UTF-8 bytes and int/int via `PyLong_AsLongLongAndOverflow`.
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
            // A comparison already raised in this operation: stop calling
            // `__eq__` and let [`checked`] report it.
            if PyErr::occurred(py) {
                return false;
            }
            self.obj_borrowed(py)
                .eq(other.obj_borrowed(py))
                .unwrap_or_else(|err| {
                    err.restore(py);
                    EQ_ERRORS.fetch_add(1, Ordering::Relaxed);
                    false
                })
        })
    }
}

impl Eq for HashedAny {}

/// Count of `__eq__` errors parked in the interpreter's error indicator, so
/// an operation whose comparisons all succeeded skips the indicator lookup.
/// Bumps from other threads only cost a redundant lookup.
static EQ_ERRORS: AtomicUsize = AtomicUsize::new(0);

/// The error a comparison parked while `op` ran. `before` is `EQ_ERRORS` read
/// before `op`.
#[inline]
fn parked_eq_error(py: Python, before: usize) -> Option<PyErr> {
    if EQ_ERRORS.load(Ordering::Relaxed) == before {
        return None;
    }
    fetch_parked_eq_error(py)
}

#[cold]
fn fetch_parked_eq_error(py: Python) -> Option<PyErr> {
    PyErr::occurred(py).then(|| PyErr::fetch(py))
}

/// Run a table operation that compares keys, raising the first error a key's
/// `__eq__` raised during it. `Eq` cannot fail, so a raising `__eq__` parks
/// its error in the interpreter's error indicator and reads as unequal.
#[inline]
fn checked<R>(py: Python, op: impl FnOnce() -> R) -> PyResult<R> {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let result = op();
    parked_eq_error(py, before).map_or(Ok(result), Err)
}

/// Run a table operation whose keys are known to be pairwise distinct (a copy
/// into a fresh table), where a raising `__eq__` correctly reads as unequal.
/// `op` must call no Python API while an error may be parked.
#[inline]
fn assume_distinct<R>(py: Python, op: impl FnOnce() -> R) -> R {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let result = op();
    drop(parked_eq_error(py, before));
    result
}

// A comparison that parks an error reads as unequal, but identity and the
// str/int fast paths still match. So an insert can go ahead beside an equal
// key, and a removal can still find its target. The helpers below undo either
// while the error stays parked, which keeps `__eq__` from running, so looking
// the key up again lands on exactly the entry the operation touched.

#[cold]
fn rollback_eq_error(py: Python, err: PyErr, undo: impl FnOnce()) -> PyErr {
    err.restore(py);
    undo();
    PyErr::fetch(py)
}

/// Insert or replace a clone of `key`, changing nothing if comparing it
/// raised. `key` is borrowed so its object outlives the undo lookup.
#[inline]
fn map_insert<P: TableBackend<HashedAny, Py<PyAny>>>(
    inner: &mut HashMap<HashedAny, Py<PyAny>, P>,
    key: &HashedAny,
    value: Py<PyAny>,
    py: Python,
) -> PyResult<()> {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let replaced = inner.insert(key.clone_with_py(py), value);
    let Some(err) = parked_eq_error(py, before) else {
        return Ok(());
    };
    Err(rollback_eq_error(py, err, || match replaced {
        None => drop(inner.remove(key)),
        Some(old) => {
            if let Some(value) = inner.get_mut(key) {
                *value = old;
            }
        }
    }))
}

/// Remove `key`'s entry and return its value, changing nothing if comparing
/// `key` raised.
#[inline]
fn map_remove<P: TableBackend<HashedAny, Py<PyAny>>>(
    inner: &mut HashMap<HashedAny, Py<PyAny>, P>,
    key: &HashedAny,
    py: Python,
) -> PyResult<Option<Py<PyAny>>> {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let removed = inner.remove_entry(key);
    let Some(err) = parked_eq_error(py, before) else {
        return Ok(removed.map(|(_, value)| value));
    };
    if let Some((key, value)) = removed {
        return Err(rollback_eq_error(py, err, || {
            inner.insert(key, value);
        }));
    }
    Err(err)
}

/// Insert a clone of `value` if absent; return whether it was inserted.
/// Changes nothing if comparing `value` raised.
#[inline]
fn set_insert<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    value: &HashedAny,
    py: Python,
) -> PyResult<bool> {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let inserted = inner.insert(value.clone_with_py(py));
    let Some(err) = parked_eq_error(py, before) else {
        return Ok(inserted);
    };
    if inserted {
        return Err(rollback_eq_error(py, err, || {
            inner.remove(value);
        }));
    }
    Err(err)
}

/// Remove `value`; return whether it was present. Changes nothing if
/// comparing `value` raised.
#[inline]
fn set_remove<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    value: &HashedAny,
    py: Python,
) -> PyResult<bool> {
    let before = EQ_ERRORS.load(Ordering::Relaxed);
    let removed = inner.take(value);
    let Some(err) = parked_eq_error(py, before) else {
        return Ok(removed.is_some());
    };
    if let Some(removed) = removed {
        return Err(rollback_eq_error(py, err, || {
            inner.insert(removed);
        }));
    }
    Err(err)
}

// Backend-generic map operations. The per-backend `#[pyclass]` shims below
// resolve the same-type fast path (`other.cast::<Self>()`) and pass the peer's
// `inner` as `same_inner`; the logic lives here once, generic over the backend
// table `P`.

/// Clone every entry of `src` into `dst` under `py`.
fn map_extend_cloned<P: TableBackend<HashedAny, Py<PyAny>>>(
    dst: &mut HashMap<HashedAny, Py<PyAny>, P>,
    src: &HashMap<HashedAny, Py<PyAny>, P>,
    py: Python,
) -> PyResult<()> {
    for (k, v) in src {
        map_insert(dst, k, v.clone_ref(py), py)?;
    }
    Ok(())
}

/// Clone every entry of `src` into the empty `dst`, where no comparison can
/// fail.
fn map_copy_into<P: TableBackend<HashedAny, Py<PyAny>>>(
    dst: &mut HashMap<HashedAny, Py<PyAny>, P>,
    src: &HashMap<HashedAny, Py<PyAny>, P>,
    py: Python,
) {
    assume_distinct(py, || {
        for (k, v) in src {
            dst.insert(k.clone_with_py(py), v.clone_ref(py));
        }
    });
}

/// Apply `dict.update` semantics to `inner`: same-type peer (`same_inner`,
/// honored regardless of `other`), then `PyDict`, `keys()` mapping, `(k, v)`
/// iterable, and `kwargs`.
fn map_update<P: TableBackend<HashedAny, Py<PyAny>>>(
    inner: &mut HashMap<HashedAny, Py<PyAny>, P>,
    other: Option<&Bound<PyAny>>,
    kwargs: Option<&Bound<PyDict>>,
    py: Python,
    same_inner: Option<&HashMap<HashedAny, Py<PyAny>, P>>,
) -> PyResult<()> {
    if let Some(peer) = same_inner {
        inner.reserve(peer.len());
        if inner.is_empty() {
            map_copy_into(inner, peer, py);
        } else {
            map_extend_cloned(inner, peer, py)?;
        }
    } else if let Some(other) = other {
        if let Ok(dict) = other.cast::<PyDict>() {
            inner.reserve(dict.len());
            if inner.is_empty() {
                // A dict's keys are already distinct.
                for (k, v) in dict.iter() {
                    let key = HashedAny::from_bound(&k)?;
                    assume_distinct(py, || inner.insert(key, v.unbind()));
                }
            } else {
                for (k, v) in dict.iter() {
                    let key = ProbeKey::from_bound(&k)?;
                    map_insert(inner, key.as_key(), v.unbind(), py)?;
                }
            }
        } else if other.hasattr("keys")? {
            if let Ok(hint) = other.len() {
                inner.reserve(hint);
            }
            let keys = other.call_method0("keys")?;
            for k in keys.try_iter()? {
                let k = k?;
                let v = other.get_item(&k)?;
                let key = ProbeKey::from_bound(&k)?;
                map_insert(inner, key.as_key(), v.unbind(), py)?;
            }
        } else {
            if let Ok(hint) = other.len() {
                inner.reserve(hint);
            }
            for item in other.try_iter()? {
                let item = item?;
                let len = item.len().map_err(|_| {
                    PyValueError::new_err("update sequence elements must be 2-tuples")
                })?;
                if len != 2 {
                    return Err(PyValueError::new_err(
                        "update sequence elements must be 2-tuples",
                    ));
                }
                let k = item.get_item(0)?;
                let v = item.get_item(1)?;
                let key = ProbeKey::from_bound(&k)?;
                map_insert(inner, key.as_key(), v.unbind(), py)?;
            }
        }
    }
    if let Some(kwargs) = kwargs {
        inner.reserve(kwargs.len());
        for (k, v) in kwargs.iter() {
            let key = ProbeKey::from_bound(&k)?;
            map_insert(inner, key.as_key(), v.unbind(), py)?;
        }
    }
    Ok(())
}

/// `map == other` as `dict` compares, for `other` of `map`'s type, a `dict`,
/// or any `keys()` mapping: equal lengths, then each entry's current value
/// against `other`'s value for its key, identity first. A key lookup in
/// `other` or a value comparison that may run Python code runs after `map`'s
/// borrow is released, so it may read or change either side; a key `__eq__`
/// reached only through a hash collision still runs under the borrow.
fn map_eq<'py, M: pyo3::PyClass, P: TableBackend<HashedAny, Py<PyAny>>>(
    map: &Bound<'py, M>,
    inner: fn(&M) -> &HashMap<HashedAny, Py<PyAny>, P>,
    other: &Bound<'py, PyAny>,
) -> PyResult<bool> {
    let py = map.py();
    let peer = other.cast::<M>().ok();
    let dict = other.cast::<PyDict>().ok();
    let other_len = if let Some(peer) = peer {
        inner(&*peer.try_borrow()?).len()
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
            let peer = peer.try_borrow()?;
            return Ok(checked(py, || inner(&*peer).get(key))?.map(|v| v.bind(py).clone()));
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
    let deferred = {
        let m = map.try_borrow()?;
        let entries = inner(&*m);
        if entries.len() != other_len {
            return Ok(false);
        }
        let peer_ref = peer.map(Bound::try_borrow).transpose()?;
        let mut deferred = Vec::new();
        for (k, v) in entries {
            // Looking a key up in a table by its cached hash, or an exact
            // `str` or `int` up in a `dict`, runs no Python code unless
            // `other` holds a different key of equal hash.
            let settled = if let Some(peer) = &peer_ref {
                match checked(py, || inner(peer).get(k))? {
                    Some(ov) => quiet_eq(v.bind(py), ov.bind(py))?,
                    None => return Ok(false),
                }
            } else if let Some(dict) = dict
                && k.kind() != HashKind::Other
            {
                match dict_item(dict, k)? {
                    Some(ov) => quiet_eq(v.bind(py), &ov)?,
                    None => return Ok(false),
                }
            } else {
                None
            };
            match settled {
                Some(true) => {}
                Some(false) => return Ok(false),
                None => deferred.push(k.clone_with_py(py)),
            }
        }
        deferred
    };
    for k in deferred {
        let value = {
            let m = map.try_borrow()?;
            checked(py, || inner(&*m).get(&k))?.map(|v| v.clone_ref(py))
        };
        // Like `dict`, skip an entry an earlier comparison removed.
        let Some(value) = value else { continue };
        match lookup(&k)? {
            Some(ov) if same_or_equal(value.bind(py), &ov)? => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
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
/// through, since iterating them runs no user code. Their elements are still
/// hashed, compared, and (for `dict.update` pairs) unpacked under the borrow,
/// so an element whose `__hash__` reads the receiver raises `RuntimeError`. Anything
/// else (a view or iterator over the receiver, a generator) is collected into
/// a list first. Items yielded before an iteration error are kept, and the
/// error is returned with them so the caller decides whether to apply them.
fn detach<'py>(other: &Bound<'py, PyAny>, same_type: bool) -> PyResult<Detached<'py>> {
    if same_type
        || other.is_exact_instance_of::<PyDict>()
        || other.is_exact_instance_of::<PySet>()
        || other.is_exact_instance_of::<PyFrozenSet>()
        || other.is_exact_instance_of::<PyList>()
        || other.is_exact_instance_of::<PyTuple>()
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

/// [`detach`] for a `dict.update` operand: a mapping other than an exact
/// `dict` is read through `keys()` and `__getitem__` into `(key, value)`
/// pairs, which [`map_update`] accepts as an iterable.
fn detach_mapping<'py>(other: &Bound<'py, PyAny>, same_type: bool) -> PyResult<Detached<'py>> {
    if same_type || other.is_exact_instance_of::<PyDict>() || !other.hasattr("keys")? {
        return detach(other, same_type);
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

/// Route a `#[pyclass]` method to its backend-generic op, resolving the
/// same-type fast path: if `other` is the same pyclass, borrow its `inner` and
/// pass it as the trailing `same_inner`, else pass `None`. `$recv` is
/// `&self.inner` or `&mut self.inner`; `$arg`s go between `other` and `same_inner`.
macro_rules! dispatch_same_type {
    ($f:ident, $recv:expr, $other:expr $(, $arg:expr)*) => {
        match $other.cast::<Self>() {
            Ok(o) => {
                let peer = o.try_borrow()?;
                $f($recv, $other $(, $arg)*, Some(&peer.inner))
            }
            Err(_) => $f($recv, $other $(, $arg)*, None),
        }
    };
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

/// Emits the pyclass state struct and its generation-bump helpers, shared by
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

            /// Invalidate active iterator snapshots. Call after every change to
            /// the key set.
            #[inline]
            fn bump(&mut self) {
                self.generation = self.generation.wrapping_add(1);
            }

            /// Run an in-place op and bump once if it changed the key set:
            /// if it reports a change, or if the length moved, as it does when
            /// an op inserts some entries and then raises.
            #[inline]
            fn mutate(&mut self, op: impl FnOnce(&mut Self) -> PyResult<bool>) -> PyResult<()> {
                let before = self.inner.len();
                let changed = op(self);
                if matches!(changed, Ok(true)) || before != self.inner.len() {
                    self.bump();
                }
                changed.map(drop)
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

        impl $PyMap {
            /// Fresh map holding `self` and `other`. The side inserted last
            /// wins duplicate keys, so `other_first` selects `other | self`.
            fn merged(
                &self,
                other: &Bound<PyAny>,
                other_first: bool,
                py: Python,
            ) -> PyResult<Self> {
                let cap = self.inner.len().saturating_add(other.len().unwrap_or(0));
                let mut new = Self::from_inner($Inner::with_capacity(cap));
                if other_first {
                    new.update_from(Some(other), None, py)?;
                    map_extend_cloned(&mut new.inner, &self.inner, py)?;
                } else {
                    map_copy_into(&mut new.inner, &self.inner, py);
                    new.update_from(Some(other), None, py)?;
                }
                Ok(new)
            }

            /// `value`, a snapshot of `key`'s value, or the map's current
            /// value for `key` once a value has been replaced since the
            /// snapshot read `writes`. `key` carries its cached hash, so no
            /// `__hash__` runs.
            fn current_value(
                &self,
                key: &HashedAny,
                value: Py<PyAny>,
                writes: u64,
                py: Python,
            ) -> PyResult<Py<PyAny>> {
                if self.value_writes == writes {
                    return Ok(value);
                }
                Ok(checked(py, || self.inner.get(key))?.map_or(value, |live| live.clone_ref(py)))
            }

            /// [`map_update`] from `other`, which must not be `self`.
            fn update_from(
                &mut self,
                other: Option<&Bound<PyAny>>,
                kwargs: Option<&Bound<PyDict>>,
                py: Python,
            ) -> PyResult<()> {
                let peer = other
                    .and_then(|o| o.cast::<Self>().ok())
                    .map(Bound::try_borrow)
                    .transpose()?;
                let same_inner = peer.as_ref().map(|p| &p.inner);
                // `update` only adds keys, so a new key moves the length.
                self.value_writes = self.value_writes.wrapping_add(1);
                self.mutate(|s| {
                    map_update(&mut s.inner, other, kwargs, py, same_inner).map(|()| false)
                })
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
                if other.is_some() || kwargs.is_some() {
                    me.update_from(other, kwargs, py)?;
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
                let val = value.unwrap_or_else(|| py.None());
                for k in iterable.try_iter()? {
                    let k = k?;
                    let key = ProbeKey::from_bound(&k)?;
                    map_insert(&mut me.inner, key.as_key(), val.clone_ref(py), py)?;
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

            fn __len__(&self) -> usize {
                self.inner.len()
            }

            #[getter]
            fn capacity(&self) -> usize {
                self.inner.capacity()
            }

            fn __contains__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(key)?;
                let me = slf.try_borrow()?;
                checked(key.py(), || me.inner.contains_key(probe.as_key()))
            }

            fn __getitem__(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                py: Python,
            ) -> PyResult<Py<PyAny>> {
                let probe = ProbeKey::from_bound(key)?;
                let me = slf.try_borrow()?;
                match checked(py, || me.inner.get(probe.as_key()))? {
                    Some(v) => Ok(v.clone_ref(py)),
                    None => Err(missing_key(key)),
                }
            }

            fn __setitem__(
                slf: &Bound<Self>,
                key: &Bound<PyAny>,
                value: &Bound<PyAny>,
            ) -> PyResult<()> {
                let probe = ProbeKey::from_bound(key)?;
                let mut me = slf.try_borrow_mut()?;
                let before = me.inner.len();
                map_insert(
                    &mut me.inner,
                    probe.as_key(),
                    value.clone().unbind(),
                    key.py(),
                )?;
                if me.inner.len() == before {
                    me.value_writes = me.value_writes.wrapping_add(1);
                } else {
                    me.bump();
                }
                Ok(())
            }

            fn __delitem__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(key)?;
                let mut me = slf.try_borrow_mut()?;
                match map_remove(&mut me.inner, probe.as_key(), key.py())? {
                    Some(_) => {
                        me.bump();
                        Ok(())
                    }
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
                let me = slf.try_borrow()?;
                Ok(match checked(py, || me.inner.get(probe.as_key()))? {
                    Some(v) => v.clone_ref(py),
                    None => default.unwrap_or_else(|| py.None()),
                })
            }

            fn clear(&mut self) {
                // One outer attach so per-entry `HashedAny::drop` hits the
                // cheap already-attached path instead of re-acquiring GIL state.
                Python::attach(|_py| self.inner.clear());
                self.bump();
            }

            /// `Name({k: v, ...})`, as a `dict` subclass names itself.
            fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                let py = slf.py();
                let entries: Vec<(Py<PyAny>, Py<PyAny>)> = slf
                    .try_borrow()?
                    .inner
                    .iter()
                    .map(|(k, v)| (k.obj_clone_ref(py), v.clone_ref(py)))
                    .collect();
                container_repr(slf.as_any(), entries, |out, (k, v)| {
                    out.push_str(&k.bind(py).repr()?.to_cow()?);
                    out.push_str(": ");
                    out.push_str(&v.bind(py).repr()?.to_cow()?);
                    Ok(())
                })
            }

            fn __iter__(slf: &Bound<Self>) -> PyResult<$KeyIter> {
                let py = slf.py();
                let snapshot = slf
                    .try_borrow()?
                    .inner
                    .iter()
                    .map(|(k, _)| Some(k.obj_clone_ref(py)))
                    .collect();
                $KeyIter::new(slf, snapshot)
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
                let (other, pending) = match other.filter(|o| !o.is(slf)) {
                    Some(o) => {
                        let (o, pending) = detach_mapping(o, o.is_instance_of::<Self>())?;
                        (Some(o), pending)
                    }
                    None => (None, None),
                };
                // Like `dict.update`, keyword arguments apply only once `other`
                // has been read in full.
                let kwargs = kwargs.filter(|_| pending.is_none());
                slf.try_borrow_mut()?
                    .update_from(other.as_ref(), kwargs, py)?;
                pending.map_or(Ok(()), Err)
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
                let mut me = slf.try_borrow_mut()?;
                match map_remove(&mut me.inner, probe.as_key(), key.py())? {
                    Some(v) => {
                        me.bump();
                        Ok(v)
                    }
                    None => match default.get_borrowed_item(0) {
                        Ok(default) => Ok(default.to_owned().unbind()),
                        Err(_) => Err(missing_key(key)),
                    },
                }
            }

            fn popitem<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
                let Some((k, v)) = self.inner.extract_if(|_, _| true).next() else {
                    return Err(PyKeyError::new_err("popitem(): map is empty"));
                };
                self.bump();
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
                let mut me = slf.try_borrow_mut()?;
                if let Some(v) = checked(py, || me.inner.get(probe.as_key()))? {
                    return Ok(v.clone_ref(py));
                }
                let value = default.unwrap_or_else(|| py.None());
                map_insert(&mut me.inner, probe.as_key(), value.clone_ref(py), py)?;
                me.bump();
                Ok(value)
            }

            fn copy(&self, py: Python) -> Self {
                let mut new = $Inner::with_capacity(self.inner.len());
                map_copy_into(&mut new, &self.inner, py);
                Self::from_inner(new)
            }

            fn __eq__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                map_eq(slf, |m| &m.inner, other)
            }

            fn __or__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                self.merged(other, false, py)
            }

            fn __ror__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                self.merged(other, true, py)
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
                Ok(self.map.try_borrow(py)?.inner.len())
            }
            fn __contains__(&self, key: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(key)?;
                let m = self.map.try_borrow(py)?;
                checked(py, || m.inner.contains_key(probe.as_key()))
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
                Ok(self.map.try_borrow(py)?.inner.len())
            }
            /// Searches as `dict` does, comparing each current value in turn.
            /// A comparison that may run Python code runs after the borrow is
            /// released, over the entries not yet compared, and like `dict`
            /// iteration it raises if the keys change before the next one.
            fn __contains__(&self, value: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                let map = self.map.bind(py);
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
                    let v = map.try_borrow()?.current_value(&k, v, writes, py)?;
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
                Ok(self.map.try_borrow(py)?.inner.len())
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
                let stored = {
                    let m = self.map.try_borrow(py)?;
                    checked(py, || m.inner.get(probe.as_key()))?.map(|v| v.clone_ref(py))
                };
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
                if self.map.try_borrow(py)?.generation != self.expected_gen {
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
                let map = self.map.try_borrow(py)?;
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
                let value = map.current_value(&key, value, self.expected_writes, py)?;
                drop(map);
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
    [
        &raw mut ffi::PyLong_Type,
        &raw mut ffi::PyUnicode_Type,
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

// Backend-generic set operations, shimmed like the map operations above.

/// Clone every element of `src` into the empty `dst`, where no comparison can
/// fail.
fn set_copy_into<P: TableBackend<HashedAny, ()>>(
    dst: &mut HashSet<HashedAny, P>,
    src: &HashSet<HashedAny, P>,
    py: Python,
) {
    assume_distinct(py, || {
        for value in src {
            dst.insert(value.clone_with_py(py));
        }
    });
}

/// Insert every element of `other` into `inner`; return whether it changed.
fn set_add_all<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    let before = inner.len();
    let py = other.py();
    if let Some(peer) = same_inner {
        inner.reserve(peer.len());
        if inner.is_empty() {
            set_copy_into(inner, peer, py);
        } else {
            for value in peer {
                set_insert(inner, value, py)?;
            }
        }
    } else if inner.is_empty()
        && (other.is_exact_instance_of::<PySet>() || other.is_exact_instance_of::<PyFrozenSet>())
    {
        // A set's elements are already distinct.
        inner.reserve(other.len()?);
        for item in other.try_iter()? {
            let value = HashedAny::from_bound(&item?)?;
            assume_distinct(py, || inner.insert(value));
        }
    } else {
        if let Ok(hint) = other.len() {
            inner.reserve(hint);
        }
        for item in other.try_iter()? {
            let item = item?;
            let probe = ProbeKey::from_bound(&item)?;
            set_insert(inner, probe.as_key(), py)?;
        }
    }
    Ok(inner.len() != before)
}

/// Remove every element of `other` from `inner`; return whether it changed.
fn set_remove_all<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    let before = inner.len();
    if let Some(peer) = same_inner {
        for value in peer {
            set_remove(inner, value, other.py())?;
        }
    } else {
        for item in other.try_iter()? {
            let item = item?;
            let probe = ProbeKey::from_bound(&item)?;
            set_remove(inner, probe.as_key(), other.py())?;
        }
    }
    Ok(inner.len() != before)
}

/// `other` itself if it is exactly a `set` or `frozenset`, else its elements
/// collected into a new `set`. Subclasses are copied: they may override
/// `__contains__`, which builtin set operations ignore.
fn lookup_set<'py>(other: &Bound<'py, PyAny>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    if other.is_exact_instance_of::<PySet>() || other.is_exact_instance_of::<PyFrozenSet>() {
        return Ok(other.clone());
    }
    let set = PySet::empty(py)?;
    for item in other.try_iter()? {
        set.add(item?)?;
    }
    Ok(set.into_any())
}

/// Retain only elements also in `other`; return whether it changed.
fn set_retain_in<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    py: Python,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    let before = inner.len();
    if let Some(peer) = same_inner {
        checked(py, || inner.retain(|value| peer.contains(value)))?;
        return Ok(inner.len() != before);
    }
    let other_set = lookup_set(other, py)?;
    let mut err = None;
    inner.retain(|value| {
        err.is_some()
            || other_set
                .contains(value.obj_borrowed(py))
                .unwrap_or_else(|e| {
                    err = Some(e);
                    true
                })
    });
    err.map_or(Ok(inner.len() != before), Err)
}

/// Symmetric-difference `inner` with `other` in place; return whether it
/// changed (any non-empty `other` counts as changed).
fn set_symmetric_difference_with<P: TableBackend<HashedAny, ()>>(
    inner: &mut HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    if let Some(peer) = same_inner {
        let py = other.py();
        let mut touched = false;
        for value in peer {
            if !set_remove(inner, value, py)? {
                set_insert(inner, value, py)?;
            }
            touched = true;
        }
        return Ok(touched);
    }
    // Toggle in first-appearance order, so the toggles applied before a
    // comparison error are the same on every run.
    let py = other.py();
    let mut seen = std::collections::HashSet::new();
    let mut unique_other = Vec::new();
    for item in other.try_iter()? {
        let value = HashedAny::from_bound(&item?)?;
        if checked(py, || seen.insert(value.clone_with_py(py)))? {
            unique_other.push(value);
        }
    }
    let mut touched = false;
    for value in &unique_other {
        if !set_remove(inner, value, py)? {
            set_insert(inner, value, py)?;
        }
        touched = true;
    }
    Ok(touched)
}

/// Report whether `inner` and `other` share no elements.
fn set_isdisjoint<P: TableBackend<HashedAny, ()>>(
    inner: &HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    if let Some(peer) = same_inner {
        return checked(other.py(), || inner.is_disjoint(peer));
    }
    Ok(!set_any_item(inner, other, true)?)
}

/// Report whether some item of `other` has membership `present` in `inner`.
fn set_any_item<P: TableBackend<HashedAny, ()>>(
    inner: &HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    present: bool,
) -> PyResult<bool> {
    for item in other.try_iter()? {
        let item = item?;
        let probe = ProbeKey::from_bound(&item)?;
        if checked(other.py(), || inner.contains(probe.as_key()))? == present {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Report whether every element of `inner` is in `other`.
fn set_issubset<P: TableBackend<HashedAny, ()>>(
    inner: &HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    py: Python,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    if let Some(peer) = same_inner {
        return checked(py, || inner.is_subset(peer));
    }
    let other_set = lookup_set(other, py)?;
    // `inner` is a set, so it cannot be a subset of a smaller collection.
    if other_set.len()? < inner.len() {
        return Ok(false);
    }
    for value in inner {
        if !other_set.contains(value.obj_borrowed(py))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Report whether every element of `other` is in `inner`.
fn set_issuperset<P: TableBackend<HashedAny, ()>>(
    inner: &HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    if let Some(peer) = same_inner {
        return checked(other.py(), || inner.is_superset(peer));
    }
    Ok(!set_any_item(inner, other, false)?)
}

/// Report whether `inner` equals `other` (same length and membership); a
/// non-set-like `other` is unequal.
fn set_eq<P: TableBackend<HashedAny, ()>>(
    inner: &HashSet<HashedAny, P>,
    other: &Bound<PyAny>,
    same_inner: Option<&HashSet<HashedAny, P>>,
) -> PyResult<bool> {
    if let Some(peer) = same_inner {
        return checked(other.py(), || inner == peer);
    }
    if !is_set_like(other)? {
        return Ok(false);
    }
    let Ok(other_len) = other.len() else {
        return Ok(false);
    };
    if other_len != inner.len() {
        return Ok(false);
    }
    set_issuperset(inner, other, None)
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
            /// Apply `op` to `other`. When `other` is this set's own object
            /// `self_ptr`, it can't be borrowed while `self` is, so it is
            /// handled here: difference ops (`clears_self`) clear the set, the
            /// rest leave it unchanged. Ops on a copy pass a null `self_ptr`.
            fn apply(
                &mut self,
                other: &Bound<PyAny>,
                self_ptr: *mut ffi::PyObject,
                clears_self: bool,
                op: impl FnOnce(&mut Self, &Bound<PyAny>) -> PyResult<bool>,
            ) -> PyResult<bool> {
                if other.as_ptr() != self_ptr {
                    return op(self, other);
                }
                let changed = clears_self && !self.inner.is_empty();
                if changed {
                    self.inner.clear();
                }
                Ok(changed)
            }

            /// Apply `op` in place with [`detach`]ed `other`, borrowing `slf`
            /// mutably only while `op` runs. On an error while reading
            /// `other`, `keeps_prefix` applies the items read before it, as
            /// `set.update` and `set.difference_update` do; otherwise nothing
            /// changes, as in `set.symmetric_difference_update`. A raising
            /// comparison keeps the changes made before it, as the builtins do.
            fn apply_in_place(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
                clears_self: bool,
                keeps_prefix: bool,
                op: impl FnOnce(&mut Self, &Bound<PyAny>) -> PyResult<bool>,
            ) -> PyResult<()> {
                let (other, pending) = match detach(other, other.is_instance_of::<Self>())? {
                    (_, Some(err)) if !keeps_prefix => return Err(err),
                    detached => detached,
                };
                let me = slf.as_ptr();
                slf.try_borrow_mut()?
                    .mutate(|s| s.apply(&other, me, clears_self, op))?;
                pending.map_or(Ok(()), Err)
            }

            /// `set.intersection_update` with `others`. The result is built on
            /// a copy while `slf` stays readable, so every operand sees the
            /// unchanged set, and an error raised while reading or comparing
            /// changes nothing. `slf` keeps its own table and options.
            fn intersect_in_place<'py>(
                slf: &Bound<'py, Self>,
                others: impl IntoIterator<Item = Bound<'py, PyAny>>,
                py: Python<'py>,
            ) -> PyResult<()> {
                let mut kept = slf.try_borrow()?.copy(py);
                let me = slf.as_ptr();
                for other in others {
                    kept.apply(&other, me, false, |s, o| s.retain_in(o, py))?;
                }
                // `kept` holds `slf`'s own objects, so identity decides
                // membership without running `__eq__` under the borrow.
                let kept: std::collections::HashSet<_> =
                    kept.inner.iter().map(HashedAny::obj_ptr).collect();
                slf.try_borrow_mut()?.mutate(|s| {
                    s.inner.retain(|value| kept.contains(&value.obj_ptr()));
                    Ok(false)
                })
            }

            /// [`Self::apply_in_place`] with each of `others` in turn, keeping
            /// the prefix on error. Each operand sees the set as left by the
            /// ones before it, as in `set.update` and `set.difference_update`.
            fn fold_in_place(
                slf: &Bound<Self>,
                others: &Bound<PyTuple>,
                clears_self: bool,
                mut op: impl FnMut(&mut Self, &Bound<PyAny>) -> PyResult<bool>,
            ) -> PyResult<()> {
                for other in others {
                    Self::apply_in_place(slf, &other, clears_self, true, &mut op)?;
                }
                Ok(())
            }

            /// [`Self::apply`] over each of `others`.
            fn fold_each(
                &mut self,
                others: &Bound<PyTuple>,
                self_ptr: *mut ffi::PyObject,
                clears_self: bool,
                mut op: impl FnMut(&mut Self, &Bound<PyAny>) -> PyResult<bool>,
            ) -> PyResult<bool> {
                let mut touched = false;
                for other in others.try_iter()? {
                    touched |= self.apply(&other?, self_ptr, clears_self, &mut op)?;
                }
                Ok(touched)
            }

            fn add_all(&mut self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_add_all, &mut self.inner, other)
            }

            fn remove_all(&mut self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_remove_all, &mut self.inner, other)
            }

            fn retain_in(&mut self, other: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                dispatch_same_type!(set_retain_in, &mut self.inner, other, py)
            }

            fn symmetric_difference_with(&mut self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_symmetric_difference_with, &mut self.inner, other)
            }
        }

        #[pymethods]
        impl $PySet {
            #[new]
            #[pyo3(signature = (iterable = None, *, capacity = 0))]
            fn new(iterable: Option<&Bound<PyAny>>, capacity: usize) -> PyResult<Self> {
                let mut me = Self::from_inner($Inner::with_capacity(capacity));
                if let Some(iterable) = iterable {
                    me.add_all(iterable)?;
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

            fn __len__(&self) -> usize {
                self.inner.len()
            }

            #[getter]
            fn capacity(&self) -> usize {
                self.inner.capacity()
            }

            fn __contains__(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<bool> {
                let probe = ProbeKey::from_bound(value)?;
                let me = slf.try_borrow()?;
                checked(value.py(), || me.inner.contains(probe.as_key()))
            }

            fn __iter__(slf: &Bound<Self>) -> PyResult<$KeyIter> {
                let py = slf.py();
                let snapshot = slf
                    .try_borrow()?
                    .inner
                    .iter()
                    .map(|k| Some(k.obj_clone_ref(py)))
                    .collect();
                $KeyIter::new(slf, snapshot)
            }

            /// `Name({x, ...})`, as a `set` subclass names itself.
            fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                let py = slf.py();
                let elements: Vec<Py<PyAny>> = slf
                    .try_borrow()?
                    .inner
                    .iter()
                    .map(|x| x.obj_clone_ref(py))
                    .collect();
                container_repr(slf.as_any(), elements, |out, x| {
                    out.push_str(&x.bind(py).repr()?.to_cow()?);
                    Ok(())
                })
            }

            fn copy(&self, py: Python) -> Self {
                let mut new = $Inner::with_capacity(self.inner.len());
                set_copy_into(&mut new, &self.inner, py);
                Self::from_inner(new)
            }

            fn add(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                let mut me = slf.try_borrow_mut()?;
                if set_insert(&mut me.inner, probe.as_key(), value.py())? {
                    me.bump();
                }
                Ok(())
            }

            fn discard(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                let mut me = slf.try_borrow_mut()?;
                if set_remove(&mut me.inner, probe.as_key(), value.py())? {
                    me.bump();
                }
                Ok(())
            }

            fn remove(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                let probe = ProbeKey::from_bound(value)?;
                let mut me = slf.try_borrow_mut()?;
                if set_remove(&mut me.inner, probe.as_key(), value.py())? {
                    me.bump();
                    Ok(())
                } else {
                    Err(missing_key(value))
                }
            }

            fn pop(&mut self, py: Python) -> PyResult<Py<PyAny>> {
                if self.inner.is_empty() {
                    return Err(PyKeyError::new_err("pop from an empty set"));
                }
                // `extract_if` removes only the elements it yields, so taking
                // one leaves the rest intact.
                let value = self.inner.extract_if(|_| true).next().expect("len > 0");
                let obj = value.obj_clone_ref(py);
                self.bump();
                Ok(obj)
            }

            fn clear(&mut self) {
                Python::attach(|_py| self.inner.clear());
                self.bump();
            }

            fn isdisjoint(&self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_isdisjoint, &self.inner, other)
            }

            fn issubset(&self, other: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                dispatch_same_type!(set_issubset, &self.inner, other, py)
            }

            fn issuperset(&self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_issuperset, &self.inner, other)
            }

            #[pyo3(signature = (*others))]
            fn union(&self, others: &Bound<PyTuple>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.fold_each(others, ptr::null_mut(), false, |s, o| s.add_all(o))?;
                Ok(new)
            }

            #[pyo3(signature = (*others))]
            fn intersection(&self, others: &Bound<PyTuple>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.fold_each(others, ptr::null_mut(), false, |s, o| s.retain_in(o, py))?;
                Ok(new)
            }

            #[pyo3(signature = (*others))]
            fn difference(&self, others: &Bound<PyTuple>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.fold_each(others, ptr::null_mut(), true, |s, o| s.remove_all(o))?;
                Ok(new)
            }

            fn symmetric_difference(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.symmetric_difference_with(other)?;
                Ok(new)
            }

            #[pyo3(signature = (*others))]
            fn update(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<()> {
                Self::fold_in_place(slf, others, false, Self::add_all)
            }

            #[pyo3(signature = (*others))]
            fn intersection_update(
                slf: &Bound<Self>,
                others: &Bound<PyTuple>,
                py: Python,
            ) -> PyResult<()> {
                Self::intersect_in_place(slf, others, py)
            }

            #[pyo3(signature = (*others))]
            fn difference_update(slf: &Bound<Self>, others: &Bound<PyTuple>) -> PyResult<()> {
                Self::fold_in_place(slf, others, true, Self::remove_all)
            }

            fn symmetric_difference_update(
                slf: &Bound<Self>,
                other: &Bound<PyAny>,
            ) -> PyResult<()> {
                Self::apply_in_place(slf, other, true, false, Self::symmetric_difference_with)
            }

            fn __eq__(&self, other: &Bound<PyAny>) -> PyResult<bool> {
                dispatch_same_type!(set_eq, &self.inner, other)
            }

            fn __or__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.add_all(other)?;
                Ok(new)
            }

            fn __ror__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                // Union is commutative for membership; result keeps this backend.
                self.__or__(other, py)
            }

            fn __and__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.retain_in(other, py)?;
                Ok(new)
            }

            fn __rand__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                self.__and__(other, py)
            }

            fn __sub__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                let mut new = self.copy(py);
                new.remove_all(other)?;
                Ok(new)
            }

            /// `other - self`: fill a fresh set of this backend from `other`,
            /// then drop every element of `self`.
            fn __rsub__(&self, other: &Bound<PyAny>) -> PyResult<Self> {
                let mut new = Self::from_inner($Inner::new());
                set_add_all(&mut new.inner, other, None)?;
                for value in &self.inner {
                    set_remove(&mut new.inner, value, other.py())?;
                }
                Ok(new)
            }

            fn __xor__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                self.symmetric_difference(other, py)
            }

            fn __rxor__(&self, other: &Bound<PyAny>, py: Python) -> PyResult<Self> {
                self.symmetric_difference(other, py)
            }

            fn __ior__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<()> {
                Self::apply_in_place(slf, other, false, true, Self::add_all)
            }

            fn __iand__(slf: &Bound<Self>, other: &Bound<PyAny>, py: Python) -> PyResult<()> {
                Self::intersect_in_place(slf, [other.clone()], py)
            }

            fn __isub__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<()> {
                Self::apply_in_place(slf, other, true, true, Self::remove_all)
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
