//! Python operands read as the builtins read them: `dict` and `set` tables,
//! iteration that runs no Python code, and the errors `dict` raises.

use std::ptr;

use pyo3::Borrowed;
use pyo3::exceptions::{PyKeyError, PyRuntimeError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyFrozenSet, PyIterator, PyList, PySet, PyTuple, PyType};

use super::key::{self, HashedAny};

pub(super) fn missing_key(key: &Bound<PyAny>) -> PyErr {
    PyKeyError::new_err(key.clone().unbind())
}

/// The error an iteration raises once its collection's keys change, worded
/// as `dict`'s.
pub(super) fn changed_size() -> PyErr {
    PyRuntimeError::new_err("dictionary changed size during iteration")
}

/// Whether the running interpreter is at least `version`. The version is
/// cached in a std `OnceLock`: a `PyOnceLock` would detach the thread on
/// first use, suspending the caller's critical sections while a borrow is
/// held, and reading the version runs no Python code.
pub(super) fn python_at_least(py: Python, version: (u8, u8, u8)) -> bool {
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
pub(super) fn update_stops_at_added(py: Python) -> bool {
    !python_at_least(py, (3, 13, 0))
}

/// `other` as a `dict` if `dict.update` reads its table: a `dict` whose
/// type keeps `dict`'s `__iter__`. Any other mapping is read through
/// `keys()`.
pub(super) fn plain_dict<'a, 'py>(other: &'a Bound<'py, PyAny>) -> Option<&'a Bound<'py, PyDict>> {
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

/// A `dict` this thread holds the lock of, through
/// [`locked_with`](super::access::locked_with) or
/// [`locked_peer`](super::access::locked_peer), or that no other thread can
/// reach. Python code run
/// meanwhile can still change it.
pub(super) struct LockedDict<'a, 'py>(pub(super) &'a Bound<'py, PyDict>);

impl<'py> LockedDict<'_, 'py> {
    /// The position past the last entry, from which [`Self::has_entry_from`]
    /// sees only entries added since.
    pub(super) fn end(&self) -> ffi::Py_ssize_t {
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
    pub(super) fn has_entry_from(&self, mut pos: ffi::Py_ssize_t) -> bool {
        // SAFETY: as in `end`.
        unsafe {
            ffi::PyDict_Next(self.0.as_ptr(), &mut pos, ptr::null_mut(), ptr::null_mut()) != 0
        }
    }

    /// The entry at or after `pos`, advancing `pos` past it. Like
    /// `dict.update`'s walk, an entry index stays valid when Python code
    /// changes the dict between calls.
    pub(super) fn next(
        &self,
        pos: &mut ffi::Py_ssize_t,
    ) -> Option<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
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

/// Whether every key of `dict` is a [plain scalar](key::is_plain_scalar).
pub(super) fn dict_keys_plain(dict: &LockedDict) -> bool {
    let (dict, mut pos, mut key, mut value) = (dict.0, 0, ptr::null_mut(), ptr::null_mut());
    // SAFETY: `dict` is live and, inside its critical section, unchanged;
    // `PyDict_Next` lends references that live as long as the entry.
    while unsafe { ffi::PyDict_Next(dict.as_ptr(), &mut pos, &mut key, &mut value) } != 0 {
        // SAFETY: as above, `key` is a live borrowed reference.
        if !key::is_plain_scalar(&*unsafe { Borrowed::from_ptr(dict.py(), key) }) {
            return false;
        }
    }
    true
}

/// `dict`'s own value for `key`, without `__missing__`, as `dict.__eq__`
/// looks it up.
pub(super) fn dict_item<'py>(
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
pub(super) fn container_repr<T>(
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
pub(super) fn mapping_proxy<'py>(map: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    static PROXY: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    PROXY
        .import(map.py(), "types", "MappingProxyType")?
        .call1((map,))
}

/// A `kind` view of `map`: `opthash._views` subclasses the Rust view type `V`
/// once, caching the subclass in `class`.
pub(super) fn map_view<'py, V: pyo3::PyTypeInfo>(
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
pub(super) type Detached<'py> = (Bound<'py, PyAny>, Option<PyErr>);

/// `other` in a form an in-place op can read while its receiver is mutably
/// borrowed. Builtin containers and same-type collections (`same_type`) pass
/// through, since iterating them runs no user code; their elements are hashed
/// and compared with the borrow released. For a set operation (`set_op`), so
/// does a `set` or `frozenset` subclass, whose table [`elements`] reads.
/// Anything else (a view or iterator over the receiver, a generator) is
/// collected into a list first. Items yielded before an iteration error are
/// kept, and the error is returned with them so the caller decides whether to
/// apply them.
pub(super) fn detach<'py>(
    other: &Bound<'py, PyAny>,
    same_type: bool,
    set_op: bool,
) -> PyResult<Detached<'py>> {
    if same_type || is_builtin_container(other) || (set_op && is_any_set(other)) {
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
/// `(key, value)` pairs, which [`map_update`](super::map::map_update) accepts
/// as an iterable.
pub(super) fn detach_mapping<'py>(
    other: &Bound<'py, PyAny>,
    same_type: bool,
) -> PyResult<Detached<'py>> {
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

/// `true` if `other` is set-like (builtin `set`/`frozenset`, an opthash set,
/// or anything registered with `collections.abc.Set`). Used by `__eq__` so a
/// set never compares equal to a non-set (e.g. a list with the same elements).
pub(super) fn is_set_like(other: &Bound<PyAny>) -> PyResult<bool> {
    if is_any_set(other) {
        return Ok(true);
    }
    let set_abc = other.py().import("collections.abc")?.getattr("Set")?;
    other.is_instance(&set_abc)
}

/// Whether `ob` is a `set` or `frozenset`, subclass or not.
pub(super) fn is_any_set(ob: &Bound<PyAny>) -> bool {
    ob.is_instance_of::<PySet>() || ob.is_instance_of::<PyFrozenSet>()
}

/// Whether `ob` is exactly a `set` or `frozenset`.
pub(super) fn is_exact_set(ob: &Bound<PyAny>) -> bool {
    ob.is_exact_instance_of::<PySet>() || ob.is_exact_instance_of::<PyFrozenSet>()
}

/// `true` if iterating `ob` runs no Python code.
pub(super) fn is_builtin_container(ob: &Bound<PyAny>) -> bool {
    ob.is_exact_instance_of::<PyList>()
        || ob.is_exact_instance_of::<PyTuple>()
        || is_exact_set(ob)
        || ob.is_exact_instance_of::<PyDict>()
}

/// An iterator over `other`. A `set` or `frozenset` subclass yields its own
/// elements whatever its `__iter__` does, as builtin set operations read
/// such a set's table.
pub(super) fn elements<'py>(other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyIterator>> {
    let base = if is_exact_set(other) {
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
pub(super) fn locks_per_item(other: &Bound<PyAny>) -> bool {
    is_any_set(other) && !python_at_least(other.py(), (3, 14, 4))
}

#[cfg(not(Py_GIL_DISABLED))]
pub(super) fn locks_per_item(_: &Bound<PyAny>) -> bool {
    false
}

/// `other` itself if it is exactly a `set` or `frozenset`, else its elements
/// collected into a new `set`. Subclasses are copied: they may override
/// `__contains__`, which builtin set operations ignore.
pub(super) fn lookup_set<'py>(
    other: &Bound<'py, PyAny>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    if is_exact_set(other) {
        return Ok(other.clone());
    }
    let set = PySet::empty(py)?;
    for item in elements(other)? {
        set.add(item?)?;
    }
    Ok(set.into_any())
}

/// `len(other)` as `set`'s own operations read it: for a `set` or
/// `frozenset`, subclass or not, the size of its table.
pub(super) fn set_len_of(other: &Bound<PyAny>) -> PyResult<usize> {
    if is_any_set(other) {
        // SAFETY: `other` is a live `set` or `frozenset`.
        let len = unsafe { ffi::PySet_Size(other.as_ptr()) };
        return usize::try_from(len).map_err(|_| PyErr::fetch(other.py()));
    }
    other.len()
}

/// `value in other` as `set`'s own operations decide it: for a `set` or
/// `frozenset`, subclass or not, a lookup in its table.
pub(super) fn set_contains_in(other: &Bound<PyAny>, value: Borrowed<PyAny>) -> PyResult<bool> {
    if is_any_set(other) {
        // SAFETY: `other` is a live `set` or `frozenset`; `value` is live.
        return match unsafe { ffi::PySet_Contains(other.as_ptr(), value.as_ptr()) } {
            found if found >= 0 => Ok(found == 1),
            _ => Err(PyErr::fetch(other.py())),
        };
    }
    other.contains(value)
}

/// Whether `other` is a `dict` keys or items view, which a `set` orders
/// against: the view's own comparison accepts only builtin sets.
pub(super) fn is_dict_set_view(other: &Bound<PyAny>) -> PyResult<bool> {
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
