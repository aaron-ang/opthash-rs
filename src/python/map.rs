//! `dict`-compatible maps over each backend. Each single-key operation first
//! runs on the table without running Python code; if that leaves a
//! comparison undecided it changes nothing, and the operation runs again
//! through [`access::resolve`].

use std::iter;

use pyo3::PyClass;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyTuple, PyType};

use super::access::{
    self, DistinctCopy, Keyed, MapTable, Private, Read, Reader, StoredKey, VersionedMap, Write,
    Writer,
};
use super::class;
use super::interop::{self, LockedDict};
use super::key::{self, HashKind, HashedAny, Quiet, SameObject};
use crate::map::TableBackend;
use crate::{ElasticHashMap, FunnelHashMap};

/// The value the map behind `acc` holds for `key`.
pub(super) fn map_get<P, A>(acc: &mut A, key: &HashedAny, py: Python) -> PyResult<Option<Py<PyAny>>>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Read<Coll: Keyed<Table = MapTable<P>>>,
{
    let quiet = Quiet::begin();
    let found = acc.read(|m| m.table().get(key).map(|v| v.clone_ref(py)))?;
    if !quiet.undecided() {
        return Ok(found);
    }
    access::read_resolved(acc, key, py, |m, stored| {
        m.table().get(&SameObject(stored?)).map(|v| v.clone_ref(py))
    })
}

/// [`map_insert`] without running Python code; `None` if that would.
#[inline]
pub(super) fn map_insert_quiet<P, M>(
    m: &mut M,
    key: &HashedAny,
    value: &Bound<PyAny>,
) -> Option<bool>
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
pub(super) fn undo_insert<P: TableBackend<HashedAny, Py<PyAny>>>(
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
pub(super) fn map_insert<P, A>(acc: &mut A, key: &HashedAny, value: &Bound<PyAny>) -> PyResult<bool>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    if let Some(new) = acc.write(|m| map_insert_quiet(m, key, value))? {
        return Ok(new);
    }
    let py = value.py();
    access::write_resolved(acc, key, py, |m, stored| {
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
pub(super) fn map_remove<P, A>(
    acc: &mut A,
    key: &HashedAny,
    py: Python,
) -> PyResult<Option<Py<PyAny>>>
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
    access::write_resolved(acc, key, py, |m, stored| {
        let (_, value) = m.table_mut().remove_entry(&SameObject(stored?))?;
        m.bump();
        Some(value)
    })
}

/// `key`'s value in the map behind `acc`, first inserting `key` with
/// `default` if absent.
pub(super) fn map_setdefault<P, A>(
    acc: &mut A,
    key: &HashedAny,
    default: &Bound<PyAny>,
) -> PyResult<Py<PyAny>>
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
    access::write_resolved(acc, key, py, |m, stored| {
        match stored.and_then(|stored| m.table().get(&SameObject(stored))) {
            Some(value) => value.clone_ref(py),
            None => insert(m),
        }
    })
}

/// Insert every entry of the map `peer` into the map behind `acc`, which must
/// not be `peer`.
pub(super) fn map_merge<P, A>(acc: &mut A, peer: &Bound<A::Coll>, py: Python) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>> + PyClass>,
{
    let rest = {
        let peer = peer.try_borrow()?;
        let src = peer.table();
        acc.write(|m| {
            if m.table().is_empty() {
                src.copy_into(m.table_mut(), py);
                if !src.is_empty() {
                    m.bump();
                }
                return Vec::new();
            }
            m.table_mut().reserve(src.len());
            access::settle_prefix(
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

/// Insert `k: v` into the map behind `acc`, hashing `k` first.
pub(super) fn map_put<P, A>(acc: &mut A, k: &Bound<PyAny>, v: &Bound<PyAny>) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let key = access::probe_key(acc, k)?;
    map_insert(acc, key.as_key(), v).map(drop)
}

/// Insert every entry of `dict` into the map behind `acc`. Like
/// `dict.update`, raises if a comparison changes `dict`: from 3.13 its size,
/// before that [an added entry](interop::update_stops_at_added).
pub(super) fn map_put_dict<P, A>(acc: &mut A, dict: &LockedDict) -> PyResult<()>
where
    P: TableBackend<HashedAny, Py<PyAny>>,
    A: Write<Coll: Keyed<Table = MapTable<P>>>,
{
    let len = dict.0.len();
    let end = interop::update_stops_at_added(dict.0.py()).then(|| dict.end());
    let mut copy = acc.write(|m| {
        m.table_mut().reserve(len);
        DistinctCopy::start(m)
    })?;
    let mut pos = 0;
    while let Some((k, v)) = dict.next(&mut pos) {
        let key = access::probe_key(acc, &k)?;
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

/// Apply `dict.update` semantics to the map behind `acc`: a map of its own
/// type, then `PyDict`, `keys()` mapping, `(k, v)` iterable, and `kwargs`.
/// `other` must not be the map itself. Bumps the generation only on a new
/// key, so an update that only replaces values keeps iterators valid.
pub(super) fn map_update<P, A>(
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
        } else if let Some(dict) = interop::plain_dict(other) {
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
            let per_item = interop::locks_per_item(other);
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
pub(super) fn map_eq<'py, M, P>(map: &Bound<'py, M>, other: &Bound<'py, PyAny>) -> PyResult<bool>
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
            return interop::dict_item(dict, key);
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
    let snapshot_dict = dict.filter(|dict| !interop::dict_keys_plain(&LockedDict(dict)));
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
pub(super) fn map_eq_settle<M, P>(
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
                    Some(ov) => key::quiet_eq(v.bind(py), ov.bind(py))?,
                    None => return Ok(None),
                }
            }
        } else if let Some(dict) = dict
            && k.kind() != HashKind::Other
        {
            match interop::dict_item(dict, k)? {
                Some(ov) => key::quiet_eq(v.bind(py), &ov)?,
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
pub(super) fn map_eq_rest<'py, M, P>(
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
pub(super) fn map_eq_snapshot<M: PyClass + VersionedMap>(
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
        match interop::dict_item(dict, k)? {
            Some(ov) if key::same_or_equal(v.bind(py), &ov)? => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(Vec::new()))
}

/// The rest of [`map_eq`]: each of the `pending` keys still in `map`, then
/// each key a comparison adds, compared with its value under `lookup`. `seen`
/// holds every key already handled.
pub(super) fn map_eq_live<'py, M, P>(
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
                Some(ov) if key::same_or_equal(value.bind(py), &ov)? => {}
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

/// Emits one Python-facing map surface (class + iterators + views) per
/// backend, so both backends share one implementation.
macro_rules! define_map_classes {
    (
        py_map = $PyMap:ident,
        py_map_name = $py_map_name:literal,
        inner = $Inner:ident,
        validate_rf = $validate_rf:path,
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
        define_collection! {
            py = $PyMap,
            py_name = $py_map_name,
            inner = $Inner<HashedAny, Py<PyAny>>,
            validate_rf = $validate_rf,
            generic = "K, V",
            key_iter = $KeyIter,
            key_iter_name = $key_iter_name,
            extra = {
                /// Value-replacement counter: value and item iterators that
                /// see it move read each later value from the map, as a
                /// `dict` iterator reads the live value.
                value_writes: u64
            },
            methods = {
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
                        Some(o) => access::locked_peer::<Self, _>(o, fill)?,
                        None => fill()?,
                    }
                    Ok(me)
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

                fn __contains__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<bool> {
                    access::read_key(slf, key, |me, key, py| access::contains(me, key, py))
                }

                fn __getitem__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
                    access::read_key(slf, key, |me, key, py| map_get(me, key, py))?
                        .ok_or_else(|| interop::missing_key(key))
                }

                fn __setitem__(
                    slf: &Bound<Self>,
                    key: &Bound<PyAny>,
                    value: &Bound<PyAny>,
                ) -> PyResult<()> {
                    access::write_key(slf, key, |me, key, _| {
                        if !map_insert(me, key, value)? {
                            me.write(|m| m.value_writes = m.value_writes.wrapping_add(1))?;
                        }
                        Ok(())
                    })
                }

                fn __delitem__(slf: &Bound<Self>, key: &Bound<PyAny>) -> PyResult<()> {
                    match access::write_key(slf, key, |me, key, py| map_remove(me, key, py))? {
                        Some(_) => Ok(()),
                        None => Err(interop::missing_key(key)),
                    }
                }

                #[pyo3(signature = (key, default = None))]
                fn get(
                    slf: &Bound<Self>,
                    key: &Bound<PyAny>,
                    default: Option<Py<PyAny>>,
                    py: Python,
                ) -> PyResult<Py<PyAny>> {
                    Ok(access::read_key(slf, key, |me, key, py| map_get(me, key, py))?
                        .unwrap_or_else(|| default.unwrap_or_else(|| py.None())))
                }

                /// `Name({k: v, ...})`, as a `dict` subclass names itself.
                fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                    let py = slf.py();
                    let entries: Vec<(Py<PyAny>, Py<PyAny>)> = access::locked(slf, || {
                        let me = slf.try_borrow()?;
                        PyResult::Ok(
                            me.inner
                                .iter()
                                .map(|(k, v)| (k.obj_clone_ref(py), v.clone_ref(py)))
                                .collect(),
                        )
                    })?;
                    interop::container_repr(slf.as_any(), entries, |out, (k, v)| {
                        out.push_str(&k.bind(py).repr()?.to_cow()?);
                        out.push_str(": ");
                        out.push_str(&v.bind(py).repr()?.to_cow()?);
                        Ok(())
                    })
                }

                fn keys<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                    static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                    interop::map_view::<$KeysView>(slf.as_any(), &CLASS, "keys")
                }

                fn values<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                    static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                    interop::map_view::<$ValuesView>(slf.as_any(), &CLASS, "values")
                }

                fn items<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
                    static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
                    interop::map_view::<$ItemsView>(slf.as_any(), &CLASS, "items")
                }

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
                                let (o, pending) =
                                    interop::detach_mapping(o, o.is_instance_of::<Self>())?;
                                (Some(o), pending)
                            }
                            None => (None, None),
                        };
                        // Like `dict.update`, keyword arguments apply only once
                        // `other` has been read in full.
                        let kwargs = kwargs.filter(|_| pending.is_none());
                        let mut me = Writer::new(slf);
                        me.write(|m| m.value_writes = m.value_writes.wrapping_add(1))?;
                        map_update(&mut me, other.as_ref(), kwargs, py)?;
                        pending.map_or(Ok(()), Err)
                    };
                    match other {
                        Some(o) => access::locked_with(slf, o, update),
                        None => access::locked(slf, update),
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
                    match access::write_key(slf, key, |me, key, py| map_remove(me, key, py))? {
                        Some(v) => Ok(v),
                        None => match default.get_borrowed_item(0) {
                            Ok(default) => Ok(default.to_owned().unbind()),
                            Err(_) => Err(interop::missing_key(key)),
                        },
                    }
                }

                fn popitem<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyTuple>> {
                    let py = slf.py();
                    let (k, v) = access::locked(slf, || {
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
                    let default = default.unwrap_or_else(|| py.None()).into_bound(py);
                    access::write_key(slf, key, |me, key, _| map_setdefault(me, key, &default))
                }

                fn __eq__(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                    access::locked_with(slf, other, || map_eq(slf, other))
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
                access::locked_with(slf, other, || {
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
        }

        define_entry_iter!($ValueIter, $value_iter_name, $PyMap, |_py, _k, v| Ok(v));
        define_entry_iter!($ItemIter, $item_iter_name, $PyMap, |py, k, v| {
            Ok(PyTuple::new(py, [k, v])?.into_any().unbind())
        });

        define_view! {
            /// Live view over keys (mirrors `dict.keys()`): the length,
            /// membership, and iteration of a view `opthash._views` completes.
            view = $KeysView,
            name = $keys_view_name,
            map = $PyMap,
            iter = $KeyIter,
            methods = {
                fn __contains__(&self, key: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                    access::read_key(self.map.bind(py), key, |map, key, py| {
                        access::contains(map, key, py)
                    })
                }
            },
        }

        define_view! {
            /// Live view over values (mirrors `dict.values()`), completed like
            /// the keys view.
            view = $ValuesView,
            name = $values_view_name,
            map = $PyMap,
            iter = $ValueIter,
            methods = {
                /// Searches as `dict` does, comparing each current value in turn.
                /// A comparison that may run Python code runs after the borrow is
                /// released, over the entries not yet compared, and like `dict`
                /// iteration it raises if the keys change before the next one.
                fn __contains__(&self, value: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                    let map = self.map.bind(py);
                    access::locked(map, || self.contains(map, value, py))
                }
            },
        }

        impl $ValuesView {
            fn contains(
                &self,
                map: &Bound<$PyMap>,
                value: &Bound<PyAny>,
                py: Python,
            ) -> PyResult<bool> {
                let plain_value = key::is_plain_scalar(value);
                let (rest, generation, writes) = {
                    let m = map.try_borrow()?;
                    let mut entries = m.inner.iter();
                    loop {
                        let Some((k, v)) = entries.next() else {
                            return Ok(false);
                        };
                        if !(plain_value && key::is_plain_scalar(v.bind(py))) {
                            let rest: Vec<(HashedAny, Py<PyAny>)> = iter::once((k, v))
                                .chain(entries)
                                .map(|(k, v)| (k.clone_with_py(py), v.clone_ref(py)))
                                .collect();
                            break (rest, m.generation, m.value_writes);
                        }
                        if key::same_or_equal(v.bind(py), value)? {
                            return Ok(true);
                        }
                    }
                };
                let unchanged = || -> PyResult<()> {
                    if map.try_borrow()?.generation == generation {
                        Ok(())
                    } else {
                        Err(interop::changed_size())
                    }
                };
                for (k, v) in rest {
                    let v = map.try_borrow()?.current_value(&k, v, writes, py);
                    if key::same_or_equal(v.bind(py), value)? {
                        return Ok(true);
                    }
                    unchanged()?;
                }
                Ok(false)
            }
        }

        define_view! {
            /// Live view over `(key, value)` pairs (mirrors `dict.items()`),
            /// completed like the keys view.
            view = $ItemsView,
            name = $items_view_name,
            map = $PyMap,
            iter = $ItemIter,
            methods = {
                fn __contains__(&self, item: &Bound<PyAny>, py: Python) -> PyResult<bool> {
                    let Ok(tup) = item.cast::<PyTuple>() else {
                        return Ok(false);
                    };
                    if tup.len() != 2 {
                        return Ok(false);
                    }
                    let k = tup.get_item(0)?;
                    let v = tup.get_item(1)?;
                    // Bound first, so the map's borrow ends before `==` runs.
                    let stored = access::read_key(self.map.bind(py), &k, |map, key, py| {
                        map_get(map, key, py)
                    })?;
                    match stored {
                        Some(stored_v) => key::same_or_equal(stored_v.bind(py), &v),
                        None => Ok(false),
                    }
                }
            },
        }
    };
}

define_map_classes! {
    py_map = PyElasticHashMap,
    py_map_name = "ElasticHashMap",
    inner = ElasticHashMap,
    validate_rf = class::parse_reserve,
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
    validate_rf = class::validate_funnel_reserve,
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
