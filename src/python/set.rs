//! `set`-compatible sets over each backend, with single-key operations
//! structured like the map's.

use pyo3::PyClass;
use pyo3::exceptions::PyKeyError;
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyTuple, PyType};

use super::access::{
    self, DistinctCopy, Keyed, Private, Read, Reader, SetTable, StoredKey, Write, Writer,
};
use super::class;
use super::interop::{self, LockedDict};
use super::key::{HashedAny, Quiet, SameObject};
use crate::map::TableBackend;
use crate::{ElasticHashSet, FunnelHashSet};

/// [`set_add`] without running Python code; `None` if that would.
#[inline]
pub(super) fn set_add_quiet<P, S>(s: &mut S, value: &HashedAny, py: Python) -> Option<bool>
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
pub(super) fn set_add<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>>>,
{
    if let Some(inserted) = acc.write(|s| set_add_quiet(s, value, py))? {
        return Ok(inserted);
    }
    if access::resolve_with(acc, value, py, true)?.is_some() {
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
pub(super) fn set_discard_quiet<P, S>(s: &mut S, value: &HashedAny) -> Option<bool>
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
pub(super) fn set_discard<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Write<Coll: Keyed<Table = SetTable<P>>>,
{
    if let Some(removed) = acc.write(|s| set_discard_quiet(s, value))? {
        return Ok(removed);
    }
    access::write_resolved(acc, value, py, |s, stored| {
        let removed =
            stored.is_some_and(|stored| s.table_mut().take(&SameObject(stored)).is_some());
        if removed {
            s.bump();
        }
        removed
    })
}

/// Run `op` on each hashed element of `other` until it returns `true`;
/// return whether one did. The borrow behind `acc` is given up before any
/// Python code runs. A `dict` or `set` operand must be held through
/// [`locked_with`](access::locked_with) or [`locked_peer`](access::locked_peer).
pub(super) fn for_each_key<A: Read>(
    acc: &mut A,
    other: &Bound<PyAny>,
    mut op: impl FnMut(&mut A, &HashedAny) -> PyResult<bool>,
) -> PyResult<bool> {
    acc.release();
    if let Ok(dict) = other.cast_exact::<PyDict>() {
        let (dict, len, mut pos) = (LockedDict(dict), dict.len(), 0);
        while let Some((k, _)) = dict.next(&mut pos) {
            let key = access::probe_key(acc, &k)?;
            if op(acc, key.as_key())? {
                return Ok(true);
            }
            if dict.0.len() != len {
                return Err(interop::changed_size());
            }
        }
        return Ok(false);
    }
    // A copy takes the lock once, before any borrow, and sees one state.
    let copy;
    let other = if interop::locks_per_item(other) {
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
    let builtin = interop::is_builtin_container(other) || interop::is_any_set(other);
    let mut items = interop::elements(other)?;
    loop {
        if !builtin {
            acc.release();
        }
        let Some(item) = items.next() else {
            return Ok(false);
        };
        let item = item?;
        let key = access::probe_key(acc, &item)?;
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
pub(super) fn set_merge<P, A>(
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
                src.copy_into(s.table_mut(), py);
                if !src.is_empty() {
                    s.bump();
                }
                return Vec::new();
            }
            access::settle_prefix(src.iter(), |v| settle(s, v), |v| v.clone_with_py(py))
        })?
    };
    for value in &rest {
        finish(acc, value)?;
    }
    Ok(())
}

/// Insert every element of `other` into the set behind `acc`.
pub(super) fn set_add_all<P, A>(acc: &mut A, other: &Bound<PyAny>, py: Python) -> PyResult<()>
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
    let hint = interop::set_len_of(other).unwrap_or(0);
    let mut copy = acc.write(|s| {
        s.table_mut().reserve(hint);
        DistinctCopy::start(s)
    })?;
    let distinct = interop::is_any_set(other);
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
pub(super) fn set_remove_all<P, A>(acc: &mut A, other: &Bound<PyAny>, py: Python) -> PyResult<()>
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
pub(super) fn set_toggle<P, A>(acc: &mut A, value: &HashedAny, py: Python) -> PyResult<()>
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
pub(super) fn set_toggle_quiet<P, S>(s: &mut S, value: &HashedAny, py: Python) -> bool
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
pub(super) fn set_symmetric_difference_with<P, A>(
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
    let other = interop::lookup_set(other, py)?;
    for_each_key(acc, &other, |acc, v| set_toggle(acc, v, py).map(|()| false)).map(drop)
}

/// The size of `other` if `set` operations look elements up in it directly:
/// a set of type `S`, a builtin set, or with `dicts` an exact `dict`.
pub(super) fn lookup_size<S: PyClass + Keyed>(
    other: &Bound<PyAny>,
    dicts: bool,
) -> PyResult<Option<usize>> {
    if let Ok(peer) = other.cast::<S>() {
        return Ok(Some(peer.try_borrow()?.table().len()));
    }
    if interop::is_any_set(other) || (dicts && other.is_exact_instance_of::<PyDict>()) {
        return Ok(Some(interop::set_len_of(other)?));
    }
    Ok(None)
}

/// Keep the elements of the private set `s` whose membership in `other`, a
/// collection [`lookup_size`] accepts, is `keep`. Each element is looked up
/// in `other` as `set` looks it up: `other`'s stored element compared first.
pub(super) fn set_retain_by_lookup<P, S>(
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
            Some(peer) => access::contains(peer, value, py),
            None => interop::set_contains_in(other, value.obj_borrowed(py)),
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
pub(super) fn set_difference_into<P, S>(
    out: &mut S,
    other: &Bound<PyAny>,
    py: Python,
) -> PyResult<()>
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
pub(super) fn set_intersection_into<P, S, A>(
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
        set.read(|s| s.table().copy_into(out.table_mut(), py))?;
        set.release();
        return set_retain_by_lookup(out, other, true, py);
    }
    out.table_mut().reserve(other_len.unwrap_or(0).min(set_len));
    if let Ok(peer) = other.cast::<S>() {
        let rest = {
            let peer = peer.try_borrow()?;
            set.read(|s| {
                access::settle_prefix(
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
            if access::contains(set, value, py)? {
                set_add(&mut Private(&mut *out), value, py)?;
            }
        }
        return Ok(());
    }
    for_each_key(set, other, |set, value| {
        if access::contains(set, value, py)? {
            set_add(&mut Private(&mut *out), value, py)?;
        }
        Ok(false)
    })
    .map(drop)
}

/// Whether some element of `other` has membership `present` in the set
/// behind `acc`.
pub(super) fn set_any_item<P, A>(
    acc: &mut A,
    other: &Bound<PyAny>,
    present: bool,
    py: Python,
) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    A: Read<Coll: Keyed<Table = SetTable<P>>>,
{
    for_each_key(acc, other, |acc, v| {
        Ok(access::contains(acc, v, py)? == present)
    })
}

/// `op` on the tables of `set` and the set `peer`, if it leaves no comparison
/// undecided.
pub(super) fn quietly_with_peer<P, S, R>(
    set: &Bound<S>,
    peer: &Bound<S>,
    op: impl FnOnce(&SetTable<P>, &SetTable<P>) -> R,
) -> PyResult<Option<R>>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    let quiet = Quiet::begin();
    let result = op(set.try_borrow()?.table(), peer.try_borrow()?.table());
    Ok((!quiet.undecided()).then_some(result))
}

/// Whether `set` and `other` share no elements.
pub(super) fn set_isdisjoint<P, S>(
    set: &Bound<S>,
    other: &Bound<PyAny>,
    py: Python,
) -> PyResult<bool>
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
    let other = if !interop::is_builtin_container(other) && interop::is_any_set(other) {
        iterated = other.try_iter()?.into_any();
        &iterated
    } else {
        other
    };
    Ok(!set_any_item(&mut Reader::new(set), other, true, py)?)
}

/// Whether every element of `set` is in `other`.
pub(super) fn set_issubset<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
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
            if !access::contains(&mut peer, value, py)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let other = interop::lookup_set(other, py)?;
    let mine: Vec<Py<PyAny>> = {
        let me = set.try_borrow()?;
        // A set cannot be a subset of a smaller collection.
        if interop::set_len_of(&other)? < me.table().len() {
            return Ok(false);
        }
        me.table().iter().map(|v| v.obj_clone_ref(py)).collect()
    };
    for value in mine {
        if !interop::set_contains_in(&other, value.bind_borrowed(py))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether every element of `other` is in `set`.
pub(super) fn set_issuperset<P, S>(
    set: &Bound<S>,
    other: &Bound<PyAny>,
    py: Python,
) -> PyResult<bool>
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

/// `set`'s `<=` (`subset`) or `>=` comparison with `other`, or `<` or `>`
/// with `strict`. As with `set`, an `other` that is neither a set nor a
/// `dict` keys or items view gets `NotImplemented`, so its own reflected
/// method decides.
pub(super) fn set_order<'py, P, S>(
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
    if interop::is_dict_set_view(other)? {
        let ordered = access::locked(set, || set_order_view(set, other, subset, strict))?;
        return Ok(PyBool::new(py, ordered).to_owned().into_any());
    }
    if !(interop::is_any_set(other)
        || other.is_instance_of::<PyElasticHashSet>()
        || other.is_instance_of::<PyFunnelHashSet>())
    {
        return Ok(py.NotImplemented().into_bound(py));
    }
    let ordered = access::locked_with(set, other, || {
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
pub(super) fn set_order_view<P, S>(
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
pub(super) fn set_eq<P, S>(set: &Bound<S>, other: &Bound<PyAny>, py: Python) -> PyResult<bool>
where
    P: TableBackend<HashedAny, ()>,
    S: Keyed<Table = SetTable<P>> + PyClass,
{
    if let Ok(peer) = other.cast::<S>()
        && let Some(equal) = quietly_with_peer(set, peer, |a, b| a == b)?
    {
        return Ok(equal);
    }
    let builtin = other.cast::<S>().is_ok() || interop::is_any_set(other);
    if !builtin && !interop::is_set_like(other)? {
        return Ok(false);
    }
    let Ok(other_len) = interop::set_len_of(other) else {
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

/// Emits one Python-facing set surface (class + element iterator) per
/// backend, as `define_map_classes!` does for maps.
macro_rules! define_set_classes {
    (
        py_set = $PySet:ident,
        py_set_name = $py_set_name:literal,
        inner = $Inner:ident,
        validate_rf = $validate_rf:path,
        key_iter = $KeyIter:ident,
        key_iter_name = $key_iter_name:literal,
    ) => {
        define_collection! {
            py = $PySet,
            py_name = $py_set_name,
            inner = $Inner<HashedAny>,
            validate_rf = $validate_rf,
            generic = "T",
            key_iter = $KeyIter,
            key_iter_name = $key_iter_name,
            methods = {
                #[new]
                #[pyo3(signature = (iterable = None, *, capacity = 0))]
                fn new(iterable: Option<&Bound<PyAny>>, capacity: usize, py: Python) -> PyResult<Self> {
                    let mut me = Self::from_inner($Inner::with_capacity(capacity));
                    if let Some(iterable) = iterable {
                        access::locked_peer::<Self, _>(iterable, || {
                            set_add_all(&mut Private(&mut me), iterable, py)
                        })?;
                    }
                    Ok(me)
                }

                fn __contains__(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<bool> {
                    access::read_key(slf, value, |me, value, py| access::contains(me, value, py))
                }

                /// `Name({x, ...})`, as a `set` subclass names itself.
                fn __repr__(slf: &Bound<Self>) -> PyResult<String> {
                    let py = slf.py();
                    let elements: Vec<Py<PyAny>> = access::locked(slf, || {
                        let me = slf.try_borrow()?;
                        PyResult::Ok(me.inner.iter().map(|x| x.obj_clone_ref(py)).collect())
                    })?;
                    interop::container_repr(slf.as_any(), elements, |out, x| {
                        out.push_str(&x.bind(py).repr()?.to_cow()?);
                        Ok(())
                    })
                }

                fn add(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                    access::write_key(slf, value, |me, value, py| set_add(me, value, py)).map(drop)
                }

                fn discard(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                    access::write_key(slf, value, |me, value, py| set_discard(me, value, py))
                        .map(drop)
                }

                fn remove(slf: &Bound<Self>, value: &Bound<PyAny>) -> PyResult<()> {
                    if access::write_key(slf, value, |me, value, py| set_discard(me, value, py))? {
                        Ok(())
                    } else {
                        Err(interop::missing_key(value))
                    }
                }

                fn pop(slf: &Bound<Self>) -> PyResult<Py<PyAny>> {
                    let value = access::locked(slf, || {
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

                fn isdisjoint(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                    access::locked_with(slf, other, || set_isdisjoint(slf, other, slf.py()))
                }

                fn issubset(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                    access::locked_with(slf, other, || set_issubset(slf, other, slf.py()))
                }

                fn issuperset(slf: &Bound<Self>, other: &Bound<PyAny>) -> PyResult<bool> {
                    access::locked_with(slf, other, || set_issuperset(slf, other, slf.py()))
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
                        // Built aside, so every operand sees the unchanged
                        // set and an error changes nothing.
                        let result = Self::intersect_all(slf, others, py)?;
                        access::locked(slf, || Self::replace_elements(slf, result))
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
                    access::locked_with(slf, other, || set_eq(slf, other, slf.py()))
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
                    access::locked_peer::<Self, _>(other, || set_add_all(&mut acc, other, py))?;
                    access::locked(slf, || set_remove_all(&mut acc, slf.as_any(), py))?;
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
                    access::locked_with(slf, other, || {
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
            },
        }

        impl $PySet {
            /// Apply the in-place `op` to `slf` with [`detach`](interop::detach)ed `other`. On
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
                access::locked_with(slf, other, || {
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
                    let (other, pending) =
                        match interop::detach(other, other.is_instance_of::<Self>(), true)? {
                            (_, Some(err)) if !keeps_prefix => return Err(err),
                            detached => detached,
                        };
                    op(&mut me, &other)?;
                    pending.map_or(Ok(()), Err)
                })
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
                    access::locked(slf, || {
                        let me = slf.try_borrow()?;
                        let mut copy = me.empty_like();
                        copy.inner.reserve(me.inner.len());
                        me.inner.copy_into(&mut copy.inner, py);
                        Ok(copy)
                    })
                };
                let mut result: Option<Self> = None;
                for other in others {
                    result = Some(match &mut result {
                        None if other.as_ptr() == slf.as_ptr() => copy()?,
                        None => access::locked_with(slf, &other, || {
                            Self::intersect_with(&mut Reader::new(slf), &other, py)
                        })?,
                        Some(prev) => access::locked_peer::<Self, _>(&other, || {
                            Self::intersect_with(&mut Private(prev), &other, py)
                        })?,
                    });
                }
                result.map_or_else(copy, Ok)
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
                    access::locked_peer::<Self, _>(&other, || op(&mut Private(&mut new), &other))?;
                }
                Ok(new)
            }
        }


    };
}

define_set_classes! {
    py_set = PyElasticHashSet,
    py_set_name = "ElasticHashSet",
    inner = ElasticHashSet,
    validate_rf = class::parse_reserve,
    key_iter = PyElasticSetIter,
    key_iter_name = "_ElasticSetIter",
}

define_set_classes! {
    py_set = PyFunnelHashSet,
    py_set_name = "FunnelHashSet",
    inner = FunnelHashSet,
    validate_rf = class::validate_funnel_reserve,
    key_iter = PyFunnelSetIter,
    key_iter_name = "_FunnelSetIter",
}
