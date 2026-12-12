//! Hashed Python keys, and the comparisons a table runs on them without
//! running Python code.

use std::cell::RefCell;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

use pyo3::Borrowed;
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyString, PyTuple};

use crate::Equivalent;

/// Type tag packed into `HashedAny::tagged`'s low bits so `PartialEq` skips
/// `Py_TYPE` re-dispatch for str/str and int/int compares.
#[derive(Debug, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum HashKind {
    Other = 0,
    Str = 1,
    Int = 2,
}

/// Tag mask packing a [`HashKind`] into a `PyObject*` pointer. `CPython`
/// aligns object headers to at least 8 bytes, so the low 3 bits are
/// reliably zero — we use 2 of them.
pub(super) const KIND_MASK: usize = 0b11;

/// Owning hashable wrapper for a `Py<PyAny>` map key. Caches `__hash__`
/// and tag-packs `HashKind` into the pointer's low 2 bits; 16B on 64-bit.
pub(super) struct HashedAny {
    /// `PyObject*` OR'd with `HashKind`.
    tagged: NonNull<ffi::PyObject>,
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
    pub(super) fn detect_kind(ob: &Bound<PyAny>) -> HashKind {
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

    /// Take over `ob` as a key whose `__hash__` is known to equal `self`'s.
    pub(super) fn with_same_hash(&self, ob: Bound<PyAny>) -> Self {
        let kind = Self::detect_kind(&ob);
        Self {
            tagged: Self::pack(ob.into_ptr(), kind),
            hash: self.hash,
        }
    }

    /// Refcount-bumping clone. Reuses cached hash and tag.
    pub(super) fn clone_with_py(&self, _py: Python) -> Self {
        // SAFETY: we hold a strong ref to `obj_ptr()`; GIL held.
        unsafe { ffi::Py_INCREF(self.obj_ptr()) };
        Self {
            tagged: self.tagged,
            hash: self.hash,
        }
    }

    /// The key object, taking over this wrapper's strong ref.
    pub(super) fn into_obj(self, py: Python) -> Py<PyAny> {
        let this = ManuallyDrop::new(self);
        // SAFETY: we own one strong ref, which `ManuallyDrop` keeps `Drop`
        // from releasing, so the new `Py` takes it over.
        unsafe { Bound::from_owned_ptr(py, this.obj_ptr()) }.unbind()
    }

    /// Object pointer with tag bits stripped.
    #[inline]
    pub(super) fn obj_ptr(&self) -> *mut ffi::PyObject {
        ((self.tagged.as_ptr() as usize) & !KIND_MASK) as *mut ffi::PyObject
    }

    #[inline]
    pub(super) fn kind(&self) -> HashKind {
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
    pub(super) fn obj_borrowed<'a, 'py>(&'a self, py: Python<'py>) -> Borrowed<'a, 'py, PyAny> {
        // SAFETY: we own a strong ref; `'a` keeps it live.
        unsafe { Borrowed::from_ptr(py, self.obj_ptr()) }
    }

    /// Fresh owned `Py<PyAny>` (bumps refcount).
    #[inline]
    pub(super) fn obj_clone_ref(&self, py: Python) -> Py<PyAny> {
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
pub(super) struct ProbeKey<'a> {
    inner: ManuallyDrop<HashedAny>,
    _borrow: PhantomData<&'a PyAny>,
}

impl<'a> ProbeKey<'a> {
    /// Hash `ob` and borrow it without a refcount bump.
    pub(super) fn from_bound(ob: &'a Bound<PyAny>) -> PyResult<Self> {
        let hash = ob.hash()?;
        let kind = HashedAny::detect_kind(ob);
        let tagged = HashedAny::pack(ob.as_ptr(), kind);
        Ok(Self {
            inner: ManuallyDrop::new(HashedAny { tagged, hash }),
            _borrow: PhantomData,
        })
    }

    pub(super) fn as_key(&self) -> &HashedAny {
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
    /// and reads as unequal; [`resolve`](super::access::resolve) compares
    /// such pairs with no borrow held.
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
pub(super) const QUIET_DEPTH: u32 = 2;

/// `true` if hashing `ob`, or comparing it with another quiet object, runs no
/// Python code: `ob` is a [plain scalar](is_plain_scalar), or an exact
/// `tuple` of quiet objects nested at most `depth` deep.
pub(super) fn is_quiet(ob: &Bound<PyAny>, depth: u32) -> bool {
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
pub(super) fn undecided(a: &HashedAny, b: &HashedAny) {
    UNDECIDED.fetch_add(1, Ordering::Relaxed);
    COLLECTING.with_borrow_mut(|objs| {
        if let Some(objs) = objs {
            objs.extend([a.obj_ptr(), b.obj_ptr()]);
        }
    });
}

/// Whether a table operation left a comparison undecided: `begin` before it,
/// `undecided` after. An undecided operation is undone and retried through
/// [`resolve`](super::access::resolve), which runs those comparisons in
/// Python.
#[derive(Clone, Copy)]
pub(super) struct Quiet(usize);

impl Quiet {
    #[inline]
    pub(super) fn begin() -> Self {
        Self(UNDECIDED.load(Ordering::Relaxed))
    }

    #[inline]
    pub(super) fn undecided(self) -> bool {
        UNDECIDED.load(Ordering::Relaxed) != self.0
    }
}

/// The stored keys a lookup of `probe` left undecided, in lookup order, then
/// the key it matched. `lookup` runs the lookup on a borrowed table, which
/// keeps every key it reaches alive until the references are taken here.
pub(super) fn candidates<'t>(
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
pub(super) struct SameObject<'a>(pub(super) &'a HashedAny);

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

/// `a is b or a == b`, as `dict` compares a value in a search.
#[inline]
pub(super) fn same_or_equal(a: &Bound<PyAny>, b: &Bound<PyAny>) -> PyResult<bool> {
    // SAFETY: both pointers come from live `Bound`s, and the GIL is held.
    match unsafe { ffi::PyObject_RichCompareBool(a.as_ptr(), b.as_ptr(), ffi::Py_EQ) } {
        -1 => Err(PyErr::fetch(a.py())),
        found => Ok(found == 1),
    }
}

/// `a == b` when comparing them runs no Python code: they are the same
/// object, or both [plain scalars](is_plain_scalar). `None` otherwise.
pub(super) fn quiet_eq(a: &Bound<PyAny>, b: &Bound<PyAny>) -> PyResult<Option<bool>> {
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
pub(super) fn is_plain_scalar(ob: &Bound<PyAny>) -> bool {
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
