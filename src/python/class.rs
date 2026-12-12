//! The pyclass skeleton every collection shares, and the map views.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::ReserveFraction;

pub(super) fn parse_reserve(reserve_exponent: Option<u32>) -> PyResult<ReserveFraction> {
    if let Some(reserve_exponent) = reserve_exponent {
        return ReserveFraction::from_exponent(reserve_exponent)
            .map_err(|error| PyValueError::new_err(error.to_string()));
    }
    Ok(ReserveFraction::DEFAULT)
}

pub(super) fn validate_funnel_reserve(reserve_exponent: Option<u32>) -> PyResult<ReserveFraction> {
    let reserve = parse_reserve(reserve_exponent)?;
    if reserve.exponent() < 3 {
        return Err(PyValueError::new_err(
            "Funnel reserve must be at most 1/8 (reserve_exponent >= 3)",
        ));
    }
    Ok(reserve)
}

/// Emits a collection pyclass: its state struct, [`Keyed`](super::access::Keyed) impl, key
/// iterator, and one `#[pymethods]` block holding the methods every
/// collection shares, then `methods`. `PyO3` can't `#[pyclass]` over a
/// generic, hence the macro. The shared methods are spliced into each kind's
/// block because pyo3 allows one block per class unless the
/// `multiple-pymethods` feature is on, and that feature's `inventory`
/// constructors break `cargo test --features python` linking.
macro_rules! define_collection {
    (
        py = $Py:ident,
        py_name = $py_name:literal,
        inner = $Inner:ident<$($param:ty),+>,
        validate_rf = $validate_rf:path,
        generic = $generic:literal,
        key_iter = $KeyIter:ident,
        key_iter_name = $key_iter_name:literal,
        $(extra = { $($(#[$field_doc:meta])* $field:ident: $field_ty:ty),* },)?
        methods = { $($methods:tt)* },
    ) => {
        /// `PyO3` wrapper around the Rust collection.
        #[pyclass(name = $py_name, module = "opthash")]
        pub(super) struct $Py {
            inner: $Inner<$($param),+>,
            /// Key-set change counter snapshotted by iterators; mismatch on
            /// `__next__` raises `RuntimeError`. Replacing a value keeps it,
            /// as replacing a value keeps a `dict` iterator valid.
            generation: u64,
            $($($(#[$field_doc])* $field: $field_ty,)*)?
        }

        impl $Py {
            fn from_inner(inner: $Inner<$($param),+>) -> Self {
                Self {
                    inner,
                    generation: 0,
                    $($($field: Default::default(),)*)?
                }
            }
        }

        impl Keyed for $Py {
            type Table = $Inner<$($param),+>;

            #[inline]
            fn table(&self) -> &Self::Table {
                &self.inner
            }

            #[inline]
            fn table_mut(&mut self) -> &mut Self::Table {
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

        #[pymethods]
        impl $Py {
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

            #[doc = concat!("Runtime support for `Cls[", $generic, "]` via `types.GenericAlias`.")]
            #[classmethod]
            fn __class_getitem__<'py>(
                cls: &Bound<'py, PyType>,
                item: &Bound<'py, PyAny>,
            ) -> PyResult<Bound<'py, PyAny>> {
                cls.py()
                    .import("types")?
                    .getattr("GenericAlias")?
                    .call1((cls, item))
            }

            fn __len__(slf: &Bound<Self>) -> PyResult<usize> {
                access::locked_len(slf)
            }

            #[getter]
            fn capacity(slf: &Bound<Self>) -> PyResult<usize> {
                access::locked(slf, || Ok(slf.try_borrow()?.inner.capacity()))
            }

            fn __iter__(slf: &Bound<Self>) -> PyResult<$KeyIter> {
                $KeyIter::new(slf)
            }

            fn clear(slf: &Bound<Self>) -> PyResult<()> {
                access::locked_clear(slf, |me| me.inner.drain().collect::<Vec<_>>())
            }

            fn copy(slf: &Bound<Self>) -> PyResult<Self> {
                access::locked(slf, || {
                    let me = slf.try_borrow()?;
                    let mut new = $Inner::with_capacity(me.inner.len());
                    me.inner.copy_into(&mut new, slf.py());
                    Ok(Self::from_inner(new))
                })
            }

            $($methods)*
        }

        define_iter!($KeyIter, $key_iter_name, $Py);
    };
}

/// A map view pyclass over `map`: its constructor, `mapping`, iteration
/// through `iter`, and length, then `methods`.
macro_rules! define_view {
    (
        $(#[$doc:meta])*
        view = $View:ident,
        name = $name:literal,
        map = $PyMap:ident,
        iter = $Iter:ident,
        methods = { $($methods:tt)* },
    ) => {
        $(#[$doc])*
        #[pyclass(name = $name, module = "opthash", subclass)]
        struct $View {
            map: Py<$PyMap>,
        }

        #[pymethods]
        impl $View {
            #[new]
            fn new(map: Py<$PyMap>) -> Self {
                Self { map }
            }
            #[getter]
            fn mapping<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
                interop::mapping_proxy(self.map.bind(py).as_any())
            }
            fn __iter__(&self, py: Python) -> PyResult<$Iter> {
                $Iter::new(self.map.bind(py))
            }
            fn __len__(&self, py: Python) -> PyResult<usize> {
                access::locked_len(self.map.bind(py))
            }
            $($methods)*
        }
    };
}
