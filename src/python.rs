#![cfg(feature = "python")]
// Raw-pointer casts in pyo3 macro expansions. Per-fn `#[allow]` doesn't reach
// the generated wrapper, so suppression must be module-level.
#![allow(clippy::ptr_as_ptr, clippy::borrow_as_ptr, clippy::ref_as_ptr)]

mod access;
#[macro_use]
mod class;
mod interop;
#[macro_use]
mod iter;
mod key;
mod map;
mod set;

use pyo3::prelude::*;
use pyo3::types::PyType;

use self::map::{PyElasticHashMap, PyFunnelHashMap};
use self::set::{PyElasticHashSet, PyFunnelHashSet};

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
