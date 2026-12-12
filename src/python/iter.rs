//! Iterator pyclasses over a snapshot of a collection.

/// A key iterator pyclass over a snapshot taken at `__iter__`, so it holds no
/// borrow of its collection. `__next__` raises once the collection's
/// generation differs from `expected_gen`, and takes each slot rather than
/// cloning it, saving a refcount bump per yield.
macro_rules! define_iter {
    ($Iter:ident, $iter_name:literal, $Owner:ident) => {
        #[pyclass(name = $iter_name, module = "opthash")]
        struct $Iter {
            owner: Py<$Owner>,
            snapshot: Vec<Option<Py<PyAny>>>,
            expected_gen: u64,
            pos: usize,
        }

        impl $Iter {
            /// Snapshot `owner`'s keys, pinned to its current generation.
            fn new(owner: &Bound<$Owner>) -> PyResult<Self> {
                let py = owner.py();
                access::locked(owner, || {
                    let coll = owner.try_borrow()?;
                    Ok(Self {
                        owner: owner.clone().unbind(),
                        snapshot: coll
                            .inner
                            .keys()
                            .map(|k| Some(k.obj_clone_ref(py)))
                            .collect(),
                        expected_gen: coll.generation,
                        pos: 0,
                    })
                })
            }
        }

        #[pymethods]
        impl $Iter {
            fn __iter__(slf: PyRef<Self>) -> PyRef<Self> {
                slf
            }
            fn __next__(&mut self, py: Python) -> PyResult<Option<Py<PyAny>>> {
                let owner = self.owner.bind(py);
                if access::locked(owner, || owner.try_borrow().map(|c| c.generation))?
                    != self.expected_gen
                {
                    return Err(interop::changed_size());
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
                access::locked(owner, || Self::new_locked(owner))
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
                let next = access::locked(&owner, || {
                    let map = owner.try_borrow()?;
                    if map.generation != self.expected_gen {
                        return Err(interop::changed_size());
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
