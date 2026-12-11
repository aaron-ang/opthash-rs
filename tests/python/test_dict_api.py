"""Coverage for dict-parity API: iteration, bulk ops, equality, merge."""

from collections import abc

import pytest

import opthash


def _populate(m, n=10):
    for i in range(n):
        m[f"k{i}"] = i
    return m


def test_iter_yields_all_keys(m):
    _populate(m, 10)
    seen = set()
    for k in m:
        seen.add(k)
    assert seen == {f"k{i}" for i in range(10)}


def test_iter_empty_map(m):
    assert list(m) == []


def test_keys_view_iterates_keys(m):
    _populate(m, 5)
    keys = m.keys()
    assert sorted(keys) == [f"k{i}" for i in range(5)]
    assert len(keys) == 5


def test_values_view_iterates_values(m):
    _populate(m, 5)
    vals = m.values()
    assert sorted(vals) == list(range(5))
    assert len(vals) == 5


def test_items_view_iterates_pairs(m):
    _populate(m, 5)
    items = m.items()
    assert all(isinstance(t, tuple) and len(t) == 2 for t in items)
    assert sorted(items) == [(f"k{i}", i) for i in range(5)]


def test_views_are_live(m):
    _populate(m, 3)
    keys = m.keys()
    values = m.values()
    items = m.items()
    assert len(keys) == 3
    m["new"] = 99
    assert len(keys) == 4
    assert len(values) == 4
    assert len(items) == 4
    assert "new" in keys
    assert 99 in values
    assert ("new", 99) in items


def test_views_contain(m):
    _populate(m, 3)
    keys = m.keys()
    assert "k0" in keys
    assert "missing" not in keys
    assert 1 in m.values()
    assert 999 not in m.values()
    assert ("k0", 0) in m.items()
    assert ("k0", 999) not in m.items()
    assert ("missing", 0) not in m.items()


def test_keys_view_set_ops(m):
    _populate(m, 5)  # k0..k4
    other = {"k0", "k1", "extra"}
    assert m.keys() & other == {"k0", "k1"}
    assert m.keys() | other == {"k0", "k1", "k2", "k3", "k4", "extra"}
    assert m.keys() - other == {"k2", "k3", "k4"}
    assert m.keys() ^ other == {"k2", "k3", "k4", "extra"}


def test_keys_view_eq_with_set(m):
    _populate(m, 3)
    assert m.keys() == {"k0", "k1", "k2"}
    assert m.keys() != {"k0", "k1"}


def test_views_equal_only_set_likes(m):
    """Like `dict` views, keys and items views equal only set-likes."""
    _populate(m, 2)
    expected = {"k0": 0, "k1": 1}
    assert m.keys() == expected.keys()
    assert m.items() == expected.items()
    assert m.keys() == frozenset(expected)
    assert m.keys() != ["k0", "k1"]
    assert m.keys() != ("k0", "k1")
    assert m.items() != [("k0", 0), ("k1", 1)]


class _EqualsAnything:
    def __eq__(self, other):
        return True

    __hash__ = None


def test_views_defer_eq_with_non_set_likes(m):
    """A view returns `NotImplemented` to a non-set-like, so Python tries the
    other operand's reflected `__eq__`, as for `dict` views."""
    _populate(m, 2)
    assert {"k0": 0}.keys() == _EqualsAnything()
    assert m.keys() == _EqualsAnything()
    assert m.items() == _EqualsAnything()


@abc.Set.register
class _Mutating:
    """A set-like whose callbacks insert `key` into `target`."""

    def __init__(self, target, key):
        self.target = target
        self.key = key

    def _mutate(self):
        self.target[self.key] = None

    def __repr__(self):
        self._mutate()
        return "mutating"

    def __contains__(self, item):
        self._mutate()
        return False

    def __iter__(self):
        self._mutate()
        yield self.key

    def __eq__(self, other):
        self._mutate()
        return False

    __hash__ = object.__hash__

    def __len__(self):
        return len(self.target)


def _view_outcomes(target):
    """Each view operation on `target`, with its result or the type of the
    error it raised, and `target`'s keys after it."""

    def attempt(op):
        try:
            result = op()
        except Exception as e:  # noqa: BLE001 - the error type is the outcome
            result = type(e)
        return result, sorted(target)

    target["a"] = _Mutating(target, "from_repr")
    return [
        attempt(lambda: "mutating" in repr(target.values())),
        attempt(lambda: target.keys() != _Mutating(target, "from_ne")),
        attempt(lambda: target.keys() & _Mutating(target, "from_and")),
        attempt(lambda: target.keys() ^ _Mutating(target, "from_xor")),
        attempt(lambda: target.keys() - _Mutating(target, "from_sub")),
        attempt(lambda: target.keys() | _Mutating(target, "from_or")),
        attempt(lambda: _Mutating(target, "from_rsub") - target.keys()),
        attempt(lambda: target.keys().isdisjoint(_Mutating(target, "from_disjoint"))),
        attempt(lambda: ("a", 0) in target.items()),
        attempt(lambda: 0 in target.values()),
        attempt(lambda: _Mutating(target, "from_values") in target.values()),
        attempt(lambda: {"a", 1} & target.keys()),
        attempt(lambda: {"a", 1} - target.keys()),
        attempt(lambda: target.keys() < set(target) | {1}),
        attempt(lambda: target.keys() >= {"a"}),
        attempt(lambda: target.items().isdisjoint([("a", 0)])),
        attempt(lambda: target.keys() & [1, "a"]),
        attempt(lambda: [1, "a"] & target.keys()),
        attempt(lambda: {k for k, _ in target.items() | {(1, 2)}}),
        attempt(lambda: {k for k, _ in target.items() ^ {("a", 1)}}),
        attempt(lambda: 5 in target.items()),
        attempt(lambda: ([], 1) in target.items()),
        attempt(lambda: target.keys() == ["a"]),
        attempt(lambda: target.keys() - [[]]),
    ]


def test_values_compare_identity_first(m):
    """Like `dict`, a value matches itself even when `==` says otherwise."""
    nan = float("nan")
    m["a"] = nan
    assert nan in m.values()
    assert ("a", nan) in m.items()
    assert m == {"a": nan}
    assert {"a": nan} == m
    assert m == type(m)(a=nan)


def test_views_match_dict_views_when_callbacks_mutate_the_map(m):
    """Every outcome matches `dict`'s. Comparing with a set-like that is not a
    `set`, which `dict` views refuse, is left out: these views accept any
    `collections.abc.Set`."""
    assert _view_outcomes(m) == _view_outcomes({})


def test_items_view_set_ops(m):
    _populate(m, 3)  # k0=0, k1=1, k2=2
    other = {("k0", 0), ("k1", 999), ("extra", 7)}
    assert m.items() & other == {("k0", 0)}
    assert m.items() - other == {("k1", 1), ("k2", 2)}


@pytest.mark.parametrize(
    "view",
    [
        iter,
        lambda m: iter(m.keys()),
        lambda m: iter(m.values()),
        lambda m: iter(m.items()),
    ],
)
def test_iter_during_mutation_raises(m, view):
    _populate(m, 3)
    it = view(m)
    next(it)
    m["new"] = 99
    with pytest.raises(RuntimeError, match="changed size"):
        next(it)


def test_replacing_values_during_iteration_keeps_iterators(m):
    """Like `dict`, only a change to the key set invalidates an iterator."""
    _populate(m, 3)
    for k in m:
        m[k] = 0
    for k, v in m.items():
        m.update({k: v + 1})
    m.setdefault("k0", 5)
    assert dict(m.items()) == {"k0": 1, "k1": 1, "k2": 1}


def test_value_iterators_yield_values_replaced_mid_iteration(m):
    """Like `dict` iterators, they yield a later entry's current value."""
    m.update(a=1, b=2, c=3)
    values, items = iter(m.values()), iter(m.items())
    first_key, first_value = next(items)
    assert next(values) == first_value
    for k in m:
        if k != first_key:
            m[k] = -m[k]
    later = sorted(-v for k, v in {"a": 1, "b": 2, "c": 3}.items() if k != first_key)
    assert sorted(values) == later
    assert sorted(v for _, v in items) == later


def test_value_iterators_reread_values_without_hashing_keys(m):
    """A later value is read from the map by the key's cached hash, so
    iteration never calls a key's `__hash__`, as `dict` iteration does not."""

    class HashOnce:
        hashed = False

        def __hash__(self):
            assert not self.hashed, "hashed twice"
            self.hashed = True
            return 7

    key = HashOnce()
    m[key] = 1
    m["b"] = 2
    values, items = iter(m.values()), iter(m.items())
    m.update()
    m["b"] = 3
    assert sorted(values) == [1, 3]
    assert sorted(v for _, v in items) == [1, 3]


def test_values_contains_compares_current_values(m):
    """Like `dict`, `in` compares a value replaced by an earlier comparison."""

    class Replaces:
        def __init__(self, target):
            self.target = target

        def __eq__(self, other):
            self.target["b"] = 2
            return False

        __hash__ = object.__hash__

    d = {}
    for target in (m, d):
        target["a"] = Replaces(target)
        target["b"] = 1
    assert 2 in d.values()
    assert (2 in m.values()) == (next(iter(m)) == "a")


def test_view_repr_of_a_view_inside_its_map(m):
    m["a"] = 1
    m["v"] = m.values()
    assert "[...]" not in repr(m.values())
    assert repr(m.values()).count("...") == 1


def test_update_with_operand_reading_self(m):
    _populate(m, 3)
    expected = dict(m.items())
    m.update(m.items())
    m |= iter(m.items())
    assert dict(m.items()) == expected
    m.update((k, 0) for k in m)
    assert dict(m.items()) == dict.fromkeys(expected, 0)


def test_key_hash_reading_the_map(m):
    """Single-key methods hash before borrowing the map, so `__hash__` may
    read it as with `dict`; a bulk update still hashes under the borrow."""

    class Reentrant:
        def __hash__(self):
            list(m.keys())
            return 7

    _populate(m, 2)
    assert m.get(Reentrant()) is None
    m[Reentrant()] = 1
    assert len(m) == 3
    expected = dict(m.items())
    with pytest.raises(RuntimeError, match="borrowed"):
        m.update([(Reentrant(), 1)])
    assert dict(m.items()) == expected


def _hash_mutation_outcomes(target):
    """Each single-key operation, with a key whose `__hash__` inserts into
    `target`, as (result or exception type, sorted keys after)."""

    class Grows:
        def __hash__(self):
            target[f"g{len(target)}"] = 0
            return 7

    ops = [
        lambda: Grows() in target,
        lambda: target[Grows()],
        lambda: target.get(Grows()),
        lambda: target.__setitem__(Grows(), 1),
        lambda: target.__delitem__(Grows()),
        lambda: target.pop(Grows(), None),
        lambda: target.setdefault(Grows(), 5),
    ]
    outcomes = []
    for op in ops:
        try:
            result = op()
        except (KeyError, RuntimeError) as e:
            result = type(e)
        outcomes.append((result, sorted(k for k in target if isinstance(k, str))))
    return outcomes


def test_key_hash_mutating_the_map_matches_dict(m):
    assert _hash_mutation_outcomes(m) == _hash_mutation_outcomes({})


def test_failed_update_after_mutation_invalidates_iterators(m):
    def partial():
        yield ("new", 99)
        raise ValueError

    _populate(m, 3)
    it = iter(m)
    with pytest.raises(ValueError):
        m.update(partial())
    assert m["new"] == 99
    with pytest.raises(RuntimeError, match="changed size"):
        next(it)


def test_failed_update_keeps_prefix_and_skips_kwargs(m):
    def partial():
        yield ("a", 1)
        raise ValueError

    with pytest.raises(ValueError):
        m.update(partial(), kw=2)
    assert dict(m.items()) == {"a": 1}


def test_update_from_mapping_reading_self(m):
    class View:
        def __init__(self, target):
            self.target = target

        def keys(self):
            return iter(self.target)

        def __getitem__(self, key):
            if key == "stop":
                raise KeyError(key)
            return self.target[key] * 10

    _populate(m, 2)
    expected = {k: v * 10 for k, v in m.items()}
    m.update(View(m))
    assert dict(m.items()) == expected
    m["stop"] = 0
    with pytest.raises(KeyError):
        m.update(View(m))


def test_update_from_mapping_with_failing_keys_changes_nothing(m):
    class Broken:
        def keys(self):
            yield "a"
            raise ValueError

        def __getitem__(self, key):
            return 1

    with pytest.raises(ValueError):
        m.update(Broken())
    assert len(m) == 0


def test_update_from_mapping_with_failing_getitem_keeps_prefix(m):
    class Partial:
        def keys(self):
            return ["a", "b"]

        def __getitem__(self, key):
            if key == "b":
                raise KeyError(key)
            return 1

    with pytest.raises(KeyError):
        m.update(Partial(), c=3)
    assert dict(m.items()) == {"a": 1}


def test_failed_update_before_mutation_keeps_iterators(m):
    _populate(m, 3)
    it = iter(m)
    with pytest.raises(TypeError):
        m.update(5)
    with pytest.raises(TypeError):
        m.update([([], 1)])
    next(it)


def test_views_register_with_collections_abc(m):
    assert isinstance(m.keys(), abc.KeysView)
    assert isinstance(m.values(), abc.ValuesView)
    assert isinstance(m.items(), abc.ItemsView)
    assert isinstance(m, abc.MutableMapping)


def test_helper_classes_are_not_module_attributes():
    exported = {name for name in dir(opthash) if not name.startswith("__")}
    # The extension submodule and the module completing its views.
    assert exported == set(opthash.__all__) | {"opthash", "_views"}
    ext = {name for name in dir(opthash.opthash) if not name.startswith("__")}
    assert ext == set(opthash.__all__)


def test_view_repr_contains_class_name(m):
    _populate(m, 2)
    r = repr(m.keys())
    assert "keys" in r
    r = repr(m.values())
    assert "values" in r
    r = repr(m.items())
    assert "items" in r


def test_update_from_dict(m):
    _populate(m, 3)
    m.update({"k0": 100, "new": 42})
    assert m["k0"] == 100
    assert m["new"] == 42
    assert len(m) == 4


def test_update_from_iterable_of_pairs(m):
    m.update([("a", 1), ("b", 2), ("c", 3)])
    assert m["a"] == 1
    assert m["b"] == 2
    assert m["c"] == 3
    assert len(m) == 3


def test_update_from_iterable_rejects_non_pair(m):
    with pytest.raises(ValueError):
        m.update([("a", 1), ("b", 2, 3)])


def test_update_accepts_list_of_lists(m):
    m.update([["a", 1], ["b", 2]])
    assert m["a"] == 1
    assert m["b"] == 2


def test_eq_with_non_mapping_is_false(m):
    # Without the hasattr("keys") guard, index-wise lookup would make the list equal.
    m[0] = "a"
    m[1] = "b"
    assert m != ["a", "b"]
    assert m != {0, 1}


def test_pop_returns_and_removes(m):
    _populate(m, 3)
    val = m.pop("k1")
    assert val == 1
    assert "k1" not in m
    assert len(m) == 2


def test_pop_missing_returns_default(m):
    sentinel = object()
    assert m.pop("missing", sentinel) is sentinel


def test_pop_missing_no_default_raises(m):
    with pytest.raises(KeyError):
        m.pop("missing")


def test_popitem_returns_and_removes_some_item(m):
    _populate(m, 3)
    k, v = m.popitem()
    assert isinstance(k, str)
    assert isinstance(v, int)
    assert k.startswith("k") and v == int(k[1:])
    assert k not in m
    assert len(m) == 2


def test_popitem_empty_raises(m):
    with pytest.raises(KeyError):
        m.popitem()


def test_setdefault_inserts_when_missing(m):
    val = m.setdefault("a", 42)
    assert val == 42
    assert m["a"] == 42


def test_setdefault_returns_existing(m):
    m["a"] = 1
    val = m.setdefault("a", 999)
    assert val == 1
    assert m["a"] == 1  # unchanged


def test_setdefault_default_is_none(m):
    val = m.setdefault("a")
    assert val is None
    assert m["a"] is None


def test_setdefault_miss_hashes_key_once(m):
    calls = 0

    class Key:
        def __hash__(self):
            nonlocal calls
            calls += 1
            return 7

        def __eq__(self, other):
            return isinstance(other, Key)

    m.setdefault(Key(), 1)
    assert calls == 1


def test_copy_independent(m):
    _populate(m, 3)
    c = m.copy()
    assert len(c) == 3
    c["new"] = 99
    assert "new" not in m  # mutating copy doesn't affect original
    m["other"] = 100
    assert "other" not in c  # mutating original doesn't affect copy


def test_eq_with_same_map(m, map_cls):
    _populate(m, 5)
    other = map_cls()
    _populate(other, 5)
    assert m == other


def test_eq_with_dict(m):
    _populate(m, 3)
    assert m == {"k0": 0, "k1": 1, "k2": 2}
    assert m != {"k0": 0, "k1": 1}
    assert m != {"k0": 0, "k1": 1, "k2": 2, "k3": 3}
    assert m != {"k0": 0, "k1": 999, "k2": 2}


def test_or_returns_merged_map(m, map_cls):
    _populate(m, 3)
    new = m | {"k0": 100, "extra": 7}
    assert isinstance(new, map_cls)
    assert new["k0"] == 100  # other overrides
    assert new["k1"] == 1
    assert new["extra"] == 7
    assert "extra" not in m  # original untouched


def test_or_with_another_map(m, map_cls):
    _populate(m, 2)
    other = map_cls()
    other["x"] = 99
    new = m | other
    assert new["k0"] == 0
    assert new["x"] == 99


def test_update_with_self(m):
    _populate(m, 3)
    expected = dict(m.items())
    m.update(m)
    m |= m
    assert dict(m.items()) == expected
    m.update(m, extra=1)
    assert dict(m.items()) == {**expected, "extra": 1}


def test_pop_with_explicit_none_default(m):
    assert m.pop("missing", None) is None
    with pytest.raises(KeyError):
        m.pop("missing")
    with pytest.raises(TypeError):
        m.pop("missing", 1, 2)
    with pytest.raises(TypeError):
        {}.pop("missing", 1, 2)


def _value_eq_mutation_outcome(target, other):
    class Grows:
        def __eq__(self, _):
            target[f"g{len(target)}"] = 0
            return False

        __hash__ = object.__hash__

    target["a"] = 1
    target["b"] = Grows()
    other.update(a=1, b=2)
    return target == other, other == target, len(target)


@pytest.mark.parametrize("same_type", [False, True])
def test_eq_with_value_eq_mutating_the_map_matches_dict(m, same_type):
    """A value comparison runs after the borrow is released, so `__eq__` may
    change the map, as with `dict`."""
    other = type(m)() if same_type else {}
    assert _value_eq_mutation_outcome(m, other) == _value_eq_mutation_outcome({}, {})


def test_view_mapping_is_a_read_only_proxy(m):
    m["a"] = 1
    for view in (m.keys(), m.values(), m.items()):
        proxy = view.mapping
        assert proxy["a"] == 1
        m["b"] = 2
        assert dict(proxy) == {"a": 1, "b": 2}
        del m["b"]
        with pytest.raises(TypeError):
            proxy["c"] = 3


def _rewriting_eq_outcome(target, other, action):
    """`target == other` where the first value compared replaces or deletes
    the other entry, and any later `__eq__` call returns False, so only a
    comparison of current entries can return True."""
    calls = []

    class Rewrites:
        def __init__(self, peer_key, peer_value):
            self.peer_key, self.peer_value = peer_key, peer_value

        def __eq__(self, _):
            calls.append(self)
            if action == "replace":
                target[self.peer_key] = self.peer_value
            else:
                del target[self.peer_key]
            return len(calls) == 1

        __hash__ = object.__hash__

    target[("a",)] = Rewrites(("b",), 2)
    target[("b",)] = Rewrites(("a",), 0)
    other.update({("a",): 0, ("b",): 2})
    return target == other, len(calls)


@pytest.mark.parametrize("action", ["replace", "delete"])
@pytest.mark.parametrize("same_type", [False, True])
def test_eq_compares_current_entries_matching_dict(m, same_type, action):
    other = type(m)() if same_type else {}
    assert _rewriting_eq_outcome(m, other, action) == _rewriting_eq_outcome(
        {}, {}, action
    )


def test_eq_with_tuple_keys(map_cls):
    keys = [(i, str(i)) for i in range(100)]
    a = map_cls((k, 0) for k in keys)
    b = map_cls((k, 0) for k in reversed(keys))
    assert a == b
    assert a == dict(b.items())
    b[keys[0]] = 1
    assert a != b
    assert a != dict(b.items())
