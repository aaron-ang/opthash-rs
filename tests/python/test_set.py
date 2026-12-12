import operator
from collections import OrderedDict, abc

import pytest

import opthash


class _Reentrant:
    """Reads the set it is dropped from."""

    def __init__(self, s, seen):
        self.s, self.seen = s, seen

    def __del__(self):
        self.seen.append(len(self.s))


@pytest.mark.parametrize(
    "clear",
    [
        pytest.param(lambda s: s.clear(), id="clear"),
        pytest.param(lambda s: s.__isub__(s), id="isub"),
        pytest.param(lambda s: s.__ixor__(s), id="ixor"),
    ],
)
def test_clear_drops_elements_after_releasing_the_set(set_cls, clear):
    s, seen = set_cls(), []
    s.add(_Reentrant(s, seen))
    clear(s)
    assert seen == [0]


def test_registered_as_mutable_set(set_cls):
    assert issubclass(set_cls, abc.MutableSet)
    assert isinstance(set_cls(), abc.MutableSet)


def test_construct_from_iterable_and_same_class(set_cls):
    s = set_cls([1, 2, 2, 3])
    assert len(s) == 3
    assert set(s) == {1, 2, 3}
    assert set(set_cls(s)) == {1, 2, 3}
    assert set(set_cls()) == set()


def test_unhashable_elements_raise_type_error(set_cls):
    s = set_cls()
    with pytest.raises(TypeError):
        s.add([1])
    with pytest.raises(TypeError):
        set_cls([[1]])
    with pytest.raises(TypeError):
        _ = [1] in s


def test_options_validation(set_cls):
    assert len(set_cls.with_options(capacity=8)) == 0
    assert len(set_cls.with_options(reserve_exponent=4)) == 0
    with pytest.raises(TypeError, match="reserve_fraction"):
        set_cls.with_options(reserve_fraction=0.125)


def test_add_discard_remove_membership(set_cls):
    s = set_cls()
    s.add(1)
    s.add(1)
    assert len(s) == 1 and 1 in s
    s.discard(2)  # absent: no error
    s.add(2)
    s.discard(2)
    assert 2 not in s
    s.remove(1)
    assert 1 not in s
    with pytest.raises(KeyError):
        s.remove(1)


def test_pop_and_clear(set_cls):
    s = set_cls([1, 2, 3])
    popped = {s.pop(), s.pop(), s.pop()}
    assert popped == {1, 2, 3}
    assert len(s) == 0
    with pytest.raises(KeyError):
        s.pop()
    s2 = set_cls([1, 2])
    s2.clear()
    assert len(s2) == 0


def test_copy_is_independent(set_cls):
    s = set_cls([1, 2, 3])
    c = s.copy()
    assert c is not s
    assert set(c) == set(s)
    c.add(4)
    assert 4 not in s


def test_equality(set_cls):
    assert set_cls([1, 2, 3]) == set_cls([3, 2, 1])
    assert set_cls([1, 2, 3]) == {1, 2, 3}
    assert set_cls([1, 2]) != set_cls([1, 3])
    assert set_cls([1, 2]) != [1, 2]  # never equal to a non-set
    assert set_cls([1, 2]) != {1, 2, 3}


def test_subset_superset_disjoint(set_cls):
    s = set_cls([1, 2, 3])
    assert s.issubset([1, 2, 3, 4])
    assert not s.issubset([1, 2])
    assert s.issuperset([1, 2])
    assert not s.issuperset([1, 2, 5])
    assert s.isdisjoint([7, 8])
    assert not s.isdisjoint([3, 9])


@pytest.mark.parametrize(
    "method, expected",
    [
        ("union", {1, 2, 3, 4, 5, 6}),
        ("intersection", {3, 4}),
        ("difference", {1, 2}),
        ("symmetric_difference", {1, 2, 5, 6}),
    ],
)
def test_algebra_methods(set_cls, method, expected):
    a = set_cls([1, 2, 3, 4])
    b = [3, 4, 5, 6]
    result = getattr(a, method)(b)
    assert isinstance(result, set_cls)  # left-backend result type
    assert set(result) == expected


def test_variadic_algebra(set_cls):
    a = set_cls([1, 2, 3, 4])
    assert set(a.union([5], [6])) == {1, 2, 3, 4, 5, 6}
    assert set(a.intersection([2, 3, 4], [3, 4, 9])) == {3, 4}
    assert set(a.difference([1], [2])) == {3, 4}


def test_operators_result_type_and_value(set_cls):
    a = set_cls([1, 2, 3, 4])
    b = set_cls([3, 4, 5, 6])
    for op, expected in [
        (lambda: a | b, {1, 2, 3, 4, 5, 6}),
        (lambda: a & b, {3, 4}),
        (lambda: a - b, {1, 2}),
        (lambda: a ^ b, {1, 2, 5, 6}),
    ]:
        result = op()
        assert isinstance(result, set_cls)
        assert set(result) == expected


def test_reflected_operators_with_builtin_set(set_cls):
    a = set_cls([1, 2, 3])
    assert set({4, 5} | a) == {1, 2, 3, 4, 5}
    assert set({2, 3, 4} & a) == {2, 3}
    assert set({2, 3, 9} - a) == {9}
    assert set({3, 4} ^ a) == {1, 2, 4}


def test_in_place_updates(set_cls):
    s = set_cls([1, 2, 3])
    s |= set_cls([3, 4])
    assert set(s) == {1, 2, 3, 4}
    s &= [2, 3, 4]
    assert set(s) == {2, 3, 4}
    s -= [2]
    assert set(s) == {3, 4}
    s ^= [4, 5]
    assert set(s) == {3, 5}


def test_named_in_place_updates(set_cls):
    s = set_cls([1, 2, 3])
    s.update([3, 4], [5])
    assert set(s) == {1, 2, 3, 4, 5}
    s.intersection_update([2, 3, 4, 5])
    assert set(s) == {2, 3, 4, 5}
    s.difference_update([2])
    assert set(s) == {3, 4, 5}
    s.symmetric_difference_update([5, 6])
    assert set(s) == {3, 4, 6}


def test_symmetric_difference_uniqueifies_iterable_input(set_cls):
    assert set(set_cls().symmetric_difference([1, 1])) == {1}

    s = set_cls()
    s.symmetric_difference_update([1, 1])
    assert set(s) == {1}


def test_iterator_mutation_detection(set_cls):
    s = set_cls([1, 2, 3, 4, 5])
    with pytest.raises(RuntimeError, match="changed size during iteration"):
        for _ in s:
            s.add(99)


def test_repr_shows_contents_like_a_set_subclass(set_cls):
    name = set_cls.__name__
    assert repr(set_cls()) == f"{name}()"
    assert repr(set_cls([1])) == f"{name}({{1}})"
    assert repr(set_cls(["a"])) == f"{name}({{'a'}})"


@pytest.mark.parametrize(
    ("op", "expected"),
    [
        (lambda s: s.update(s), {1, 2, 3}),
        (lambda s: s.__ior__(s), {1, 2, 3}),
        (lambda s: s.intersection_update(s), {1, 2, 3}),
        (lambda s: s.__iand__(s), {1, 2, 3}),
        (lambda s: s.difference_update(s), set()),
        (lambda s: s.__isub__(s), set()),
        (lambda s: s.symmetric_difference_update(s), set()),
        (lambda s: s.__ixor__(s), set()),
        (lambda s: s.update([4], s), {1, 2, 3, 4}),
        (lambda s: s.difference_update([1], s), set()),
    ],
)
def test_in_place_ops_with_self(set_cls, op, expected):
    s = set_cls([1, 2, 3])
    op(s)
    assert set(s) == expected
    assert s.issubset(s) and s.issuperset(s)
    assert set(s | s) == set(s & s) == expected
    assert set(s - s) == set(s ^ s) == set()


@pytest.mark.parametrize(
    ("op", "expected"),
    [
        (lambda s: s.update(iter(s)), {1, 2, 3}),
        (lambda s: s.__ior__(iter(s)), {1, 2, 3}),
        (lambda s: s.intersection_update(x for x in s if x > 1), {2, 3}),
        (lambda s: s.__iand__(x for x in s if x > 1), {2, 3}),
        (lambda s: s.difference_update(iter(s)), set()),
        (lambda s: s.__isub__(x for x in s if x > 1), {1}),
        (lambda s: s.symmetric_difference_update(x for x in s if x > 1), {1}),
        (lambda s: s.__ixor__(iter(s)), set()),
    ],
)
def test_in_place_ops_with_operand_reading_self(set_cls, op, expected):
    s = set_cls([1, 2, 3])
    op(s)
    assert set(s) == expected


def test_intersection_update_reads_every_operand_against_the_original(set_cls):
    s = set_cls([1, 2, 3])
    s.intersection_update({1, 2}, (x - 1 for x in s))
    assert set(s) == {1, 2}


@pytest.mark.parametrize(
    "op",
    [
        lambda s, bad: s.intersection_update(bad),
        lambda s, bad: s.intersection_update({1}, bad),
        lambda s, bad: s.symmetric_difference_update(bad),
    ],
)
def test_failed_operand_read_changes_nothing(set_cls, op):
    def partial():
        yield 1
        raise ValueError

    s = set_cls([1, 2])
    with pytest.raises(ValueError):
        op(s, partial())
    assert set(s) == {1, 2}


def test_in_place_ops_with_self_bump_only_on_change(set_cls):
    s = set_cls([1, 2])
    it = iter(s)
    s |= s
    s &= s
    assert next(it) in {1, 2}
    s -= s
    with pytest.raises(RuntimeError):
        next(it)


def test_failed_update_after_mutation_invalidates_iterators(set_cls):
    def partial():
        yield 99
        raise ValueError

    s = set_cls([1, 2])
    it = iter(s)
    with pytest.raises(ValueError):
        s.update(partial())
    assert 99 in s
    with pytest.raises(RuntimeError):
        next(it)


def test_update_that_only_resizes_keeps_iterators(set_cls):
    """Like `set`, an update that adds no element leaves iterators valid,
    even if it grew the table."""
    s = set_cls([1, 2])
    cap = s.capacity
    it = iter(s)
    s.update([1, 2] * cap)
    assert len(s) == 2 and s.capacity > cap
    assert sorted(it) == [1, 2]


def test_failed_update_before_mutation_keeps_iterators(set_cls):
    s = set_cls([1, 2])
    it = iter(s)
    with pytest.raises(TypeError):
        s.update(5)
    with pytest.raises(TypeError):
        s.update([[]])
    assert next(it) in {1, 2}


@pytest.mark.parametrize(
    "op", [lambda s: s.intersection_update({1}), lambda s: s.__iand__({1})]
)
def test_intersection_update_comparison_error_changes_nothing(set_cls, op):
    class RaisingEq:
        def __hash__(self):
            return 1

        def __eq__(self, other):
            raise ValueError

    bad = RaisingEq()
    s = set_cls([*range(2, 20), bad])
    with pytest.raises(ValueError):
        op(s)
    assert set(s) == {*range(2, 20), bad}


@pytest.mark.parametrize(
    ("op", "expected"),
    [
        (lambda s, bad: s.update(bad), {1, 2, 9}),
        (lambda s, bad: s.__ior__(bad), {1, 2, 9}),
        (lambda s, bad: s.difference_update(bad), {2}),
        (lambda s, bad: s.__isub__(bad), {2}),
    ],
)
def test_failed_operand_read_keeps_prefix(set_cls, op, expected):
    def partial():
        yield 9
        yield 1
        raise ValueError

    s = set_cls([1, 2])
    with pytest.raises(ValueError):
        op(s, partial())
    assert set(s) == expected


@pytest.mark.parametrize("other", [{2, 3, 4}, frozenset({2, 3, 4}), [2, 3, 4]])
def test_intersection_and_issubset_accept_any_iterable(set_cls, other):
    s = set_cls([1, 2, 3])
    assert not s.issubset(other)
    s.intersection_update(other)
    assert set(s) == {2, 3}
    assert s.issubset(other)


def test_intersection_update_invalidates_iterators_only_on_change(set_cls):
    s = set_cls([1, 2, 3])
    it = iter(s)
    s.intersection_update([1, 2, 3, 4])
    s &= (x for x in [1, 2, 3])
    assert next(it) in {1, 2, 3}
    s &= [1]
    with pytest.raises(RuntimeError):
        next(it)


def _hash_mutation_outcomes(target):
    """Each single-element operation, with an element whose `__hash__` adds
    to `target`, as (result or exception type, sorted elements after)."""

    class Grows:
        def __hash__(self):
            target.add(f"g{len(target)}")
            return 7

    ops = [
        lambda: Grows() in target,
        lambda: target.add(Grows()),
        lambda: target.discard(Grows()),
        lambda: target.remove(Grows()),
    ]
    outcomes = []
    for op in ops:
        try:
            result = op()
        except (KeyError, RuntimeError) as e:
            result = type(e)
        outcomes.append((result, sorted(x for x in target if isinstance(x, str))))
    return outcomes


def test_element_hash_mutating_the_set_matches_set(set_cls):
    assert _hash_mutation_outcomes(set_cls()) == _hash_mutation_outcomes(set())


class _Colliding:
    """An element of fixed hash whose `__eq__` runs `effect` on each call,
    then reports equal to any `_Colliding` with the same `name`."""

    def __init__(self, name, effect=None):
        self.name = name
        self.effect = effect

    def __hash__(self):
        return 7

    def __eq__(self, other):
        if self.effect is not None:
            self.effect()
        return isinstance(other, _Colliding) and other.name == self.name

    def __repr__(self):
        return f"C({self.name})"


def _eq_mutation_outcomes(make, mutation, equal, on_stored):
    """Each operation on a fresh `make()` holding one stored `_Colliding`,
    with a colliding element that is `equal` to the stored one or not. The
    `__eq__` of the stored element (`on_stored`) or of the probe applies
    `mutation` once. Returns (result or exception type, sorted repr of the
    elements after) per operation."""

    def run(op):
        target = make()
        fired = []

        def effect():
            if not fired:
                fired.append(True)
                mutation(target, stored)

        stored = _Colliding("s", effect if on_stored else None)
        target.add(stored)
        fired.clear()
        probe = _Colliding("s" if equal else "p", None if on_stored else effect)
        try:
            result = op(target, probe, make)
        except (KeyError, RuntimeError, ValueError) as e:
            result = type(e)
        if not isinstance(result, (bool, type, type(None))):
            result = sorted(map(repr, result))
        return result, sorted(map(repr, target))

    ops = [
        lambda t, k, _c: k in t,
        lambda t, k, _c: t.add(k),
        lambda t, k, _c: t.discard(k),
        lambda t, k, _c: t.remove(k),
        lambda t, k, _c: t.update([k]),
        lambda t, k, _c: t.difference_update([k]),
        lambda t, k, _c: t.symmetric_difference_update([k]),
        lambda t, k, c: t.__ior__(c([k])),
        lambda t, k, c: t.__isub__(c([k])),
        lambda t, k, c: t.__ixor__(c([k])),
        lambda t, k, c: t.issuperset(c([k])),
        lambda t, k, c: t.isdisjoint(c([k])),
        lambda t, k, c: t.issubset(c([k])),
        lambda t, k, c: t == c([k]),
        lambda t, k, c: t | c([k]),
        lambda t, k, c: t - c([k]),
        lambda t, k, c: t & c([k]),
        lambda t, k, _c: t.issuperset([k]),
        lambda t, k, _c: t.isdisjoint([k]),
    ]
    return [run(op) for op in ops]


_ELEMENT_MUTATIONS = {
    "grow": lambda t, _stored: t.add("g"),
    "drop": lambda t, stored: t.discard(stored),
    "replace": lambda t, stored: (t.discard(stored), t.add(_Colliding("r"))),
    "insert_probe": lambda t, _stored: t.add(_Colliding("p")),
    "raise": lambda _t, _stored: (_ for _ in ()).throw(ValueError("eq")),
}


@pytest.mark.parametrize("on_stored", [True, False])
@pytest.mark.parametrize("mutation", list(_ELEMENT_MUTATIONS))
@pytest.mark.parametrize("equal", [True, False])
def test_element_eq_mutating_the_set_matches_set(set_cls, mutation, equal, on_stored):
    """An element `__eq__` that changes the set mid-operation, or raises,
    leaves the same results and elements as with `set`."""
    mutate = _ELEMENT_MUTATIONS[mutation]
    assert _eq_mutation_outcomes(
        set_cls, mutate, equal, on_stored
    ) == _eq_mutation_outcomes(set, mutate, equal, on_stored)


class _LyingSet(set):
    """A `set` subclass whose `__contains__`, `__len__` and `__iter__` lie;
    builtin set operations read its table instead, except `isdisjoint`,
    which iterates it."""

    def __contains__(self, _item):
        return True

    def __len__(self):
        return 0

    def __iter__(self):
        return iter([99])


class _LyingFrozenSet(frozenset):
    def __contains__(self, _item):
        return True

    def __len__(self):
        return 0

    def __iter__(self):
        return iter([99])


def _in_place(name):
    def op(a, b):
        getattr(a, name)(b)
        return a

    return op


_SUBCLASS_OPS = [
    operator.sub,
    operator.and_,
    operator.or_,
    operator.xor,
    operator.eq,
    operator.le,
    operator.lt,
    operator.ge,
    operator.gt,
    operator.isub,
    operator.iand,
    operator.ior,
    operator.ixor,
    lambda a, b: a.difference(b),
    lambda a, b: a.intersection(b),
    lambda a, b: a.union(b),
    lambda a, b: a.symmetric_difference(b),
    lambda a, b: a.issubset(b),
    lambda a, b: a.issuperset(b),
    lambda a, b: a.isdisjoint(b),
    lambda a, b: type(a)(b),
    _in_place("update"),
    _in_place("difference_update"),
    _in_place("intersection_update"),
    _in_place("symmetric_difference_update"),
]


@pytest.mark.parametrize("lying", [_LyingSet, _LyingFrozenSet])
@pytest.mark.parametrize("elements", [[1, 2], [1, 2, 3, 4, 5]])
@pytest.mark.parametrize("op", _SUBCLASS_OPS)
def test_set_ops_read_a_set_subclass_as_set_does(set_cls, lying, elements, op):
    def outcome(result):
        return result if isinstance(result, bool) else sorted(result)

    other = lying([1, 3])
    assert outcome(op(set_cls(elements), other)) == outcome(op(set(elements), other))


_ORDER_OPS = [
    pytest.param(operator.le, id="le"),
    pytest.param(operator.lt, id="lt"),
    pytest.param(operator.ge, id="ge"),
    pytest.param(operator.gt, id="gt"),
]


@pytest.mark.parametrize("op", _ORDER_OPS)
def test_ordering_matches_set(set_cls, op):
    samples = [[], [1], [1, 2], [2, 3], [1, 2, 3]]
    for a in samples:
        for b in samples:
            want = op(set(a), set(b))
            assert op(set_cls(a), set(b)) == want
            assert op(set_cls(a), frozenset(b)) == want
            assert op(set_cls(a), set_cls(b)) == want
            assert op(opthash.ElasticHashSet(a), opthash.FunnelHashSet(b)) == want
            assert op(set(a), set_cls(b)) == want
            view = dict.fromkeys(b).keys()
            assert op(set_cls(a), view) == op(set(a), view)
            assert op(view, set_cls(a)) == op(view, set(a))
            ordered = OrderedDict.fromkeys(b).keys()
            assert op(set_cls(a), ordered) == op(set(a), ordered)
    with pytest.raises(TypeError):
        op(set_cls([1]), [1])


@pytest.mark.parametrize("op", _ORDER_OPS)
@pytest.mark.parametrize("a", [[], [1], [1, 2]])
def test_ordering_against_items_matches_set(set_cls, op, a):
    items = {1: []}.items()
    try:
        want = op(set(a), items)
    except TypeError:
        with pytest.raises(TypeError):
            op(set_cls(a), items)
    else:
        assert op(set_cls(a), items) == want
