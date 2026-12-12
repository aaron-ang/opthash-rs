"""Threads sharing one collection wait for each other, as they do on a
`dict` or `set`, instead of failing to borrow it. Only a free-threaded
build runs them in parallel; elsewhere these pass trivially.

Each thread writes its own keys, so the final contents do not depend on
how the threads interleave."""

import threading

import pytest

_THREADS = 8
_ROUNDS = 1000


def _run(work):
    errors = []
    barrier = threading.Barrier(_THREADS)

    def target(t):
        barrier.wait()
        try:
            work(t)
        except Exception as e:  # noqa: BLE001 - reported below
            errors.append(e)

    threads = [threading.Thread(target=target, args=(t,)) for t in range(_THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []


def test_shared_map(map_cls):
    m = map_cls()

    def work(t):
        nonlocal m
        for i in range(_ROUNDS):
            k = (t, i)
            m[k] = i
            assert m[k] == i
            assert m.get(k) == i
            assert k in m
            m.setdefault((t, i, "d"), i)
            m.update({(t, i, "u"): i})
            m |= {k: i}
            assert m.pop((t, i, "u")) == i
            del m[(t, i, "d")]
            len(m)
            if i % 10 == 0:
                assert m == m  # noqa: PLR0124 - locks one object twice
                m | m
                m.copy()
                repr(m)
            if i % 2:
                assert m.pop(k) == i

    _run(work)
    assert dict(m) == {
        (t, i): i for t in range(_THREADS) for i in range(_ROUNDS) if i % 2 == 0
    }


def test_shared_set(set_cls):
    s = set_cls()

    def work(t):
        nonlocal s
        for i in range(_ROUNDS):
            k = (t, i)
            s.add(k)
            assert k in s
            s.update([(t, i, "u")])
            s.discard((t, i, "u"))
            len(s)
            if i % 10 == 0:
                assert s == s  # noqa: PLR0124 - locks one object twice
                assert s <= s  # noqa: PLR0124 - locks one object twice
                s | s
                s & s.copy()
                s - s.copy()
                s &= s
                s.intersection_update(s)
                repr(s)
            if i % 2:
                s.remove(k)

    _run(work)
    assert set(s) == {
        (t, i) for t in range(_THREADS) for i in range(_ROUNDS) if i % 2 == 0
    }


@pytest.mark.parametrize("view", ["keys", "values", "items"])
def test_shared_map_views(map_cls, view):
    m = map_cls()

    def work(t):
        v = getattr(m, view)()
        for i in range(_ROUNDS):
            m[(t, i)] = i
            len(v)
            assert (
                (t, i) if view == "keys" else i if view == "values" else ((t, i), i)
            ) in v
            del m[(t, i)]

    _run(work)
    assert len(m) == 0


def test_shared_maps_read_each_other(map_cls):
    a, b = map_cls(), map_cls()

    def work(t):
        nonlocal a, b
        for i in range(_ROUNDS):
            a[(t, i)] = i
            b[(t, i, "b")] = i
            if i % 50 == 0:
                a.update(b)
                b |= a
                a == b  # noqa: B015 - locks both
                a | b

    _run(work)
    a.update(b)
    assert dict(a) == dict(b) | dict(a)
    assert len(a) == 2 * _THREADS * _ROUNDS


def test_shared_sets_read_each_other(set_cls):
    a, b = set_cls(), set_cls()

    def work(t):
        nonlocal a, b
        for i in range(_ROUNDS):
            a.add((t, i))
            b.add((t, i, "b"))
            if i % 50 == 0:
                a |= b
                b.update(a)
                a == b  # noqa: B015 - locks both
                a.issubset(b)
                a & b
                a - b
                a.isdisjoint(b)

    _run(work)
    a |= b
    assert len(a) == 2 * _THREADS * _ROUNDS


def test_shared_builtin_operands(map_cls, set_cls):
    m, s, d, b = map_cls(), set_cls(), {}, set()

    def work(t):
        nonlocal s
        for i in range(_ROUNDS):
            if t % 2:
                d[(t, i)] = i
                b.add((t, i))
            elif i % 20 == 0:
                m.update(d)
                s.update(b)
                s |= d
            len(m)
            len(s)

    _run(work)
    m.update(d)
    s.update(b)
    assert m == d
    assert s == b
