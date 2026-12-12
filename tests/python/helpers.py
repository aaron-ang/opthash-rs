"""Key and element types shared by the map and set tests."""


class Reentrant:
    """Records the length of `coll` when dropped, reading the collection it
    is dropped from."""

    def __init__(self, coll, seen):
        self.coll, self.seen = coll, seen

    def __del__(self):
        self.seen.append(len(self.coll))


class Colliding:
    """A key of fixed hash whose `__eq__` runs `effect` on each call, then
    reports equal to any `Colliding` with the same `name`."""

    def __init__(self, name, effect=None):
        self.name = name
        self.effect = effect

    def __hash__(self):
        return 7

    def __eq__(self, other):
        if self.effect is not None:
            self.effect()
        return isinstance(other, Colliding) and other.name == self.name

    def __repr__(self):
        return f"C({self.name})"
