"""Completes the map views. Each Rust view type supplies length, membership,
and iteration; its subclass here adds the rest of a `dict` view from
`collections.abc`."""

from collections import abc
from reprlib import recursive_repr


class _View:
    __slots__ = ()

    @recursive_repr()
    def __repr__(self):
        return f"{type(self).__name__}({list(self)!r})"


class _SetView(_View, abc.Set):
    """The set operators and comparisons of a `dict` keys or items view, which
    evaluate as `dict` views do: `&` tests each item of `other` against the
    view, and `|`, `-`, and `^` work on a `set` of the view taken before
    `other` is read."""

    __slots__ = ()

    @classmethod
    def _from_iterable(cls, it):
        return set(it)

    def __and__(self, other):
        if type(other) is set and len(self) <= len(other):
            return other.intersection(self)
        return set(filter(self.__contains__, other))

    __rand__ = __and__

    def __or__(self, other):
        result = set(self)
        result.update(other)
        return result

    __ror__ = __or__

    def __sub__(self, other):
        result = set(self)
        result.difference_update(other)
        return result

    def __xor__(self, other):
        result = set(self)
        result.symmetric_difference_update(other)
        return result

    __rxor__ = __xor__


_COMPLETIONS = {
    "keys": (_SetView, abc.KeysView),
    "values": (_View, abc.ValuesView),
    "items": (_SetView, abc.ItemsView),
}


def view_class(base, kind):
    """`base`, a map's Rust `kind` view type, completed as a `dict` view."""
    mixin, view_abc = _COMPLETIONS[kind]
    cls = type(mixin)(
        base.__name__,
        (base, mixin),
        {"__slots__": (), "__module__": base.__module__},
    )
    view_abc.register(cls)
    return cls
