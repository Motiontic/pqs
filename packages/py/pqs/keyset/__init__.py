"""pqs.keyset: stub. Implemented by the loop that owns packages/*/keyset (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["create", "load", "add", "promote", "retire"]


def create(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("keyset.create")


def load(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("keyset.load")


def add(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("keyset.add")


def promote(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("keyset.promote")


def retire(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("keyset.retire")
