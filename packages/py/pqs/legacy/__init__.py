"""pqs.legacy: stub. Implemented by the loop that owns packages/*/legacy (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["verify_jwt"]


def verify_jwt(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("legacy.verify_jwt")
