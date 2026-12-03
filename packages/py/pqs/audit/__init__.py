"""pqs.audit: stub. Implemented by the loop that owns packages/*/audit (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["append", "verify"]


def append(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("audit.append")


def verify(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("audit.verify")
