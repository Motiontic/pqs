"""pqs.tokens: stub. Implemented by the loop that owns packages/*/tokens (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["issue", "check"]


def issue(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("tokens.issue")


def check(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("tokens.check")
