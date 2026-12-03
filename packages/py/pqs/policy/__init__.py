"""pqs.policy: stub. Implemented by the loop that owns packages/*/policy (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["load"]


def load(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("policy.load")
