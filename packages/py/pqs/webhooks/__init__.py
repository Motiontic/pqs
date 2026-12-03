"""pqs.webhooks: stub. Implemented by the loop that owns packages/*/webhooks (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["sign", "verify"]


def sign(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("webhooks.sign")


def verify(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("webhooks.verify")
