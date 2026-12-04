"""pqlock.tls: stub. Implemented by the loop that owns packages/*/tls (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["server_options", "client_config"]


def server_options(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("tls.server_options")


def client_config(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("tls.client_config")
