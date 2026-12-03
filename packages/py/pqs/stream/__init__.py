"""pqs.stream: stub. Implemented by the loop that owns packages/*/stream (see loops/)."""

from ..errors import NotImplementedYet

__all__ = ["seal_stream", "open_stream"]


def seal_stream(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("stream.seal_stream")


def open_stream(*args: object, **kwargs: object) -> None:
    raise NotImplementedYet("stream.open_stream")
