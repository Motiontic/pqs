"""pqlock.stream: chunked AEAD streams for large data (same bytes as the Go and TS SDKs).

    stream  = record || chunk_0 || ... || chunk_last
    record  = data-key record of kind stream (pqlock.rotate, 1271 bytes)
    chunk_i = AES-256-GCM(data key, nonce_i, aad, plaintext_i) || tag (16)
    nonce_i = 0x00 * 7 || u32(i) || final    (final = 0x01 on the last chunk)
    aad     = record[0:22]

Every chunk but the last holds exactly 64 KiB of plaintext; the last holds 0..64 KiB - 1 (an exact
multiple ends with an empty final chunk). Index and final flag in the nonce catch truncation,
reordering, dropped, duplicated and swapped chunks.

    with open("db.dump", "rb") as src, open("db.dump.pql", "wb") as dst:
        stream.seal_stream(src, dst, ks)          # a public seal keyset is enough
    stream.open_stream(src, dst, private_ks)      # raises OpenError; discard dst on error

A chunk's plaintext is released only after its tag verifies, but the stream is complete only when
open_stream returns: on OpenError discard everything written (temp file + rename on success).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import rotate as _rotate
from ..errors import KeysetError, OpenError
from ..keyset import Keyset

__all__ = ["CHUNK_SIZE", "HEADER_LEN", "seal_stream", "open_stream", "seal_iter", "open_iter"]

_log = logging.getLogger("pqlock")

CHUNK_SIZE = 64 * 1024
TAG_LEN = 16
HEADER_LEN = _rotate.RECORD_LEN
_WIRE = CHUNK_SIZE + TAG_LEN
_MAX_CHUNKS = 0xFFFFFFFF


def _nonce(i: int, final: bool) -> bytes:
    return bytes(7) + i.to_bytes(4, "big") + (b"\x01" if final else b"\x00")


def seal_iter(chunks: Iterable[bytes], keyset: Keyset) -> Iterator[bytes]:
    """Seal plaintext pieces (any sizes) into stream bytes, yielded as the header then one
    sealed chunk at a time."""
    record, dk, _ = _rotate.new_data_key(keyset, _rotate.KIND_STREAM)
    aead, ad = AESGCM(dk), record[: _rotate.PREFIX_LEN]
    yield record
    buf = bytearray()
    index = 0
    for piece in chunks:
        if not isinstance(piece, (bytes, bytearray, memoryview)):
            raise TypeError("stream data must be bytes")
        buf += piece
        # Hold back a full chunk until more data arrives: only the end knows which chunk is last.
        while len(buf) > CHUNK_SIZE:
            if index >= _MAX_CHUNKS:
                raise KeysetError("pql: stream: too many chunks")
            yield aead.encrypt(_nonce(index, False), bytes(buf[:CHUNK_SIZE]), ad)
            del buf[:CHUNK_SIZE]
            index += 1
    if len(buf) == CHUNK_SIZE:
        yield aead.encrypt(_nonce(index, False), bytes(buf), ad)
        buf.clear()
        index += 1
    if index > _MAX_CHUNKS:
        raise KeysetError("pql: stream: too many chunks")
    yield aead.encrypt(_nonce(index, True), bytes(buf), ad)


def _open_iter(data: Iterable[bytes], keyset: Keyset) -> Iterator[bytes]:
    buf = bytearray()
    it = iter(data)
    eof = False

    def fill(n: int) -> None:
        nonlocal eof
        while len(buf) < n and not eof:
            try:
                piece = next(it)
            except StopIteration:
                eof = True
                return
            buf.extend(piece)

    fill(HEADER_LEN)
    if len(buf) < HEADER_LEN:
        raise ValueError("truncated header")
    record = bytes(buf[:HEADER_LEN])
    del buf[:HEADER_LEN]
    dk, _ = _rotate.open_data_key(record, keyset, _rotate.KIND_STREAM)
    aead, ad = AESGCM(dk), record[: _rotate.PREFIX_LEN]
    index = 0
    while True:
        if index > _MAX_CHUNKS:
            raise ValueError("too many chunks")
        # One byte of look-ahead tells a full chunk that is not last from a cut stream.
        fill(_WIRE + 1)
        if len(buf) > _WIRE:
            chunk, final = bytes(buf[:_WIRE]), False
        elif len(buf) == _WIRE:
            raise ValueError("full-size chunk at end: final chunk missing")
        else:
            chunk, final = bytes(buf), True
        if len(chunk) < TAG_LEN:
            raise ValueError("truncated chunk")
        pt = aead.decrypt(_nonce(index, final), chunk, ad)
        del buf[: len(chunk)]
        index += 1
        if pt:
            yield pt
        if final:
            return


def open_iter(data: Iterable[bytes], keyset: Keyset) -> Iterator[bytes]:
    """Open stream bytes given as pieces of any size; yields verified plaintext chunks. Raises
    OpenError, and only OpenError, on any failure (the stream is complete only if the iterator
    ends without one)."""
    try:
        yield from _open_iter(data, keyset)
    except (GeneratorExit, OpenError):  # OpenError: already the one error, keeps a FIPS mode message
        raise
    except Exception as e:
        # Only the type: the exception may come from the caller's iterator (an S3 or DB client
        # error can carry URLs or credentials).
        _log.debug("pql: open stream failed: %s", type(e).__name__)
        raise OpenError("pql: open failed") from None


def _read_pieces(src: BinaryIO, size: int = CHUNK_SIZE) -> Iterator[bytes]:
    while True:
        b = src.read(size)
        if not b:
            return
        yield b


def seal_stream(src: BinaryIO, dst: BinaryIO, keyset: Keyset) -> int:
    """Seal everything read from ``src`` into ``dst``. Returns the plaintext byte count."""
    n = 0

    def counted() -> Iterator[bytes]:
        nonlocal n
        for b in _read_pieces(src):
            n += len(b)
            yield b

    for out in seal_iter(counted(), keyset):
        dst.write(out)
    return n


def open_stream(src: BinaryIO, dst: BinaryIO, keyset: Keyset) -> int:
    """Open a stream read from ``src`` into ``dst``. Returns the plaintext byte count. Raises
    OpenError; on error discard what was written to ``dst``."""
    n = 0
    for pt in open_iter(_read_pieces(src, _WIRE), keyset):
        dst.write(pt)
        n += len(pt)
    return n
