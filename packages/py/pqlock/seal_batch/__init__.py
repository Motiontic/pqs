"""pqlock.seal_batch: many small values (database fields) under one wrapped data key.

One X-Wing encapsulation per batch: the batch's data key is wrapped once in a data-key record
(pqlock.rotate) and each field is AES-256-GCM under it, bound to its context (table, column, row id)
through the associated data. Same bytes as the Go and TS SDKs.

Table, column and row id must each be a non-empty string, on seal and on open: the context is what
stops a field being copied into another row, column or table. (A bare pqlock.seal envelope carries
no context and can be moved between rows.)

Field v0 (29 bytes of overhead):  0x00 || nonce (12) || AES-256-GCM(dk, nonce, aad, pt) || tag
    aad = "PQLF v0" || batch id (16) || u16 len || table || u16 len || column || u16 len || row

    record, fields = seal_batch.seal_batch([(("customers", "email", "42"), b"a@x.test")], ks)
    values = seal_batch.open_batch(record, [("customers", "email", "42")], fields, ks)
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import rotate as _rotate
from .._limits import MAX_PLAINTEXT, too_long
from ..errors import KeysetError, OpenError, PQLError
from ..keyset import Keyset

__all__ = ["Context", "Sealer", "Opener", "seal_batch", "open_batch", "aad", "FIELD_OVERHEAD", "MAX_FIELDS"]

_log = logging.getLogger("pqlock")

Context = tuple[str, str, str]  # (table, column, row id)

FIELD_VERSION = 0x00
NONCE_LEN = 12
TAG_LEN = 16
FIELD_OVERHEAD = 1 + NONCE_LEN + TAG_LEN
MAX_FIELDS = 1 << 24
_LABEL = b"PQLF v0"


def aad(batch_id: bytes, context: Context) -> bytes:
    """Associated data binding a field to its batch and (table, column, row). Each part must be a
    non-empty string (KeysetError otherwise; open maps it to OpenError)."""
    if not (isinstance(context, (tuple, list)) and len(context) == 3 and all(isinstance(p, str) for p in context)):
        raise TypeError("context must be (table, column, row) strings")
    if any(p == "" for p in context):
        raise KeysetError("pql: seal_batch: empty context part; give the table, column and row id the field belongs to")
    out = bytearray(_LABEL + batch_id)
    for p in context:
        b = p.encode("utf-8")
        if len(b) > 0xFFFF:
            raise KeysetError("pql: seal_batch: context part longer than 65535 bytes")
        out += len(b).to_bytes(2, "big") + b
    return bytes(out)


class Sealer:
    """Seals the fields of one batch. Thread-safe."""

    def __init__(self, keyset: Keyset) -> None:
        self.record, dk, self.id = _rotate.new_data_key(keyset, _rotate.KIND_BATCH)
        self._aead = AESGCM(dk)
        self._n = 0
        self._lock = threading.Lock()

    def seal(self, context: Context, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise TypeError("plaintext must be bytes")
        if too_long(plaintext, MAX_PLAINTEXT):  # before any copy
            raise PQLError("pql: seal_batch: plaintext is larger than MAX_PLAINTEXT")
        plaintext = bytes(plaintext)
        a = aad(self.id, context)
        with self._lock:
            if self._n >= MAX_FIELDS:
                raise KeysetError("pql: seal_batch: batch is full; start a new batch")
            self._n += 1
        nonce = os.urandom(NONCE_LEN)
        return bytes([FIELD_VERSION]) + nonce + self._aead.encrypt(nonce, plaintext, a)


class Opener:
    """Opens the fields of one batch. Construction raises OpenError if the record does not open."""

    def __init__(self, record: bytes, keyset: Keyset) -> None:
        dk, self.id = _rotate.open_data_key(record, keyset, _rotate.KIND_BATCH)
        self._aead = AESGCM(dk)

    def open(self, context: Context, field: bytes) -> bytes:
        """Raises OpenError, and only OpenError, on any failure."""
        try:
            if not isinstance(field, (bytes, bytearray, memoryview)):
                raise TypeError("field must be bytes")
            if too_long(field, FIELD_OVERHEAD + MAX_PLAINTEXT):  # before any copy
                raise ValueError("bad field framing")
            field = bytes(field)
            if len(field) < FIELD_OVERHEAD or field[0] != FIELD_VERSION:
                raise ValueError("bad field framing")
            return self._aead.decrypt(field[1 : 1 + NONCE_LEN], field[1 + NONCE_LEN :], aad(self.id, context))
        except Exception as e:
            _log.debug("pql: open field failed: %r", e)
            raise OpenError("pql: open failed") from None


def seal_batch(items: Sequence[tuple[Context, bytes]], keyset: Keyset) -> tuple[bytes, list[bytes]]:
    """Seal every ``(context, plaintext)`` under one new data key. Returns ``(record, fields)``."""
    if len(items) > MAX_FIELDS:
        raise KeysetError("pql: seal_batch: too many items")
    s = Sealer(keyset)
    return s.record, [s.seal(c, p) for c, p in items]


def open_batch(record: bytes, contexts: Sequence[Context], fields: Sequence[bytes], keyset: Keyset) -> list[bytes]:
    """Open fields sealed by seal_batch. All or nothing: any failure raises OpenError."""
    if len(contexts) != len(fields):
        raise OpenError("pql: open failed")
    o = Opener(record, keyset)
    return [o.open(c, f) for c, f in zip(contexts, fields)]
