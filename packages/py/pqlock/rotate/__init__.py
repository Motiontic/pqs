"""pqlock.rotate: data-key records and the rotation step that re-wraps them.

Batch sealing (pqlock.seal_batch) and streams (pqlock.stream) encrypt data under a random 32-byte data
key, stored next to the data in a data-key record. Only the record depends on a keyset key, so
rotating the keyset re-wraps records and never touches the bulk data.

Data-key record v0 ("PQLK"), integers big-endian (same bytes in the Go and TS SDKs):

    offset  size  field
    0       4     magic "PQLK"
    4       1     version 0x00
    5       1     kind: 0x01 batch, 0x02 stream
    6       16    id (random; stable across rotation)
    22      1249  PQL1 envelope (spec/envelope.md) of: record[0:22] || data key (32)

The record length is fixed for a PQL-DEFAULT envelope, so v0 records are wrapped only to
PQL-DEFAULT primary keys; a PQL-HIGH / PQL-CNSA primary is refused with KeysetError instead of
writing a record that no SDK would read back. FIPS mode (pqlock.fips) refuses PQL-DEFAULT, so it
refuses data-key records, and with them seal_batch, stream and rotate: KeysetError when writing or
re-wrapping, OpenError when opening.

    ks = keyset.add(ks); ks = keyset.promote(ks, ks.keys[-1].kid)
    new_record, changed = rotate.rewrap(record, ks)    # same id, same data key, new primary
"""

from __future__ import annotations

import hmac
import logging
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .. import _suite as _S
from .. import fips as _fips
from .. import seal as _seal
from ..errors import KeysetError, OpenError
from ..keyset import Keyset

__all__ = [
    "KIND_BATCH",
    "KIND_STREAM",
    "RECORD_LEN",
    "PREFIX_LEN",
    "new_data_key",
    "open_data_key",
    "record_id",
    "record_kid",
    "rewrap",
    "rewrap_all",
    "RewrapStats",
]

_log = logging.getLogger("pqlock")

MAGIC = b"PQLK"
VERSION = 0x00
KIND_BATCH = 0x01
KIND_STREAM = 0x02
ID_LEN = 16
DATA_KEY_LEN = 32
PREFIX_LEN = 4 + 1 + 1 + ID_LEN  # 22
RECORD_LEN = PREFIX_LEN + 1195 + PREFIX_LEN + DATA_KEY_LEN  # 1271
_KID_OFF = PREFIX_LEN + 7
_KID_LEN = 8


def _require_default_primary(keyset: Keyset) -> None:
    if isinstance(keyset, Keyset) and keyset.purpose == "seal" and keyset.primary.suite_id != _S.SUITE_DEFAULT:
        raise KeysetError("pql: rotate: data-key records v0 need a PQL-DEFAULT primary key")


def new_data_key(keyset: Keyset, kind: int) -> tuple[bytes, bytes, bytes]:
    """A fresh data key wrapped to the keyset's primary key (a public seal keyset is enough).
    Returns ``(record, data_key, id)``."""
    if kind not in (KIND_BATCH, KIND_STREAM):
        raise KeysetError("pql: rotate: unknown data-key kind")
    _fips._refuse_data_key_records("seal_batch, stream and rotate")
    _require_default_primary(keyset)
    rid = os.urandom(ID_LEN)
    dk = os.urandom(DATA_KEY_LEN)
    prefix = MAGIC + bytes([VERSION, kind]) + rid
    env = _seal.seal(prefix + dk, keyset)
    return prefix + env, dk, rid


def _unwrap(record: object, keyset: Keyset) -> bytes:
    if not isinstance(record, (bytes, bytearray, memoryview)):
        raise ValueError("record must be bytes")
    record = bytes(record)
    if len(record) != RECORD_LEN or record[:4] != MAGIC or record[4] != VERSION:
        raise ValueError("bad record framing")
    if record[5] not in (KIND_BATCH, KIND_STREAM):
        raise ValueError("bad kind")
    pt = _seal.open(record[PREFIX_LEN:], keyset)
    if len(pt) != PREFIX_LEN + DATA_KEY_LEN or not hmac.compare_digest(pt[:PREFIX_LEN], record[:PREFIX_LEN]):
        raise ValueError("record prefix mismatch")
    return pt


def open_data_key(record: bytes, keyset: Keyset, kind: int) -> tuple[bytes, bytes]:
    """Unwrap a record of the expected kind. Returns ``(data_key, id)``; raises OpenError only."""
    if _fips.enabled():
        raise OpenError("pql: open failed: FIPS mode refuses data-key records v0 (PQL-DEFAULT)")
    try:
        pt = _unwrap(record, keyset)
        if record[5] != kind:
            raise ValueError("wrong kind")
    except Exception as e:
        _log.debug("pql: open data key failed: %r", e)
        raise OpenError("pql: open failed") from None
    return pt[PREFIX_LEN:], bytes(record[6:PREFIX_LEN])


def record_id(record: bytes) -> bytes | None:
    """The id of a well-formed record (not authenticated: open_data_key checks it)."""
    if len(record) != RECORD_LEN or record[:4] != MAGIC or record[4] != VERSION:
        return None
    return bytes(record[6:PREFIX_LEN])


def record_kid(record: bytes) -> str | None:
    """Lowercase-hex kid of the keyset key that wraps the record."""
    if record_id(record) is None:
        return None
    return bytes(record[_KID_OFF : _KID_OFF + _KID_LEN]).hex()


def rewrap(record: bytes, keyset: Keyset) -> tuple[bytes, bool]:
    """Re-wrap a record's data key to the keyset's current primary key. Id, kind and data key are
    unchanged, so the protected data stays readable untouched. Returns ``(record, changed)``;
    a record already under the primary comes back unchanged. Raises OpenError when the record
    does not open with the keyset, KeysetError in FIPS mode."""
    _fips._refuse_data_key_records("rotate")
    try:
        pt = _unwrap(record, keyset)
    except Exception as e:
        _log.debug("pql: rewrap failed: %r", e)
        raise OpenError("pql: open failed") from None
    record = bytes(record)
    if record[_KID_OFF : _KID_OFF + _KID_LEN] == keyset.primary.kid:
        return record, False
    _require_default_primary(keyset)
    return record[:PREFIX_LEN] + _seal.seal(pt, keyset), True


@dataclass
class RewrapStats:
    seen: int = 0
    rewrapped: int = 0
    failed: int = 0


def rewrap_all(
    records: Iterable[bytes], keyset: Keyset, store: Callable[[bytes, bytes], None]
) -> RewrapStats:
    """The rotation job: re-wrap every record not yet under the primary and hand
    ``(old, new)`` to ``store``. One bad record never stops the pass; failures are counted.
    In FIPS mode it raises KeysetError before reading any record."""
    _fips._refuse_data_key_records("rotate")
    st = RewrapStats()
    for rec in records:
        st.seen += 1
        try:
            out, changed = rewrap(rec, keyset)
            if changed:
                store(rec, out)
                st.rewrapped += 1
        except Exception as e:
            _log.debug("pql: rewrap_all: %s", type(e).__name__)
            st.failed += 1
    return st
