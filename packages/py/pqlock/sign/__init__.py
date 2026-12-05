"""pqlock.sign: detached PQLG signatures.

Suites: PQL-DEFAULT composite ML-DSA-65 + Ed25519 (RFC 10073, 3388 bytes), PQL-HIGH composite
ML-DSA-87 + ECDSA-P384 (4738 bytes), PQL-CNSA ML-DSA-87 (4642 bytes). sign uses the primary key's
suite; verify reads the suite from the signature and requires the kid's key to carry it.

    sig = sign.sign(message, private_sign_keyset)     # PQLG signature
    sign.verify(message, sig_or_text, sign_keyset)    # returns None, raises VerifyError if invalid

Wire format: spec/envelope.md section 5; algorithms: spec/suites.md sections 3, 6.3, 7.2.
"""

from __future__ import annotations

import logging

from .. import _suite as S
from .._limits import MAX_SIG_TEXT
from ..errors import KeysetError, VerifyError
from ..keyset import Keyset

__all__ = ["sign", "verify", "to_text", "from_text", "MAX_SIG_TEXT"]

_log = logging.getLogger("pqlock")

MAGIC = b"PQLG"
TEXT_PREFIX = "pqlg."
HEADER_LEN = 4 + 1 + 2 + S.KID_LEN  # 15
SIG_LEN = HEADER_LEN + S.COMPOSITE_SIG_LEN  # 3388 (PQL-DEFAULT)


def sig_len(suite: int) -> int:
    """Exact PQLG length for a suite id: 3388, 4738 or 4642."""
    return HEADER_LEN + S.sig_body_len(suite)


def _as_bytes(data: object, what: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} must be bytes")


def sign(message: bytes, keyset: Keyset) -> bytes:
    """Sign ``message`` with the keyset's primary key. Signing is hedged, so output varies."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    if keyset.purpose != "sign":
        raise KeysetError("pql: sign needs a keyset with purpose 'sign'")
    key = keyset.primary
    if key.secret is None:
        raise KeysetError("pql: the primary key has no secret (public keyset)")
    if key.suite_id not in S.SUITE_IDS:
        raise KeysetError("pql: the primary key's suite cannot sign")
    msg = _as_bytes(message, "message")
    header = MAGIC + bytes([S.VERSION]) + S.u16(key.suite_id) + key.kid
    return header + S.sign_body(key.suite_id, key.secret, header, msg)


def verify(message: bytes, signature: bytes | str, keyset: Keyset) -> None:
    """Verify a PQLG signature (bytes or ``pqlg.`` text). Raises VerifyError, and only VerifyError,
    if anything is wrong; both component signatures are always checked."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    msg = _as_bytes(message, "message")
    try:
        ok = _verify(msg, signature, keyset)
    except Exception as e:  # one error type, no oracle
        _log.debug("pql: verify failed: %r", e)
        ok = False
    if not ok:
        raise VerifyError("pql: verification failed")


def _verify(msg: bytes, signature: bytes | str, keyset: Keyset) -> bool:
    sig = from_text(signature) if isinstance(signature, str) else _as_bytes(signature, "signature")
    if len(sig) < HEADER_LEN or sig[0:4] != MAGIC or sig[4] != S.VERSION:
        return False
    suite = int.from_bytes(sig[5:7], "big")
    if suite not in S.SUITE_IDS or len(sig) != sig_len(suite) or keyset.purpose != "sign":
        return False
    header = sig[:HEADER_LEN]
    key = keyset.find(header[7:])
    if key is None or key.suite_id != suite:  # a rewritten suite id never re-interprets a signature
        return False
    return S.verify_body(suite, key.public, header, msg, sig[HEADER_LEN:])


def to_text(signature: bytes) -> str:
    return TEXT_PREFIX + S.b64u(_as_bytes(signature, "signature"))


def from_text(text: str) -> bytes:
    if not isinstance(text, str) or not text.startswith(TEXT_PREFIX):
        raise ValueError("bad text prefix")
    if len(text) > MAX_SIG_TEXT:  # before decoding (base64url is ASCII: characters = bytes)
        raise ValueError("text too long")
    return S.from_b64u(text[len(TEXT_PREFIX) :])
