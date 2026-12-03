"""pqs.sign: detached PQSG signatures with composite ML-DSA-65 + Ed25519 (RFC 10073).

    sig = sign.sign(message, private_sign_keyset)     # 3388-byte PQSG signature
    sign.verify(message, sig_or_text, sign_keyset)    # returns None, raises VerifyError if invalid

Wire format: spec/envelope.md section 5; algorithm: spec/suites.md section 3.
"""

from __future__ import annotations

import logging

from .. import _suite as S
from ..errors import KeysetError, VerifyError
from ..keyset import Keyset

__all__ = ["sign", "verify", "to_text", "from_text"]

_log = logging.getLogger("pqs")

MAGIC = b"PQSG"
TEXT_PREFIX = "pqsg."
HEADER_LEN = 4 + 1 + 2 + S.KID_LEN  # 15
SIG_LEN = HEADER_LEN + S.COMPOSITE_SIG_LEN  # 3388


def _as_bytes(data: object, what: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} must be bytes")


def sign(message: bytes, keyset: Keyset) -> bytes:
    """Sign ``message`` with the keyset's primary key. Signing is hedged, so output varies."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    if keyset.purpose != "sign":
        raise KeysetError("pqs: sign needs a keyset with purpose 'sign'")
    key = keyset.primary
    if key.secret is None:
        raise KeysetError("pqs: the primary key has no secret (public keyset)")
    msg = _as_bytes(message, "message")
    header = MAGIC + bytes([S.VERSION]) + S.u16(key.suite_id) + key.kid
    return header + S.composite_sign(S.CompositeSecret(key.secret), header, msg)


def verify(message: bytes, signature: bytes | str, keyset: Keyset) -> None:
    """Verify a PQSG signature (bytes or ``pqsg.`` text). Raises VerifyError, and only VerifyError,
    if anything is wrong; both component signatures are always checked."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    msg = _as_bytes(message, "message")
    try:
        ok = _verify(msg, signature, keyset)
    except Exception as e:  # one error type, no oracle
        _log.debug("pqs: verify failed: %r", e)
        ok = False
    if not ok:
        raise VerifyError("pqs: verification failed")


def _verify(msg: bytes, signature: bytes | str, keyset: Keyset) -> bool:
    sig = from_text(signature) if isinstance(signature, str) else _as_bytes(signature, "signature")
    if len(sig) != SIG_LEN or sig[0:4] != MAGIC or sig[4] != S.VERSION:
        return False
    if int.from_bytes(sig[5:7], "big") != S.SUITE_DEFAULT or keyset.purpose != "sign":
        return False
    header = sig[:HEADER_LEN]
    key = keyset.find(header[7:])
    if key is None or key.suite_id != S.SUITE_DEFAULT:
        return False
    return S.composite_verify(key.public, header, msg, sig[HEADER_LEN:])


def to_text(signature: bytes) -> str:
    return TEXT_PREFIX + S.b64u(_as_bytes(signature, "signature"))


def from_text(text: str) -> bytes:
    if not isinstance(text, str) or not text.startswith(TEXT_PREFIX):
        raise ValueError("bad text prefix")
    return S.from_b64u(text[len(TEXT_PREFIX) :])
