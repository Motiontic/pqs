"""pqlock.seal: seal / open PQL1 envelopes (KEM + HKDF + AES-256-GCM + key commitment).

Suites: PQL-DEFAULT (X-Wing, HKDF-SHA256), PQL-HIGH (ML-KEM-1024 + P-384, HKDF-SHA384) and
PQL-CNSA (ML-KEM-1024, HKDF-SHA384). seal uses the primary key's suite; open reads the suite from
the envelope and requires the key with that kid to carry the same suite.

    env  = seal.seal(b"secret", seal_keyset)          # PQL1 envelope bytes (public keyset is enough)
    text = seal.to_text(env)                           # "pql1.<base64url>"
    data = seal.open(env_or_text, private_seal_keyset) # raises OpenError on any failure

Wire format: spec/envelope.md sections 1-4.
"""

from __future__ import annotations

import hmac
import logging
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import _suite as S
from .. import fips as _fips
from .._limits import MAX_PLAINTEXT, MAX_SEAL_TEXT, too_long
from ..errors import KeysetError, OpenError, PQLError
from ..keyset import Keyset

__all__ = ["seal", "open", "to_text", "from_text", "MAX_PLAINTEXT", "MAX_SEAL_TEXT"]

_log = logging.getLogger("pqlock")

MAGIC = b"PQL1"
TEXT_PREFIX = "pql1."
NONCE_LEN = 12
TAG_LEN = 16
COMMIT_LEN = 32
HEADER_LEN = 4 + 1 + 2 + S.KID_LEN + S.XWING_CT_LEN + NONCE_LEN  # 1147 (PQL-DEFAULT)
MIN_LEN = HEADER_LEN + TAG_LEN + COMMIT_LEN  # 1195 (PQL-DEFAULT)
_SALT = b"PQL1 v0 seal"
_INFO_DEK = b"PQL1 dek"
_INFO_COMMIT = b"PQL1 commit"


def header_len(suite: int) -> int:
    """Envelope header length (magic through nonce) for a suite id (spec/envelope.md section 1)."""
    return 4 + 1 + 2 + S.KID_LEN + S.kem_ct_len(suite) + NONCE_LEN


def min_len(suite: int) -> int:
    """Length of an envelope of the empty plaintext: 1195, 1740 or 1643."""
    return header_len(suite) + TAG_LEN + COMMIT_LEN


def _keys(suite: int, shared_secret: bytes, header: bytes) -> tuple[bytes, bytes]:
    th = S.header_hash(suite, header)
    dek = S.seal_hkdf(suite, shared_secret, _SALT, _INFO_DEK + th, 32)
    commitment = S.seal_hkdf(suite, shared_secret, _SALT, _INFO_COMMIT + th, 32)
    return dek, commitment


def _seal_with(
    suite: int, kid: bytes, plaintext: bytes, kem_ciphertext: bytes, shared_secret: bytes, nonce: bytes
) -> bytes:
    """The deterministic core of seal. Production passes fresh engine randomness; only
    pqlock.seal._testing passes fixed values (spec/envelope.md section 6)."""
    if suite not in S.SUITE_IDS:
        raise ValueError("unsupported suite")
    if len(kem_ciphertext) != S.kem_ct_len(suite) or len(nonce) != NONCE_LEN or len(shared_secret) != 32:
        raise ValueError("bad encapsulation or nonce length")
    header = MAGIC + bytes([S.VERSION]) + S.u16(suite) + kid + kem_ciphertext + nonce
    dek, commitment = _keys(suite, shared_secret, header)
    return header + AESGCM(dek).encrypt(nonce, plaintext, header) + commitment


def _seal_key(keyset: Keyset):
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    if keyset.purpose != "seal":
        raise KeysetError("pql: seal needs a keyset with purpose 'seal'")
    key = keyset.primary
    if key.suite_id not in S.SUITE_IDS:
        raise KeysetError("pql: the primary key's suite cannot seal")
    return key


def _as_bytes(data: object, what: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} must be bytes")


def seal(plaintext: bytes, keyset: Keyset) -> bytes:
    """Seal ``plaintext`` (at most MAX_PLAINTEXT bytes; larger data uses pqlock.stream) to the
    keyset's primary key. Returns the binary PQL1 envelope."""
    key = _seal_key(keyset)
    if isinstance(plaintext, (bytes, bytearray, memoryview)) and too_long(plaintext, MAX_PLAINTEXT):
        raise PQLError("pql: plaintext is larger than MAX_PLAINTEXT; use pqlock.stream")  # before any copy
    pt = _as_bytes(plaintext, "plaintext")
    kem_ct, ss = S.kem_encaps(key.suite_id, key.public)
    return _seal_with(key.suite_id, key.kid, pt, kem_ct, ss, os.urandom(NONCE_LEN))


def open(envelope: bytes | str, keyset: Keyset) -> bytes:  # noqa: A001 - spec verb
    """Open a PQL1 envelope (bytes, or its ``pql1.`` text form). Raises OpenError, and only
    OpenError, on any failure; never returns partial plaintext (spec/envelope.md section 3)."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    try:
        return _open(envelope, keyset)
    except _fips._Refused:  # the suite is in the clear header: naming FIPS mode reveals nothing
        raise OpenError("pql: open failed: FIPS mode allows only PQL-CNSA envelopes") from None
    except Exception as e:  # one error type, no oracle
        _log.debug("pql: open failed: %r", e)
        raise OpenError("pql: open failed") from None


def _open(envelope: bytes | str, keyset: Keyset) -> bytes:
    if isinstance(envelope, (bytes, bytearray, memoryview)) and too_long(envelope, max(min_len(s) for s in S.SUITE_IDS) + MAX_PLAINTEXT):
        raise ValueError("too long")  # before any copy; the exact per-suite bound follows
    env = from_text(envelope) if isinstance(envelope, str) else _as_bytes(envelope, "envelope")
    if len(env) < 7:
        raise ValueError("truncated")
    if env[0:4] != MAGIC or env[4] != S.VERSION:
        raise ValueError("bad magic or version")
    suite = int.from_bytes(env[5:7], "big")
    if suite not in S.SUITE_IDS:  # PQL-LEGACY and unknown ids are never opened
        raise ValueError("unsupported suite")
    if len(env) < min_len(suite):
        raise ValueError("truncated")
    if len(env) > min_len(suite) + MAX_PLAINTEXT:
        raise ValueError("too long")
    if keyset.purpose != "seal":
        raise ValueError("wrong keyset purpose")
    kid = env[7 : 7 + S.KID_LEN]
    key = keyset.find(kid)
    if key is None or key.secret is None:
        raise ValueError("unknown key")
    if key.suite_id != suite:  # a rewritten suite id never re-interprets an envelope
        raise ValueError("key suite mismatch")
    hlen = header_len(suite)
    header = env[:hlen]
    kem_ct = env[7 + S.KID_LEN : hlen - NONCE_LEN]
    nonce = env[hlen - NONCE_LEN : hlen]
    body = env[hlen:-COMMIT_LEN]
    commitment = env[-COMMIT_LEN:]
    ss = S.kem_decaps(suite, key.secret, kem_ct)
    dek, expected = _keys(suite, ss, header)
    if not hmac.compare_digest(expected, commitment):
        raise ValueError("bad commitment")
    return AESGCM(dek).decrypt(nonce, body, header)  # raises InvalidTag before returning anything


def to_text(envelope: bytes) -> str:
    return TEXT_PREFIX + S.b64u(_as_bytes(envelope, "envelope"))


def from_text(text: str) -> bytes:
    """Parse the ``pql1.`` text form strictly. Raises ValueError (open() maps it to OpenError)."""
    if not isinstance(text, str) or not text.startswith(TEXT_PREFIX):
        raise ValueError("bad text prefix")
    if len(text) > MAX_SEAL_TEXT:  # before decoding (base64url is ASCII: characters = bytes)
        raise ValueError("text too long")
    return S.from_b64u(text[len(TEXT_PREFIX) :])
