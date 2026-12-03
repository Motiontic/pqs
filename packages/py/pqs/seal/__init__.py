"""pqs.seal: seal / open with PQS-DEFAULT (X-Wing + HKDF-SHA256 + AES-256-GCM + key commitment).

    env  = seal.seal(b"secret", seal_keyset)          # PQS1 envelope bytes (public keyset is enough)
    text = seal.to_text(env)                           # "pqs1.<base64url>"
    data = seal.open(env_or_text, private_seal_keyset) # raises OpenError on any failure

Wire format: spec/envelope.md sections 1-4.
"""

from __future__ import annotations

import hmac
import logging
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import _suite as S
from ..errors import KeysetError, OpenError
from ..keyset import Keyset

__all__ = ["seal", "open", "to_text", "from_text"]

_log = logging.getLogger("pqs")

MAGIC = b"PQS1"
TEXT_PREFIX = "pqs1."
NONCE_LEN = 12
TAG_LEN = 16
COMMIT_LEN = 32
HEADER_LEN = 4 + 1 + 2 + S.KID_LEN + S.XWING_CT_LEN + NONCE_LEN  # 1147
MIN_LEN = HEADER_LEN + TAG_LEN + COMMIT_LEN  # 1195
_SALT = b"PQS1 v0 seal"
_INFO_DEK = b"PQS1 dek"
_INFO_COMMIT = b"PQS1 commit"


def _keys(shared_secret: bytes, header: bytes) -> tuple[bytes, bytes]:
    th = S.sha256(header)
    dek = S.hkdf_sha256(shared_secret, _SALT, _INFO_DEK + th, 32)
    commitment = S.hkdf_sha256(shared_secret, _SALT, _INFO_COMMIT + th, 32)
    return dek, commitment


def _seal_with(kid: bytes, plaintext: bytes, kem_ciphertext: bytes, shared_secret: bytes, nonce: bytes) -> bytes:
    """The deterministic core of seal. Production passes fresh engine randomness; only
    pqs.seal._testing passes fixed values (spec/envelope.md section 6)."""
    if len(kem_ciphertext) != S.XWING_CT_LEN or len(nonce) != NONCE_LEN or len(shared_secret) != 32:
        raise ValueError("bad encapsulation or nonce length")
    header = MAGIC + bytes([S.VERSION]) + S.u16(S.SUITE_DEFAULT) + kid + kem_ciphertext + nonce
    dek, commitment = _keys(shared_secret, header)
    return header + AESGCM(dek).encrypt(nonce, plaintext, header) + commitment


def _seal_key(keyset: Keyset):
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    if keyset.purpose != "seal":
        raise KeysetError("pqs: seal needs a keyset with purpose 'seal'")
    key = keyset.primary
    if key.suite_id != S.SUITE_DEFAULT:
        raise KeysetError("pqs: the primary key's suite cannot seal")
    return key


def _as_bytes(data: object, what: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} must be bytes")


def seal(plaintext: bytes, keyset: Keyset) -> bytes:
    """Seal ``plaintext`` to the keyset's primary key. Returns the binary PQS1 envelope."""
    key = _seal_key(keyset)
    pt = _as_bytes(plaintext, "plaintext")
    kem_ct, ss = S.xwing_encaps(key.public)
    return _seal_with(key.kid, pt, kem_ct, ss, os.urandom(NONCE_LEN))


def open(envelope: bytes | str, keyset: Keyset) -> bytes:  # noqa: A001 - spec verb
    """Open a PQS1 envelope (bytes, or its ``pqs1.`` text form). Raises OpenError, and only
    OpenError, on any failure; never returns partial plaintext (spec/envelope.md section 3)."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    try:
        return _open(envelope, keyset)
    except Exception as e:  # one error type, no oracle
        _log.debug("pqs: open failed: %r", e)
        raise OpenError("pqs: open failed") from None


def _open(envelope: bytes | str, keyset: Keyset) -> bytes:
    env = from_text(envelope) if isinstance(envelope, str) else _as_bytes(envelope, "envelope")
    if len(env) < MIN_LEN:
        raise ValueError("truncated")
    if env[0:4] != MAGIC or env[4] != S.VERSION:
        raise ValueError("bad magic or version")
    if int.from_bytes(env[5:7], "big") != S.SUITE_DEFAULT:
        raise ValueError("unsupported suite")
    if keyset.purpose != "seal":
        raise ValueError("wrong keyset purpose")
    kid = env[7 : 7 + S.KID_LEN]
    key = keyset.find(kid)
    if key is None or key.secret is None or key.suite_id != S.SUITE_DEFAULT:
        raise ValueError("unknown key")
    header = env[:HEADER_LEN]
    kem_ct = env[7 + S.KID_LEN : 7 + S.KID_LEN + S.XWING_CT_LEN]
    nonce = env[HEADER_LEN - NONCE_LEN : HEADER_LEN]
    body = env[HEADER_LEN:-COMMIT_LEN]
    commitment = env[-COMMIT_LEN:]
    ss = S.xwing_decaps(S.XWingSecret(key.secret), kem_ct)
    dek, expected = _keys(ss, header)
    if not hmac.compare_digest(expected, commitment):
        raise ValueError("bad commitment")
    return AESGCM(dek).decrypt(nonce, body, header)  # raises InvalidTag before returning anything


def to_text(envelope: bytes) -> str:
    return TEXT_PREFIX + S.b64u(_as_bytes(envelope, "envelope"))


def from_text(text: str) -> bytes:
    """Parse the ``pqs1.`` text form strictly. Raises ValueError (open() maps it to OpenError)."""
    if not isinstance(text, str) or not text.startswith(TEXT_PREFIX):
        raise ValueError("bad text prefix")
    return S.from_b64u(text[len(TEXT_PREFIX) :])
