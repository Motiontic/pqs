"""pqlock.webhooks: sign and verify HTTP webhook deliveries with ML-DSA-44 (FIPS 204).

    key = webhooks.generate_key()                       # sender
    header = webhooks.sign(key, body)                   # value of the PQL-Webhook-Signature header

    cache = webhooks.ReplayCache()                      # receiver: one cache, shared across requests
    v = webhooks.Verifier([key.public], cache=cache)    # trusted public keys
    kid = v.verify(header, body)                        # raises WebhookError(reason) if rejected

The receiver accepts a delivery only if the kid is trusted, the timestamp is within the tolerance
(5 minutes by default) of its clock, the ML-DSA-44 signature verifies over kid, timestamp and body,
and the same signed delivery was not accepted before (replay cache).

Wire format v1 (identical in packages/{go,py,ts}/webhooks):

    secret  = 32-byte ML-DSA-44 seed (FIPS 204 xi)
    public  = 1312-byte ML-DSA-44 public key
    kid     = lowercase hex( SHA-256("PQL1 webhook kid" || public)[0:8] )
    M       = kid || "." || t || "." || body           (t: ASCII decimal Unix seconds)
    sig     = ML-DSA-44.Sign(secret, M, context = "PQL webhook v1")   (2420 bytes, hedged)
    header  = "t=" t ",kid=" kid ",sig=" base64url(sig)

PQL never implements primitive math: ML-DSA-44 and SHA-256 are pyca/cryptography (OpenSSL).
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from .. import _suite as S
from .._limits import MAX_WEBHOOK_HEADER_BYTES, too_long
from ..errors import KeysetError, VerifyError

__all__ = [
    "HEADER",
    "CONTEXT",
    "DEFAULT_TOLERANCE",
    "SigningKey",
    "generate_key",
    "key_id",
    "sign",
    "verify",
    "Verifier",
    "ReplayCache",
    "WebhookError",
    "MAX_WEBHOOK_HEADER_BYTES",
]

HEADER = "PQL-Webhook-Signature"
CONTEXT = b"PQL webhook v1"
DEFAULT_TOLERANCE = 300  # seconds, either direction
DEFAULT_CACHE_SIZE = 100_000

SEED_LEN = 32
PUBLIC_LEN = 1312
SIGNATURE_LEN = 2420
_KID_LABEL = b"PQL1 webhook kid"
_HEADER_RE = re.compile(r"t=(0|[1-9][0-9]{0,11}),kid=([0-9a-f]{16}),sig=([A-Za-z0-9_-]+)")

# Rejection reasons (stable strings; same in every SDK).
MALFORMED = "malformed"
UNKNOWN_KEY = "unknown_key"
EXPIRED = "expired"
BAD_SIGNATURE = "bad_signature"
REPLAY = "replay"
CACHE_FULL = "cache_full"


class WebhookError(VerifyError):
    """A delivery was rejected. ``reason`` is one of malformed, unknown_key, expired,
    bad_signature, replay, cache_full."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"pql: webhook rejected: {reason}")
        self.reason = reason


# ---- keys -----------------------------------------------------------------------------------


def key_id(public: bytes) -> str:
    """kid of an ML-DSA-44 public key: 16 lowercase hex characters."""
    if not isinstance(public, (bytes, bytearray)) or len(public) != PUBLIC_LEN:
        raise KeysetError(f"pql: webhook public key must be {PUBLIC_LEN} bytes")
    return S.sha256(_KID_LABEL + bytes(public))[:8].hex()


@dataclass(frozen=True)
class SigningKey:
    """A webhook sender's ML-DSA-44 key. ``seed`` is a secret: never log or commit it."""

    seed: bytes = field(repr=False)
    public: bytes = field(repr=False)
    kid: str

    @classmethod
    def from_seed(cls, seed: bytes) -> SigningKey:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_LEN:
            raise KeysetError(f"pql: webhook seed must be {SEED_LEN} bytes")
        sk = mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(seed))
        public = sk.public_key().public_bytes_raw()
        return cls(seed=bytes(seed), public=public, kid=key_id(public))


def generate_key() -> SigningKey:
    """A new random signing key."""
    return SigningKey.from_seed(os.urandom(SEED_LEN))


# ---- sign -----------------------------------------------------------------------------------


def _message(kid: str, t: int, body: bytes) -> bytes:
    return kid.encode("ascii") + b"." + str(t).encode("ascii") + b"." + body


def _as_bytes(data: object, what: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} must be bytes")


def sign(key: SigningKey, body: bytes, timestamp: int | None = None) -> str:
    """Return the PQL-Webhook-Signature header value for ``body`` (timestamp: Unix seconds,
    default now)."""
    if not isinstance(key, SigningKey):
        raise TypeError("key must be a pqlock.webhooks.SigningKey")
    body = _as_bytes(body, "body")
    t = int(time.time()) if timestamp is None else timestamp
    if not isinstance(t, int) or isinstance(t, bool) or t < 0 or t >= 10**12:
        raise ValueError("timestamp must be a non-negative int of at most 12 digits")
    sk = mldsa.MLDSA44PrivateKey.from_seed_bytes(key.seed)
    sig = sk.sign(_message(key.kid, t, body), CONTEXT)
    return f"t={t},kid={key.kid},sig={S.b64u(sig)}"


# ---- replay cache ---------------------------------------------------------------------------


class ReplayCache:
    """Remembers accepted deliveries until their timestamp leaves the window. Thread-safe. When
    full it rejects new deliveries (fail closed) instead of forgetting ones still replayable."""

    def __init__(self, max_entries: int = DEFAULT_CACHE_SIZE) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self._max = max_entries
        self._seen: dict[bytes, int] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def _add(self, key: bytes, expires: int, now: int) -> str | None:
        with self._lock:
            exp = self._seen.get(key)
            if exp is not None and exp >= now:
                return REPLAY
            if len(self._seen) >= self._max:
                for k in [k for k, e in self._seen.items() if e < now]:
                    del self._seen[k]
                if len(self._seen) >= self._max:
                    return CACHE_FULL
            self._seen[key] = expires
            return None


# ---- verify ---------------------------------------------------------------------------------


class Verifier:
    """Checks deliveries against a fixed set of trusted ML-DSA-44 public keys. The replay cache is
    required: pass one ReplayCache shared by every Verifier that serves the same endpoint (a
    Verifier rebuilt per request with its own cache would accept every replay)."""

    def __init__(
        self,
        public_keys: Iterable[bytes],
        *,
        cache: ReplayCache,
        tolerance: int = DEFAULT_TOLERANCE,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(cache, ReplayCache):
            raise TypeError("cache must be a pqlock.webhooks.ReplayCache shared across calls")
        if not isinstance(tolerance, int) or isinstance(tolerance, bool) or tolerance <= 0:
            raise ValueError("tolerance must be a positive number of seconds")
        self._keys: dict[str, mldsa.MLDSA44PublicKey] = {}
        for p in public_keys:
            kid = key_id(p)
            try:
                self._keys[kid] = mldsa.MLDSA44PublicKey.from_public_bytes(bytes(p))
            except ValueError as e:
                raise KeysetError("pql: bad webhook public key") from e
        if not self._keys:
            raise KeysetError("pql: no trusted webhook keys")
        self._tolerance = tolerance
        self._cache = cache
        self._clock = clock

    @property
    def kids(self) -> list[str]:
        return sorted(self._keys)

    def verify(self, header: str | None, body: bytes) -> str:
        """Return the signer's kid, or raise WebhookError naming the reason. Checks run in this
        order: header format, known kid, timestamp window, signature, replay. A delivery is only
        recorded in the replay cache after its signature verified."""
        body = _as_bytes(body, "body")  # no PQL limit: the caller's HTTP server bounds the body
        ok = isinstance(header, str) and not too_long(header, MAX_WEBHOOK_HEADER_BYTES)
        m = _HEADER_RE.fullmatch(header) if ok else None
        if m is None:
            raise WebhookError(MALFORMED)
        t, kid, sig_text = int(m.group(1)), m.group(2), m.group(3)
        try:
            sig = S.from_b64u(sig_text)
        except ValueError:
            raise WebhookError(MALFORMED) from None
        if len(sig) != SIGNATURE_LEN:
            raise WebhookError(MALFORMED)
        pk = self._keys.get(kid)
        if pk is None:
            raise WebhookError(UNKNOWN_KEY)
        now = int(self._clock())
        if t > now + self._tolerance or t < now - self._tolerance:
            raise WebhookError(EXPIRED)
        msg = _message(kid, t, body)
        try:
            pk.verify(sig, msg, CONTEXT)
        except InvalidSignature:
            raise WebhookError(BAD_SIGNATURE) from None
        reason = self._cache._add(S.sha256(msg), t + self._tolerance, now)
        if reason is not None:
            raise WebhookError(reason)
        return kid


def verify(public_keys: Iterable[bytes], header: str | None, body: bytes, *, cache: ReplayCache, tolerance: int = DEFAULT_TOLERANCE) -> str:
    """One-shot form of ``Verifier(public_keys, cache=cache).verify(header, body)``. The replay
    cache is required: without a shared cache, replays could not be detected."""
    if not isinstance(cache, ReplayCache):
        raise TypeError("cache must be a pqlock.webhooks.ReplayCache shared across calls")
    return Verifier(public_keys, tolerance=tolerance, cache=cache).verify(header, body)
