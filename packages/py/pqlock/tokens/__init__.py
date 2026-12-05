"""pqlock.tokens: ML-DSA-65 JWS tokens (RFC 9964), spec/tokens.md section 2.

    tok    = tokens.issue({"iss": ..., "sub": ..., "aud": ...}, token_keyset)
    claims = tokens.check(tok, token_keyset, iss="https://login.example", aud="api")  # or VerifyError

Reference mode for cookies (spec/tokens.md section 3):

    ref    = tokens.issue_reference(claims, token_keyset, store)    # ref.cookie -> Set-Cookie
    claims = tokens.check_reference(cookie, token_keyset, store, iss=..., aud=...)
    tokens.revoke_reference(cookie, store)                         # logout

Classical RS256/ES256 tokens are read only by pqlock.legacy.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .. import _suite as S
from .._limits import MAX_TOKEN_BYTES, too_long
from ..errors import KeysetError, PQLError, VerifyError
from ..keyset import Keyset

__all__ = [
    "issue",
    "check",
    "issue_reference",
    "check_reference",
    "revoke_reference",
    "reference_key",
    "set_cookie_header",
    "ReferenceStore",
    "ReferenceToken",
    "MemoryStore",
    "MAX_SKEW",
    "DEFAULT_TTL",
    "REF_PREFIX",
    "REF_ID_LEN",
    "MAX_TOKEN_BYTES",
]

_log = logging.getLogger("pqlock")

ALG = "ML-DSA-65"
MAX_SKEW = 60
DEFAULT_TTL = 900
REQUIRED_CLAIMS = ("iss", "sub", "aud", "iat", "exp", "jti")


def _json(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _now(now: int | None) -> int:
    return int(time.time()) if now is None else now


def issue(claims: Mapping, keyset: Keyset, *, ttl: int = DEFAULT_TTL, now: int | None = None) -> str:
    """Sign ``claims`` with the keyset's primary key. Fills ``iat``, ``exp`` (iat + ttl) and ``jti``
    when absent. Raises PQLError for claims check() would refuse (the same rules as the TS and Go
    SDKs): iss a non-empty string, sub a string, aud a non-empty string or a non-empty list of
    non-empty strings, iat and exp integers, jti a non-empty string."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    if keyset.purpose != "token":
        raise KeysetError("pql: tokens need a keyset with purpose 'token'")
    key = keyset.primary
    if key.secret is None:
        raise KeysetError("pql: the primary key has no secret (public keyset)")
    if not isinstance(claims, Mapping):
        raise TypeError("claims must be a mapping")
    c = dict(claims)
    t = _now(now)
    c.setdefault("iat", t)
    if "exp" not in c and _is_safe_int(c["iat"]):
        c["exp"] = c["iat"] + ttl
    c.setdefault("jti", S.b64u(os.urandom(16)))
    problem = _claims_problem(c)
    if problem:
        raise PQLError(f"pql: {problem}")
    header = {"alg": ALG, "kid": S.b64u(key.kid), "typ": "JWT"}
    signing_input = S.b64u(_json(header)) + "." + S.b64u(_json(c))
    # A token check() would refuse is never minted (spec/limits.md); 4412 = base64url of the 3309-byte signature.
    if len(signing_input) + 1 + 4412 > MAX_TOKEN_BYTES:
        raise PQLError("pql: claims too large for a token")
    sig = S.mldsa65_secret(key.secret).sign(signing_input.encode("ascii"))
    return signing_input + "." + S.b64u(sig)


def check(token: str, keyset: Keyset, *, iss: str, aud: str, now: int | None = None) -> dict:
    """Return the claims only if every rule of spec/tokens.md section 2 holds; otherwise raise
    VerifyError (the only error it raises for a bad token)."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    t = _now(now)
    try:
        return _check(token, keyset, iss, aud, t)
    except Exception as e:  # one error type, no oracle
        _log.debug("pql: token check failed: %r", e)
        raise VerifyError("pql: verification failed") from None


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name}")


def _parse_obj(part: str) -> dict:
    obj = json.loads(S.from_b64u(part).decode("utf-8"), parse_constant=_reject_constant)
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    return obj


_MAX_SAFE_INT = 2**53 - 1


def _is_safe_int(v: object) -> bool:
    """An integer JSON number every SDK reads exactly (JavaScript Number.isSafeInteger)."""
    return _is_int(v) and abs(v) <= _MAX_SAFE_INT


def _claims_problem(c: Mapping) -> str | None:
    """Same rules and messages as claimsProblem in the TS and Go SDKs."""
    if not isinstance(c.get("iss"), str) or not c["iss"]:
        return "claim iss must be a non-empty string"
    if not isinstance(c.get("sub"), str):
        return "claim sub must be a string"
    aud = c.get("aud")
    def non_empty(a: object) -> bool:
        return isinstance(a, str) and a != ""

    if not (non_empty(aud) or (isinstance(aud, list) and aud and all(non_empty(a) for a in aud))):
        return "claim aud must be a non-empty string or an array of non-empty strings"
    if not _is_safe_int(c.get("iat")):
        return "claim iat must be an integer"
    if not _is_safe_int(c.get("exp")):
        return "claim exp must be an integer"
    jti = c.get("jti")
    if not isinstance(jti, str) or not jti:
        return "claim jti must be a non-empty string"
    return None


def _is_int(v: object) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v) and v.is_integer()


def _check(token: str, keyset: Keyset, iss: str, aud: str, now: int) -> dict:
    # The expected issuer and audience are required and non-empty in every SDK.
    if not (isinstance(iss, str) and iss and isinstance(aud, str) and aud):
        raise ValueError("expected iss and aud must be non-empty strings")
    if not isinstance(token, str):
        raise ValueError("token must be a string")
    if too_long(token, MAX_TOKEN_BYTES):
        raise ValueError("token too long")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("bad token shape")
    header, claims = _parse_obj(parts[0]), _parse_obj(parts[1])
    if header.get("alg") != ALG or "crit" in header:
        raise ValueError("bad alg or crit")
    if keyset.purpose != "token" or not isinstance(header.get("kid"), str):
        raise ValueError("bad kid")
    key = keyset.find(S.from_b64u(header["kid"]))
    if key is None or key.suite_id != S.SUITE_DEFAULT:
        raise ValueError("unknown key")
    sig = S.from_b64u(parts[2])
    if not S.mldsa65_verify(key.public, (parts[0] + "." + parts[1]).encode("ascii"), sig):
        raise ValueError("bad signature")
    for c in REQUIRED_CLAIMS:
        if c not in claims:
            raise ValueError("missing claim")
    # The same claim rules issue() applies and the TS and Go check() apply.
    problem = _claims_problem(claims)
    if problem is not None:
        raise ValueError(problem)
    if not _is_int(claims["iat"]) or not _is_int(claims["exp"]):
        raise ValueError("bad time claims")
    if not isinstance(claims["iss"], str) or claims["iss"] != iss:
        raise ValueError("bad iss")
    auds = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if not isinstance(aud, str) or not any(isinstance(a, str) and a == aud for a in auds):
        raise ValueError("bad aud")
    if now >= claims["exp"] + MAX_SKEW:
        raise ValueError("expired")
    if claims["iat"] > now + MAX_SKEW:
        raise ValueError("issued in the future")
    return claims


# ---- reference mode (spec/tokens.md section 3) ----------------------------------------------------
REF_PREFIX = "pqlr."
REF_ID_LEN = 32
_REF_RE = re.compile(r"pqlr\.[A-Za-z0-9_-]{43}")
_COOKIE_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


class ReferenceStore(Protocol):
    """Server-side token store. Keys are lowercase hex SHA-256(id) (reference_key); values are
    signed tokens."""

    def get(self, key: str) -> str | None: ...
    def set(self, key: str, token: str, ttl: int) -> None: ...
    def delete(self, key: str) -> None: ...


class MemoryStore:
    """In-process store with per-entry expiry, for one process (tests, demos). Thread-safe.
    ``clock`` returns seconds since the epoch (default time.time)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._m: dict[str, tuple[str, float]] = {}
        self._clock = clock
        self._lock = threading.Lock()

    def get(self, key: str) -> str | None:
        with self._lock:
            e = self._m.get(key)
            if e is None:
                return None
            if self._clock() >= e[1]:
                del self._m[key]
                return None
            return e[0]

    def set(self, key: str, token: str, ttl: int) -> None:
        with self._lock:
            now = self._clock()
            for k in [k for k, e in self._m.items() if now >= e[1]]:
                del self._m[k]
            self._m[key] = (token, now + ttl)

    def delete(self, key: str) -> None:
        with self._lock:
            self._m.pop(key, None)

    def __len__(self) -> int:
        return len(self._m)


@dataclass(frozen=True)
class ReferenceToken:
    cookie: str  # "pqlr." || b64u(32 random bytes)
    token: str = field(repr=False)  # the signed token, server-side only
    ttl: int  # seconds the store keeps it (exp - now)


def reference_key(cookie: object) -> str | None:
    """Store key for a cookie value (lowercase hex SHA-256(id)), or None if it is malformed."""
    if not isinstance(cookie, str) or len(cookie) > MAX_TOKEN_BYTES or not _REF_RE.fullmatch(cookie):
        return None
    try:
        rid = S.from_b64u(cookie[len(REF_PREFIX) :])
    except ValueError:
        return None
    if len(rid) != REF_ID_LEN:
        return None
    return hashlib.sha256(rid).hexdigest()


def issue_reference(
    claims: Mapping, keyset: Keyset, store: ReferenceStore, *, ttl: int = DEFAULT_TTL, now: int | None = None
) -> ReferenceToken:
    """Issue a token, store it under SHA-256(id) and return the cookie value."""
    t = _now(now)
    token = issue(claims, keyset, ttl=ttl, now=t)
    exp = json.loads(S.from_b64u(token.split(".")[1]))["exp"]
    life = int(exp - t)
    if life <= 0:
        raise ValueError("pql: reference token is already expired")
    cookie = REF_PREFIX + S.b64u(os.urandom(REF_ID_LEN))
    store.set(reference_key(cookie), token, life)
    return ReferenceToken(cookie=cookie, token=token, ttl=life)


def check_reference(
    cookie: object, keyset: Keyset, store: ReferenceStore, *, iss: str, aud: str, now: int | None = None
) -> dict:
    """Resolve the cookie and run the full check on the stored token. Malformed cookies, unknown
    ids, store failures and every check failure raise VerifyError."""
    key = reference_key(cookie)
    if key is None:
        raise VerifyError("pql: verification failed")
    try:
        token = store.get(key)
    except Exception as e:  # a broken store is a failed check, never a pass
        _log.debug("pql: reference store failed: %s", type(e).__name__)
        raise VerifyError("pql: verification failed") from None
    if not isinstance(token, str):
        raise VerifyError("pql: verification failed")
    return check(token, keyset, iss=iss, aud=aud, now=now)


def revoke_reference(cookie: object, store: ReferenceStore) -> None:
    """Logout: delete the stored token. Malformed cookies are ignored."""
    key = reference_key(cookie)
    if key is not None:
        store.delete(key)


def set_cookie_header(name: str, ref: ReferenceToken) -> str:
    """Set-Cookie value: HttpOnly; Secure; SameSite=Lax (spec/tokens.md section 3)."""
    if not isinstance(name, str) or not _COOKIE_NAME_RE.fullmatch(name):
        raise ValueError("pql: bad cookie name")
    if reference_key(ref.cookie) is None or not isinstance(ref.ttl, int) or ref.ttl <= 0:
        raise ValueError("pql: bad reference cookie")
    return f"{name}={ref.cookie}; Path=/; Max-Age={ref.ttl}; HttpOnly; Secure; SameSite=Lax"
