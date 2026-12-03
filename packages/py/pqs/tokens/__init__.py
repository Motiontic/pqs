"""pqs.tokens: ML-DSA-65 JWS tokens (RFC 9964), spec/tokens.md section 2.

    tok    = tokens.issue({"iss": ..., "sub": ..., "aud": ...}, token_keyset)
    claims = tokens.check(tok, token_keyset, iss="https://login.example", aud="api")  # or VerifyError

Reference-mode cookies (spec/tokens.md section 3) are added by L05 (packages/*/tokens).
"""

from __future__ import annotations

import json
import logging
import math
import os
import time
from collections.abc import Mapping

from .. import _suite as S
from ..errors import KeysetError, VerifyError
from ..keyset import Keyset

__all__ = ["issue", "check", "MAX_SKEW", "DEFAULT_TTL"]

_log = logging.getLogger("pqs")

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
    when absent."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    if keyset.purpose != "token":
        raise KeysetError("pqs: tokens need a keyset with purpose 'token'")
    key = keyset.primary
    if key.secret is None:
        raise KeysetError("pqs: the primary key has no secret (public keyset)")
    if not isinstance(claims, Mapping):
        raise TypeError("claims must be a mapping")
    c = dict(claims)
    t = _now(now)
    c.setdefault("iat", t)
    c.setdefault("exp", c["iat"] + ttl)
    c.setdefault("jti", S.b64u(os.urandom(16)))
    header = {"alg": ALG, "kid": S.b64u(key.kid), "typ": "JWT"}
    signing_input = S.b64u(_json(header)) + "." + S.b64u(_json(c))
    sig = S.mldsa65_secret(key.secret).sign(signing_input.encode("ascii"))
    return signing_input + "." + S.b64u(sig)


def check(token: str, keyset: Keyset, *, iss: str, aud: str, now: int | None = None) -> dict:
    """Return the claims only if every rule of spec/tokens.md section 2 holds; otherwise raise
    VerifyError (the only error it raises for a bad token)."""
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqs.keyset.Keyset")
    t = _now(now)
    try:
        return _check(token, keyset, iss, aud, t)
    except Exception as e:  # one error type, no oracle
        _log.debug("pqs: token check failed: %r", e)
        raise VerifyError("pqs: verification failed") from None


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name}")


def _parse_obj(part: str) -> dict:
    obj = json.loads(S.from_b64u(part).decode("utf-8"), parse_constant=_reject_constant)
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    return obj


def _is_int(v: object) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v) and v.is_integer()


def _check(token: str, keyset: Keyset, iss: str, aud: str, now: int) -> dict:
    if not isinstance(token, str):
        raise ValueError("token must be a string")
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
