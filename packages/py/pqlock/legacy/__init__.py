"""pqlock.legacy: read-only verification of classical RS256 / ES256 JWTs during migration
(spec/suites.md section 5, PQL-LEGACY).

    pol    = policy.load(pathlib.Path("pql.policy.yaml"))  # must say  legacy: verify-only
    keys   = legacy.load_jwks(old_issuer_jwks_json)
    claims = legacy.verify_jwt(token, keys, iss="https://old-idp.example", aud="api", policy=pol)

verify_jwt is off by default: it raises PolicyError unless ``policy`` says ``legacy: verify-only``
(the default policy says ``deny``). A bad token raises VerifyError.

There is deliberately no issue or sign function, and load_jwks refuses JWKs carrying private key
material, so this module can never mint a classical token. New tokens come only from pqlock.tokens.
"""

from __future__ import annotations

import json
import logging
import math
import time
from collections.abc import Mapping
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .. import _suite as S
from .._limits import MAX_JWKS_BYTES, MAX_JWT_BYTES, MAX_RSA_BITS, MIN_RSA_BITS, too_long
from ..errors import PolicyError, PQLError, VerifyError
from ..policy import Policy

__all__ = ["load_jwks", "verify_jwt", "LegacyKeys", "ALGS", "MAX_SKEW", "MIN_RSA_BITS", "MAX_RSA_BITS", "MAX_JWKS_BYTES", "MAX_JWT_BYTES"]

_log = logging.getLogger("pqlock")

ALGS = ("RS256", "ES256")
MAX_SKEW = 60
MAX_RSA_EXPONENT = 2**31 - 1
_PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


@dataclass(frozen=True)
class _Key:
    kid: str | None
    alg: str
    key: object = field(repr=False)
    sig_len: int


class LegacyKeys:
    """Public classical verification keys loaded from a JWKS. Build with load_jwks()."""

    __slots__ = ("_keys",)

    def __init__(self, keys: tuple[_Key, ...]) -> None:
        self._keys = keys

    def __len__(self) -> int:
        return len(self._keys)

    def __repr__(self) -> str:
        return f"LegacyKeys({[(k.alg, k.kid) for k in self._keys]!r})"


def _b64_field(jwk: Mapping, name: str) -> bytes:
    v = jwk.get(name)
    try:
        b = S.from_b64u(v)
    except ValueError:
        raise PQLError(f"pql: JWK member {name} is not base64url") from None
    if not b:
        raise PQLError(f"pql: JWK member {name} is empty")
    return b


def _load_jwk(jwk: object) -> _Key:
    if not isinstance(jwk, Mapping):
        raise PQLError("pql: JWK must be an object")
    if any(m in jwk for m in _PRIVATE_MEMBERS):
        raise PQLError("pql: legacy keys are public only (JWK has private or symmetric material)")
    if "use" in jwk and jwk["use"] != "sig":
        raise PQLError("pql: JWK use must be sig")
    if "key_ops" in jwk and (not isinstance(jwk["key_ops"], list) or "verify" not in jwk["key_ops"]):
        raise PQLError("pql: JWK key_ops must allow verify")
    kid = jwk.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise PQLError("pql: JWK kid must be a string")
    kty = jwk.get("kty")
    if kty == "RSA":
        if jwk.get("alg", "RS256") != "RS256":
            raise PQLError("pql: RSA JWK alg must be RS256")
        n_b, e_b = _b64_field(jwk, "n"), _b64_field(jwk, "e")
        if n_b[0] == 0:
            raise PQLError("pql: RSA modulus has a leading zero byte")
        n = int.from_bytes(n_b, "big")
        if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS:
            raise PQLError(f"pql: RSA keys must be {MIN_RSA_BITS} to {MAX_RSA_BITS} bits")
        e = int.from_bytes(e_b, "big")
        if e < 3 or e > MAX_RSA_EXPONENT or e % 2 == 0:
            raise PQLError("pql: bad RSA exponent")
        try:
            key = rsa.RSAPublicNumbers(e, n).public_key()
        except ValueError:
            raise PQLError("pql: bad RSA key") from None
        return _Key(kid, "RS256", key, len(n_b))
    if kty == "EC":
        if jwk.get("alg", "ES256") != "ES256":
            raise PQLError("pql: EC JWK alg must be ES256")
        if jwk.get("crv") != "P-256":
            raise PQLError("pql: EC JWK curve must be P-256")
        x, y = _b64_field(jwk, "x"), _b64_field(jwk, "y")
        if len(x) != 32 or len(y) != 32:
            raise PQLError("pql: bad P-256 coordinates")
        try:
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)
        except ValueError:
            raise PQLError("pql: bad P-256 point") from None
        return _Key(kid, "ES256", key, 64)
    raise PQLError("pql: JWK kty must be RSA or EC")


def load_jwks(source: str | bytes | Mapping) -> LegacyKeys:
    """Load the public keys of a legacy issuer from a JWKS ({"keys": [...]}). Only RSA (2048 to 8192
    bits, odd exponent 3..2^31-1, RS256) and EC P-256 (ES256) public keys; private members are
    refused. JSON text over MAX_JWKS_BYTES (1 MiB) is refused before parsing."""
    obj = source
    if isinstance(source, (str, bytes)):
        if too_long(source, MAX_JWKS_BYTES):
            raise PQLError("pql: JWKS is larger than 1 MiB")
        try:
            obj = json.loads(source)
        except (ValueError, RecursionError):
            raise PQLError("pql: JWKS is not valid JSON") from None
    if not isinstance(obj, Mapping) or not isinstance(obj.get("keys"), list) or not obj["keys"]:
        raise PQLError('pql: JWKS must be {"keys": [...]} with at least one key')
    keys = []
    kids: set[str] = set()
    for j in obj["keys"]:
        k = _load_jwk(j)
        if k.kid is not None:
            if k.kid in kids:
                raise PQLError("pql: duplicate JWK kid")
            kids.add(k.kid)
        keys.append(k)
    return LegacyKeys(tuple(keys))


def verify_jwt(token: str, keys: LegacyKeys, *, iss: str, aud: str, policy: Policy | None = None, now: int | None = None) -> dict:
    """Verify a classical RS256 / ES256 JWT (read-only migration path). Returns its claims or raises
    VerifyError (the only error it raises for a bad token). alg must be exactly RS256 or ES256;
    no crit; key chosen by kid when present and must match the alg; iss equal, aud contains the
    expected audience; exp required, iat / nbf optional, 60 s skew.

    Raises PolicyError, before looking at the token or the keys, unless ``policy`` is a pqlock.policy.Policy
    with ``legacy == "verify-only"``. No policy means the default policy, which says ``deny``."""
    if not (isinstance(policy, Policy) and type(policy.legacy) is str and policy.legacy == "verify-only"):
        raise PolicyError("pql: legacy token verification is off: pass a policy that says legacy: verify-only (the default is deny)")
    t = int(time.time()) if now is None else now
    try:
        return _verify(token, keys, iss, aud, t)
    except Exception as e:  # one error type, no oracle
        _log.debug("pql: legacy token verification failed: %r", e)
        raise VerifyError("pql: verification failed") from None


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


def _sig_ok(k: _Key, data: bytes, sig: bytes) -> bool:
    if len(sig) != k.sig_len:
        return False
    try:
        if k.alg == "ES256":
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            k.key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        else:
            k.key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _verify(token: str, keys: LegacyKeys, iss: str, aud: str, now: int) -> dict:
    if not isinstance(keys, LegacyKeys) or not isinstance(token, str):
        raise ValueError("bad arguments")
    if not isinstance(iss, str) or not isinstance(aud, str) or not _is_int(now):
        raise ValueError("bad options")
    if too_long(token, MAX_JWT_BYTES):
        raise ValueError("token too long")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("bad token shape")
    header, claims = _parse_obj(parts[0]), _parse_obj(parts[1])
    alg = header.get("alg")
    if alg not in ALGS or "crit" in header:
        raise ValueError("bad alg or crit")
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise ValueError("bad kid")
    sig = S.from_b64u(parts[2])
    data = (parts[0] + "." + parts[1]).encode("ascii")
    cands = [k for k in keys._keys if k.alg == alg and (kid is None or k.kid == kid)]
    if not any(_sig_ok(k, data, sig) for k in cands):
        raise ValueError("bad signature")
    if not isinstance(claims.get("iss"), str) or claims["iss"] != iss:
        raise ValueError("bad iss")
    auds = claims.get("aud")
    auds = auds if isinstance(auds, list) else [auds]
    if not all(isinstance(a, str) for a in auds) or aud not in auds:
        raise ValueError("bad aud")
    if not _is_int(claims.get("exp")) or now >= claims["exp"] + MAX_SKEW:
        raise ValueError("expired or no exp")
    for c in ("iat", "nbf"):
        if c in claims and (not _is_int(claims[c]) or claims[c] > now + MAX_SKEW):
            raise ValueError(f"bad {c}")
    return claims
