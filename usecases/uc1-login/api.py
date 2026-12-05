"""uc1-api: the Python API. Verifies the PQ login tokens the Node login service issues.

Auth, in order:
  1. Cookie ``pql_session=pqlr.<id>`` (reference mode): the stored token is fetched from the login
     service by SHA-256(id) and fully checked here with pqlock.tokens.check (storage is never trusted).
  2. ``Authorization: Bearer <ML-DSA-65 JWS>``: pqlock.tokens.check.
  3. ``Authorization: Bearer <RS256/ES256 JWT>`` from the old IdP: pqlock.legacy.verify_jwt, and the
     session is read-only (migration window). Classical tokens never reach pqlock.tokens.check's
     success path, and PQ tokens never reach legacy.

Routes:
  GET  /health
  GET  /me      who am I (any valid session)
  POST /notes   a write: PQ sessions only; legacy sessions get 403
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "py"))

from pqlock import keyset, legacy, policy, tokens  # noqa: E402
from pqlock.errors import PolicyError, PQLError, VerifyError  # noqa: E402

SERVICE = "uc1-api"
ISS = "pql-uc1-login"
AUD = "pql-uc1-api"
LEGACY_ISS = "pql-uc1-legacy-idp"
COOKIE = "pql_session"
LOGIN_URL = (os.environ.get("PQL_UC1_LOGIN_URL") or "http://127.0.0.1:8101").rstrip("/")
KEYS_TTL = 60.0
# The app policy, read once at startup. It says legacy: verify-only, so old ES256 tokens are read
# (read-only) during the migration; with legacy: deny, legacy.verify_jwt refuses and they get 401.
POLICY = policy.load(Path(__file__).with_name("pql.policy.yaml"))
MAX_BODY = 4096


def _get_json(path: str) -> tuple[int, object]:
    try:
        with urllib.request.urlopen(LOGIN_URL + path, timeout=3) as r:  # noqa: S310 (internal URL from wiring)
            return r.status, json.loads(r.read(1 << 20))
    except urllib.error.HTTPError as e:
        return e.code, None


class Keys:
    """Token keyset and legacy JWKS from the login service, cached for KEYS_TTL seconds."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._at = 0.0
        self._token: keyset.Keyset | None = None
        self._legacy: legacy.LegacyKeys | None = None

    def get(self) -> tuple[keyset.Keyset, legacy.LegacyKeys]:
        with self._lock:
            if self._token is None or time.monotonic() - self._at > KEYS_TTL:
                s1, ks = _get_json("/keys")
                s2, jwks = _get_json("/legacy/jwks.json")
                if s1 != 200 or s2 != 200:
                    raise OSError("login service keys unavailable")
                token_ks = keyset.load(ks)
                if token_ks.purpose != "token" or not all(k.secret is None for k in token_ks.keys):
                    raise OSError("login service must publish a public token keyset")
                self._token, self._legacy, self._at = token_ks, legacy.load_jwks(jwks), time.monotonic()
            return self._token, self._legacy


class LoginServiceStore:
    """Read-only tokens.ReferenceStore backed by the login service's store."""

    def get(self, key: str) -> str | None:
        status, body = _get_json("/internal/ref/" + key)
        if status == 404:
            return None
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("token"), str):
            raise OSError("reference store unavailable")
        return body["token"]

    def set(self, key: str, token: str, ttl: int) -> None:
        raise PermissionError("the API never writes sessions")

    def delete(self, key: str) -> None:
        raise PermissionError("the API never writes sessions")


KEYS = Keys()
STORE = LoginServiceStore()


def authenticate(headers) -> dict | None:
    """Returns {"sub", "auth", "read_only"} for a valid session, else None."""
    token_ks, legacy_keys = KEYS.get()
    cookie = None
    for part in (headers.get("Cookie") or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            cookie = value
    if cookie is not None:
        try:
            c = tokens.check_reference(cookie, token_ks, STORE, iss=ISS, aud=AUD)
            return {"sub": c["sub"], "auth": "pq-reference", "read_only": False}
        except VerifyError:
            return None
    authz = headers.get("Authorization") or ""
    if not authz.startswith("Bearer "):
        return None
    tok = authz[len("Bearer ") :].strip()
    try:
        c = tokens.check(tok, token_ks, iss=ISS, aud=AUD)
        return {"sub": c["sub"], "auth": "pq-bearer", "read_only": False}
    except VerifyError:
        pass
    try:
        c = legacy.verify_jwt(tok, legacy_keys, iss=LEGACY_ISS, aud=AUD, policy=POLICY)
    except (VerifyError, PolicyError):
        return None
    if not isinstance(c.get("sub"), str):
        return None
    return {"sub": c["sub"], "auth": "legacy-es256", "read_only": True}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: dict) -> None:
        data = (json.dumps(body) + "\n").encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _session(self) -> dict | None:
        try:
            return authenticate(self.headers)
        except (OSError, PQLError, ValueError):
            self._send(503, {"error": "auth backend unavailable"})
            return {}

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        if self.path == "/health":
            return self._send(200, {"ok": True, "service": SERVICE})
        if self.path == "/me":
            s = self._session()
            if s == {}:
                return None
            return self._send(200, s) if s else self._send(401, {"error": "unauthenticated"})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/notes":
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("content-length") or 0)
        except ValueError:
            n = -1
        if n < 0:
            return self._send(400, {"error": "bad content-length"})
        if n > MAX_BODY:
            return self._send(413, {"error": "body too large"})
        self.rfile.read(n)
        s = self._session()
        if s == {}:
            return None
        if not s:
            return self._send(401, {"error": "unauthenticated"})
        if s["read_only"]:
            return self._send(403, {"error": "legacy tokens are read-only; sign in again for a PQ token"})
        return self._send(201, {"ok": True, "sub": s["sub"], "auth": s["auth"]})

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT") or 8102)
    print(f"{SERVICE} listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
