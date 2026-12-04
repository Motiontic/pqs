"""uc5-receiver: verifies signed webhooks with the Python SDK (pqlock.webhooks, ML-DSA-44).

    GET  /health    ok
    POST /webhook   PQL-Webhook-Signature header + raw body
                    200 {"accepted": true, "kid", "event"} | 401 {"accepted": false, "reason"}

Every delivery must come from a trusted kid, carry a timestamp within 5 minutes of this clock,
verify over kid, timestamp and body, and not have been accepted before (one replay cache for the
whole process).

Trusted public keys: PQL_UC5_TRUSTED_KEYS (comma-separated base64url ML-DSA-44 public keys) when
set. Otherwise, for the sandbox demo, they are fetched once from the sender's GET /keys over the
internal network (PQL_UC5_SENDER_URL); a production receiver configures them out of band.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "py"))

from pqlock import _suite as S  # noqa: E402
from pqlock import webhooks  # noqa: E402

SERVICE = "uc5-receiver"
MAX_BODY = 1 << 20


class Trust:
    """Loads the trusted keys once (env or sender bootstrap) and keeps one Verifier."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._verifier: webhooks.Verifier | None = None
        self._cache = webhooks.ReplayCache()

    def _load(self) -> list[bytes]:
        env = os.environ.get("PQL_UC5_TRUSTED_KEYS", "").strip()
        if env:
            return [S.from_b64u(p.strip()) for p in env.split(",") if p.strip()]
        sender = os.environ.get("PQL_UC5_SENDER_URL", "").rstrip("/")
        if not sender.startswith(("http://", "https://")):
            raise RuntimeError("no trusted keys: set PQL_UC5_TRUSTED_KEYS or PQL_UC5_SENDER_URL")
        with urllib.request.urlopen(sender + "/keys", timeout=5) as r:  # noqa: S310 (internal URL)
            doc = json.loads(r.read(1 << 16))
        keys = []
        for k in doc["keys"]:
            public = S.from_b64u(k["public"])
            if webhooks.key_id(public) != k["kid"]:
                raise RuntimeError("sender advertised a kid that does not match its public key")
            keys.append(public)
        return keys

    def verifier(self) -> webhooks.Verifier:
        with self._lock:
            if self._verifier is None:
                self._verifier = webhooks.Verifier(self._load(), cache=self._cache)
            return self._verifier


TRUST = Trust()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: dict) -> None:
        data = (json.dumps(body) + "\n").encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        if self.path == "/health":
            self._send(200, {"ok": True, "service": SERVICE})
        else:
            self._send(404, {"error": "not found", "service": SERVICE})

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        if self.path != "/webhook":
            self._send(404, {"error": "not found", "service": SERVICE})
            return
        try:
            n = int(self.headers.get("content-length", ""))
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            self.close_connection = True
            self._send(413 if n > MAX_BODY else 411, {"accepted": False, "reason": "body length"})
            return
        body = self.rfile.read(n)
        try:
            verifier = TRUST.verifier()
        except Exception as e:  # noqa: BLE001 (report, fail closed)
            self._send(503, {"accepted": False, "reason": "keys_unavailable", "detail": str(e)[:200]})
            return
        try:
            kid = verifier.verify(self.headers.get(webhooks.HEADER), body)
        except webhooks.WebhookError as e:
            self._send(401, {"accepted": False, "reason": e.reason})
            return
        try:
            event = json.loads(body)
            summary = {"id": event.get("id"), "type": event.get("type")} if isinstance(event, dict) else None
        except ValueError:
            summary = None
        self._send(200, {"accepted": True, "kid": kid, "event": summary})

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT") or 8502)
    print(f"{SERVICE} listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
