"""uc7-agent: a Python AI agent that signs every tool call it makes (pql-call/v0) and sends it to the
Node JSON-RPC tool server (uc7-tools). Format: packages/go/audit/FORMAT.md. Owner: L09-agent-audit.

    GET  /health        up
    GET  /keys/public   {"agent": "<agent id>", "keyset": <public sign keyset>}  (what uc7-tools pins)
    POST /act           {"tool": "add", "args": {"a": 2, "b": 3}}
                        -> {"call": <the signed call it sent>, "rpc": <the tool server's JSON-RPC reply>}

The agent's sign keyset is generated in the sandbox at start and held in memory only.
"""

from __future__ import annotations

import itertools
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "py"))

from pqlock import audit, keyset  # noqa: E402
from pqlock.errors import PQLError  # noqa: E402

SERVICE = "uc7-agent"
AGENT_ID = os.environ.get("PQL_UC7_AGENT_ID") or "uc7-agent"
TOOLS_URL = os.environ.get("PQL_UC7_TOOLS_URL") or "http://127.0.0.1:8702"
MAX_BODY = 128 * 1024

KEYS = keyset.create("sign")
PUBLIC = json.loads(keyset.dump(keyset.public(KEYS)))
_ids = itertools.count(1)


def call_tool(tool: str, args: object) -> tuple[dict, dict]:
    """Sign a call to ``tool`` and send it over JSON-RPC. Returns (call, rpc reply)."""
    call = audit.sign_call(KEYS, AGENT_ID, tool, args)
    req = {"jsonrpc": "2.0", "id": next(_ids), "method": "tools/call", "params": {"call": call}}
    http_req = urllib.request.Request(
        TOOLS_URL.rstrip("/") + "/rpc",
        data=json.dumps(req).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(http_req, timeout=10) as r:  # noqa: S310 (internal service URL from wiring)
        reply = json.loads(r.read(MAX_BODY + 1)[:MAX_BODY])
    return call, reply


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: object) -> None:
        data = (json.dumps(body) + "\n").encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        if self.path == "/health":
            return self._send(200, {"ok": True, "service": SERVICE, "agent": AGENT_ID, "kid": KEYS.primary.kid_hex})
        if self.path == "/keys/public":
            return self._send(200, {"agent": AGENT_ID, "keyset": PUBLIC})
        self._send(404, {"error": "not found", "service": SERVICE})

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        if self.path != "/act":
            return self._send(404, {"error": "not found", "service": SERVICE})
        try:
            n = int(self.headers.get("content-length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            return self._send(413, {"error": "bad or too large body"})
        try:
            body = json.loads(self.rfile.read(n) or b"null")
        except ValueError:
            return self._send(400, {"error": "body must be JSON"})
        if not isinstance(body, dict) or not isinstance(body.get("tool"), str) or "args" not in body:
            return self._send(400, {"error": 'want {"tool": str, "args": any}'})
        try:
            call, reply = call_tool(body["tool"], body["args"])
        except PQLError as e:
            return self._send(400, {"error": str(e)})
        except (urllib.error.URLError, OSError, ValueError) as e:
            return self._send(502, {"error": f"tool server unreachable: {e}"})
        self._send(200, {"call": call, "rpc": reply})

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT") or 8701)
    print(f"{SERVICE} listening on :{port} as {AGENT_ID} (sign key {KEYS.primary.kid_hex})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
