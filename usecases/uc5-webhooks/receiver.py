"""uc5-receiver: placeholder for uc5. Implemented by L07-sign-release-webhooks.

Serves /health so the Witness deployment is healthy before the use case exists.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "uc5-receiver"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        ok = self.path == "/health"
        body = {"ok": True, "service": SERVICE, "placeholder": True} if ok else {"error": "not implemented", "service": SERVICE}
        data = (json.dumps(body) + "\n").encode()
        self.send_response(200 if ok else 501)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT") or 8502)
    print(f"{SERVICE} placeholder listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
