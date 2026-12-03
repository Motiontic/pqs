# uc6: Hybrid TLS: Node server, Go client, X25519MLKEM768

Owner: L08-tls-hybrid. Status: pending (placeholder services serve `/health` only).

Services: `uc6-tls-server` (node, port 8601), `uc6-tls-client` (go, port 8602)

Planned checks:
- X25519MLKEM768 negotiated
- fallback flag works
- handshake latency recorded

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
