# uc1: PQ login tokens: Node issues, Python verifies

Owner: L05-tokens-login. Status: pending (placeholder services serve `/health` only).

Services: `uc1-login` (node, port 8101), `uc1-api` (python, port 8102)

Planned checks:
- login ok
- forged token fails
- edited token fails
- expired token fails
- cookie < 4 KB (reference mode)
- legacy ES256 accepted read-only

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
