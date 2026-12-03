# uc7: Signed agent tool calls and audit log: Python agent to Node tools

Owner: L09-agent-audit. Status: pending (placeholder services serve `/health` only).

Services: `uc7-agent` (python, port 8701), `uc7-tools` (node, port 8702)

Planned checks:
- signed call accepted
- unsigned call refused
- forged call refused
- replayed call refused
- edited log entry detected

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
