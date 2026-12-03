# uc5: Signed webhooks: Go sender to Python receiver

Owner: L07-sign-release-webhooks. Status: pending (placeholder services serve `/health` only).

Services: `uc5-sender` (go, port 8501), `uc5-receiver` (python, port 8502)

Planned checks:
- valid webhook accepted
- replay rejected
- edited body rejected
- unknown key rejected
- outside 5-minute window rejected

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
