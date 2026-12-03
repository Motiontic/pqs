# uc4: Release signing: detached .pqssig checked by a Node installer

Owner: L07-sign-release-webhooks. Status: pending (placeholder services serve `/health` only).

Services: `uc4-installer` (node, port 8401)

Planned checks:
- valid install ok
- flipped byte fails
- wrong key fails
- stripped classic half fails

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
