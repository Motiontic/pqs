# uc2: Sealed database fields: Go service + Postgres

Owner: L06-seal-data. Status: pending (placeholder services serve `/health` only).

Services: `uc2-customers` (go, port 8201)

Planned checks:
- field round-trip
- ciphertext moved to another row fails
- rotation without downtime
- batch overhead < 5%

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
