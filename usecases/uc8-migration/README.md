# uc8: Migration: scan a legacy Node app and swap to PQS

Owner: L10-scanner-cbom. Status: pending (placeholder services serve `/health` only).

Services: `uc8-legacy` (node, port 8801)

Planned checks:
- scan recall 100% on seeded list
- old tokens still work after swap
- new tokens work
- new data is PQ-only

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
