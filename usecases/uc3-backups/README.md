# uc3: Streamed backups: Python worker + object storage

Owner: L06-seal-data. Status: pending (placeholder services serve `/health` only).

Services: `uc3-backup` (python, port 8301)

Planned checks:
- 100 MB file streams
- truncation detected
- chunk reorder detected
- chunk swap detected
- Node opens a Python-sealed file

To go live: implement the services, replace `scenario.mjs`, set `"status": "active"` in `scenario.json`.
