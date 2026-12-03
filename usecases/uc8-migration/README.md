# uc8: Migration: scan a legacy Node app and swap to PQS

Owner: L10-scanner-cbom. Status: active.

Services: `uc8-legacy` (node, port 8801), started as `scripts/run.sh node usecases/uc8-migration/legacy.js`.

| Path | What |
|---|---|
| `legacy-app/` | the seeded legacy app (CommonJS, node:crypto only): RS256 JWTs (`auth.js`), RSA-OAEP wrapped records (`store.js`), ECDH P-256 sessions (`session.js`), plus `package.json`, `config/jwt.json`, `config/nginx.conf`, `config/sshd_config` |
| `seeded.json` | every quantum-vulnerable use seeded into `legacy-app/` (24, including the live JWKS) |
| `migrated.js` | the swap: new tokens ML-DSA-65 (`pqs tokens`), new records PQS1 (`pqs seal`) |
| `legacy.js` | the `uc8-legacy` HTTP service (legacy mode, then PQS mode after `POST /admin/swap`) |
| `cmd/pqs-scan` | `pqs scan` / `pqs cbom` (cli/scan, cli/cbom), built by `make build` to `bin/pqs-scan` |
| `scenario.mjs` | the harness runner |
| `requirements.txt` | `jsonschema` for `cli/cbom/validate.py` (CycloneDX 1.7 schema check) |

Checks (`/run/uc8`):
- scan recall 100% on the seeded list: every seed found at its line, same algorithm, classified quantum-vulnerable
- scan output carries no key material; the migrated code scans quantum-safe (ML-DSA-65, X-Wing)
- `pqs cbom` output validates against the official CycloneDX 1.7 schema and marks RS256, RSA-OAEP, ECDH-P256 vulnerable
- before the swap: RS256 login, RSA-OAEP record and ECDH session work
- after the swap: old RS256 tokens and old records still work; new tokens are ML-DSA-65; new records are PQS1
  envelopes (suite PQS-DEFAULT); the ECDH endpoint is gone (410)
- attacks rejected: `alg: none`, HS256 key confusion with the RSA public key, edited claims, a token signed by
  another RSA key, a flipped ML-DSA-65 signature bit, an ML-DSA-65 token relabelled RS256

The admin routes (`/admin/reset`, `/admin/swap`) exist for the scenario; the service is internal
(`public: false`) and holds only test keys generated in memory.
