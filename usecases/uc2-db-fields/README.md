# uc2: Sealed database fields: Go service + Postgres

Owner: L06-seal-data. Status: active.

Service: `uc2-customers` (Go, port 8201, `cmd/customers`). Every customer's `name`, `email` and
`ssn` are stored as PQS `seal_batch` fields (`packages/go/seal_batch`), each bound to
`("customers", <column>, <row id>)` in the AEAD associated data. One import (`POST /customers`) is
one batch: one data key, wrapped once with X-Wing in a 1271-byte data-key record
(`packages/go/rotate`) stored in `uc2_data_keys`; each field costs 29 bytes on top of its plaintext.

Postgres comes from `DATABASE_URL` (Witness gives a Neon branch because this folder has
`migrations/`); without it the service starts a throwaway embedded Postgres
(`fergusstrange/embedded-postgres`, port `UC2_PG_PORT` or 54329, data in a temp dir). `/health`
is 200 only after the schema in `migrations/` is applied. The seal keyset is generated in memory
at start-up.

Rotation (`POST /rotate {"drop_old": true}`): add a key, promote it (new writes use it at once),
re-wrap every data-key record still under an old key in the background, then (with writers paused
for the final pass only) drop the old keys. Reads never pause; field ciphertexts are never touched.

Checks (`scenario.mjs`):
- field round-trip (and the stored bytes are ciphertext, 29 bytes longer than the plaintext)
- ciphertext moved to another row fails (also: another column, another batch's key, truncation)
- rotation without downtime (concurrent reads and writes see zero errors while the job runs; after
  the old key is dropped every row still opens)
- batch overhead < 5%: 1000 rows (3000 fields) in one batch, stored bytes vs the same fields under
  classical AES-256-GCM (nonce + tag, no post-quantum key wrap). Batch mode adds one record per
  batch and one version byte per field.

`POST /tamper` is a test-only attacker endpoint (copies ciphertext between rows/columns, points a
row at another batch, truncates a field). The service is internal-only (`public: false`).
