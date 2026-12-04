# uc3: Streamed backups: Python worker + object storage

Owner: L06-seal-data. Status: active.

Service: `uc3-backup` (Python, port 8301, `worker.py`). A backup is sealed with `pqlock.stream`
(`packages/py/pqlock/stream`): a 1271-byte data-key record, then 64 KiB AES-256-GCM chunks whose
nonce carries the chunk index and a final flag. It is uploaded as a multipart upload (8 MiB parts),
so memory stays bounded. A restore streams the object back through `stream.open_iter` into a temp
file that is kept only when the whole stream verifies.

Object storage: `S3_ENDPOINT` (+ `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET`) when
set; otherwise an in-process S3-compatible server (`moto[server]`'s `ThreadedMotoServer`) on
127.0.0.1:8399 (`UC3_S3_PORT`). Witness has no MinIO, so the in-process server is what runs there.
`/health` is 200 only once the bucket exists. The worker's keyset is generated in memory.

Checks (`scenario.mjs`):
- 100 MB file streams: a 100 MiB backup seals, uploads, downloads and opens; sha256 matches
- truncation detected: the 100 MiB backup cut at a chunk boundary, mid-chunk and to the header;
  a small backup with its final chunk dropped or cut mid-chunk
- chunk reorder detected: two chunks swapped in place; a middle chunk dropped
- chunk swap detected: a chunk replaced by the same-index chunk of another backup
- Node opens a Python-sealed file: the scenario (Node, `packages/ts`) makes a keyset, sends only
  its public keyset; the worker seals 100 MiB to it; Node streams the stored bytes and opens them
  with `stream.openStream`. The worker's own key cannot open that backup.

`POST /backups/<name>/tamper` is a test-only storage-level attacker (no keys): it rearranges
chunks of a backup up to 16 MiB into a new object. The scenario deletes every object it created.
