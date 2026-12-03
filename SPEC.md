# L08-tls-hybrid

Wave 3 · needs: L04

## Goal
Hybrid TLS helpers and UC6.

## Owns (only edit these)
- `packages/*/tls`
- `usecases/uc6-hybrid-tls/`

## Acceptance criteria
- [ ] `pqs.tls.serverOptions/clientConfig` turn on X25519MLKEM768 (RFC 10024) in Node and Go, with a documented fallback flag
- [ ] Server reports the negotiated group on `/whoami`
- [ ] UC6: Node server and Go client negotiate X25519MLKEM768; fallback flag works; handshake latency recorded in the report

## Rules for every PQS loop
- PQS never implements crypto math. Only call: Node `node:crypto` (OpenSSL >= 3.5), Python `cryptography` >= 47 (OpenSSL >= 3.5), Go stdlib (`crypto/mlkem`, `crypto/mldsa`, Go >= 1.27). Composing primitives (X-Wing combiner, RFC 10073 composite signatures, HKDF, AEAD) is allowed and must match `spec/` byte for byte.
- Only edit the folders listed under "Owns". If a shared file needs a change, stop and write it up in the PR description instead.
- Nothing is built or tested on the laptop. `make ci` runs inside the Witness build; scenarios run against the Witness preview URL.
- After the PR is open, test through the Witness MCP: `witness wait` for the branch, call `$PREVIEW/run/<uc>` and `$PREVIEW/run/all`, read `witness logs` / `witness traces` on failure, then `witness test start` and `witness test finish` with the verdict and the harness JSON as evidence.
- Max 3 fix cycles. Still red: stop, leave the evidence, mark BLOCKED.
- Never merge. Never commit keys, tokens or real data. Test keys are generated inside the sandbox.

## Definition of done
- [ ] Acceptance criteria below all met
- [ ] `make ci` green inside the Witness build
- [ ] Witness deployment healthy (all services up)
- [ ] This loop's scenarios pass, attacks included; `/run/all` shows no regressions
- [ ] `witness test finish` verdict = pass, with evidence
- [ ] Fresh-context review and security review clean; PR ready for review

Full context: PRD and plan on Intraface, https://app.intraface.cc/b/quantum-safe-sdk-prd-rv0jx (index.html, plan.html).

## Setup facts (added by the wave driver; read before building)
- Repo: `Motiontic/pqs` (private). Witness project key `PQS`. The session that runs the waves does the
  Witness preview test after your PR opens. You don't need Witness access; skip those steps.
- For this run, DO run `make ci` locally as proof. The rule "nothing is built on the laptop" is relaxed
  because Witness re-runs the same `make ci`.
- Toolchains: the laptop's own Go (1.24) and Python `cryptography` (46) are too old. Run
  `bash scripts/toolchain.sh` first, then use `.toolchain/bin` first on PATH
  (`export PATH="$PWD/.toolchain/bin:$PATH"`), or `scripts/run.sh <cmd>`, or `make ci`. That gives
  Go 1.27.4 (`crypto/mlkem`, `crypto/mldsa`), Node >= 26, and a Python venv with `cryptography` 51
  (`mlkem`, `mldsa`). See `witness/README.md`.
- Dependencies: Witness runs only `make ci`, and `scripts/toolchain.sh` installs dependencies there:
  Python from `packages/py/requirements*.txt` / `usecases/*/requirements*.txt`; Node only where a
  `package-lock.json` is committed; Go through `go.mod`/`go.sum`. Prefer the standard library.
- The Witness sandbox has no Postgres or object storage (Redis is available). Service names, ports
  and start commands are fixed in `witness/pqs.config.json`. Don't change it; if you need a change,
  write it up in the PR description.
- Edit only the folders this loop owns. Never merge.
- Wiring: every service gets `PORT` and the internal URL of each other service as `PQS_<SVC>_URL`
  (for example `PQS_UC1_API_URL`, `PQS_UC5_RECEIVER_URL`; see `wiring` in `witness/pqs.config.json`).
  The harness runs `usecases/<uc>/scenario.mjs` for `/run/<uc>`. Make your use case's scenario
  report real checks (pass/fail per planned check) instead of `pending`.
- Postgres (uc2): Witness has no Postgres service. Use `DATABASE_URL` when it is set; otherwise the
  uc2 Go service starts its own throwaway Postgres, for example with
  `github.com/fergusstrange/embedded-postgres` (binaries fetched on first start; data under a temp
  dir; pick an unreserved port such as 54329). Keep the health route answering only once the DB is up.
- Object storage (uc3): there's no MinIO. Use `S3_ENDPOINT` when it is set; otherwise start an
  in-process S3-compatible server (for example `moto[server]`'s ThreadedMotoServer on an unreserved
  port such as 8399), with the dependency in `usecases/uc3-backups/requirements.txt`.
- Several wave-3 loops run in parallel. Where you must register a new command or route in a shared
  dispatch file (for example the `packages/go/cli` command table for `pqs sign --release`, `pqs scan`
  or `pqs cbom`), keep it to the smallest additive edit. The wave runner rebases before merging.
- Go use-case binaries are built by `scripts/ci/build.sh` from `usecases/<uc>/cmd/<name>`
  (one go.mod per use case is fine). Node and Python services start through `scripts/run.sh`.

## Note from the wave runner (re-run)
The first build of this loop already wrote the implementation. It is in the working tree,
uncommitted, rebased onto `main` (which now has the harness-test fix that blocked it). Review it
against this spec, run `make ci`, fix anything that fails, and commit it in logical commits.
