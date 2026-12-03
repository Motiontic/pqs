# L00-foundation

Wave 0 · needs: nothing

## Goal
Create the monorepo skeleton and the written spec every SDK must follow, plus the Witness setup and the test harness.

## Owns (only edit these)
- whole repo skeleton
- `spec/`
- `witness/`
- `usecases/harness/`
- Makefile
- CI

## Acceptance criteria
- [ ] `spec/envelope.md`, `keyset.md`, `suites.md`, `tokens.md` define v0 bytes: magic `PQS1`, version, suite id (PQS-DEFAULT=0x0001, PQS-LEGACY=0x00FF), 8-byte key id, X-Wing ciphertext, 12-byte nonce, AES-256-GCM ciphertext + tag, 32-byte commitment; header bound as AAD; text form `pqs1.<base64url>`
- [ ] `spec/vectors/*.json` with deterministic vectors (fixed seeds, DEK and nonce through a test-only hook) for seal/open, sign/verify and negative cases (bit flips, wrong suite, truncated)
- [ ] Empty stubs for every module in `packages/{ts,py,go}` (seal, sign, keyset, policy, tokens, tls, audit, legacy, stream, rotate, webhooks) that throw NotImplemented, so wave-2 loops never edit shared index files
- [ ] 8 folders `usecases/uc1..uc8` each with `scenario.json` (status pending) and a placeholder service; `usecases/harness` auto-discovers scenarios and serves `/health`, `/run/:uc`, `/run/all`, `/report`
- [ ] `witness/pqs.config.json` lists every service (17 app processes + Postgres + MinIO) with build, start, port and health; applied with `witness config set --file` (validated)
- [ ] `make ci` = lint + unit + vectors + conformance (skips missing languages); runs as the Witness build step
- [ ] Witness preview is healthy and `/report` lists 8 use cases as pending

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

## Setup facts for this loop (from the kit session, 2026-12-03)
- Repo: `Motiontic/pqs` (private). Witness project key `PQS`, already linked (`witness init`) and
  `witness/pqs.config.json` already saved as config **version 1**. To change it: edit the file, then
  `witness config set --file witness/pqs.config.json --base-version 1` (bump with each save).
- Read `witness/README.md` first. Witness RepoConfig facts: port 8080 is reserved (harness is on 8000,
  `primary`); there are no Postgres/MinIO backing services (Postgres via the project's database setting or
  a `DATABASE_URL` secret; uc3 gets a local-disk fallback for now); build is per service (harness runs
  `make ci`, so `make ci` must also build the Go use-case binaries in `usecases/*/bin/`).
  The "17 app processes + Postgres + MinIO" line above is superseded by what the schema allows: list
  every app process you create, and say in the PR how Postgres/MinIO are handled.
- Branch slugs are lowercase: this loop is `pqs-l00-foundation` on `feat/pqs-l00-foundation`.
  `scripts/run-wave.sh` still builds `pqs-L00-...` slugs; lowercase them (`tr A-Z a-z`) as part of the skeleton.
- The Witness preview test (`witness wait/url/logs/test`) runs after the PR is open; it is done by the
  session that started this loop if the loop can't reach Witness.
