# L11-harden-release

Wave 4 · needs: L05, L06, L07, L08, L09, L10

## Goal
Harden and cut v0.1.0.

## Owns (only edit these)
- `fuzz/`
- `timing/`
- packages/* (bug fixes only)
- `docs/`

## Acceptance criteria
- [ ] Time-boxed fuzzing of envelope, keyset and token parsers in the Witness build; zero crashes
- [ ] Timing tests on PQS's own compare and parse paths; NIST ACVP vectors for ML-KEM/ML-DSA through each engine
- [ ] Suites PQS-HIGH (P-384 + ML-KEM-1024, P-384 + ML-DSA-87) and PQS-CNSA
- [ ] Docs: quickstart per language, migration guide, threat model
- [ ] Release dry-run for npm, PyPI and a Go tag; all 8 UCs pass on a fresh `witness base-deploy` of main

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
- All 8 use cases pass on `main` already (uc1..uc8 are live). The fresh `witness base-deploy` of
  `main` is done by the wave runner after your PR merges, so don't try to run it yourself.
- Suites PQS-HIGH and PQS-CNSA need changes in `spec/` (suite ids, vectors) and in all three SDKs.
  That is allowed for this loop, beyond "bug fixes only". Keep the three SDKs and the conformance
  matrix (`conformance/`) in agreement, and regenerate vectors with the existing reference checkers.
  Still wrap only node:crypto, pyca/cryptography and the Go stdlib; check each engine actually
  exposes P-384, ML-KEM-1024 and ML-DSA-87, and write down any gap instead of hand-rolling.
- Fuzzing runs inside `make ci` (the Witness build), so time-box it: about 30-60 s per target and a
  few minutes in total. Go native fuzzing (`go test -fuzz`) and Node/Python property tests are fine.
  Commit a small corpus. Crashes fail the build.
- NIST ACVP vectors: vendor a small public subset (keyGen/encap/decap for ML-KEM, keyGen/sigVer for
  ML-DSA) with its source URL. Don't fetch it at build time.
- Release dry-run means no publishing and no credentials: `npm pack --dry-run`, a Python sdist/wheel
  build, and a local Go tag (`git tag -n`), never pushed. Record the outputs as proof.
- `make ci` must stay green and reasonably fast; a new step goes in `scripts/ci/` with a Makefile
  target, as a minimal additive edit to shared files.
