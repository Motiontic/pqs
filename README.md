# PQL · Post Quantum Lock

> **Unaudited preview.** PQL 0.1.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. Report vulnerabilities privately; see
> [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).

Developer-first post-quantum cryptography: `seal`/`open`, `sign`/`verify`, keysets, hybrid by default,
plus `pql scan` and a CBOM. Wraps validated engines only (Node crypto, pyca/cryptography, Go stdlib).

- PRD and implementation plan: https://app.intraface.cc/b/quantum-safe-sdk-prd-rv0jx (index.html, plan.html)
- Built by 12 gloop loops in 5 steps (`loops/waves.json`): L00 → L01-L03 in parallel → L04 → L05-L10 in parallel (max 4) → L11
- Every PR is built, tested and run in a Witness sandbox; 8 real use cases live in `usecases/`

## Run a wave
    scripts/run-wave.sh 0     # foundation, then merge its PR
    scripts/run-wave.sh 1     # three core SDKs in parallel, merge
    scripts/run-wave.sh 2     # conformance gate, merge
    scripts/run-wave.sh 3     # six feature loops + use cases, max 4 at once, merge
    scripts/run-wave.sh 4     # hardening + v0.1.0

## Status
v0.1.0 is built, but nothing is published yet. All 12 loops (L00 to L11) are merged.
- `spec/` holds the v0 wire format with 148 test vectors. The suites are PQL-DEFAULT, PQL-HIGH,
  PQL-CNSA and PQL-LEGACY. Envelopes start with `PQL1`, signatures with `PQLG`, and text forms with
  `pql1.` and `pqlg.`.
- `packages/{ts,py,go}` implement every module, and they agree byte for byte (54/54 cross-language
  pairs in `conformance/`).
- The `pql` CLI provides `scan`, `cbom` (CycloneDX 1.7), `audit verify`, and release signing with
  `.pqlsig` files.
- All 8 use cases in `usecases/` (uc1 to uc8) are live behind the harness and pass on a Witness
  deployment.
- Hardening covers fuzzing, timing tests on PQL's own compare and parse paths, NIST ACVP vectors, and
  a release dry run (`make release-dry-run`, see `docs/release.md`).

## Layout
    spec/            v0 wire format (envelope, suites, keyset, tokens) + vectors and reference checker
    packages/ts      TypeScript SDK (Node >= 26, runs .ts directly)     packages/<lang>/<module>/
    packages/py      Python SDK (package pqlock)                        packages/py/pqlock/<module>/
    packages/go      Go SDK (module github.com/Motiontic/pqs/packages/go; "pqs" is the repo name, kept on purpose)
    conformance/     per-SDK vector runs; L04 adds the cross-language matrix
    usecases/        harness (port 8000) + uc1..uc8, each with scenario.json
    witness/         Witness RepoConfig
    scripts/ci/      the steps behind `make ci`

Modules (same name in every language): seal, sign, keyset, policy, tokens, tls, audit, legacy, stream,
rotate, webhooks, seal_batch. A loop that owns `packages/*/<module>` edits only that module folder
(`packages/ts/<module>/`, `packages/py/pqlock/<module>/`, `packages/go/<module>/`); the entry points
already export every module.

## Build and test
    make ci          # lint + unit + vectors + conformance + build (Witness build step; skips missing toolchains)
    make vectors     # re-check spec/vectors
