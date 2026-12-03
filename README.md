# PQS · Post Quantum Seal

Developer-first post-quantum cryptography: `seal`/`open`, `sign`/`verify`, keysets, hybrid by default,
plus `pqs scan` and a CBOM. Wraps validated engines only (Node crypto, pyca/cryptography, Go stdlib).

- PRD and implementation plan: https://app.intraface.cc/b/quantum-safe-sdk-prd-rv0jx (index.html, plan.html)
- Built by 12 gloop loops in 5 steps (`loops/waves.json`): L00 → L01-L03 in parallel → L04 → L05-L10 in parallel (max 4) → L11
- Every PR is built, tested and run in a Witness sandbox; 8 real use cases live in `usecases/`

## Run a wave
    scripts/run-wave.sh 0     # foundation, then merge its PR
    scripts/run-wave.sh 1     # three core SDKs in parallel, merge
    scripts/run-wave.sh 2     # conformance gate, merge
    scripts/run-wave.sh 3     # six feature loops + use cases, max 4 at once, merge
    scripts/run-wave.sh 4     # hardening + v0.1.0

Status: L00 foundation. `spec/` defines the v0 bytes with test vectors; `packages/{ts,py,go}` are stubs
that raise NotImplemented; `usecases/uc1..uc8` are pending placeholders behind the harness.

## Layout
    spec/            v0 wire format (envelope, suites, keyset, tokens) + vectors and reference checker
    packages/ts      TypeScript SDK (Node >= 26, runs .ts directly)     packages/<lang>/<module>/
    packages/py      Python SDK (package pqs)                           packages/py/pqs/<module>/
    packages/go      Go SDK (module github.com/Motiontic/pqs/packages/go)
    conformance/     per-SDK vector runs; L04 adds the cross-language matrix
    usecases/        harness (port 8000) + uc1..uc8, each with scenario.json
    witness/         Witness RepoConfig
    scripts/ci/      the steps behind `make ci`

Modules (same name in every language): seal, sign, keyset, policy, tokens, tls, audit, legacy, stream,
rotate, webhooks, seal_batch. A loop that owns `packages/*/<module>` edits only that module folder
(`packages/ts/<module>/`, `packages/py/pqs/<module>/`, `packages/go/<module>/`); the entry points
already export every module.

## Build and test
    make ci          # lint + unit + vectors + conformance + build (Witness build step; skips missing toolchains)
    make vectors     # re-check spec/vectors
