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

Status: loop kit only. No SDK code yet. Local git repo, no commits yet; GitHub remote comes in prerequisite P1.
