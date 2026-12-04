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
- [ ] Timing tests on PQL's own compare and parse paths; NIST ACVP vectors for ML-KEM/ML-DSA through each engine
- [ ] Suites PQL-HIGH (P-384 + ML-KEM-1024, P-384 + ML-DSA-87) and PQL-CNSA
- [ ] Docs: quickstart per language, migration guide, threat model
- [ ] Release dry-run for npm, PyPI and a Go tag; all 8 UCs pass on a fresh `witness base-deploy` of main

## Rules for every PQL loop
- PQL never implements crypto math. Only call: Node `node:crypto` (OpenSSL >= 3.5), Python `cryptography` >= 47 (OpenSSL >= 3.5), Go stdlib (`crypto/mlkem`, `crypto/mldsa`, Go >= 1.27). Composing primitives (X-Wing combiner, RFC 10073 composite signatures, HKDF, AEAD) is allowed and must match `spec/` byte for byte.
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
