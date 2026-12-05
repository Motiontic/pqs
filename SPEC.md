# Loop harden-testing: test the glue harder than anyone

## Goal
PQL's risk is not the primitives (validated engines) but the glue: parsers, the compositions in
`spec/`, and the way PQL calls each engine. This loop makes that glue the most heavily tested part of
the project, in all three SDKs, with tests that run on every PR and fuzzing that runs continuously.
It adds no crypto and no runtime dependencies.

Stacked on `feat/harden-limits` (uses the limits in `spec/limits.md`); rebased onto `main` once that
merges.

## Owns
`vectors/wycheproof/` (new), `conformance/` (differential driver), `fuzz/`, `.clusterfuzzlite/`
(new), `.github/workflows/cflite_pr.yml` and `cflite_batch.yml` (new), `.github/workflows/ci.yml`
(job layout only), `Makefile`, `scripts/ci/`, test files under `packages/*` (no production code
except a test-only export if a runner cannot reach a wrapper otherwise), `timing/README.md`,
`fuzz/README.md`, `CHANGELOG.md`, the "How it is tested" rows of `docs/threat-model.md`, and one
sentence in `spec/keyset.md` §4.1 saying the differential fuzzer checks it.

## Acceptance
1. **Wycheproof.** `vectors/wycheproof/` vendors, gzipped, the C2SP/wycheproof `testvectors_v1`
   files PQL's primitives need, pinned to one upstream commit, with a `MANIFEST.json` (commit, file,
   SHA-256 of the uncompressed file) and a `fetch.sh` that reproduces them and verifies the hashes.
   Files: ML-KEM-768/1024 (`mlkem_*_test`, `_encaps_test`, `_keygen_seed_test`,
   `_semi_expanded_decaps_test`), ML-DSA-44/65/87 `_verify_test`, `x25519_test`, `ed25519_test`,
   `aes_gcm_test`, `ecdh_secp384r1_test`, `ecdsa_secp384r1_sha512_p1363_test`,
   `ecdsa_secp256r1_sha256_p1363_test`, `hkdf_sha256_test`, `hkdf_sha384_test`,
   `rsa_signature_{2048,3072,4096,8192}_sha256_test`.
2. **Runners in all three SDKs**, run by `make unit` (`make vectors` checks the vendored hashes): each
   test group goes through PQL's own wrapper where one exists, so a wrong flag, encoding or check
   there fails the test. Where PQL inlines the engine call inside a larger function (composite
   halves, AES-GCM in seal, the HKDF key schedule, ML-DSA-44 with the webhook context), the runner
   repeats the call with PQL's parameters; PQL's copy is pinned by `spec/vectors` and the
   conformance matrix instead (review finding: exporting those halves would change product code on
   the crypto path, which this loop does not own). Every `valid` case must pass, every
   `invalid` case must be rejected; `acceptable` cases are recorded per SDK with an explicit,
   commented allow-list. Cases an engine API cannot express (for example expanded-key decaps in a
   seed-only API) are skipped by flag name with a count printed, never silently. Each runner checks
   the manifest hash before use. A summary prints per file: passed, rejected-as-expected, skipped.
3. **More fuzz targets**, in Go native fuzzing and in the TS and Python mutator fuzzers: webhooks
   header and verify, legacy JWKS and JWT, audit call and log line, policy YAML, seal_batch field,
   rotate record, stream reader, and the base64url decoder (round trip and canonical rejection). Every
   target asserts the module's single-error contract. Mutators gain a "grow past the limit" mutation
   (repeat or pad an input to just over its `spec/limits.md` limit) for targets with a limit, and the
   targets assert the module error. For signed or authenticated inputs the padded input is invalid
   anyway, so this shows a huge input is refused cleanly; the exact boundary of each limit is pinned
   by the SDK unit tests (harden-limits).
4. **Differential fuzzing.** A driver mutates valid envelopes, signatures, tokens and keysets (seeded,
   reproducible, `PQL_DIFF_SECONDS` time box) and asks all three SDKs to open, verify, check or load
   the same bytes. The three must agree exactly on accept or reject (and on the plaintext or claims
   when accepted). Any disagreement fails the run and writes the input to the crash dir. Runs in
   `make conformance`.
5. **ClusterFuzzLite.** `.clusterfuzzlite/` builds the Go fuzz targets (Dockerfile, `build.sh`,
   `project.yaml`). `cflite_pr.yml` runs code-change fuzzing on PRs (a few minutes, fails on a new
   crash); `cflite_batch.yml` runs longer batch fuzzing on a schedule and keeps a corpus. Actions
   pinned by SHA, minimal permissions.
6. **CI layout.** In `ci.yml`, fuzzing becomes blocking (it is deterministic in its seeds and
   bounded; each TS/Python target has its own seed stream, so targets built from committed vectors replay
   exactly; targets that start from keys generated per run replay their mutations but not their
   keys; failing inputs are printed and uploaded as a CI artifact), timing stays non-blocking (it is noisy on shared runners). Wycheproof and differential
   tests run in the blocking job.
7. `make ci` green; Witness 8/8; docs (`fuzz/README.md`, `timing/README.md` or a new
   `vectors/wycheproof/README.md`) say what runs where; CHANGELOG `Unreleased` lists it.

## Not in this loop
Comparing against other implementations (BoringSSL, liboqs): the three SDKs already run three
engines (OpenSSL through Node, pyca's bundled OpenSSL, the Go standard library), and the
differential fuzzer makes them check each other. Threat model and FIPS mode (loop threat-model-fips).
