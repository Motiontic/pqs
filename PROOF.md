## Test the glue: Wycheproof in every SDK, cross-SDK differential fuzzing, wider fuzzing, ClusterFuzzLite

PQL's risk is not the primitives (they are validated engines) but the glue around them: parsers,
the compositions in `spec/`, and the way PQL calls each engine. This loop makes that glue the most
heavily tested part of the project. It adds no crypto and no runtime dependency, and changes no
product code. Spec: [SPEC.md](SPEC.md).

Stacked on Motiontic/pqs#19 (threat-model-fips), whose strict keyset rule (spec/keyset.md §4.1) the
differential fuzzer depends on. Lands after it.

### What changed
- **Wycheproof (C2SP) in all three SDKs, on every PR.**
  - 23 files are vendored gzipped, pinned to one upstream commit, with the SHA-256 of each file in
    `vectors/wycheproof/MANIFEST.json`.
  - They cover ML-KEM-768/1024, ML-DSA-44/65/87, X25519, Ed25519, AES-GCM, P-384 ECDH and ECDSA,
    P-256 ECDSA, HKDF-SHA256/384, and RSA 2048–8192.
  - Each test group goes through PQL's own wrapper where one exists: ML-KEM and X-Wing, key
    imports, the Ed25519 small-order check, legacy JWT verify. Otherwise it repeats the engine call
    with PQL's parameters.
  - Every `valid` case must pass and every `invalid` case must fail. `acceptable` cases are counted
    against a commented allow-list. Skips are counted by flag, never silent.
  - `fetch.sh` re-downloads and accepts a file only if it matches the committed manifest.
    `--check` (run by `make vectors`) is offline.
- **Cross-SDK differential fuzzer** (`conformance/diff.mjs`, in `make conformance`).
  - It mutates valid envelopes, signatures, tokens and keyset files and gives the same bytes to
    TS, Python and Go.
  - The three SDKs must agree exactly: accept with the same plaintext, claims or keyset (kids,
    suites, statuses, the `created` instant), or reject with the module's error.
  - The producer SDK rotates with the seed. A disagreement saves a replayable case
    (`--replay DIR`).
  - It found five ways the SDKs parsed keyset files differently. The threat-model-fips PR closes all of
    them with one written rule.
- **Wider fuzzing in every SDK.**
  - New targets: webhooks, legacy JWKS and JWT, the audit call and log line, policy YAML,
    `seal_batch` fields, rotate records, streams, and the base64url decoder (against an independent
    reference).
  - Every target asserts its module's single-error contract.
  - Every input with a limit is also grown past it. A huge input must be refused with the module
    error, never a crash.
  - The `fuzz` job blocks a merge. Each TS/Python target has its own seed stream, so
    `--seed S --only X` replays a target built from committed vectors exactly (targets that start
    from per-run keys replay their mutations, not their keys). A failure prints a replay command
    and the input (base64), and uploads the inputs as a CI artifact.
- **Every input limit is pinned at its boundary in all three SDKs.** A same-shaped input at the
  limit reaches the next step, and one byte over does not. Python uses spies, Go allocation counts
  and TS the first observable step (kid lookup, context read, header regex). The new TS and Go
  tests fail if a size check is removed (checked by deleting each check).
- **ClusterFuzzLite** for the Go targets: on every PR (code-change fuzzing) and daily (batch
  fuzzing, with a kept corpus). The Dockerfile is pinned by digest and the actions by SHA, with
  read-only permissions.
- **Timing:** the dudect harness no longer measures a different code path for each class. Timing
  runs in its own non-blocking job, because shared runners are noisy.

### Testing
- **`make ci` passes locally** on the final commit: lint, unit, vectors, conformance, timing, fuzz
  and build. It ran on 60f86eb on an otherwise idle machine.
  - TS: 233 tests. Python: 226 tests. Go: every package, normally and under `GODEBUG=fips140=on`.
  - **Wycheproof:** 23 files, 5,660 cases, with identical totals in TS, Python and Go: 2,804
    passed, 2,049 rejected as expected, 288 acceptable (each on the commented allow-list), and 519
    skipped by counted reason (AES-128/192, expanded ML-KEM keys, and so on).
  - **Differential fuzzer:** about 111,000 inputs in 10 s across open, verify, check and load, and
    all three SDKs agreed on every one. Separate 15 s `load` runs from each producer (TS, Python,
    Go) agreed on about 18,000 accepted keyset files, including the `created` instant.
  - **Fuzzing:** 0 crashes from the TS and Python fuzzers (17 targets each) and the Go native
    targets, including the over-limit grows.
- **The new limit tests are mutation-checked.** Deleting each size check in turn (Go envelope,
  `seal_batch` field, JWT; TS envelope, field, webhook header) makes its test fail. The product
  code was restored afterwards.
- **Independent fresh-context reviews, two rounds:**
  - **Review of the loop** (1e1736c..77cd02e, as rebased): 3 important findings and 4 nits.
    - Fuzz failures could not be reproduced in CI.
    - Several grow-past-limit checks could never fail.
    - The Wycheproof docs overclaimed that every call went through PQL's own code.
    - Nits: the `FuzzTextOpen` empty-plaintext oracle hole, `fetch.sh` trusting its download,
      `created` missing from the differential `load` comparison, and SPEC naming the wrong make
      target.
    - All are fixed in 4e72f17.
  - **Re-review of those fixes** (4e72f17): 2 important findings and 2 nits, all fixed in 60f86eb.
    - Replay was exact only for targets built from committed vectors. The docs now say so: the
      engines take no seed for RSA/EC key generation, and PQL writes no key generation of its own.
    - TS and Go did not pin every limit at its boundary. They do now (see Testing).
    - Nits: `fetch.sh` could leave a partial file, and the README overstated which legacy-JWT path
      goes through PQL.
  - **CI security** (permissions, SHA pins, triggers, Dockerfile digest): no findings in either
    round.
- **Witness: 8/8 use cases pass** against real PostgreSQL and MinIO
  ([report](https://app.witness.motiontic.com/d/PQS-20/report/2)). This includes the uc7 harness
  fix merged from #19.

### Risk
- **No product code changes.** Under `packages/`, the diff touches only the three Wycheproof
  runners (test files).
- **CI cost:** the blocking `fuzz` job adds about 10 minutes per PR. Set `PQL_FUZZTIME` or
  `PQL_FUZZ_SECONDS` lower if that hurts.
- **Needs a human reviewer** (`gloop risk`; this loop's own paths, the rest come from the stacked
  PRs below it):
  - `.github/workflows/ci.yml`, `cflite_pr.yml`, `cflite_batch.yml`: new jobs, permissions and
    artifact uploads;
  - `spec/keyset.md`: one sentence saying the differential fuzzer checks §4.1.
- **After merge:** add `fuzz` to the required checks of the `main` ruleset.

### How to revert
`git revert` the merge commit. It removes tests, fuzzers, vendored vectors and CI jobs only. No
product code, wire format or data is involved.
