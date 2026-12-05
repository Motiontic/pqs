# Conformance

`make conformance` runs `conformance/run.sh`, which has three parts. All run inside `make ci`.

## 1. Vectors (each SDK against `spec/vectors/`)

| SDK | Runner | Owner |
|---|---|---|
| ts | `packages/ts/test/vectors.test.ts` | L01 |
| py | `packages/py/tests/test_vectors.py` (module `tests.test_vectors`, run with `PYTHONPATH=packages/py`) | L02 |
| go | `packages/go/vectors_test.go` (tests named `TestVectors*`) | L03 |

## 2. Cross-language matrix (`conformance/matrix.mjs`, L04)

Every SDK seals and signs; every SDK opens and verifies what the others produced:
3 producers × 3 consumers = **9 seal/open pairs + 9 sign/verify pairs = 18** per suite, run once for
each of PQL-DEFAULT, PQL-HIGH and PQL-CNSA (v0.1): **54 pairs**. The produce job carries
`"suite"`; tamper cases that target a classical half are skipped for PQL-CNSA, which has none.

    node conformance/matrix.mjs [--report FILE] [--keep]

An unknown option, a stray argument or `--report` without a file name exits 2 with a usage line,
before any key is generated. SIGINT/SIGTERM/SIGHUP stop the running driver, delete the work dir
(with its private test keysets) and exit 128+signal. `conformance/matrix.regression-1.test.mjs`
covers both; `run.sh` runs it after the matrix.

For each producer P, P creates a fresh seal keyset and sign keyset, writes them as keyset files
(private and public, `spec/keyset.md`), seals every fixture with the **public** seal keyset and signs
every fixture with the private sign keyset, in binary and text form. Each consumer C then loads P's
keyset files, opens with the private seal keyset and verifies with the public sign keyset.

A pair passes only if all of these hold:

- every envelope and signature P wrote has the length, magic, version, suite and kid that
  `spec/envelope.md` requires, and its text form is `pql1.`/`pqlg.` + unpadded base64url;
- every valid envelope opens, binary and text, to exactly the original plaintext;
- every valid signature verifies, binary and text;
- every tampered envelope fails to open: a bit flip in magic, version, suite, kid, ML-KEM ciphertext,
  X25519 ephemeral, nonce, AEAD body, tag and commitment; truncation, a trailing byte, header only;
- every tampered signature fails to verify: a bit flip in magic, suite, kid, the ML-DSA half and the
  Ed25519 half; truncation, a trailing byte, either half stripped, and a different message.

Fixtures: empty, 1 byte, 15/16/17 bytes, UTF-8 text, 1 KiB and 64 KiB + 1, random bytes drawn fresh
on every run.

Drivers (they only call the public SDK API; the orchestrator is the only judge):

| SDK | Driver |
|---|---|
| ts | `conformance/drivers/ts.ts` (run with `node`) |
| py | `conformance/drivers/py.py` (run with `PYTHONPATH=packages/py python3`) |
| go | `conformance/drivers/go/` (own module; `replace` to `packages/go`, built once per run) |

Driver protocol: `<driver> produce JOB.json` and `<driver> consume JOB.json`.

- produce job: `{keysets: {seal_private, seal_public, sign_private, sign_public}, seal: [{input,
  out_bin, out_text}], sign: [{input, out_bin, out_text}]}`. The driver creates both keysets, writes
  the four keyset files, then writes each envelope/signature in binary and text form.
- consume job: `{keysets, open: [{envelope, text}], verify: [{signature, message, text}], results}`.
  The driver writes `results` as `{open: [{ok, plaintext (base64), error}], verify: [{ok, error}]}`, in
  task order. The expected outcome is never in the job file.

Keys are generated fresh in a temp directory on every run and deleted at the end (`--keep` keeps
the directory for debugging; it then contains private test keysets, so delete it).

## 3. Differential fuzzing (`conformance/diff.mjs`)

The same mutated bytes go to all three SDKs, which must agree exactly (SPEC acceptance 4).

    node conformance/diff.mjs [--seed HEX] [--iterations N] [--producer ts|py|go] [--ops LIST] [--batch N] [--keep]
    node conformance/diff.mjs --replay CRASH_DIR

- **Setup.** One SDK, the producer (picked from the seed, so it rotates across runs; or
  `--producer`), creates seal and sign keysets for PQL-DEFAULT, PQL-HIGH and PQL-CNSA and a token
  keyset, seals and signs six fixtures (binary and `pql1.`/`pqlg.` text) and issues nine tokens at a
  fixed `now`, some exactly on the `exp`/`iat` skew boundaries of `spec/tokens.md` §2.6. Round 0
  sends every artifact unmodified and checks its designed outcome, so the run cannot pass by every
  SDK rejecting everything.
- **Rounds.** Each round mutates `--batch` (200) artifacts: bit flips, byte insert/delete,
  truncation, splices with other artifacts, suite-id rewrites (0, 1, 2, 3, 0xFF…), magic/version/kid
  edits; for text forms base64url re-encoding of a mutated body, prefix case, padding, standard
  alphabet, whitespace and non-canonical trailing bits; for tokens header/claims/signature part
  edits; for keyset files JSON edits (fields deleted, renamed, re-cased, retyped, duplicated,
  escaped, other number spellings, `created` variants, key merges across suites, BOM and framing).
  5% go through unmodified.
- **Judging.** Each SDK runs `seal.open`, `sign.verify`, `tokens.check` (fixed `iss`, `aud`, `now`) or
  `keyset.load` and answers accept, with the SHA-256 of the plaintext or of the canonical JSON of the
  claims or of the loaded keyset (purpose; per key kid, suite, status, has-secret), or reject, with
  the error mapped to `open-error`, `verify-error` or `keyset-error`. An input passes only if all
  three accept with the same hash or all three reject; any other exception type (`other`), a driver
  crash or a hang fails on its own.
- **Failures** write `case.json` (input, each SDK's answer, mutations, seed), `input.bin` and copies
  of the keyset files the input needs (test keys, 0600) to `$PQL_FUZZ_CRASH_DIR` (default
  `$TMPDIR/pql-diff-crashers`), print the seed and exit 1. `--replay DIR` re-runs one saved input.
- **Budget.** `PQL_DIFF_SECONDS` (default 10) time-boxes the fuzzing phase; `--iterations N` stops
  after N inputs (alone, it replaces the time box). The seed fixes every mutation choice and the
  fixture plaintexts; keys and ciphertexts are fresh per run, so the crash dir is the reproducer.
  `--ops` limits the operations fuzzed (for triage). `run.sh` passes `PQL_DIFF_SEED` as `--seed`.
  The work dir (private test keysets) is removed on exit and on SIGINT/SIGTERM/SIGHUP.

Batch driver protocol: `<driver> batch CONFIG.json`, where CONFIG is `{keysets: {SUITE: {seal:
private seal keyset file, sign: public sign keyset file}}, token: public token keyset file, iss, aud,
now}`. Then one JSON request per stdin line, `{op: open|verify|check|load, suite, text, data
(base64), msg (base64, verify)}`, and one result per stdout line, in order: `{r: "accept", h}` or
`{r: "reject", e, cls, msg}` (`cls` is the SDK's error type, `msg` is set only for `other`). Text
inputs are decoded as UTF-8 strings; keyset inputs are passed as bytes. `<driver> issue JOB.json`
(`{keysets: {token_private, token_public}, now, tokens: [{claims, out}]}`) creates the token keyset
and issues each token. The setup reuses `produce`.

## Strict mode

`run.sh` is strict by default: a missing vector runner or toolchain fails the step, because `make ci`
installs every toolchain first. For a partial local run, `PQL_CONFORMANCE_STRICT=0` turns those into
warnings. A failing runner or matrix pair always fails. `PQL_CONFORMANCE_REPORT=FILE` also writes
the matrix result as JSON.
