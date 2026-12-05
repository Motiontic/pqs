# Fuzzing (L11, harden-testing)

`make fuzz` (`scripts/ci/fuzz.sh`, part of `make ci`) fuzzes every parser and opener that takes
untrusted bytes, time-boxed, in every SDK. ClusterFuzzLite fuzzes the Go targets again on pull
requests and every day. Any crash fails the build.

## Targets and contracts

Every target asserts its module's single-error contract on every input: the call fails only with
the module's documented error and nothing else (another exception type, a panic or a hang is a
crash), and succeeds only for an unmodified known-valid input. Where a format has equivalent
encodings (JSON whitespace, escapes, member order) "unmodified" means "with the known content".

| Target (TS / Py name; Go function) | What is fed | Contract checked on every input |
|---|---|---|
| envelope; `FuzzOpen` | `PQL1` bytes | `open` returns plaintext only for an unmodified known envelope; otherwise the single open error |
| envelope-text; `FuzzTextOpen` | `pql1.` text | same, through the text parser |
| signature; `FuzzVerify` | `PQLG` bytes (+ edited message) | `verify` succeeds only for an unmodified known (message, signature); otherwise the single verify error |
| token; `FuzzTokenCheck` | JWS text | `tokens.check` returns claims only for the unmodified valid token; otherwise the single verify error |
| keyset; `FuzzKeysetLoad` | keyset JSON | `load` fails only with the keyset error; a loaded keyset re-serializes byte-stably |
| webhook; `FuzzWebhookVerify` | `PQL-Webhook-Signature` header and body, both mutated | `Verifier.verify` returns the kid only for the known delivery; otherwise `WebhookError` / `*webhooks.Error` (matches the verify error) |
| legacy-jwks; `FuzzLegacyJWKS` | JWKS JSON | `loadJwks` / `load_jwks` / `LoadJWKS` fails only with the PQL error and never returns an empty key set |
| legacy-jwt; `FuzzLegacyJWT` | RS256 / ES256 JWT text | `verifyJwt` (with a `legacy: verify-only` policy) returns claims only for the known tokens; otherwise exactly the verify error |
| audit-call; `FuzzAuditCall` | signed tool call JSON | `parseCall` + `verifyCall` fail only with `CallError` (Go: the audit parse error, then `*audit.CallError`); accept only the known call's content |
| audit-log; `FuzzAuditLog` | audit log (JSON Lines), with and without an anchor | `verify` never throws; `ok` only for the known chain (anchored) or a prefix of it (unanchored); a failure names one of the documented reasons |
| policy; `FuzzPolicyLoad` | policy YAML | `parse` / `load` / `Load` fail only with the policy error; a loaded policy holds only allowed values |
| batch-field; `FuzzBatchField` | `seal_batch` field (right or wrong context) | `Opener.open` returns plaintext only for the known field under its own context; otherwise the single open error |
| rotate-record; `FuzzRotateRecord` | `PQLK` data-key record (kept at 1271 bytes half the time) | `openDataKey`, `rewrap` and the batch `Opener` fail only with the single open error; succeed only for the known records, with their data key; `rewrap` reports `changed` correctly |
| stream; `FuzzStreamReader` | stream bytes, fed in random piece sizes | `openStream` / `open_iter` / `NewReader` + `Read` fail only with the single open error; succeed only for the known streams, with their plaintext |
| base64url; `FuzzBase64url` | random bytes, and base64url text with padding, whitespace, foreign alphabets, `len % 4 == 1` and non-canonical trailing bits | round trip of the random bytes; the decoder accepts exactly what an independent reference decoder accepts, with the same bytes, directly (TS, Py) and through `seal` / `sign` text decoding (all three; Go's `internal/core.UnB64` is not importable from `fuzz/go`, so Go reaches it through `seal.Decode` and `sign.Decode`) |

Keys: the keysets hold the PQL-DEFAULT, PQL-HIGH and PQL-CNSA test keys from `spec/vectors`, and the
mutators rewrite the suite id among 0, 1, 2, 3, 0xFF and random values. Inputs that need a fresh
key or fresh randomness (the webhook ML-DSA-44 key, the legacy P-256 and RSA-2048 keys, audit
calls and logs, data-key records, batch fields, streams) are generated in memory when the fuzzer
starts; no private key is committed. Each fuzzer first checks that every known-valid input is
accepted (and that the committed corpus still loads), so the "accepted only for the known input"
branches are reachable.

### Grow past the limit

For every target with a [`spec/limits.md`](../spec/limits.md) limit, the TS and Python drivers now
and then pad a valid input to limit+1 .. limit+16 bytes and assert the module error. The limits
are the SDK's own constants (`packages/ts/internal/limits.ts`, `pqlock._limits`), never numbers in
the fuzzer. Padding keeps the input otherwise valid where the format allows it (spaces inside JSON,
blank lines in YAML, a padded audit line), so a missing limit check shows up as an acceptance. The
small limits (8 KiB to 1 MiB) are grown about once every limit/1024 executions; the 64 MiB-class
limits (envelope, `pql1.` text, `seal_batch` field) once per run. In Go, `fuzz/go/limits_test.go`
does the same deterministically with `pql.Max*` (Go's fuzzing engine keeps inputs far below most
limits): the padded input at exactly the limit must still be accepted, and limit+1, +2 and +16 must
fail with the module error.

## Where each target runs

| Target | `make fuzz` (TS, Py) | `make fuzz` (Go) | CFLite PR | CFLite batch |
|---|---|---|---|---|
| envelope, envelope-text, signature, token, keyset | yes | yes | yes | yes |
| webhook, legacy-jwks, legacy-jwt | yes | yes | yes | yes |
| audit-call, audit-log, policy | yes | yes | yes | yes |
| batch-field, rotate-record, stream | yes | yes | yes | yes |
| base64url | yes | yes | yes | yes |
| grow past the limit | in the TS / Py drivers | `limits_test.go` (seed step) | no | no |

| Runner | What | Time box |
|---|---|---|
| `make fuzz`, Go | `fuzz/go` native fuzzing (`go test -fuzz`), every `Fuzz*` in `fuzz_test.go`, one at a time; `go test .` first replays the seeds and runs the limit checks | `PQL_FUZZTIME` per target (default 30s, 15 targets) |
| `make fuzz`, TS | `fuzz/ts/fuzz.mjs`, seeded xorshift mutator (bit flips, truncation, insertion, splicing, suite-id rewrites, base64url edits, grow past the limit) | `PQL_FUZZ_SECONDS` per target (default 6, 15 targets) |
| `make fuzz`, Python | `fuzz/py/fuzz.py`, the same mutator | `PQL_FUZZ_SECONDS` per target (default 6, 15 targets) |
| ClusterFuzzLite PR (`.github/workflows/cflite_pr.yml`) | the Go targets built with libFuzzer + AddressSanitizer (`.clusterfuzzlite/`), `code-change` mode, on pull requests touching `packages/go`, `fuzz/go`, `fuzz/corpus`, `spec/vectors` or `.clusterfuzzlite`; a new crash fails the check | 300 s in total |
| ClusterFuzzLite batch (`.github/workflows/cflite_batch.yml`) | the same binaries, `batch` mode, daily at 04:23 UTC and on demand | 1800 s in total |

The default `make fuzz` takes about 15 x 30s (Go) + 2 x 15 x 6s (TS, Python) = 10.5 minutes plus
build time; `PQL_FUZZTIME=5s PQL_FUZZ_SECONDS=2 make fuzz` is a quick pass.

### ClusterFuzzLite

`.clusterfuzzlite/Dockerfile` starts from `gcr.io/oss-fuzz-base/base-builder-go`, pinned by digest,
and copies the repo to `$SRC/pqs` (`fuzz/go` has a `replace` to `../../packages/go`).
`.clusterfuzzlite/build.sh` adds go-118-fuzz-build's `testing` shim to the `fuzz/go` module (pinned
version), runs `compile_native_go_fuzzer` for every `func Fuzz*(f *testing.F)` in
`fuzz/go/fuzz_test.go`, and copies `spec/vectors` and `fuzz/corpus` to `$OUT/pql-fuzz-root`, where
the binaries look for them when the repo is not at `../..` (`PQL_FUZZ_ROOT` overrides both).

Rules for `fuzz/go/fuzz_test.go`, because ClusterFuzzLite compiles it as a normal file against that
shim and calls the whole `Fuzz*` function once per input: fixtures are built once (`sync.Once`)
and a setup failure panics (the shim's `f.Fatal` does nothing); use only `f.Add`, `f.Fuzz`,
`f.Cleanup`, `t.Fatal(f)` and `t.Helper`; never let one target's name be a prefix of another's
(`compile_native_go_fuzzer` greps for `func <name>`, which is why `FuzzOpenText` became
`FuzzTextOpen`); keep other tests in other `_test.go` files. `f.Add` seeds are not used by libFuzzer
(the batch corpus grows from scratch, then persists).

The corpus is kept between batch runs as a GitHub Actions artifact, ClusterFuzzLite's default
storage when no `storage-repo` is set: no extra secret or repository. Both workflows use only the
default `GITHUB_TOKEN`, with `contents: read` and `actions: read` (to download that artifact); the
actions are pinned by commit SHA, and the PR workflow runs on `pull_request`, never
`pull_request_target`.

## Seeds, reproducing and crashers

Seeds: the committed corpus in `fuzz/corpus/<target>/` (regenerate with `node fuzz/make-corpus.mjs`;
it only copies public test vectors, the keyset seeds are **public** keysets), the vectors
themselves, and the inputs generated at start. Reproduce a TS/Python run with `--seed HEX` (printed
at the start) and narrow it with `--only name,name`. Crashing inputs are written to
`$PQL_FUZZ_CRASH_DIR` (default `$TMPDIR/pql-fuzz-crashers`); Go writes its own under
`fuzz/go/testdata/fuzz/`, which `go test .` then replays as a regression test once committed (a
crasher that depends on generated inputs, such as a webhook header, needs its fixture to be
reproducible first). Under `go test -fuzz` the coordinator shares its generated inputs with its
worker processes through `$TMPDIR/pql-fuzz-go-<pid>.json` (public inputs only, removed at the end).

Reading Go output: `go test -fuzz` adds a worker's executions to the `execs:` counter only when
that worker hands a batch back, so the line can sit at `(0/sec)` for seconds while all workers run
at full CPU, and the final count leaves out batches still in flight. A low final `execs:` is not a
stall; a hang or crash is reported as `FAIL` with the input written under `testdata/fuzz/`.
