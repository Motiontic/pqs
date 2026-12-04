# Fuzzing (L11)

`make fuzz` (`scripts/ci/fuzz.sh`, part of `make ci`) fuzzes the parsers that take untrusted bytes,
time-boxed, in every SDK. Any crash fails the build.

| Target | What is fed | Contract checked on every input |
|---|---|---|
| envelope | `PQL1` bytes | `open` returns plaintext only for an unmodified known envelope; otherwise the single open error and nothing else |
| envelope-text | `pql1.` text | same, through the text parser |
| signature | `PQLG` bytes (+ edited message) | `verify` succeeds only for an unmodified known (message, signature); otherwise the single verify error |
| token | JWS text | `tokens.check` returns claims only for the unmodified valid token; otherwise the single verify error |
| keyset | keyset JSON | `load` fails only with the keyset error; a loaded keyset re-serializes byte-stably |

Every suite is covered: the keysets hold the PQL-DEFAULT, PQL-HIGH and PQL-CNSA public test keys
from `spec/vectors`, and the mutators rewrite the suite id among 0, 1, 2, 3, 0xFF and random values.

| SDK | Fuzzer | Time box |
|---|---|---|
| Go | `fuzz/go` native fuzzing (`go test -fuzz`), targets `FuzzOpen`, `FuzzOpenText`, `FuzzVerify`, `FuzzTokenCheck`, `FuzzKeysetLoad`, one at a time | `PQL_FUZZTIME` per target (default 30s) |
| TS | `fuzz/ts/fuzz.mjs`, seeded xorshift mutator (bit flips, truncation, insertion, splicing, suite-id rewrites) | `PQL_FUZZ_SECONDS` per target (default 6) |
| Python | `fuzz/py/fuzz.py`, the same mutator | `PQL_FUZZ_SECONDS` per target (default 6) |

Seeds: the committed corpus in `fuzz/corpus/<target>/` (regenerate with `node fuzz/make-corpus.mjs`;
it only copies public test vectors, the keyset seeds are **public** keysets) plus the vectors
themselves. Reproduce a TS/Python run with `--seed HEX` (printed at the start). Crashing inputs are
written to `$PQL_FUZZ_CRASH_DIR` (default `$TMPDIR/pql-fuzz-crashers`); Go writes its own under
`fuzz/go/testdata/fuzz/`, which `go test .` then replays as a regression test once committed.

Reading Go output: `go test -fuzz` adds a worker's executions to the `execs:` counter only when
that worker hands a batch back, so the line can sit at `(0/sec)` for seconds while all workers run
at full CPU, and the final count leaves out batches still in flight. A low final `execs:` is not a
stall; a hang or crash is reported as `FAIL` with the input written under `testdata/fuzz/`.
