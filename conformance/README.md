# Conformance

`make conformance` runs `conformance/run.sh`, which has two parts. Both run inside `make ci`.

## 1. Vectors (each SDK against `spec/vectors/`)

| SDK | Runner | Owner |
|---|---|---|
| ts | `packages/ts/test/vectors.test.ts` | L01 |
| py | `packages/py/tests/test_vectors.py` (module `tests.test_vectors`, run with `PYTHONPATH=packages/py`) | L02 |
| go | `packages/go/vectors_test.go` (tests named `TestVectors*`) | L03 |

## 2. Cross-language matrix (`conformance/matrix.mjs`, L04)

Every SDK seals and signs; every SDK opens and verifies what the others produced:
3 producers × 3 consumers = **9 seal/open pairs + 9 sign/verify pairs = 18** per suite, run once for
each of PQS-DEFAULT, PQS-HIGH and PQS-CNSA (v0.1): **54 pairs**. The produce job carries
`"suite"`; tamper cases that target a classical half are skipped for PQS-CNSA, which has none.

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
  `spec/envelope.md` requires, and its text form is `pqs1.`/`pqsg.` + unpadded base64url;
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

## Strict mode

`run.sh` is strict by default: a missing vector runner or toolchain fails the step, because `make ci`
installs every toolchain first. For a partial local run, `PQS_CONFORMANCE_STRICT=0` turns those into
warnings. A failing runner or matrix pair always fails. `PQS_CONFORMANCE_REPORT=FILE` also writes
the matrix result as JSON.
