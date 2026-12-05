# Loop harden-limits: bounded inputs everywhere, and zero CodeQL alerts

## Goal
No untrusted input can make PQL allocate, decode, parse or hash more than a fixed, documented amount,
and no size computation can overflow. The three SDKs and the CLI enforce the same limits from one
spec. The five CodeQL alerts raised on the public repo are closed by fixing the code where that is
the honest answer, and Scorecard grades the repo's practices publicly.

Wire bytes do not change. Inputs that 0.1.0 accepted and these limits now reject (a `seal` of more
than 64 MiB in memory, an RSA legacy key over 8192 bits, oversized JSON) are a behavior change, so
the next release is 0.2.0.

## Owns
`spec/limits.md` (new), `spec/envelope.md` (§3 step 3 and §5 add the max-length checks),
`spec/README.md`, `packages/ts`, `packages/py`, `packages/go`, `cli/`,
`usecases/uc1-login/login.js`, `.github/workflows/scorecard.yml` (new), `README.md` (badge),
`CHANGELOG.md` (Unreleased), `SECURITY.md` (scope line).

## Acceptance
1. **Limits.** Every row of `spec/limits.md` is enforced in TS, Python and Go, before any decode,
   parse, sized allocation or crypto, with the module's normal error type. Constants are named the
   same way in each SDK (`MAX_PLAINTEXT`, `MAX_KEYSET_BYTES`, ...), exported where a caller may need
   them (`MAX_PLAINTEXT` at least).
2. **Files and stdin are read bounded**: Go `keyset.LoadFile`, `policy.LoadFile`, the audit CLI and
   the `pql` CLI read at most limit + 1 bytes (`io.LimitReader`); Python `keyset.load(PathLike)` and
   `policy` read at most limit + 1 bytes; TS readers likewise where they read files.
3. **Overflow-free size math.** Go `UnB64` computes `n/4*3 + (n%4)*3/4`; the Go webhook signed
   message and `seal_batch` allocation are guarded by an explicit bound before the addition. CodeQL
   `go/allocation-size-overflow` no longer fires on them.
4. **Consistent errors.** Python `RecursionError` (and any other parser exception) from deeply nested
   JSON in keyset, legacy, tokens and audit maps to the module error. Python policy counts UTF-8
   bytes, not characters. Go `policy` gets the 64 KiB limit it was missing.
5. **Legacy keys.** All three SDKs: RSA modulus 2048..8192 bits; e odd, 3 ≤ e ≤ 2^31 − 1 (TS and Py
   gain the e check Go already has).
6. **No weak keys generated anywhere.** The weak-key rejection tests in all three SDKs build
   synthetic public JWKs instead of generating keys: an RSA modulus of `k` bytes of `0xc3` (top and
   low bit set, so exactly `8k` bits: 128 bytes = 1024 bits, 1024 bytes = 8192 bits accepted at the
   limit, 1025 bytes = 8200 bits rejected), exponents 1, 2 and 2^31 + 1, and the published P-384
   generator point for the wrong-curve case. No key generation, no private parts, no fixture files.
7. **uc1 demo** derives its demo password check with `scrypt` (node:crypto) and a random per-process
   salt, compared with `timingSafeEqual`. No fast unsalted password hash remains.
8. **Python `keyset.load(PathLike)`** keeps accepting a caller-chosen path (documented: the path must
   come from the application, never from a request); the CodeQL `py/path-injection` alert is
   dismissed with that reason after merge. Read is bounded (item 2).
9. **Tests.** For every limit, each SDK has a test at limit (accepted, where producing such input is
   cheap) and at limit + 1 (rejected with the module error), using length-only inputs (no 64 MiB
   allocations in unit tests except one seal-side `MAX_PLAINTEXT + 1` check per SDK). (Fuzz mutators that grow
   inputs past the limits belong to loop harden-testing; no oversized seed files are committed.)
10. **Scorecard.** `.github/workflows/scorecard.yml` runs OSSF Scorecard on push to main and weekly,
    actions pinned by SHA, `permissions: read-all` at top, `id-token: write` and
    `security-events: write` only on the job, results uploaded as SARIF and published. README gets
    the Scorecard badge.
11. `make ci` green; Witness 8/8; CHANGELOG `Unreleased` lists the limits and the 0.2.0 behavior
    change; `SECURITY.md` keeps "caller chose to process" DoS out of scope but notes the limits.

## Not in this loop
ClusterFuzzLite, Wycheproof, differential tests (loop harden-testing). Threat model, misuse review,
FIPS mode (loop threat-model-fips). Release 0.2.0.
