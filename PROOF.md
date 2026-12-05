## Bounded inputs everywhere, overflow-free sizes, and the CodeQL alerts fixed

Every untrusted input PQL parses now has a fixed maximum size, defined once in
[`spec/limits.md`](spec/limits.md). The Node, Python and Go SDKs and the `pql` CLI enforce the same
numbers before any decode, parse, sized allocation or crypto. Wire bytes do not change. Spec:
[SPEC.md](SPEC.md).

### What changed
- **Limits.**
  - Each SDK defines named constants, and `MAX_PLAINTEXT` is exported.
  - The limits are:
    - `seal` / `seal_batch`: 64 MiB;
    - envelope: suite minimum + 64 MiB;
    - `pql1.` text: 89 480 811;
    - `pqlg.` text: 6 323;
    - keyset JSON: 1 MiB;
    - token: 64 KiB;
    - webhook header: 8 KiB;
    - JWKS: 1 MiB;
    - JWT: 64 KiB;
    - audit call: 512 KiB;
    - audit line: 1 MiB;
    - policy: 64 KiB.
  - Text limits count UTF-8 bytes.
  - Every failure uses the module's normal error. `open` still has exactly one error.
- **Bounded reads.** Files and stdin are read up to limit + 1 bytes, never whole:
  - Go: `keyset.LoadFile`, `policy.LoadFile`, the audit CLI (line by line), `pql` CLI inputs, and `pql verify --release` signatures.
  - Python: `keyset.load(path)` and `policy`.
  - TS: `policy.load`.
- **Overflow-free sizes** (CodeQL `go/allocation-size-overflow` ×2):
  - Go `UnB64` allocates `n/4*3 + (n%4)*3/4`. It is the same value as before and still branches only on the public length.
  - The webhook signed-message length sum is guarded before the addition.
  - `seal`/`seal_batch` allocations are bounded by the plaintext limit.
- **Writers never produce what readers reject.**
  - `tokens.issue` refuses a token over 64 KiB.
  - Audit `append` (all three SDKs) refuses an event whose signed line would exceed 1 MiB. Before this, one large event made the rest of the hash chain unverifiable.
- **Legacy JWKS.** RSA keys must be 2048 to 8192 bits with an odd exponent, 3 ≤ e ≤ 2^31 − 1, in every SDK. TS and Python previously did not check `e`.
- **Consistency.**
  - Python: deeply nested JSON gives the module error, not `RecursionError`.
  - Python: the policy limit counts UTF-8 bytes.
  - Python: no input is copied before its size check.
  - Go: `policy` gets the 64 KiB limit it was missing.
- **CodeQL `js/insufficient-key-size`.** No test generates a weak key any more. The weak-key rejection tests build synthetic public JWKs: a modulus of k bytes of `0xc3`, and the published P-384 generator point.
- **CodeQL `js/insufficient-password-hash`.** The uc1 demo checks the password with async `scrypt` and a random salt. Both comparisons are constant time.
- **CodeQL `py/path-injection`.** `keyset.load(path)` is intended: the caller chooses the path. The docstring now says so, and the read is bounded. I will dismiss the alert with that reason after merge.
- **OpenSSF Scorecard** workflow: actions pinned by SHA, `read-all` at top, write scopes only on the job. Plus a README badge.

### Testing
- **`make ci` passes locally** on the final commit: lint (incl. `tsc`), unit, vectors, conformance, timing, fuzz and build.
  - TS: 178 tests.
  - Python: 154 tests.
  - Go: 15 packages, plus `cli/` and `fuzz/go`.
- **Each SDK tests every limit.**
  - At the limit it is accepted, where building that input is cheap. One over the limit is rejected with the right error.
  - Multi-byte strings that fit by character count but not by UTF-8 bytes are rejected.
  - One `MAX_PLAINTEXT + 1` allocation per SDK covers the seal side.
- **The checks provably run first.**
  - Over-limit `pql1.`/`pqlg.` text is canonical base64url, so only the length check can reject it.
  - Over-limit tokens are validly signed (minted without the issue guard).
  - The Go webhook test uses `AllocsPerRun` to show nothing is split or decoded.
  - Python uses spies on the decoders.
  - Each strengthened test was confirmed to fail with its size check removed.
- **Independent fresh-context reviews: converged.**
  - Correctness review: 1 important finding and 2 nits, all fixed.
    - Important: audit writers produced lines that verify rejected.
    - Nit: some over-limit tests didn't prove the order.
    - Nit: a copy before the size check.
  - Security review: no critical or important findings. 4 nits, all fixed. No new oracle, no fail-open path, no constant-time regression, no secrets. All four workflow SHAs match their tags.
- **Witness:** PQS-18 passes **8 of 8** use cases against real Postgres and MinIO ([report](https://app.witness.motiontic.com/d/PQS-18/report/1)).

### Risk
- **Behavior change, so the next release is 0.2.0.** Inputs over the new limits that 0.1.0 accepted are now rejected. That includes `open` of an envelope sealed by 0.1.0 from more than 64 MiB of plaintext. Fix for such data: open it with 0.1.0, then re-seal it with `stream`. CHANGELOG `Unreleased` records this.
- **Needs a human reviewer** (`gloop risk`):
  - `spec/limits.md`, `spec/envelope.md` (§3 step 3 and §4 gain the maximum-length check);
  - the `seal`/`sign` parsers in all three SDKs;
  - `.github/workflows/scorecard.yml`.
- Envelope and signature bytes are unchanged. The spec vectors and the cross-language conformance matrix pass unchanged.

### How to revert
`git revert` the merge commit. No data migration is involved, and nothing is stored differently.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
