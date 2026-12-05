# Threat model (v0.2.0)

Every claim here is backed by code and a test in this repository. If you find one that is not,
that is a bug: report it privately (see [SECURITY.md](../SECURITY.md)).

## What PQL is

A thin composition layer over validated engines: `node:crypto` (OpenSSL >= 3.5), pyca
`cryptography` >= 47, and the Go >= 1.27 standard library. PQL writes only what `spec/` defines:
- X-Wing and the PQL-HIGH hybrid KEM combiner;
- composite signatures;
- the HKDF key schedule;
- the envelope, keyset and token formats.

It never implements primitive math, and it adds no runtime dependencies beyond the engine.

## Assets

| Asset | Where it lives |
|---|---|
| Plaintext sealed with `seal`, `seal_batch` or `stream` | only in the caller's memory |
| Private keysets (seeds) | the application's secret store. Never in a repository or a log: serializing writes the public form unless the caller asks for secrets, and Go's `fmt`/`slog` output of keys is redacted |
| Integrity of signed artifacts, tokens, audit logs and webhooks | `PQLG` signatures, ML-DSA JWS, hash-chained logs |

## Adversaries and what PQL promises

**Harvest now, decrypt later.** The attacker records envelopes today and later owns a cryptographically relevant quantum computer (CRQC).
- Promise: sealed data stays confidential.
- How: every suite uses ML-KEM. Hybrid suites stay secure if **either** ML-KEM or the classical half holds.

**Network or storage attacker** who can flip, truncate, splice or replay envelope bytes.
- Promise: no plaintext comes out of a modified envelope, and failures are no oracle.
- How:
  - AES-256-GCM authenticates the whole header as AAD, and the KDF binds the header again.
  - The key commitment is checked in constant time **before** decryption.
  - Every failure gives one error type.
  - Rewriting the suite id fails, because the key with that kid must carry that suite.

**Storage attacker who moves envelopes between rows.**
- Promise: with `seal_batch`, a moved field does not open. A bare `seal` envelope is **not** bound to its location (see Out of scope).
- How: `seal_batch` puts the caller's context (table, column, row) into the AAD and refuses an empty context.

**Invisible-salamander / multi-key attacker** crafting a ciphertext that opens under two keys.
- Promise: impossible.
- How: a 32-byte key commitment derived from the KEM secret and the header.

**Forger** (classical or quantum).
- Promise: no valid `PQLG`, token, webhook or audit entry without the key.
- How:
  - Composite signatures always verify both halves, and stripping a half changes the length, which fails.
  - Ed25519 public keys of small order are refused at import in every SDK (a fixed table), so no
    engine's choice about them matters.
  - PQL-CNSA uses ML-DSA-87 alone.

**Downgrade attacker.**
- Promise: cannot select a weaker suite or algorithm.
- How:
  - There is no negotiation: the suite comes from the bytes and must match the key.
  - `keyset.add` without a suite keeps the primary key's suite.
  - `tokens.check` accepts only `ML-DSA-65` and rejects `none`, RS256, ES256 and `crit`.
  - Classical JWTs are readable only through the separate `legacy` module, which only verifies, and only RS256 (2048–8192-bit, odd e) and ES256. It is off by default: it refuses unless the app passes it a loaded policy that says `legacy: verify-only`.

**Replay attacker.**
- Promise: a captured webhook delivery or signed tool call is accepted at most once inside its freshness window.
- How:
  - Webhook `Verifier` and `verify` require a replay cache, and so does audit `verifyCall`. There is no silent per-instance default.
  - A full cache rejects new deliveries; it never forgets.

**Log truncation attacker** who deletes the tail of an audit log.
- Promise: detected.
- How: audit `verify` requires an anchor (expected length and head hash) unless the caller explicitly passes `unanchored`.

**Malformed or oversized input attacker.**
- Promise: no crash, no hang, no exception other than the documented one, and no allocation or work beyond a fixed size.
- How:
  - Strict parsers: canonical base64url, exact lengths per suite, unknown fields rejected.
  - Keyset files parse by one rule in every SDK ([spec/keyset.md](../spec/keyset.md) §4.1): valid
    UTF-8, no BOM, exact member names that appear once, no `null`, `pql_keyset` written `0`, a real
    `created` time. A file loads in every SDK or in none, and the differential fuzzer checks it.
  - Every input has a maximum size ([spec/limits.md](../spec/limits.md)), checked before any decode, parse or allocation.
  - Files are read bounded, and size arithmetic cannot overflow.
  - Coverage is in [How it is tested](#how-it-is-tested).

**Local timing observer.**
- Promise: PQL's own compare and parse paths do not leak secrets through timing.
- How:
  - The commitment compare is constant time.
  - The base64url alphabet check is branch-free (keyset seeds pass through it).
  - Both are measured on every change (`timing/`, dudect-style).

## How it is tested

| What | Where | When |
|---|---|---|
| Spec vectors and the cross-language matrix (seal/sign in each SDK, open/verify in each) | `spec/vectors`, `conformance/` | every PR (`make ci`) |
| NIST ACVP vectors for ML-KEM and ML-DSA | `timing/acvp` | every PR |
| **Differential fuzzing**: mutated envelopes, signatures, tokens and keyset files go to all three SDKs, which must give the same answer (accept with the same output, or reject) | `conformance/diff.mjs` | every PR |
| **Wycheproof** (C2SP) vectors for every primitive PQL calls, through PQL's own wrappers where it has one, else the engine call with PQL's parameters | `vectors/wycheproof/` | every PR |
| **Fuzzing** of every parser that takes untrusted input, in every SDK, including huge inputs past each limit (refused with the module error, never a crash) | `fuzz/` | every PR (blocking), and daily with ClusterFuzzLite |
| Each input limit at its boundary: an input at the limit is processed, one byte more is rejected before any decode, parse or crypto (Python spies, Go allocation counts, TS the first step after the check) | unit tests in each SDK | every PR |
| FIPS-mode restrictions (Go under `GODEBUG=fips140=on`; TS and Python through a test-only engine-state hook) | `packages/*/fips` | every PR |
| Statistical timing tests | `timing/` | every PR (non-blocking: shared runners are noisy) |
| 8 end-to-end use cases against real PostgreSQL and MinIO | `usecases/`, Witness | every PR |
| CodeQL (GitHub default setup: Go, TypeScript, Python, Actions) | GitHub | every PR, push to `main`, and weekly |
| OpenSSF Scorecard | `.github/workflows/scorecard.yml` | every push to `main`, and weekly |

## FIPS mode

`fips.enable()` (or `fips: true` in `pql.policy.yaml`, read with `policy.load`) turns FIPS mode
on. It also turns on by itself when the engine is already in FIPS mode. Once on, it cannot be
turned off.
- PQL refuses to run unless the engine's FIPS 140-3 module is active: Node `crypto.getFips()`,
  pyca `is_fips_enabled()`, Go `crypto/fips140.Enabled()`. It checks again on every seal and open,
  so if the application later turns the engine's FIPS mode off (Node `crypto.setFips(false)`),
  sealing and opening are refused.
- It allows only FIPS-approved algorithms. `seal`/`open` and creating seal keys work with
  PQL-CNSA only: ML-KEM-1024, AES-256-GCM, HKDF-SHA384.
  - PQL-DEFAULT uses X25519.
  - PQL-HIGH uses a hybrid combiner that is not yet in a NIST recommendation.
  - `seal_batch`, `stream` and `rotate` are refused entirely, because their v0 data-key record is
    always sealed with PQL-DEFAULT.
  - Loading an existing PQL-DEFAULT or PQL-HIGH keyset still works; using it to seal or open is
    refused.
- Signatures, tokens, webhooks, audit and legacy verify are allowed, because every algorithm in
  them is approved: ML-DSA, Ed25519, ECDSA P-384, RSA, ECDSA P-256.
- Go and Node TLS helpers refuse X25519MLKEM768 and use SecP256r1MLKEM768.

**FIPS 140-3 validation belongs to the engine vendor** (the OpenSSL FIPS provider, the Go
Cryptographic Module). PQL is not a validated module. FIPS mode guarantees only that PQL uses
approved algorithms and runs inside the validated module the engine provides.

## Supply chain

- **Released `pql` CLI archives and `SHA256SUMS`** are signed with the PQL release key (ML-DSA-65
  + Ed25519, [release/](../release/README.md)), and `pql verify --release` checks them.
- **CI actions** are pinned by commit SHA. Workflows default to read-only permissions.
- **`main` is protected:** pull request, required checks, no force-push.
- **Dependencies:** Dependabot watches them. The SDKs have no runtime dependencies beyond their
  engine.
- **Not yet:** npm and PyPI packages are published from a maintainer machine, without registry
  provenance attestations. Moving publishing to CI with trusted publishing and provenance is
  planned.

## Out of scope

- **Engine bugs.** PQL inherits the security of OpenSSL, pyca `cryptography` and Go's standard
  library. Wycheproof and ACVP vectors run through each engine on every PR. They are known-answer
  and edge-case tests, not a proof.
- **Compromised host.** An attacker who can read process memory or the secret store has the keys.
  - Go: PQL clears shared secrets, data keys and seed expansions once used.
  - Node: PQL zero-fills the shared secrets, data keys and seed copies it owns in `seal`/`open`
    and the one-shot `sealBatch`/`openBatch`. A long-lived `Sealer` or `Opener` keeps its data key
    until it is garbage-collected. Key objects held by `node:crypto` are outside its reach.
  - Python: PQL cannot clear memory (immutable `bytes`).
  - In all three, the engines may keep their own copies.
- **Microarchitectural side channels inside the engines** (cache, power, EM). The timing tests
  cover PQL's code paths at the API level only.
- **Key distribution and authenticity of public keysets.** Who you trust is your PKI's job. A
  sender that loads an attacker's public keyset seals to the attacker.
- **Metadata.** Envelope length reveals plaintext length, the key id identifies the recipient key,
  and the suite id is in clear.
- **Location binding for bare `seal`.** A `seal` envelope opens wherever it is stored. Use
  `seal_batch` with a row context for database fields. A context parameter for `seal` (a
  wire-format change) is planned.
- **Envelope replay.** A valid envelope or signature can be replayed. If that matters, put a nonce
  or a version in the plaintext. Tokens carry `jti`, `exp` and `iat`.
- **Signature malleability.** The ECDSA half of PQL-HIGH accepts both `s` and `n - s`. PQL never
  uses a signature as an identifier.
- **Forward secrecy for stored data.** A later key compromise opens every envelope sealed to that
  key. Rotate keys and retire old ones.
- **Denial of service with inputs under the limits** that the caller chose to process (see
  SECURITY.md).

## Residual risks we know about

- ML-DSA and ECDSA signing are hedged and use engine randomness, so a broken RNG weakens them.
  ML-KEM encapsulation also uses engine randomness.
- PQL-HIGH relies on P-384 in addition to ML-KEM-1024 / ML-DSA-87. PQL-CNSA has no classical
  fallback if ML-KEM or ML-DSA is broken classically.
- Some engine paths can't be exercised through every SDK: ML-KEM decapsulation with an expanded
  key, and derandomized encapsulation. Seed-only APIs have no way to call them. The Wycheproof
  runners print how many cases each SDK skips and why.
- PQL enforces two policy fields: `fips` (applied when the policy is loaded) and `legacy` (checked
  by the legacy verifier, which the app passes the loaded policy). `suite`, `rotate_every` and `cbom` record
  decisions; PQL does not act on them yet.

## Reporting

Report vulnerabilities privately. Do not open a public issue. See [SECURITY.md](../SECURITY.md) for how
to report, the 90-day disclosure window and what is in scope.
