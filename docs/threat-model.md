# Threat model (v0.1.0)

## What PQL is

A thin composition layer over validated engines (`node:crypto` on OpenSSL >= 3.5, pyca
`cryptography` >= 47, the Go >= 1.27 standard library). PQL writes the compositions in `spec/`
(X-Wing and the PQL-HIGH hybrid KEM combiner, composite signatures, the HKDF key schedule, the
envelope and keyset formats) and nothing else. It never implements primitive math.

## Assets

| Asset | Where it lives |
|---|---|
| Plaintext sealed with `seal` | only in the caller's memory |
| Private keysets (seeds) | the application's secret store; never in a repository or a log |
| Integrity of signed artifacts, tokens, audit logs, webhooks | `PQLG` signatures, ML-DSA JWS, hash-chained logs |

## Adversaries and what PQL promises

| Adversary | Promise | Mechanism |
|---|---|---|
| **Harvest now, decrypt later**: records envelopes today, owns a cryptographically relevant quantum computer (CRQC) later | sealed data stays confidential | ML-KEM in every suite; hybrid suites stay secure if **either** ML-KEM or the classical half holds |
| **Network / storage attacker** who can flip, truncate, splice or replay envelope bytes | no plaintext from a modified envelope, and no oracle | AES-256-GCM with the whole header as AAD; header bound again in the KDF; key commitment checked in constant time **before** decryption; one error type for every failure; a suite id rewritten to another suite fails (the key with that kid must carry that suite) |
| **Invisible-salamander / multi-key attacker** crafting a ciphertext that opens under two keys | impossible | 32-byte key commitment derived from the KEM secret and header |
| **Forger** (classical or quantum) | no valid `PQLG`, token or audit entry without the key | hybrid composite signatures (both halves always verified; stripping a half changes the length and fails); PQL-CNSA uses ML-DSA-87 alone |
| **Downgrade attacker** | cannot select a weaker suite or algorithm | no negotiation: the suite comes from the bytes and must match the key; `tokens.check` accepts only `ML-DSA-65`; `none`, RS256, ES256 and `crit` are rejected; classical JWTs are read only through `legacy.verifyJwt` and only when policy says `legacy: verify-only` |
| **Malformed-input attacker** (parsers) | no crash, no hang, no exception other than the documented one | strict parsers (canonical base64url, exact lengths per suite, unknown fields rejected); fuzzed every build (`fuzz/`) |
| **Local timing observer** | PQL's own compare and parse paths do not leak secrets through timing | constant-time commitment compare; branch-free base64url alphabet check (keyset seeds pass through it); measured every build (`timing/`) |

## Out of scope

- **Engine bugs**: PQL inherits the security of OpenSSL, pyca `cryptography` and Go's standard
  library. NIST ACVP vectors run through each engine every build (`timing/acvp`), but they are
  known-answer tests, not a proof.
- **Compromised host**: an attacker who reads process memory or the secret store has the keys.
  PQL zeroes intermediate secrets where the language allows (Node buffers, Go slices); Python
  cannot guarantee it.
- **Microarchitectural side channels inside the engines** (cache, power, EM). The timing tests
  cover PQL's code paths at the API level only.
- **Key distribution and authenticity of public keysets**: who you trust is your PKI's job. A sender
  that loads an attacker's public keyset seals to the attacker.
- **Metadata**: envelope length reveals plaintext length; the key id identifies the recipient key;
  the suite id is in clear.
- **Replay**: a valid envelope or signature can be replayed. Tokens carry `jti`, `exp` and `iat`;
  webhooks carry a timestamp and a replay cache; for envelopes, put a nonce or version in the
  plaintext if replay matters.
- **Signature malleability**: the PQL-HIGH ECDSA half accepts both `s` and `n - s`. PQL never uses a
  signature as an identifier.
- **Forward secrecy for stored data**: a later key compromise opens every envelope sealed to that
  key. Rotate (`rotate_every`) and retire keys.

## Residual risks we know about

- ML-DSA and ECDSA signing are hedged (engine randomness); a broken RNG weakens them. ML-KEM
  encapsulation also takes engine randomness.
- PQL-HIGH relies on P-384 in addition to ML-KEM-1024 / ML-DSA-87; PQL-CNSA has no classical
  fallback if ML-KEM or ML-DSA is broken classically.
- The Go standard library's `encoding/base64` decoder is table-driven; the timing test measures a
  small residual (t ≈ 2–6, below the leak threshold of 10) on decoded content.
- ML-KEM decapsulation with an expanded key, and derandomized encapsulation, cannot be exercised
  through pyca `cryptography` or Go (seed-only APIs); see `timing/README.md`.

## Reporting

Report vulnerabilities privately. Do not open a public issue. See [SECURITY.md](../SECURITY.md) for how
to report, the 90-day disclosure window and what is in scope.
