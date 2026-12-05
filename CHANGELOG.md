# Changelog

All notable changes to PQL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the API or the
wire format.

## [Unreleased]

## [0.2.0] - 2026-12-05

### Security
- **Every untrusted input now has a maximum size** ([spec/limits.md](spec/limits.md)), enforced
  identically by the Node, Python and Go SDKs and the `pql` CLI before any decode, parse, sized
  allocation or crypto. Files and stdin are read bounded. Size arithmetic cannot overflow.
- Legacy JWKS: RSA keys must be 2048 to 8192 bits with an odd public exponent
  3 ≤ e ≤ 2^31 − 1, in every SDK.
- Python: deeply nested JSON fails with the module's error instead of `RecursionError`. The
  policy limit counts UTF-8 bytes. Go: `policy` gains the 64 KiB limit the other SDKs had.
- OpenSSF Scorecard runs on every push to `main` and weekly.
- Go keys, keysets and every private-key type print `secret: <redacted>` with every `fmt` verb
  and through `slog`.
- Shared secrets, data keys and seed expansions are cleared after use in Go, and zero-filled in
  TS where PQL owns the buffer (`seal`/`open` and the one-shot `sealBatch`/`openBatch`).
- Ed25519 small-order public keys are rejected at import in every SDK.
- CLI files that receive plaintext or secrets are created or reset to mode 0600. Python debug
  logs record only the exception type from caller callbacks and iterators.
- FIPS mode checks the engine again on every seal and open, so turning the engine's FIPS mode
  off later stops sealing instead of continuing outside the validated module.
- `docs/threat-model.md` is rewritten for 0.2.0, and every claim in it now maps to code and a
  test.

### Testing
- **Wycheproof** (C2SP, pinned commit, hashes in `vectors/wycheproof/MANIFEST.json`): 23 files
  run on every PR in all three SDKs, covering ML-KEM, ML-DSA, X25519, Ed25519, P-384 ECDH and
  ECDSA, P-256 ECDSA, RSA, AES-GCM and HKDF. They go through PQL's own wrappers where PQL has
  one, and otherwise through the engine call with PQL's parameters. Skipped cases are counted and explained in
  [vectors/wycheproof/README.md](vectors/wycheproof/README.md).
- **Differential fuzzing** (`conformance/diff.mjs`, every PR): mutated envelopes, signatures,
  tokens and keyset files go to all three SDKs, which must give the same answer (accept with the
  same output, or reject with the module's error). It runs from a printed seed with a time budget
  and saves a replayable case on any disagreement. It found five ways the SDKs parsed keyset files
  differently; [spec/keyset.md](spec/keyset.md) §4.1 now fixes one rule.
- The timing test for the commitment compare no longer measures a different code path for each
  class (the dudect harness fix). Timing tests run in their own non-blocking CI job.

### Changed (behavior)
- `seal` and `seal_batch` refuse plaintext over 64 MiB (`MAX_PLAINTEXT`); use `stream` for
  larger data. Inputs over the new limits that 0.1.0 accepted are now rejected, so this ships
  as 0.2.0. This includes `open`: an envelope that 0.1.0 sealed from more than 64 MiB of
  plaintext no longer opens (open it with 0.1.0 and re-seal with `stream`).

### Added
- **FIPS mode** in every SDK: TS `fips.enable()` / `fips.enabled()`, Python
  `pqlock.fips.enable()` / `enabled()`, and Go package `fips` (`Enable() error`, `Enabled()`).
  - It refuses to turn on unless the engine's FIPS 140-3 module is active. It turns on by
    itself when the engine is already in FIPS mode, and it cannot be turned off.
  - `seal`/`open` then work with PQL-CNSA keys only, and `seal_batch`, `stream` and `rotate`
    are refused (their v0 record uses PQL-DEFAULT). Signatures, tokens, webhooks, audit and
    legacy verify stay available. TLS uses SecP256r1MLKEM768.
  - `fips: true` in `pql.policy.yaml` turns it on (Go previously ignored the field).
  - PQL is not itself a validated module: validation belongs to the engine vendor.

### Changed (breaking API)
- **Secrets are written only on request.** Python `keyset.dump(ks)` and Go `keyset.Marshal(ks)`
  now write the public form; use `dump(ks, secret=True)` / `keyset.MarshalSecret(ks)` for a
  private keyset (TS already required `{ secret: true }`).
- **Replay protection is required.** The webhook `Verifier` and audit `verifyCall` take a replay
  cache argument, and audit `verify` requires an anchor unless you pass `unanchored`.
- `keyset.add` without a suite keeps the primary key's suite (0.1 added a PQL-DEFAULT key).
- `seal_batch` rejects an empty table, column or row, on seal and on open.
- Audit `verify` with an anchor of length 0 now requires an empty log (0.1 skipped the check).
- `keyset.add` refuses a public keyset.
- Tokens: `iss` and `aud` must be non-empty in every SDK, both in issued claims and in the
  expected values `check` takes. Python `tokens.issue` validates claims like TS and Go.
- Loading a keyset that mixes public-only and private keys fails in every SDK, and every SDK
  parses keyset files by the strict rules in [spec/keyset.md](spec/keyset.md) §4.1 (valid UTF-8,
  no BOM, exact member names that appear once per object, no `null`, `pql_keyset` written `0`, a
  real `...Z` time in `created`). Files that some SDKs accepted before may now fail to load.
- Python `tokens.check` now rejects tokens whose claims break the rules in
  [spec/tokens.md](spec/tokens.md) §1 (an empty `jti` or `aud` element, a non-string `sub`), as
  TS and Go already did.
- Go: `keyset.Key.TokPriv` is now a `*core.TokenPrivate` (it was `*mldsa.PrivateKey`), so it
  never prints its seed. Use the `tokens` package rather than the field.
- Asking for secrets from a public keyset (`serialize(ks, {secret: true})`, `dump(ks,
  secret=True)`, `MarshalSecret`) fails instead of writing the public form.
- **Legacy JWT verification is off unless the policy turns it on.** `legacy.verifyJwt` /
  `legacy.verify_jwt` / `legacy.VerifyJwt` take the app's policy (`policy` option; Go
  `Options.Policy`) and refuse unless it says `legacy: verify-only`. With no policy they
  refuse, because the default is `deny`. The refusal is the policy error (TS `PQLError`,
  Python `PolicyError`, Go `pql.ErrPolicy` via `legacy.ErrLegacyOff`), never the verify error.
  To keep reading old tokens, put `legacy: verify-only` in `pql.policy.yaml` and pass the
  loaded policy (TS accepts only a policy returned by `policy.load` / `policy.parse`;
  `policy.isLoaded(p)` tells you whether an object is one).
- Python: the policy default for `legacy` is now `deny`, as in TS and Go (it was
  `verify-only`).

## [0.1.0] - 2026-12-05

First public preview. **Unaudited: not for production data until an independent audit is
published.**

### Added
- **SDKs** for Node.js (`pqlock` on npm), Python (`pqlock` on PyPI) and Go
  (`github.com/Motiontic/pqs/packages/go`). They are byte-compatible across languages and wrap
  `node:crypto`, pyca/cryptography and the Go standard library.
- **Modules:**
  - `seal`/`open` with hybrid KEMs and AES-256-GCM;
  - `sign`/`verify` with composite ML-DSA signatures;
  - `tokens` (ML-DSA-65 JWS, with a reference mode);
  - `keyset`, `rotate` and `policy` (`pql.policy.yaml`);
  - `stream` for large files and `seal_batch`;
  - `webhooks`;
  - `tls` (hybrid X25519MLKEM768);
  - `audit` (signed tool calls and a hash-chained audit log);
  - `legacy` (verify RS256/ES256 tokens during migration).
- **Suites:**
  - PQL-DEFAULT: X-Wing, and ML-DSA-65 + Ed25519;
  - PQL-HIGH: ML-KEM-1024 + P-384, and ML-DSA-87 + ECDSA P-384;
  - PQL-CNSA: ML-KEM-1024, and ML-DSA-87.
- **Wire format v0** (`PQL1` envelopes, `PQLG` signatures, `pql1.`/`pqlg.` text forms,
  `pql_keyset: 0`) specified in `spec/`, with 148 test vectors.
- **The `pql` CLI:**
  - keys, seal, open, sign and verify;
  - `scan` (Node, Python and Go source; manifests; JWT/JWKS; TLS/SSH configs; PEM certs);
  - `cbom` (CycloneDX 1.7);
  - `audit verify`;
  - release signing (`.pqlsig`);
  - `version`.
- **Hardening:**
  - cross-language conformance matrix;
  - NIST ACVP vectors;
  - parser fuzzing in all three languages;
  - statistical timing tests;
  - 8 end-to-end use cases against real PostgreSQL and MinIO.
- **The `pql` CLI archives and `SHA256SUMS` on GitHub Releases are signed** with the PQL release
  key (`release/pql-release.public.json`).
- **Project documents:** `SECURITY.md` (private reporting, a 90-day disclosure window), the
  Apache-2.0 license, quickstarts, a migration guide and a threat model.

[Unreleased]: https://github.com/Motiontic/pqs/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Motiontic/pqs/releases/tag/v0.2.0
[0.1.0]: https://github.com/Motiontic/pqs/releases/tag/v0.1.0
