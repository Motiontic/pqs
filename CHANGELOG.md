# Changelog

All notable changes to PQL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the API or the
wire format.

## [Unreleased]

### Security
- **Every untrusted input now has a maximum size** ([spec/limits.md](spec/limits.md)), enforced
  identically by the Node, Python and Go SDKs and the `pql` CLI before any decode, parse, sized
  allocation or crypto. Files and stdin are read bounded. Size arithmetic cannot overflow.
- Legacy JWKS: RSA keys must be 2048 to 8192 bits with an odd public exponent
  3 ≤ e ≤ 2^31 − 1, in every SDK.
- Python: deeply nested JSON fails with the module's error instead of `RecursionError`. The
  policy limit counts UTF-8 bytes. Go: `policy` gains the 64 KiB limit the other SDKs had.
- OpenSSF Scorecard runs on every push to `main` and weekly.

### Changed (behavior)
- `seal` and `seal_batch` refuse plaintext over 64 MiB (`MAX_PLAINTEXT`); use `stream` for
  larger data. Inputs over the new limits that 0.1.0 accepted are now rejected, so this ships
  as 0.2.0. This includes `open`: an envelope that 0.1.0 sealed from more than 64 MiB of
  plaintext no longer opens (open it with 0.1.0 and re-seal with `stream`).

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

[0.1.0]: https://github.com/Motiontic/pqs/releases/tag/v0.1.0
