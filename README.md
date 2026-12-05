# PQL · Post Quantum Lock

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Motiontic/pqs/badge)](https://scorecard.dev/viewer/?uri=github.com/Motiontic/pqs)

> **Unaudited preview.** PQL 0.1.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. Report vulnerabilities privately; see
> [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).

Developer-first post-quantum cryptography for Node.js, Python and Go. PQL gives you a handful of
operations: `seal`/`open`, `sign`/`verify`, login tokens and keysets. It also gives you a scanner
that finds the RSA and elliptic-curve code you need to replace. Everything is **hybrid by
default**: a NIST post-quantum algorithm (ML-KEM, ML-DSA) is combined with a classical one, so
you stay safe if either breaks. PQL wraps validated engines only (`node:crypto`,
pyca/cryptography, the Go standard library) and implements no cryptographic primitives itself.

**Why now:** anything encrypted with RSA or ECDH today can be recorded and decrypted once a large
quantum computer exists ("harvest now, decrypt later"). Data that must stay secret for years
needs post-quantum protection before then.

## Install

| | Install | Requires |
|---|---|---|
| Node.js | `npm install pqlock` | Node ≥ 26 (OpenSSL ≥ 3.5); TypeScript ≥ 5.0 with `@types/node` for types |
| Python | `pip install pqlock` | Python ≥ 3.12, cryptography ≥ 47 |
| Go | `go get github.com/Motiontic/pqs/packages/go@v0.1.0` | Go ≥ 1.27 |
| CLI | download `pql` from [Releases](https://github.com/Motiontic/pqs/releases) | |

The Go import path says `pqs` because that is the repository's name. It is the same project as
`pqlock`. The `pql` CLI archives and `SHA256SUMS` on GitHub Releases are signed with the PQL
release key in [release/](release/README.md).

## 30 seconds

```js
import { keyset, seal } from 'pqlock';

const keys = keyset.create('seal');                       // private keyset: keep it in a secret store
const text = seal.toText(seal.seal(keyset.toPublic(keys), Buffer.from('card 4242 4242 4242 4242')));
seal.open(keys, text);                                    // tampering throws PQLOpenError
```

```python
from pqlock import keyset, seal

keys = keyset.create("seal")
text = seal.to_text(seal.seal(b"card 4242 4242 4242 4242", keyset.public(keys)))
seal.open(text, keys)                                     # tampering raises OpenError
```

All three SDKs read and write the same bytes, so you can seal in Python and open in Go. Quickstarts:
[TypeScript](docs/quickstart/typescript.md) · [Python](docs/quickstart/python.md) ·
[Go](docs/quickstart/go.md).

## What's inside

| Module | Use it to |
|---|---|
| `seal` / `stream` / `seal_batch` | encrypt messages, files and backups (`seal`, `stream`) and database fields bound to their row (`seal_batch` with a table/column/row context) |
| `sign` | detached signatures for releases, documents, API calls |
| `tokens` | post-quantum login tokens (ML-DSA-65 JWS, with a reference mode for cookies) |
| `keyset` / `rotate` / `policy` | create, rotate and pin keys; `fips: true` in `pql.policy.yaml` turns on FIPS mode |
| `webhooks` | signed webhooks |
| `tls` | hybrid TLS (X25519MLKEM768) between services |
| `audit` | a hash-chained, signed audit log |
| `legacy` | keep verifying old RS256/ES256 tokens while you migrate (off unless the app passes a policy that says `legacy: verify-only`) |

The `pql` CLI does the same from a shell (`keys`, `seal`, `open`, `sign`, `verify`), plus:

```sh
pql scan --format json -o scan.json .     # find RSA/ECDH/ECDSA, classical JWTs, TLS settings, PEM certs
pql cbom --from scan.json -o cbom.json    # CycloneDX 1.7 cryptography bill of materials
pql scan --fail-on-vulnerable .           # CI gate: exit 3 while quantum-vulnerable crypto remains
```

## Suites

| Suite | Seal | Sign | Pick it when |
|---|---|---|---|
| PQL-DEFAULT | X-Wing (ML-KEM-768 + X25519), AES-256-GCM | ML-DSA-65 + Ed25519 | almost always |
| PQL-HIGH | ML-KEM-1024 + P-384, AES-256-GCM | ML-DSA-87 + ECDSA P-384 | you need NIST category 5 with a classical half |
| PQL-CNSA | ML-KEM-1024, AES-256-GCM | ML-DSA-87 | you must follow CNSA 2.0 |

## How it is tested

- The v0 wire format is specified in [spec/](spec/README.md) with 148 test vectors. All three SDKs
  are checked against them, and a cross-language matrix (54/54 pairs) seals and signs in each SDK and
  opens and verifies in every other.
- NIST ACVP vectors for ML-KEM and ML-DSA, parser fuzzing in every language, and statistical timing
  tests on PQL's own compare and parse paths.
- Eight end-to-end use cases in [usecases/](usecases/) run in a Witness sandbox on every PR,
  against real services (PostgreSQL, MinIO): cross-language login tokens, sealed database fields, streamed backups,
  release signing, webhooks, hybrid TLS, signed AI-agent tool calls, and a full migration of a
  legacy app.

## Docs

- [Migration guide](docs/migration.md): from RSA / ECDH / RS256 JWTs, and between suites
- [Threat model](docs/threat-model.md): what PQL protects, against whom, and what it does not
- [Wire format](spec/README.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) ·
  [Security policy](SECURITY.md)

## Status

v0.1.0 is a preview. The API and wire format are versioned (`PQL1` envelopes, `pql_keyset: 0`),
but may change before 1.0. The next milestone is an independent security audit.

Apache-2.0. Copyright 2026 Motiontic.
