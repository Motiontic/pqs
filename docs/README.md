# PQL documentation (v0.2.0)

PQL (Post Quantum Lock) is a small SDK for TypeScript (Node), Python and Go: `seal`/`open`,
`sign`/`verify`, login tokens and keysets, hybrid post-quantum by default. It wraps validated
engines only (`node:crypto` on OpenSSL >= 3.5, pyca `cryptography` >= 47, the Go >= 1.27 standard
library) and never implements primitive math.

| Doc | For |
|---|---|
| [quickstart/typescript.md](quickstart/typescript.md) | Node >= 26 |
| [quickstart/python.md](quickstart/python.md) | Python >= 3.12 |
| [quickstart/go.md](quickstart/go.md) | Go >= 1.27 |
| [migration.md](migration.md) | moving an app off RSA / ECDH / RS256 JWTs, and between PQL suites |
| [threat-model.md](threat-model.md) | what PQL protects, against whom, and what it does not |
| [release.md](release.md) | how a release is cut (dry run included) |

The quickstart code is real: `docs/examples/` holds the same programs, and each one runs as shown
(`node docs/examples/quickstart.mts`, `PYTHONPATH=packages/py python3 docs/examples/quickstart.py`,
`cd docs/examples/go && go run .`).

The wire format is normative in [`spec/`](../spec/README.md); this folder explains, the spec decides.

## Suites at a glance

| Suite | Seal | Sign | Tokens | Pick it when |
|---|---|---|---|---|
| PQL-DEFAULT | X-Wing (ML-KEM-768 + X25519), AES-256-GCM | ML-DSA-65 + Ed25519 | ML-DSA-65 JWS | almost always |
| PQL-HIGH | ML-KEM-1024 + P-384, AES-256-GCM, SHA-384 KDF | ML-DSA-87 + ECDSA P-384 | (PQL-DEFAULT) | you need NIST category 5 and still want a classical half, or P-384 for compliance |
| PQL-CNSA | ML-KEM-1024, AES-256-GCM, SHA-384 KDF | ML-DSA-87 | (PQL-DEFAULT) | you must follow CNSA 2.0 (PQ only, category 5) |

Sizes: suites.md §8. Every suite is checked byte for byte against `spec/vectors` in all three SDKs,
and the cross-language matrix (`conformance/`) seals/signs in each SDK and opens/verifies in each.
