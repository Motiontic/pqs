# pqlock: PQL (Post Quantum Lock) for Node.js

> **Unaudited preview.** PQL 0.2.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. Report vulnerabilities privately; see
> [SECURITY.md](https://github.com/Motiontic/pqs/blob/main/SECURITY.md).

Hybrid post-quantum cryptography with a small API: `seal`/`open`, `sign`/`verify`, login tokens and
keysets. Built on `node:crypto` (OpenSSL ≥ 3.5). PQL implements no primitives itself, and the
package has no dependencies. Envelopes are byte-compatible with the
[Python](https://pypi.org/project/pqlock/) and
[Go](https://pkg.go.dev/github.com/Motiontic/pqs/packages/go) SDKs.

```sh
npm install pqlock     # Node >= 26
```

```js
import { keyset, seal, sign, tokens } from 'pqlock';

// Keys: one keyset per purpose. The private keyset is a secret; the public one can be shared.
const keys = keyset.create('seal');                                  // PQL-DEFAULT (X-Wing + AES-256-GCM)
const privateJson = keyset.serialize(keys, { secret: true });       // store in your secret manager
const publicJson = keyset.serialize(keyset.toPublic(keys));         // hand to senders

// Seal with the public keyset, open with the private one. Any tampering throws PQLOpenError.
const text = seal.toText(seal.seal(keyset.load(publicJson), Buffer.from('card 4242 4242 4242 4242')));
const plaintext = seal.open(keyset.load(privateJson), text);         // "pql1.…" text or bytes

// Detached signatures (composite ML-DSA-65 + Ed25519).
const signKeys = keyset.create('sign');
const sig = sign.sign(signKeys, Buffer.from('release v0.1.0'));
sign.verify(keyset.toPublic(signKeys), Buffer.from('release v0.1.0'), sig); // true, or throws

// Login tokens (ML-DSA-65 JWS).
const tokenKeys = keyset.create('token');
const token = tokens.issue(tokenKeys, { iss: 'https://login.example', sub: 'user-1', aud: 'api' });
tokens.check(keyset.toPublic(tokenKeys), token, { iss: 'https://login.example', aud: 'api' });
```

Also exported: `stream` (large files), `sealBatch`, `rotate`, `webhooks`, `tls` (hybrid
X25519MLKEM768), `audit` (hash-chained log), `legacy` (verify old RS256/ES256 tokens while you
migrate) and `policy`. TypeScript types are included (TypeScript ≥ 5.0, with `@types/node`).

| Suite | Seal | Sign |
|---|---|---|
| PQL-DEFAULT | X-Wing (ML-KEM-768 + X25519), AES-256-GCM | ML-DSA-65 + Ed25519 |
| PQL-HIGH | ML-KEM-1024 + P-384, AES-256-GCM | ML-DSA-87 + ECDSA P-384 |
| PQL-CNSA | ML-KEM-1024, AES-256-GCM | ML-DSA-87 |

- [Quickstart](https://github.com/Motiontic/pqs/blob/main/docs/quickstart/typescript.md)
- [Migrating from RSA, ECDH and RS256 JWTs](https://github.com/Motiontic/pqs/blob/main/docs/migration.md)
- [Threat model](https://github.com/Motiontic/pqs/blob/main/docs/threat-model.md)
- [Wire format](https://github.com/Motiontic/pqs/tree/main/spec)

Apache-2.0. Copyright 2026 Motiontic.
