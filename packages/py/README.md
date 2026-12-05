# pqlock: PQL (Post Quantum Lock) for Python

> **Unaudited preview.** PQL 0.2.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. Report vulnerabilities privately; see
> [SECURITY.md](https://github.com/Motiontic/pqs/blob/main/SECURITY.md).

Hybrid post-quantum cryptography with a small API: `seal`/`open`, `sign`/`verify`, login tokens and
keysets. Built on [pyca/cryptography](https://cryptography.io) ≥ 47. PQL implements no
primitives itself. Envelopes are byte-compatible with the
[Node.js](https://www.npmjs.com/package/pqlock) and
[Go](https://pkg.go.dev/github.com/Motiontic/pqs/packages/go) SDKs.

```sh
pip install pqlock     # Python >= 3.12
```

```python
from pqlock import keyset, seal, sign, tokens
from pqlock.errors import OpenError

# Keys: one keyset per purpose. The private keyset is a secret; the public one can be shared.
keys = keyset.create("seal")                       # PQL-DEFAULT (X-Wing + AES-256-GCM)
private_json = keyset.dump(keys, secret=True)      # store in your secret manager
public_json = keyset.dump(keys)                    # public form (the default): hand to senders

# Seal with the public keyset, open with the private one. Any tampering raises OpenError.
text = seal.to_text(seal.seal(b"card 4242 4242 4242 4242", keyset.load(public_json)))
plaintext = seal.open(text, keyset.load(private_json))   # "pql1.…" text or bytes

# Detached signatures (composite ML-DSA-65 + Ed25519).
sign_keys = keyset.create("sign")
sig = sign.sign(b"release v0.1.0", sign_keys)
sign.verify(b"release v0.1.0", sig, keyset.public(sign_keys))   # raises VerifyError on failure

# Login tokens (ML-DSA-65 JWS).
token_keys = keyset.create("token")
token = tokens.issue({"iss": "https://login.example", "sub": "user-1", "aud": "api"}, token_keys)
claims = tokens.check(token, keyset.public(token_keys), iss="https://login.example", aud="api")
```

Also included: `stream` (large files), `seal_batch`, `rotate`, `webhooks`, `audit` (hash-chained
log), `legacy` (verify old RS256/ES256 tokens while you migrate), `policy` and `fips`. There is no
TLS helper for Python yet: set the hybrid groups (X25519MLKEM768 first) in your server or proxy.

| Suite | Seal | Sign |
|---|---|---|
| PQL-DEFAULT | X-Wing (ML-KEM-768 + X25519), AES-256-GCM | ML-DSA-65 + Ed25519 |
| PQL-HIGH | ML-KEM-1024 + P-384, AES-256-GCM | ML-DSA-87 + ECDSA P-384 |
| PQL-CNSA | ML-KEM-1024, AES-256-GCM | ML-DSA-87 |

- [Quickstart](https://github.com/Motiontic/pqs/blob/main/docs/quickstart/python.md)
- [Migrating from RSA, ECDH and RS256 JWTs](https://github.com/Motiontic/pqs/blob/main/docs/migration.md)
- [Threat model](https://github.com/Motiontic/pqs/blob/main/docs/threat-model.md)
- [Wire format](https://github.com/Motiontic/pqs/tree/main/spec)

Apache-2.0. Copyright 2026 Motiontic.
