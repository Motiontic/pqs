# PQL (Post Quantum Lock) for Go

> **Unaudited preview.** PQL 0.1.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. Report vulnerabilities privately; see
> [SECURITY.md](https://github.com/Motiontic/pqs/blob/main/SECURITY.md).

Hybrid post-quantum cryptography with a small API: seal/open, sign/verify, login tokens and
keysets. Standard library only (`crypto/mlkem`, `crypto/mldsa`, `crypto/ecdh`, `crypto/ed25519`,
`crypto/hkdf`, AES-GCM), with no dependencies, and PQL implements no primitives itself. Envelopes
are byte-compatible with the [Node.js](https://www.npmjs.com/package/pqlock) and
[Python](https://pypi.org/project/pqlock/) SDKs.

```sh
go get github.com/Motiontic/pqs/packages/go@v0.2.0     # Go >= 1.27
```

The import path says `pqs` because that is the repository's name (`Motiontic/pqs`). It is the same
project as the `pqlock` packages on npm and PyPI.

```go
import (
	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
)

keys, _ := keyset.Create(keyset.Seal)                     // PQL-DEFAULT (X-Wing + AES-256-GCM)
privateJSON, _ := keyset.MarshalSecret(keys)              // store in your secret manager
publicJSON, _ := keyset.Marshal(keyset.Public(keys))      // hand to senders

sender, _ := keyset.Load(publicJSON)
envelope, _ := seal.Seal(sender, []byte("card 4242 4242 4242 4242"))
receiver, _ := keyset.Load(privateJSON)
plaintext, err := seal.OpenText(receiver, seal.Encode(envelope))
// Any failure is exactly pql.ErrOpen: errors.Is(err, pql.ErrOpen), and plaintext is nil.
```

Packages: `seal`, `sign`, `keyset`, `tokens`, `stream`, `seal_batch`, `rotate`, `webhooks`, `tls`
(hybrid X25519MLKEM768), `audit`, `legacy`, `policy`. A complete program is in
[docs/examples/go](https://github.com/Motiontic/pqs/tree/main/docs/examples/go).

- [Quickstart](https://github.com/Motiontic/pqs/blob/main/docs/quickstart/go.md)
- [Migration guide](https://github.com/Motiontic/pqs/blob/main/docs/migration.md)
- [Threat model](https://github.com/Motiontic/pqs/blob/main/docs/threat-model.md)

Apache-2.0. Copyright 2026 Motiontic.
