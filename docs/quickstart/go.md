# Quickstart: Go (>= 1.27)

PQL for Go uses only the standard library (`crypto/mlkem`, `crypto/mldsa`, `crypto/ecdh`,
`crypto/ecdsa`, `crypto/ed25519`, `crypto/hkdf`, `crypto/sha3`, AES-GCM). No dependencies.

    go get github.com/Motiontic/pqs/packages/go@v0.2.0      # tag packages/go/v0.2.0

The import path says `pqs` because that is the repository's name (`Motiontic/pqs`). It is the same
project as `pqlock` on npm and PyPI.

The `pql` CLI (keys, seal, open, sign, verify, scan, cbom) ships as signed binaries on
[GitHub Releases](https://github.com/Motiontic/pqs/releases). To build it from source instead, run
`git clone https://github.com/Motiontic/pqs && cd pqs/cli && go build -o pql .`. Verify a download
against the release key as shown in [release/README.md](../../release/README.md).

The full program is [`docs/examples/go/main.go`](../examples/go/main.go).

## 1. Keys

```go
sealKeys, err := keyset.Create(keyset.Seal)                  // PQL-DEFAULT
privateJSON, err := keyset.MarshalSecret(sealKeys)           // a secret: secret store only
publicJSON, err := keyset.Marshal(keyset.Public(sealKeys))   // safe to hand to senders
```

## 2. Seal and open

```go
sender, _ := keyset.Load(publicJSON)
envelope, err := seal.Seal(sender, []byte("card 4242 4242 4242 4242"))
text := seal.Encode(envelope)                                // "pql1.…"
receiver, _ := keyset.Load(privateJSON)
plaintext, err := seal.OpenText(receiver, text)              // or seal.Open(receiver, envelope)
```

Every failure returns exactly `pql.ErrOpen` (`errors.Is(err, pql.ErrOpen)`) and a nil plaintext.

**Database fields: use `seal_batch`, not bare `seal`.** A `seal` envelope is not bound to where it
is stored, so someone who can write to the database can move one row's envelope into another row
and it still opens. `seal_batch` binds each field to a context (table, column, row id), refuses an
empty one, and a moved field fails to open.

## 3. Sign and verify

```go
signKeys, _ := keyset.Create(keyset.Sign)
sig, err := sign.Sign(signKeys, []byte("release v0.1.0"))
err = sign.Verify(keyset.Public(signKeys), []byte("release v0.1.0"), sig) // nil, or pql.ErrVerify
```

## 4. Login tokens

```go
tokenKeys, _ := keyset.Create(keyset.Token)
tok, err := tokens.Issue(tokenKeys, tokens.Claims{"iss": "https://login.example", "sub": "user-1", "aud": "api"}, nil)
claims, err := tokens.Check(keyset.Public(tokenKeys), tok, tokens.CheckOptions{Iss: "https://login.example", Aud: "api"})
```

## 5. Choosing a suite

```go
keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteHigh))
keyset.Create(keyset.Sign, keyset.WithSuite(keyset.SuiteCNSA))
```

The `pql` command line (`cli/`) seals, opens, signs and verifies with keysets of any suite;
`pql keys new` creates PQL-DEFAULT keysets, so create HIGH/CNSA keysets with the SDK. `pql keys add`
and `keyset.Add` without `WithSuite` add a key of the primary key's suite, so rotation keeps the
keyset's level (see [migration.md](../migration.md)).

## 6. Run the tests

    cd packages/go && go test ./...
