// docs/quickstart/go.md, runnable: cd docs/examples/go && go run .
package main

import (
	"errors"
	"fmt"
	"log"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
	"github.com/Motiontic/pqs/packages/go/tokens"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	// 1. Keys. One keyset per purpose. A private keyset is a secret: store it like a password.
	sealKeys := must(keyset.Create(keyset.Seal))                // PQL-DEFAULT: X-Wing + AES-256-GCM
	privateJSON := must(keyset.Marshal(sealKeys))               // goes to your secret store
	publicJSON := must(keyset.Marshal(keyset.Public(sealKeys))) // safe to ship to senders

	// 2. Seal with the public keyset, open with the private one.
	sender := must(keyset.Load(publicJSON))
	envelope := must(seal.Seal(sender, []byte("card 4242 4242 4242 4242")))
	text := seal.Encode(envelope) // "pql1.…"
	receiver := must(keyset.Load(privateJSON))
	fmt.Println("opened:", string(must(seal.OpenText(receiver, text))))

	// Tampering fails closed with one error and no partial plaintext.
	bad := append([]byte(nil), envelope...)
	bad[len(bad)-1] ^= 1
	_, err := seal.Open(receiver, bad)
	fmt.Println("tampered:", errors.Is(err, pql.ErrOpen))

	// 3. Detached signatures (composite ML-DSA-65 + Ed25519).
	signKeys := must(keyset.Create(keyset.Sign))
	sig := must(sign.Sign(signKeys, []byte("release v0.1.0")))
	fmt.Println("verified:", sign.Verify(keyset.Public(signKeys), []byte("release v0.1.0"), sig) == nil)

	// 4. Login tokens (ML-DSA-65 JWS).
	tokenKeys := must(keyset.Create(keyset.Token))
	tok := must(tokens.Issue(tokenKeys, tokens.Claims{"iss": "https://login.example", "sub": "user-1", "aud": "api"}, nil))
	claims := must(tokens.Check(keyset.Public(tokenKeys), tok, tokens.CheckOptions{Iss: "https://login.example", Aud: "api"}))
	fmt.Println("claims.sub:", claims["sub"])

	// 5. Higher security level: PQL-HIGH or PQL-CNSA.
	high := must(keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteHigh)))
	fmt.Println("PQL-HIGH envelope bytes:", len(must(seal.Seal(high, []byte("x")))))
}
