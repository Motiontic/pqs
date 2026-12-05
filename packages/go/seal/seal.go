// Package seal implements PQL seal/open (spec/envelope.md): a KEM wraps a per-envelope AES-256-GCM
// key, and every envelope carries a 32-byte key commitment. The KEM is the suite's (spec/suites.md):
// X-Wing for PQL-DEFAULT, ML-KEM-1024 + P-384 for PQL-HIGH, ML-KEM-1024 for PQL-CNSA. Seal uses the
// primary key's suite; Open reads the suite from the envelope and requires the kid's key to carry it.
package seal

import (
	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// TextPrefix is the prefix of the text form of an envelope.
const TextPrefix = core.SealTextPrefix

// Seal encrypts plaintext to the primary key of a seal keyset (public or private) and returns the
// binary PQL1 envelope. A keyset of another purpose is an error wrapping pql.ErrKeyset.
func Seal(ks *keyset.Keyset, plaintext []byte) ([]byte, error) {
	return core.SealPrimary(ks, plaintext)
}

// Open decrypts a binary PQL1 envelope with any seal key in the keyset that holds its secret.
// It fails closed: on any failure it returns pql.ErrOpen and nil, never partial plaintext.
func Open(ks *keyset.Keyset, envelope []byte) ([]byte, error) {
	return core.Open(ks, envelope)
}

// SealText is Seal followed by Encode: "pql1." || base64url(envelope).
func SealText(ks *keyset.Keyset, plaintext []byte) (string, error) {
	env, err := Seal(ks, plaintext)
	if err != nil {
		return "", err
	}
	return Encode(env), nil
}

// OpenText parses the text form and opens it. A malformed text form returns pql.ErrOpen.
func OpenText(ks *keyset.Keyset, text string) ([]byte, error) {
	env, err := Decode(text)
	if err != nil {
		return nil, err
	}
	return Open(ks, env)
}

// Encode returns the text form of a binary envelope.
func Encode(envelope []byte) string { return core.EncodeText(TextPrefix, envelope) }

// Decode parses the text form strictly (lowercase "pql1." prefix, canonical unpadded base64url,
// no whitespace). Failures return pql.ErrOpen.
func Decode(text string) ([]byte, error) {
	b, ok := core.DecodeText(TextPrefix, text, pql.MaxSealText)
	if !ok {
		return nil, pql.ErrOpen
	}
	return b, nil
}
