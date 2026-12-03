// Package sign implements PQS sign/verify (spec/envelope.md section 5): PQSG detached composite
// signatures, ML-DSA-65 + Ed25519 per RFC 10073, over the message with ctx = the signature header.
package sign

import (
	pqs "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// TextPrefix is the prefix of the text form of a signature.
const TextPrefix = core.SigTextPrefix

// Sign returns a 3388-byte PQSG signature of message made with the primary key of a private sign
// keyset. A keyset of another purpose, or without the primary's secret, is an error wrapping
// pqs.ErrKeyset.
func Sign(ks *keyset.Keyset, message []byte) ([]byte, error) {
	return core.Sign(ks, message)
}

// Verify checks a PQSG signature against any sign key in the keyset (any status). Both the ML-DSA
// and the Ed25519 halves must verify. Every failure returns pqs.ErrVerify.
func Verify(ks *keyset.Keyset, message, signature []byte) error {
	return core.Verify(ks, message, signature)
}

// SignText is Sign followed by Encode: "pqsg." || base64url(signature).
func SignText(ks *keyset.Keyset, message []byte) (string, error) {
	sig, err := Sign(ks, message)
	if err != nil {
		return "", err
	}
	return Encode(sig), nil
}

// VerifyText parses the text form and verifies it. A malformed text form returns pqs.ErrVerify.
func VerifyText(ks *keyset.Keyset, message []byte, text string) error {
	sig, err := Decode(text)
	if err != nil {
		return err
	}
	return Verify(ks, message, sig)
}

// Encode returns the text form of a binary signature.
func Encode(signature []byte) string { return core.EncodeText(TextPrefix, signature) }

// Decode parses the text form strictly. Failures return pqs.ErrVerify.
func Decode(text string) ([]byte, error) {
	b, ok := core.DecodeText(TextPrefix, text)
	if !ok {
		return nil, pqs.ErrVerify
	}
	return b, nil
}
