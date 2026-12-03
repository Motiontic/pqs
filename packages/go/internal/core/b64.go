// Package core is the PQS v0 composition layer shared by keyset, seal and sign. It is internal:
// nothing outside this module can import it, so its explicit-randomness entry points (used by the
// spec vectors, spec/envelope.md section 6) are not part of the public API.
//
// PQS never implements primitive math. Every primitive here comes from the Go standard library
// (crypto/mlkem, crypto/mldsa, crypto/ecdh, crypto/ed25519, crypto/sha3, crypto/hkdf, crypto/aes,
// crypto/cipher, crypto/sha256, crypto/sha512); this package only composes them as spec/ says.
package core

import (
	"encoding/base64"
	"errors"
)

var errB64 = errors.New("pqs: bad base64url")

// B64 encodes b as unpadded base64url (RFC 4648 section 5).
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// b64Bad[c] is 1 for every byte outside the base64url alphabet. A table lookup instead of a chain of
// range comparisons keeps the alphabet check free of data-dependent branches: UnB64 also decodes
// secret seeds from keyset files, and timing/go found the branchy check leaking the character mix.
var b64Bad = func() (t [256]byte) {
	for i := range t {
		t[i] = 1
	}
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
		t[c] = 0
	}
	return t
}()

// UnB64 decodes canonical unpadded base64url. It rejects padding, whitespace (which encoding/base64
// would otherwise skip), characters outside the alphabet and non-zero trailing bits
// (spec/envelope.md section 4).
func UnB64(s string) ([]byte, error) {
	var bad byte
	for i := 0; i < len(s); i++ {
		bad |= b64Bad[s[i]]
	}
	if bad != 0 {
		return nil, errB64
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errB64
	}
	if B64(b) != s {
		return nil, errB64
	}
	return b, nil
}
