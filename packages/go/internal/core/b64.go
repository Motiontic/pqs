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

// inRange is 1 when lo <= c <= hi, else 0, computed without branches or table lookups.
func inRange(c, lo, hi int32) int32 { return int32(uint32((lo-1-c)&(c-hi-1)) >> 31) }

// b64urlChar is 1 for a base64url alphabet byte. UnB64 also decodes secret seeds from keyset files,
// so the alphabet check must not branch on the data (timing/go measured the old chain of range
// comparisons leaking the character mix) nor index a table by it (cache lines).
func b64urlChar(b byte) int32 {
	c := int32(b)
	return inRange(c, 'A', 'Z') | inRange(c, 'a', 'z') | inRange(c, '0', '9') | inRange(c, '-', '-') | inRange(c, '_', '_')
}

// UnB64 decodes canonical unpadded base64url. It rejects padding, whitespace (which encoding/base64
// would otherwise skip), characters outside the alphabet and non-zero trailing bits
// (spec/envelope.md section 4).
func UnB64(s string) ([]byte, error) {
	ok := int32(1)
	for i := 0; i < len(s); i++ {
		ok &= b64urlChar(s[i])
	}
	if ok != 1 {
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
