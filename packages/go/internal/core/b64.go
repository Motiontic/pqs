// Package core is the PQL v0 composition layer shared by keyset, seal and sign. It is internal:
// nothing outside this module can import it, so its explicit-randomness entry points (used by the
// spec vectors, spec/envelope.md section 6) are not part of the public API.
//
// PQL never implements primitive math. Every primitive here comes from the Go standard library
// (crypto/mlkem, crypto/mldsa, crypto/ecdh, crypto/ed25519, crypto/sha3, crypto/hkdf, crypto/aes,
// crypto/cipher, crypto/sha256, crypto/sha512); this package only composes them as spec/ says.
package core

import (
	"encoding/base64"
	"errors"
)

var errB64 = errors.New("pql: bad base64url")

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

// b64urlValue is the 6-bit value of a base64url alphabet byte (0 for anything else; b64urlChar
// says whether it was valid), computed with masks instead of branches or a lookup table.
func b64urlValue(b byte) uint32 {
	c := int32(b)
	v := (-inRange(c, 'A', 'Z') & (c - 'A')) |
		(-inRange(c, 'a', 'z') & (c - 'a' + 26)) |
		(-inRange(c, '0', '9') & (c - '0' + 52)) |
		(-inRange(c, '-', '-') & 62) |
		(-inRange(c, '_', '_') & 63)
	return uint32(v) & 0x3f
}

// UnB64 decodes canonical unpadded base64url. It rejects padding, whitespace, characters outside
// the alphabet and non-zero trailing bits (spec/envelope.md section 4).
//
// It does not use encoding/base64: that decoder indexes a table by each input byte and branches on
// it, and UnB64 also decodes secret seeds from keyset files (timing/go measured the leak). Here the
// only branches are on the input length, which is public; validity is collected without branching
// and checked once at the end.
func UnB64(s string) ([]byte, error) {
	n := len(s)
	if n%4 == 1 {
		return nil, errB64
	}
	// Same value as n*3/4, but no intermediate exceeds n, so it cannot overflow (spec/limits.md).
	out := make([]byte, n/4*3+(n%4)*3/4)
	ok := int32(1)
	var acc uint32
	bits, j := 0, 0
	for i := 0; i < n; i++ {
		ok &= b64urlChar(s[i])
		acc = acc<<6 | b64urlValue(s[i])
		bits += 6
		if bits >= 8 {
			bits -= 8
			out[j] = byte(acc >> bits)
			j++
		}
	}
	// Canonical form: the 0, 2 or 4 bits left over must be zero. (rem-1)>>31 is 1 only for rem == 0.
	rem := acc & (1<<bits - 1)
	ok &= int32((rem - 1) >> 31)
	if ok != 1 {
		return nil, errB64
	}
	return out, nil
}
