package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"strings"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// PQS1 envelope and PQSG signature layout (spec/envelope.md).
const (
	Version        = 0x00
	NonceLen       = 12
	TagLen         = 16
	CommitLen      = 32
	SealHeaderLen  = 4 + 1 + 2 + KidLen + XWingCTLen + NonceLen // 1147
	SealMinLen     = SealHeaderLen + TagLen + CommitLen         // 1195
	SigHeaderLen   = 4 + 1 + 2 + KidLen                         // 15
	SigLen         = SigHeaderLen + CompositeSigLen             // 3388
	SealTextPrefix = "pqs1."
	SigTextPrefix  = "pqsg."
)

var (
	magicSeal = [4]byte{'P', 'Q', 'S', '1'}
	magicSig  = [4]byte{'P', 'Q', 'S', 'G'}
	hkdfSalt  = []byte("PQS1 v0 seal")
)

// SealKeys derives (dek, commitment) from the X-Wing shared secret and the header (section 2).
func SealKeys(ss, header []byte) (dek, commitment []byte) {
	th := sha256.Sum256(header)
	var err error
	if dek, err = hkdf.Key(sha256.New, ss, hkdfSalt, "PQS1 dek"+string(th[:]), 32); err != nil {
		panic("pqs: hkdf") // unreachable: 32 bytes is far below the HKDF-SHA256 limit
	}
	if commitment, err = hkdf.Key(sha256.New, ss, hkdfSalt, "PQS1 commit"+string(th[:]), 32); err != nil {
		panic("pqs: hkdf")
	}
	return dek, commitment
}

func gcm(key []byte) cipher.AEAD {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic("pqs: aes key") // unreachable: key is always 32 bytes
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		panic("pqs: gcm")
	}
	return g
}

// SealPrimary seals plaintext to the keyset's primary key with fresh randomness.
func SealPrimary(ks *Keyset, plaintext []byte) ([]byte, error) {
	if ks == nil || ks.Purpose != PurposeSeal {
		return nil, errf("seal needs a seal keyset")
	}
	k := ks.Primary()
	if k == nil || k.SealPub == nil {
		return nil, errf("seal keyset has no primary key")
	}
	ct, ss, err := k.SealPub.Encaps()
	if err != nil {
		return nil, errf("x-wing encapsulation failed")
	}
	nonce := make([]byte, NonceLen)
	rand.Read(nonce)
	return SealWith(k, plaintext, ct, ss, nonce)
}

// SealWith builds an envelope from explicit encapsulation and nonce inputs. Production code reaches
// it only through SealPrimary; the spec vectors call it directly to inject the recorded inputs
// (spec/envelope.md section 6). It is in an internal package, so it is not part of the public API.
func SealWith(k *Key, plaintext, kemCT, ss, nonce []byte) ([]byte, error) {
	if len(kemCT) != XWingCTLen || len(ss) != SharedLen || len(nonce) != NonceLen {
		return nil, errf("bad seal inputs")
	}
	header := make([]byte, 0, SealHeaderLen+len(plaintext)+TagLen+CommitLen)
	header = append(header, magicSeal[:]...)
	header = append(header, Version)
	header = binary.BigEndian.AppendUint16(header, SuiteDefault)
	header = append(header, k.Kid[:]...)
	header = append(header, kemCT...)
	header = append(header, nonce...)
	dek, commitment := SealKeys(ss, header)
	aad := append([]byte(nil), header...) // AEAD: dst and additionalData must not overlap
	out := gcm(dek).Seal(header, nonce, plaintext, aad)
	return append(out, commitment...), nil
}

// Open opens an envelope. Every failure returns pqs.ErrOpen and no plaintext (section 3).
func Open(ks *Keyset, env []byte) ([]byte, error) {
	if ks == nil || ks.Purpose != PurposeSeal {
		return nil, pqs.ErrOpen
	}
	if len(env) < SealMinLen {
		return nil, pqs.ErrOpen
	}
	if [4]byte(env[:4]) != magicSeal || env[4] != Version {
		return nil, pqs.ErrOpen
	}
	if binary.BigEndian.Uint16(env[5:7]) != SuiteDefault {
		return nil, pqs.ErrOpen
	}
	k := ks.Find(env[7 : 7+KidLen])
	if k == nil || k.SealPriv == nil {
		return nil, pqs.ErrOpen
	}
	header := env[:SealHeaderLen]
	ss, err := k.SealPriv.Decaps(env[7+KidLen : 7+KidLen+XWingCTLen])
	if err != nil {
		return nil, pqs.ErrOpen
	}
	dek, commitment := SealKeys(ss, header)
	if subtle.ConstantTimeCompare(commitment, env[len(env)-CommitLen:]) != 1 {
		return nil, pqs.ErrOpen
	}
	nonce := header[SealHeaderLen-NonceLen:]
	pt, err := gcm(dek).Open(nil, nonce, env[SealHeaderLen:len(env)-CommitLen], header)
	if err != nil {
		return nil, pqs.ErrOpen
	}
	if pt == nil {
		pt = []byte{}
	}
	return pt, nil
}

// Sign produces a PQSG detached signature with the keyset's primary key.
func Sign(ks *Keyset, msg []byte) ([]byte, error) {
	if ks == nil || ks.Purpose != PurposeSign {
		return nil, errf("sign needs a sign keyset")
	}
	k := ks.Primary()
	if k == nil || k.SignPriv == nil {
		return nil, errf("sign keyset has no primary secret key")
	}
	header := make([]byte, 0, SigLen)
	header = append(header, magicSig[:]...)
	header = append(header, Version)
	header = binary.BigEndian.AppendUint16(header, SuiteDefault)
	header = append(header, k.Kid[:]...)
	sig, err := k.SignPriv.Sign(header, msg)
	if err != nil {
		return nil, errf("signing failed")
	}
	return append(header, sig...), nil
}

// Verify checks a PQSG signature. Every failure returns pqs.ErrVerify (section 5).
func Verify(ks *Keyset, msg, sig []byte) error {
	if ks == nil || ks.Purpose != PurposeSign || len(sig) != SigLen {
		return pqs.ErrVerify
	}
	if [4]byte(sig[:4]) != magicSig || sig[4] != Version || binary.BigEndian.Uint16(sig[5:7]) != SuiteDefault {
		return pqs.ErrVerify
	}
	k := ks.Find(sig[7:SigHeaderLen])
	if k == nil || k.SignPub == nil {
		return pqs.ErrVerify
	}
	if !k.SignPub.Verify(sig[:SigHeaderLen], msg, sig[SigHeaderLen:]) {
		return pqs.ErrVerify
	}
	return nil
}

// EncodeText returns prefix || base64url(b).
func EncodeText(prefix string, b []byte) string { return prefix + B64(b) }

// DecodeText parses a text form with the given (case-sensitive) prefix.
func DecodeText(prefix, s string) ([]byte, bool) {
	if !strings.HasPrefix(s, prefix) {
		return nil, false
	}
	b, err := UnB64(s[len(prefix):])
	if err != nil {
		return nil, false
	}
	return b, true
}
