package core

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
)

// X-Wing (ML-KEM-768 + X25519), spec/suites.md section 2.
const (
	XWingSeedLen = 32
	XWingPKLen   = 1216
	XWingCTLen   = 1120
	MLKEMPKLen   = 1184
	MLKEMCTLen   = 1088
	X25519Len    = 32
	SharedLen    = 32
)

var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c} // "\./" || "/^\"

var errXWing = errors.New("pql: x-wing failure")

// XWingPublic is a parsed X-Wing public key.
type XWingPublic struct {
	ek  *mlkem.EncapsulationKey768
	pkX *ecdh.PublicKey
	raw []byte
}

// XWingPrivate is an X-Wing secret key expanded from its 32-byte seed.
// The key material sits behind one more pointer (the embedded *xwingPrivate): a XWingPrivate held by value in
// an unexported field prints, through reflection, only that pointer (see redact.go).
type XWingPrivate struct{ *xwingPrivate }

type xwingPrivate struct {
	dk  *mlkem.DecapsulationKey768
	skX *ecdh.PrivateKey
	pub *XWingPublic
}

// XWingFromSeed runs X-Wing KeyGen(seed).
func XWingFromSeed(seed []byte) (*XWingPrivate, error) {
	if len(seed) != XWingSeedLen {
		return nil, errXWing
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	defer clear(expanded) // the engine keys below hold their own copies
	dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, errXWing
	}
	skX, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, errXWing
	}
	ek := dk.EncapsulationKey()
	raw := append(append(make([]byte, 0, XWingPKLen), ek.Bytes()...), skX.PublicKey().Bytes()...)
	return &XWingPrivate{&xwingPrivate{dk: dk, skX: skX, pub: &XWingPublic{ek: ek, pkX: skX.PublicKey(), raw: raw}}}, nil
}

// ParseXWingPublic parses a 1216-byte X-Wing public key.
func ParseXWingPublic(pk []byte) (*XWingPublic, error) {
	if len(pk) != XWingPKLen {
		return nil, errXWing
	}
	ek, err := mlkem.NewEncapsulationKey768(pk[:MLKEMPKLen])
	if err != nil {
		return nil, errXWing
	}
	pkX, err := ecdh.X25519().NewPublicKey(pk[MLKEMPKLen:])
	if err != nil {
		return nil, errXWing
	}
	return &XWingPublic{ek: ek, pkX: pkX, raw: append([]byte(nil), pk...)}, nil
}

// Public returns the X-Wing public key of x.
func (x *XWingPrivate) Public() *XWingPublic { return x.pub }

// Bytes returns the 1216-byte encoding.
func (p *XWingPublic) Bytes() []byte { return append([]byte(nil), p.raw...) }

func combine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// Encaps runs X-Wing Encaps(pk) with engine randomness. It returns (ct, ss).
func (p *XWingPublic) Encaps() (ct, ss []byte, err error) {
	ssM, ctM := p.ek.Encapsulate()
	ekX, err := ecdh.X25519().GenerateKey(nil) // nil: the engine's own secure randomness
	if err != nil {
		clear(ssM)
		return nil, nil, errXWing
	}
	ssX, err := ekX.ECDH(p.pkX)
	if err != nil {
		clear(ssM)
		return nil, nil, errXWing
	}
	ctX := ekX.PublicKey().Bytes()
	ct = append(append(make([]byte, 0, XWingCTLen), ctM...), ctX...)
	ss = combine(ssM, ssX, ctX, p.pkX.Bytes())
	clear(ssM)
	clear(ssX)
	return ct, ss, nil
}

// Decaps runs X-Wing Decaps(seed, ct). ML-KEM uses implicit rejection; only a wrong length or an
// all-zero X25519 output errors.
func (x *XWingPrivate) Decaps(ct []byte) ([]byte, error) {
	if len(ct) != XWingCTLen {
		return nil, errXWing
	}
	ssM, err := x.dk.Decapsulate(ct[:MLKEMCTLen])
	if err != nil {
		return nil, errXWing
	}
	defer clear(ssM)
	ctX := ct[MLKEMCTLen:]
	peer, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, errXWing
	}
	ssX, err := x.skX.ECDH(peer)
	if err != nil {
		return nil, errXWing
	}
	defer clear(ssX)
	return combine(ssM, ssX, ctX, x.pub.pkX.Bytes()), nil
}
