package core

// PQL-HIGH (0x0002) and PQL-CNSA (0x0003), spec/suites.md sections 6-8. Every primitive is the Go
// standard library (crypto/mlkem 1024, crypto/mldsa MLDSA87, crypto/ecdh P384, crypto/ecdsa P384,
// crypto/sha3, crypto/sha512); this file only composes them as the spec says.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"math/big"
)

// Sizes (spec/suites.md section 8).
const (
	P384ScalarLen    = 48
	P384PointLen     = 97
	P384SigLen       = 96 // IEEE P1363 r || s
	MLKEM1024SeedLen = 64
	MLKEM1024PKLen   = 1568
	MLKEM1024CTLen   = 1568
	MLDSA87SeedLen   = 32
	MLDSA87PKLen     = 2592
	MLDSA87SigLen    = 4627

	HighKEMSecretLen     = MLKEM1024SeedLen + P384ScalarLen // 112
	HighKEMPKLen         = MLKEM1024PKLen + P384PointLen    // 1665
	HighKEMCTLen         = MLKEM1024CTLen + P384PointLen    // 1665
	Composite87SecretLen = MLDSA87SeedLen + P384ScalarLen   // 80
	Composite87PKLen     = MLDSA87PKLen + P384PointLen      // 2689
	Composite87SigLen    = MLDSA87SigLen + P384SigLen       // 4723
)

var (
	p384N, _         = hex.DecodeString("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")
	highKEMLabel     = []byte("PQL-HIGH MLKEM1024-P384")
	composite87Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	errSuite         = errors.New("pql: suite key failure")
	p384ScalarZero   = make([]byte, P384ScalarLen)
)

// ---------- P-384 encodings (section 6.1) ----------

// checkP384Scalar checks a private scalar on its bytes before any engine sees it: 48 bytes,
// big-endian, 1 <= d < n. Engines differ on out-of-range scalars, so PQL never relies on them.
func checkP384Scalar(d []byte) error {
	if len(d) != P384ScalarLen || bytes.Equal(d, p384ScalarZero) || bytes.Compare(d, p384N) >= 0 {
		return errSuite
	}
	return nil
}

// checkP384Point checks the SEC1 uncompressed form: 97 bytes, first byte 0x04. Compressed
// (0x02/0x03) and hybrid (0x06/0x07) forms are rejected here even if an engine would take them;
// the engine checks that the point is on the curve.
func checkP384Point(p []byte) error {
	if len(p) != P384PointLen || p[0] != 0x04 {
		return errSuite
	}
	return nil
}

func p384ECDHPrivate(d []byte) (*ecdh.PrivateKey, error) {
	if checkP384Scalar(d) != nil {
		return nil, errSuite
	}
	k, err := ecdh.P384().NewPrivateKey(d)
	if err != nil {
		return nil, errSuite
	}
	return k, nil
}

func p384ECDHPublic(p []byte) (*ecdh.PublicKey, error) {
	if checkP384Point(p) != nil {
		return nil, errSuite
	}
	k, err := ecdh.P384().NewPublicKey(p)
	if err != nil {
		return nil, errSuite
	}
	return k, nil
}

// ---------- PQL-HIGH seal: MLKEM1024-P384 hybrid KEM (section 6.2) ----------

// HighKEMPublic is a parsed PQL-HIGH seal public key: ML-KEM-1024 ek (1568) || P-384 point (97).
type HighKEMPublic struct {
	ek  *mlkem.EncapsulationKey1024
	pkE *ecdh.PublicKey
	raw []byte
}

// HighKEMPrivate is a PQL-HIGH seal secret key: ML-KEM-1024 seed d || z (64) || P-384 scalar (48).
// The key material sits behind one more pointer (the embedded *highKEMPrivate): a HighKEMPrivate held by value in
// an unexported field prints, through reflection, only that pointer (see redact.go).
type HighKEMPrivate struct{ *highKEMPrivate }

type highKEMPrivate struct {
	dk  *mlkem.DecapsulationKey1024
	skE *ecdh.PrivateKey
	pub *HighKEMPublic
}

// HighKEMFromSecret expands a 112-byte PQL-HIGH seal secret.
func HighKEMFromSecret(secret []byte) (*HighKEMPrivate, error) {
	if len(secret) != HighKEMSecretLen {
		return nil, errSuite
	}
	skE, err := p384ECDHPrivate(secret[MLKEM1024SeedLen:])
	if err != nil {
		return nil, errSuite
	}
	dk, err := mlkem.NewDecapsulationKey1024(secret[:MLKEM1024SeedLen])
	if err != nil {
		return nil, errSuite
	}
	ek := dk.EncapsulationKey()
	raw := append(append(make([]byte, 0, HighKEMPKLen), ek.Bytes()...), skE.PublicKey().Bytes()...)
	return &HighKEMPrivate{&highKEMPrivate{dk: dk, skE: skE, pub: &HighKEMPublic{ek: ek, pkE: skE.PublicKey(), raw: raw}}}, nil
}

// ParseHighKEMPublic parses a 1665-byte PQL-HIGH seal public key.
func ParseHighKEMPublic(pk []byte) (*HighKEMPublic, error) {
	if len(pk) != HighKEMPKLen {
		return nil, errSuite
	}
	ek, err := mlkem.NewEncapsulationKey1024(pk[:MLKEM1024PKLen])
	if err != nil {
		return nil, errSuite
	}
	pkE, err := p384ECDHPublic(pk[MLKEM1024PKLen:])
	if err != nil {
		return nil, errSuite
	}
	return &HighKEMPublic{ek: ek, pkE: pkE, raw: append([]byte(nil), pk...)}, nil
}

// Bytes returns the 1665-byte encoding.
func (p *HighKEMPublic) Bytes() []byte { return append([]byte(nil), p.raw...) }

func highCombine(ssM, ssE, ctE, pkE []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssE)
	h.Write(ctE)
	h.Write(pkE)
	h.Write(highKEMLabel)
	return h.Sum(nil)
}

// Encaps returns (ct_M || ct_E, ss) with engine randomness.
func (p *HighKEMPublic) Encaps() (ct, ss []byte, err error) {
	ssM, ctM := p.ek.Encapsulate()
	defer clear(ssM)
	e, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, errSuite
	}
	ssE, err := e.ECDH(p.pkE)
	if err != nil {
		return nil, nil, errSuite
	}
	defer clear(ssE)
	ctE := e.PublicKey().Bytes()
	ct = append(append(make([]byte, 0, HighKEMCTLen), ctM...), ctE...)
	return ct, highCombine(ssM, ssE, ctE, p.pkE.Bytes()), nil
}

// Decaps recomputes ss from a 1665-byte ciphertext. ML-KEM uses implicit rejection; a P-384 point
// that is not uncompressed or not on the curve is an error.
func (x *HighKEMPrivate) Decaps(ct []byte) ([]byte, error) {
	if len(ct) != HighKEMCTLen {
		return nil, errSuite
	}
	ssM, err := x.dk.Decapsulate(ct[:MLKEM1024CTLen])
	if err != nil {
		return nil, errSuite
	}
	defer clear(ssM)
	ctE := ct[MLKEM1024CTLen:]
	peer, err := p384ECDHPublic(ctE)
	if err != nil {
		return nil, errSuite
	}
	ssE, err := x.skE.ECDH(peer)
	if err != nil {
		return nil, errSuite
	}
	defer clear(ssE)
	return highCombine(ssM, ssE, ctE, x.pub.pkE.Bytes()), nil
}

// ---------- PQL-CNSA seal: ML-KEM-1024 (section 7.1) ----------

// CNSAKEMPublic is a 1568-byte ML-KEM-1024 encapsulation key.
type CNSAKEMPublic struct {
	ek  *mlkem.EncapsulationKey1024
	raw []byte
}

// CNSAKEMPrivate is an ML-KEM-1024 key from its 64-byte seed d || z.
// The key material sits behind one more pointer (the embedded *cnsaKEMPrivate): a CNSAKEMPrivate held by value in
// an unexported field prints, through reflection, only that pointer (see redact.go).
type CNSAKEMPrivate struct{ *cnsaKEMPrivate }

type cnsaKEMPrivate struct {
	dk  *mlkem.DecapsulationKey1024
	pub *CNSAKEMPublic
}

// CNSAKEMFromSecret expands a 64-byte ML-KEM-1024 seed.
func CNSAKEMFromSecret(secret []byte) (*CNSAKEMPrivate, error) {
	if len(secret) != MLKEM1024SeedLen {
		return nil, errSuite
	}
	dk, err := mlkem.NewDecapsulationKey1024(secret)
	if err != nil {
		return nil, errSuite
	}
	ek := dk.EncapsulationKey()
	return &CNSAKEMPrivate{&cnsaKEMPrivate{dk: dk, pub: &CNSAKEMPublic{ek: ek, raw: ek.Bytes()}}}, nil
}

// ParseCNSAKEMPublic parses a 1568-byte ML-KEM-1024 encapsulation key.
func ParseCNSAKEMPublic(pk []byte) (*CNSAKEMPublic, error) {
	if len(pk) != MLKEM1024PKLen {
		return nil, errSuite
	}
	ek, err := mlkem.NewEncapsulationKey1024(pk)
	if err != nil {
		return nil, errSuite
	}
	return &CNSAKEMPublic{ek: ek, raw: append([]byte(nil), pk...)}, nil
}

// Bytes returns the 1568-byte encoding.
func (p *CNSAKEMPublic) Bytes() []byte { return append([]byte(nil), p.raw...) }

// Encaps returns (ct, ss); ss is the ML-KEM-1024 shared secret unchanged.
func (p *CNSAKEMPublic) Encaps() (ct, ss []byte, err error) {
	ss, ct = p.ek.Encapsulate()
	return ct, ss, nil
}

// Decaps decapsulates a 1568-byte ciphertext (implicit rejection).
func (x *CNSAKEMPrivate) Decaps(ct []byte) ([]byte, error) {
	if len(ct) != MLKEM1024CTLen {
		return nil, errSuite
	}
	ss, err := x.dk.Decapsulate(ct)
	if err != nil {
		return nil, errSuite
	}
	return ss, nil
}

// ---------- PQL-HIGH sign: composite ML-DSA-87 + ECDSA-P384-SHA512 (section 6.3) ----------

// Composite87Private is a PQL-HIGH sign key: ML-DSA-87 seed (32) || P-384 scalar (48).
// The key material sits behind one more pointer (the embedded *composite87Private): a Composite87Private held by value in
// an unexported field prints, through reflection, only that pointer (see redact.go).
type Composite87Private struct{ *composite87Private }

type composite87Private struct {
	skD *mldsa.PrivateKey
	skE *ecdsa.PrivateKey
	pub *Composite87Public
}

// Composite87Public is a PQL-HIGH sign public key: ML-DSA-87 (2592) || P-384 point (97).
type Composite87Public struct {
	pkD *mldsa.PublicKey
	pkE *ecdsa.PublicKey
	raw []byte
}

// Composite87FromSecret expands an 80-byte PQL-HIGH sign secret.
func Composite87FromSecret(secret []byte) (*Composite87Private, error) {
	if len(secret) != Composite87SecretLen || checkP384Scalar(secret[MLDSA87SeedLen:]) != nil {
		return nil, errSuite
	}
	skD, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), secret[:MLDSA87SeedLen])
	if err != nil {
		return nil, errSuite
	}
	skE, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), secret[MLDSA87SeedLen:])
	if err != nil {
		return nil, errSuite
	}
	pkE, err := skE.PublicKey.Bytes()
	if err != nil {
		return nil, errSuite
	}
	raw := append(append(make([]byte, 0, Composite87PKLen), skD.PublicKey().Bytes()...), pkE...)
	return &Composite87Private{&composite87Private{skD: skD, skE: skE, pub: &Composite87Public{pkD: skD.PublicKey(), pkE: &skE.PublicKey, raw: raw}}}, nil
}

// ParseComposite87Public parses a 2689-byte PQL-HIGH sign public key.
func ParseComposite87Public(pk []byte) (*Composite87Public, error) {
	if len(pk) != Composite87PKLen || checkP384Point(pk[MLDSA87PKLen:]) != nil {
		return nil, errSuite
	}
	pkD, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk[:MLDSA87PKLen])
	if err != nil {
		return nil, errSuite
	}
	pkE, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pk[MLDSA87PKLen:])
	if err != nil {
		return nil, errSuite
	}
	return &Composite87Public{pkD: pkD, pkE: pkE, raw: append([]byte(nil), pk...)}, nil
}

// Public returns the public key.
func (c *Composite87Private) Public() *Composite87Public { return c.pub }

// Bytes returns the 2689-byte encoding.
func (p *Composite87Public) Bytes() []byte { return append([]byte(nil), p.raw...) }

// Composite87Message builds M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M) with the
// PQL-HIGH label.
func Composite87Message(ctx, msg []byte) ([]byte, error) {
	return compositeMessage(composite87Label, ctx, msg)
}

// Sign returns sig_D (ML-DSA-87, context = Label, hedged) || r || s (ECDSA-P384 over SHA-512(M')).
func (c *Composite87Private) Sign(ctx, msg []byte) ([]byte, error) {
	mp, err := Composite87Message(ctx, msg)
	if err != nil {
		return nil, err
	}
	sigD, err := c.skD.Sign(nil, mp, &mldsa.Options{Context: composite87Label})
	if err != nil {
		return nil, errSuite
	}
	h := sha512.Sum512(mp)
	r, s, err := ecdsa.Sign(rand.Reader, c.skE, h[:])
	if err != nil {
		return nil, errSuite
	}
	out := make([]byte, Composite87SigLen)
	copy(out, sigD)
	r.FillBytes(out[MLDSA87SigLen : MLDSA87SigLen+P384ScalarLen])
	s.FillBytes(out[MLDSA87SigLen+P384ScalarLen:])
	return out, nil
}

// Verify reports whether sig is a valid PQL-HIGH composite signature. Both halves are always
// evaluated; the result is the AND of the two.
func (p *Composite87Public) Verify(ctx, msg, sig []byte) bool {
	if len(sig) != Composite87SigLen {
		return false
	}
	mp, err := Composite87Message(ctx, msg)
	if err != nil {
		return false
	}
	okD := mldsa.Verify(p.pkD, mp, sig[:MLDSA87SigLen], &mldsa.Options{Context: composite87Label}) == nil
	h := sha512.Sum512(mp)
	r := new(big.Int).SetBytes(sig[MLDSA87SigLen : MLDSA87SigLen+P384ScalarLen])
	s := new(big.Int).SetBytes(sig[MLDSA87SigLen+P384ScalarLen:])
	okE := ecdsa.Verify(p.pkE, h[:], r, s)
	return okD && okE
}

// ---------- PQL-CNSA sign: ML-DSA-87 (section 7.2) ----------

// MLDSA87Private is a PQL-CNSA sign key from its 32-byte seed.
// The key material sits behind one more pointer (the embedded *mldsa87Private): a MLDSA87Private held by value in
// an unexported field prints, through reflection, only that pointer (see redact.go).
type MLDSA87Private struct{ *mldsa87Private }

type mldsa87Private struct {
	sk  *mldsa.PrivateKey
	pub *MLDSA87Public
}

// MLDSA87Public is a 2592-byte ML-DSA-87 public key.
type MLDSA87Public struct {
	pk  *mldsa.PublicKey
	raw []byte
}

// MLDSA87FromSeed expands a 32-byte ML-DSA-87 seed.
func MLDSA87FromSeed(seed []byte) (*MLDSA87Private, error) {
	if len(seed) != MLDSA87SeedLen {
		return nil, errSuite
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, errSuite
	}
	return &MLDSA87Private{&mldsa87Private{sk: sk, pub: &MLDSA87Public{pk: sk.PublicKey(), raw: sk.PublicKey().Bytes()}}}, nil
}

// ParseMLDSA87Public parses a 2592-byte ML-DSA-87 public key.
func ParseMLDSA87Public(pk []byte) (*MLDSA87Public, error) {
	if len(pk) != MLDSA87PKLen {
		return nil, errSuite
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk)
	if err != nil {
		return nil, errSuite
	}
	return &MLDSA87Public{pk: k, raw: append([]byte(nil), pk...)}, nil
}

// Public returns the public key.
func (c *MLDSA87Private) Public() *MLDSA87Public { return c.pub }

// Bytes returns the 2592-byte encoding.
func (p *MLDSA87Public) Bytes() []byte { return append([]byte(nil), p.raw...) }

// Sign is pure ML-DSA-87 over the message with context = ctx (the signature header), hedged.
func (c *MLDSA87Private) Sign(ctx, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errSuite
	}
	sig, err := c.sk.Sign(nil, msg, &mldsa.Options{Context: string(ctx)})
	if err != nil {
		return nil, errSuite
	}
	return sig, nil
}

// Verify reports whether sig is a valid ML-DSA-87 signature of msg with context ctx.
func (p *MLDSA87Public) Verify(ctx, msg, sig []byte) bool {
	if len(sig) != MLDSA87SigLen || len(ctx) > 255 {
		return false
	}
	return mldsa.Verify(p.pk, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil
}
