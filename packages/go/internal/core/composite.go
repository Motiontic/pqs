package core

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
)

// Composite ML-DSA-65 + Ed25519 (id-MLDSA65-Ed25519-SHA512, RFC 10073), spec/suites.md section 3.
const (
	CompositeSeedLen = 64
	MLDSA65PKLen     = 1952
	MLDSA65SigLen    = 3309
	Ed25519PKLen     = 32
	Ed25519SigLen    = 64
	CompositePKLen   = MLDSA65PKLen + Ed25519PKLen   // 1984
	CompositeSigLen  = MLDSA65SigLen + Ed25519SigLen // 3373
	TokenSeedLen     = 32
)

var (
	compositePrefix = []byte("CompositeAlgorithmSignatures2025")
	compositeLabel  = "COMPSIG-MLDSA65-Ed25519-SHA512"
	errComposite    = errors.New("pql: composite key failure")
)

// CompositePrivate is a composite signing key expanded from its 64-byte secret.
type CompositePrivate struct {
	skD *mldsa.PrivateKey
	skE ed25519.PrivateKey
	pub *CompositePublic
}

// CompositePublic is a parsed composite public key.
type CompositePublic struct {
	pkD *mldsa.PublicKey
	pkE ed25519.PublicKey
	raw []byte
}

// CompositeFromSeed expands sk = ML-DSA-65 seed (32) || Ed25519 seed (32).
func CompositeFromSeed(seed []byte) (*CompositePrivate, error) {
	if len(seed) != CompositeSeedLen {
		return nil, errComposite
	}
	skD, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:32])
	if err != nil {
		return nil, errComposite
	}
	skE := ed25519.NewKeyFromSeed(seed[32:])
	pkE := skE.Public().(ed25519.PublicKey)
	raw := append(append(make([]byte, 0, CompositePKLen), skD.PublicKey().Bytes()...), pkE...)
	return &CompositePrivate{skD: skD, skE: skE, pub: &CompositePublic{pkD: skD.PublicKey(), pkE: pkE, raw: raw}}, nil
}

// ParseCompositePublic parses a 1984-byte composite public key.
func ParseCompositePublic(pk []byte) (*CompositePublic, error) {
	if len(pk) != CompositePKLen {
		return nil, errComposite
	}
	pkD, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:MLDSA65PKLen])
	if err != nil {
		return nil, errComposite
	}
	pkE := ed25519.PublicKey(append([]byte(nil), pk[MLDSA65PKLen:]...))
	return &CompositePublic{pkD: pkD, pkE: pkE, raw: append([]byte(nil), pk...)}, nil
}

// Public returns the composite public key.
func (c *CompositePrivate) Public() *CompositePublic { return c.pub }

// Bytes returns the 1984-byte encoding.
func (p *CompositePublic) Bytes() []byte { return append([]byte(nil), p.raw...) }

// CompositeMessage builds M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M).
func CompositeMessage(ctx, msg []byte) ([]byte, error) {
	return compositeMessage(compositeLabel, ctx, msg)
}

// compositeMessage builds M' for the given composite label (RFC 10073).
func compositeMessage(label string, ctx, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errComposite
	}
	h := sha512.Sum512(msg)
	out := make([]byte, 0, len(compositePrefix)+len(label)+1+len(ctx)+len(h))
	out = append(out, compositePrefix...)
	out = append(out, label...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	return append(out, h[:]...), nil
}

// Sign returns sig_D || sig_E over M' (hedged ML-DSA, pure Ed25519).
func (c *CompositePrivate) Sign(ctx, msg []byte) ([]byte, error) {
	mp, err := CompositeMessage(ctx, msg)
	if err != nil {
		return nil, err
	}
	sigD, err := c.skD.Sign(nil, mp, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, errComposite
	}
	sigE := ed25519.Sign(c.skE, mp)
	return append(append(make([]byte, 0, CompositeSigLen), sigD...), sigE...), nil
}

// Verify reports whether sig is a valid composite signature. Both components are always
// evaluated; the result is the AND of the two.
func (p *CompositePublic) Verify(ctx, msg, sig []byte) bool {
	if len(sig) != CompositeSigLen {
		return false
	}
	mp, err := CompositeMessage(ctx, msg)
	if err != nil {
		return false
	}
	okD := mldsa.Verify(p.pkD, mp, sig[:MLDSA65SigLen], &mldsa.Options{Context: compositeLabel}) == nil
	okE := ed25519.Verify(p.pkE, mp, sig[MLDSA65SigLen:])
	return okD && okE
}

// TokenFromSeed expands a 32-byte ML-DSA-65 token seed and returns the private key and the
// 1952-byte public key (spec/suites.md section 4). Token issue/check live in the tokens module.
func TokenFromSeed(seed []byte) (*mldsa.PrivateKey, []byte, error) {
	if len(seed) != TokenSeedLen {
		return nil, nil, errComposite
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, nil, errComposite
	}
	return sk, sk.PublicKey().Bytes(), nil
}

// ParseTokenPublic parses a 1952-byte ML-DSA-65 public key.
func ParseTokenPublic(pk []byte) (*mldsa.PublicKey, error) {
	if len(pk) != MLDSA65PKLen {
		return nil, errComposite
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk)
	if err != nil {
		return nil, errComposite
	}
	return k, nil
}
