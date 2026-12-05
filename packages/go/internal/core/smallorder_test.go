package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
)

// Small-order Ed25519 public keys are refused at import, with either sign bit, whatever the
// engine would do; a fresh key is not.
func TestEd25519SmallOrderRefused(t *testing.T) {
	seed := make([]byte, CompositeSeedLen)
	rand.Read(seed)
	c, err := CompositeFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	good := c.Public().Bytes()
	if ed25519SmallOrder(good[MLDSA65PKLen:]) {
		t.Fatal("fresh key flagged")
	}
	if _, err := ParseCompositePublic(good); err != nil {
		t.Fatalf("fresh key refused: %v", err)
	}
	for i, e := range ed25519SmallOrderKeys {
		for _, top := range []byte{0x00, 0x80} {
			k := e
			k[31] |= top
			pk := append(append([]byte(nil), good[:MLDSA65PKLen]...), k[:]...)
			if _, err := ParseCompositePublic(pk); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "small order") {
				t.Errorf("entry %d top %#x: %v", i, top, err)
			}
			if _, err := KeyFromPublicSuite(PurposeSign, SuiteDefault, pk, StatusPrimary, time.Time{}); !errors.Is(err, pql.ErrKeyset) {
				t.Errorf("entry %d top %#x: key import: %v", i, top, err)
			}
			// A CompositePublic that bypassed the parser still never verifies.
			bypass := &CompositePublic{pkD: c.Public().pkD, pkE: k[:], raw: pk}
			if bypass.Verify([]byte("ctx"), []byte("m"), make([]byte, CompositeSigLen)) {
				t.Errorf("entry %d verified", i)
			}
		}
	}
}

// A public PQL-DEFAULT sign keyset whose Ed25519 half is replaced by 01 00..00 (kid recomputed so
// only the small order is wrong) does not load.
func TestKeysetWithSmallOrderEd25519DoesNotLoad(t *testing.T) {
	ks, err := CreateSuite(PurposeSign, SuiteDefault)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ks.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(b); err != nil {
		t.Fatal(err)
	}
	k := ks.Keys[0]
	pk := k.Public()
	bad := append(append([]byte(nil), pk[:MLDSA65PKLen]...), 1)
	bad = append(bad, make([]byte, 31)...)
	kid := Kid(SuiteDefault, PurposeSign, bad)
	s := strings.Replace(string(b), B64(pk), B64(bad), 1)
	s = strings.Replace(s, k.KidHex(), hex.EncodeToString(kid[:]), 1)
	if s == string(b) {
		t.Fatal("edit did not apply")
	}
	if _, err := Load([]byte(s)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("small-order Ed25519 keyset loaded: %v", err)
	}
}
