package sign

import (
	"errors"
	"testing"

	pqs "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

func newSignKS(t *testing.T) *keyset.Keyset {
	t.Helper()
	ks, err := keyset.Create(keyset.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestSignVerify(t *testing.T) {
	ks := newSignKS(t)
	msg := []byte("release v0.1.0 sha256=...")
	sig, err := Sign(ks, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 3388 {
		t.Fatalf("signature length %d", len(sig))
	}
	if err := Verify(ks, msg, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(keyset.Public(ks), msg, sig); err != nil {
		t.Fatalf("public keyset: %v", err)
	}
	text, err := SignText(ks, msg)
	if err != nil || VerifyText(keyset.Public(ks), msg, text) != nil {
		t.Fatalf("text: %v", err)
	}
	if err := Verify(ks, []byte("release v0.1.1"), sig); err != pqs.ErrVerify {
		t.Fatal("edited message verified")
	}
	if _, err := Sign(keyset.Public(ks), msg); !errors.Is(err, pqs.ErrKeyset) {
		t.Fatalf("public keyset signed: %v", err)
	}
}

func TestEveryByteIsChecked(t *testing.T) {
	ks := newSignKS(t)
	msg := []byte("m")
	sig, err := Sign(ks, msg)
	if err != nil {
		t.Fatal(err)
	}
	// Every header byte, the first and last bytes of each half.
	positions := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1000, 3323, 3324, 3350, 3387}
	for _, i := range positions {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x80
		if err := Verify(ks, msg, bad); err != pqs.ErrVerify {
			t.Fatalf("flip at %d verified: %v", i, err)
		}
	}
	for _, n := range []int{0, 15, 3324, 3387} {
		if err := Verify(ks, msg, sig[:n]); err != pqs.ErrVerify {
			t.Fatalf("truncated %d verified", n)
		}
	}
	// A half from another key: both halves are always checked.
	other, _ := Sign(newSignKS(t), msg)
	mixed := append(append([]byte(nil), sig[:3324]...), other[3324:]...)
	if err := Verify(ks, msg, mixed); err != pqs.ErrVerify {
		t.Fatal("mixed Ed25519 half verified")
	}
	mixed = append(append(append([]byte(nil), sig[:15]...), other[15:3324]...), sig[3324:]...)
	if err := Verify(ks, msg, mixed); err != pqs.ErrVerify {
		t.Fatal("mixed ML-DSA half verified")
	}
}

func TestRotationAndPurpose(t *testing.T) {
	ks := newSignKS(t)
	old, _ := Sign(ks, []byte("a"))
	kid, _ := keyset.Add(ks)
	if err := keyset.Promote(ks, kid); err != nil {
		t.Fatal(err)
	}
	if err := keyset.Retire(ks, ks.Keys[0].KidHex()); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ks, []byte("a"), old); err != nil {
		t.Fatalf("retired key must still verify: %v", err)
	}
	seal, _ := keyset.Create(keyset.Seal)
	if err := Verify(seal, []byte("a"), old); err != pqs.ErrVerify {
		t.Fatal("seal keyset verified")
	}
	if _, err := Sign(seal, []byte("a")); !errors.Is(err, pqs.ErrKeyset) {
		t.Fatal("seal keyset signed")
	}
	for _, s := range []string{"", "pqsg.", "PQSG.AAAA", "pqs1.AAAA"} {
		if err := VerifyText(ks, []byte("a"), s); err != pqs.ErrVerify {
			t.Fatalf("text %q: %v", s, err)
		}
	}
}
