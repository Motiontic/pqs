package seal

import (
	"bytes"
	"errors"
	"testing"

	pqs "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

func newSealKS(t *testing.T) *keyset.Keyset {
	t.Helper()
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestRoundTrip(t *testing.T) {
	ks := newSealKS(t)
	for _, pt := range [][]byte{nil, {}, []byte("x"), bytes.Repeat([]byte("pqs"), 40000)} {
		env, err := Seal(ks, pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(env) != 1195+len(pt) {
			t.Fatalf("envelope length %d", len(env))
		}
		got, err := Open(ks, env)
		if err != nil || !bytes.Equal(got, pt) || got == nil {
			t.Fatalf("open: %v", err)
		}
		text, err := SealText(ks, pt)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := OpenText(ks, text); err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("open text: %v", err)
		}
	}
	a, _ := Seal(ks, []byte("same"))
	b, _ := Seal(ks, []byte("same"))
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestPublicKeysetSealsButCannotOpen(t *testing.T) {
	ks := newSealKS(t)
	env, err := Seal(keyset.Public(ks), []byte("to the private holder"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(keyset.Public(ks), env); err != pqs.ErrOpen {
		t.Fatalf("public keyset opened: %v", err)
	}
	if got, err := Open(ks, env); err != nil || string(got) != "to the private holder" {
		t.Fatalf("private open: %v", err)
	}
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	ks := newSealKS(t)
	env, err := Seal(ks, []byte("sixteen byte msg"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range env {
		bad := append([]byte(nil), env...)
		bad[i] ^= 0x01
		if pt, err := Open(ks, bad); err != pqs.ErrOpen || pt != nil {
			t.Fatalf("flip at byte %d: want ErrOpen, got %v", i, err)
		}
	}
	for _, n := range []int{0, 1, 1194, len(env) - 1} {
		if _, err := Open(ks, env[:n]); err != pqs.ErrOpen {
			t.Fatalf("truncated to %d: %v", n, err)
		}
	}
	if _, err := Open(ks, append(append([]byte(nil), env...), 0)); err != pqs.ErrOpen {
		t.Fatal("trailing byte accepted")
	}
}

func TestRotation(t *testing.T) {
	ks := newSealKS(t)
	oldEnv, _ := Seal(ks, []byte("old"))
	kid, err := keyset.Add(ks)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyset.Promote(ks, kid); err != nil {
		t.Fatal(err)
	}
	newEnv, _ := Seal(ks, []byte("new"))
	if !bytes.Equal(newEnv[7:15], ks.Primary().Kid[:]) {
		t.Fatal("seal must use the new primary")
	}
	old := ks.Keys[0]
	if err := keyset.Retire(ks, old.KidHex()); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(ks, oldEnv); err != nil || string(got) != "old" {
		t.Fatalf("retired key must still open: %v", err)
	}
	ks.Keys = ks.Keys[1:] // removing the key is the only way to stop it opening
	if _, err := Open(ks, oldEnv); err != pqs.ErrOpen {
		t.Fatal("removed key still opens")
	}
	if got, err := Open(ks, newEnv); err != nil || string(got) != "new" {
		t.Fatalf("new: %v", err)
	}
}

func TestWrongInputs(t *testing.T) {
	sig, err := keyset.Create(keyset.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(sig, []byte("x")); !errors.Is(err, pqs.ErrKeyset) {
		t.Fatalf("sign keyset sealed: %v", err)
	}
	if _, err := Seal(nil, []byte("x")); !errors.Is(err, pqs.ErrKeyset) {
		t.Fatalf("nil keyset sealed: %v", err)
	}
	if _, err := Open(nil, nil); err != pqs.ErrOpen {
		t.Fatal("nil keyset opened")
	}
	other := newSealKS(t)
	env, _ := Seal(newSealKS(t), []byte("x"))
	if _, err := Open(other, env); err != pqs.ErrOpen {
		t.Fatal("wrong key opened")
	}
	for _, s := range []string{"", "pqs1.", "pqs1.AA==", "PQS1.AAAA", "pqs1.AA AA", "pqs1.AA\nAA"} {
		if _, err := OpenText(other, s); err != pqs.ErrOpen {
			t.Fatalf("text %q: %v", s, err)
		}
	}
}
