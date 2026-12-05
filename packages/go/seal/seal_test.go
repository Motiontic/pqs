package seal

import (
	"bytes"
	"errors"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

func newSealKS(t *testing.T) *keyset.Keyset {
	t.Helper()
	fipstest.SkipDefaultSeal(t)
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestRoundTrip(t *testing.T) {
	ks := newSealKS(t)
	for _, pt := range [][]byte{nil, {}, []byte("x"), bytes.Repeat([]byte("pql"), 40000)} {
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
	if _, err := Open(keyset.Public(ks), env); err != pql.ErrOpen {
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
		if pt, err := Open(ks, bad); err != pql.ErrOpen || pt != nil {
			t.Fatalf("flip at byte %d: want ErrOpen, got %v", i, err)
		}
	}
	for _, n := range []int{0, 1, 1194, len(env) - 1} {
		if _, err := Open(ks, env[:n]); err != pql.ErrOpen {
			t.Fatalf("truncated to %d: %v", n, err)
		}
	}
	if _, err := Open(ks, append(append([]byte(nil), env...), 0)); err != pql.ErrOpen {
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
	if _, err := Open(ks, oldEnv); err != pql.ErrOpen {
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
	if _, err := Seal(sig, []byte("x")); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("sign keyset sealed: %v", err)
	}
	if _, err := Seal(nil, []byte("x")); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("nil keyset sealed: %v", err)
	}
	if _, err := Open(nil, nil); err != pql.ErrOpen {
		t.Fatal("nil keyset opened")
	}
	other := newSealKS(t)
	env, _ := Seal(newSealKS(t), []byte("x"))
	if _, err := Open(other, env); err != pql.ErrOpen {
		t.Fatal("wrong key opened")
	}
	for _, s := range []string{"", "pql1.", "pql1.AA==", "PQL1.AAAA", "pql1.AA AA", "pql1.AA\nAA"} {
		if _, err := OpenText(other, s); err != pql.ErrOpen {
			t.Fatalf("text %q: %v", s, err)
		}
	}
}

// PQL-HIGH and PQL-CNSA envelopes: suite-specific lengths, public-keyset seal, round trip.
func TestSuitesRoundTrip(t *testing.T) {
	minLen := map[keyset.Suite]int{keyset.SuiteDefault: 1195, keyset.SuiteHigh: 1740, keyset.SuiteCNSA: 1643}
	for s, n := range minLen {
		t.Run(s.String(), func(t *testing.T) {
			fipstest.SkipSeal(t, s)
			ks, err := keyset.Create(keyset.Seal, keyset.WithSuite(s))
			if err != nil {
				t.Fatal(err)
			}
			for _, pt := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("q"), 5000)} {
				env, err := Seal(keyset.Public(ks), pt)
				if err != nil {
					t.Fatal(err)
				}
				if len(env) != n+len(pt) || env[5] != 0 || env[6] != byte(s) {
					t.Fatalf("length %d / suite bytes %x", len(env), env[5:7])
				}
				if got, err := Open(ks, env); err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("open: %v", err)
				}
				if _, err := Open(ks, env[:n-1]); err != pql.ErrOpen {
					t.Fatal("below suite minimum opened")
				}
			}
		})
	}
}

// Migration DEFAULT -> HIGH: add a PQL-HIGH key, promote it. New envelopes are PQL-HIGH, old
// PQL-DEFAULT envelopes still open. Rewriting the suite id of either never opens.
func TestMixedSuiteRotation(t *testing.T) {
	ks := newSealKS(t)
	old, err := Seal(ks, []byte("old data"))
	if err != nil {
		t.Fatal(err)
	}
	kid, err := keyset.Add(ks, keyset.WithSuite(keyset.SuiteHigh))
	if err != nil {
		t.Fatal(err)
	}
	if err := keyset.Promote(ks, kid); err != nil {
		t.Fatal(err)
	}
	b, _ := keyset.MarshalSecret(ks)
	ks, err = keyset.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := Seal(ks, []byte("new data"))
	if err != nil {
		t.Fatal(err)
	}
	if fresh[6] != 0x02 || len(fresh) != 1740+8 {
		t.Fatalf("new envelope suite 0x%02x len %d", fresh[6], len(fresh))
	}
	for _, env := range [][]byte{old, fresh} {
		if _, err := Open(ks, env); err != nil {
			t.Fatalf("open: %v", err)
		}
		for _, sid := range []byte{0x00, 0x01, 0x02, 0x03, 0xFF} {
			if sid == env[6] {
				continue
			}
			bad := append([]byte(nil), env...)
			bad[6] = sid
			if pt, err := Open(ks, bad); err != pql.ErrOpen || pt != nil {
				t.Fatalf("suite 0x%02x -> 0x%02x opened", env[6], sid)
			}
		}
	}
}
