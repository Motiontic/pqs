package seal

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// loadedKey builds a private seal keyset of suite s the way Load does (loading is allowed in FIPS
// mode; only creating, adding, sealing and opening non-CNSA seal keys is refused).
func loadedKey(t *testing.T, s core.Suite) *keyset.Keyset {
	t.Helper()
	n := map[core.Suite]int{core.SuiteDefault: core.XWingSeedLen, core.SuiteHigh: core.HighKEMSecretLen}[s]
	for range 8 {
		secret := make([]byte, n)
		rand.Read(secret)
		k, err := core.KeyFromSecretSuite(core.PurposeSeal, s, secret, core.StatusPrimary, time.Now().UTC().Truncate(time.Second))
		if err == nil {
			return &keyset.Keyset{Purpose: keyset.Seal, Keys: []*keyset.Key{k}}
		}
	}
	t.Fatal("could not draw a key")
	return nil
}

// FIPS mode: PQL-CNSA seals and opens; PQL-DEFAULT and PQL-HIGH keys are refused with the normal
// errors (ErrKeyset to seal, ErrOpen to open), naming FIPS mode.
func TestFIPSSeal(t *testing.T) {
	fipstest.SkipUnlessFIPS(t)
	ks, err := keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteCNSA))
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal(keyset.Public(ks), []byte("approved"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(ks, env); err != nil || string(got) != "approved" {
		t.Fatalf("CNSA open in FIPS mode: %v", err)
	}
	for _, s := range []core.Suite{core.SuiteDefault, core.SuiteHigh} {
		other := loadedKey(t, s)
		if _, err := Seal(other, []byte("x")); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
			t.Errorf("seal %s: %v", s, err)
		}
		if _, err := SealText(keyset.Public(other), []byte("x")); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("seal text %s: %v", s, err)
		}
		// An envelope header naming this key reaches the suite check and is refused there.
		k := other.Primary()
		fake := append([]byte("PQL1\x00"), byte(k.Suite>>8), byte(k.Suite))
		fake = append(fake, k.Kid[:]...)
		fake = append(fake, make([]byte, core.SealMinLenFor(k.Suite)-len(fake))...)
		if pt, err := Open(other, fake); !errors.Is(err, pql.ErrOpen) || pt != nil || !strings.Contains(err.Error(), "FIPS mode") {
			t.Errorf("open %s: %v", s, err)
		}
		// Rotating to such a key is refused too: Add keeps CNSA, an explicit other suite fails.
		if _, err := keyset.Add(ks, keyset.WithSuite(s)); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("add %s: %v", s, err)
		}
	}
	// Outside the refused suites nothing changes: a wrong-key CNSA envelope is plain ErrOpen.
	other, _ := keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteCNSA))
	if _, err := Open(other, env); err != pql.ErrOpen {
		t.Fatalf("wrong key: %v", err)
	}
}
