package rotate

import (
	"bytes"
	"errors"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

func newKS(t *testing.T) *keyset.Keyset {
	t.Helper()
	fipstest.SkipDefaultSeal(t)
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestRecordRoundTrip(t *testing.T) {
	ks := newKS(t)
	rec, dk, id, err := NewDataKey(keyset.Public(ks), KindBatch)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) != RecordLen || len(dk) != DataKeyLen {
		t.Fatalf("lengths %d %d", len(rec), len(dk))
	}
	got, gid, err := OpenDataKey(ks, rec, KindBatch)
	if err != nil || !bytes.Equal(got, dk) || gid != id {
		t.Fatalf("open: %v", err)
	}
	if rid, ok := ID(rec); !ok || rid != id {
		t.Fatal("ID")
	}
	if kid, ok := Kid(rec); !ok || kid != ks.Primary().KidHex() {
		t.Fatalf("Kid %q", kid)
	}
	// Wrong kind, public keyset, truncation, bit flips and a changed id all fail closed.
	if _, _, err := OpenDataKey(ks, rec, KindStream); err != pql.ErrOpen {
		t.Fatal("wrong kind opened")
	}
	if _, _, err := OpenDataKey(keyset.Public(ks), rec, KindBatch); err != pql.ErrOpen {
		t.Fatal("public keyset opened")
	}
	if _, _, err := OpenDataKey(ks, rec[:len(rec)-1], KindBatch); err != pql.ErrOpen {
		t.Fatal("truncated opened")
	}
	for _, i := range []int{0, 4, 5, 6, 21, 22, 40, 1300 - 100, RecordLen - 1} {
		bad := append([]byte(nil), rec...)
		bad[i] ^= 1
		if _, _, err := OpenDataKey(ks, bad, Kind(bad[5])); err != pql.ErrOpen {
			t.Fatalf("flip at %d opened", i)
		}
	}
	if _, _, _, err := NewDataKey(ks, Kind(9)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatal("bad kind accepted")
	}
}

func TestRewrap(t *testing.T) {
	ks := newKS(t)
	oldKid := ks.Primary().KidHex()
	rec, dk, id, err := NewDataKey(ks, KindStream)
	if err != nil {
		t.Fatal(err)
	}
	// Already under the primary: unchanged.
	if out, changed, err := Rewrap(ks, rec); err != nil || changed || !bytes.Equal(out, rec) {
		t.Fatalf("no-op rewrap: %v %v", changed, err)
	}
	newKid, err := keyset.Add(ks)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyset.Promote(ks, newKid); err != nil {
		t.Fatal(err)
	}
	out, changed, err := Rewrap(ks, rec)
	if err != nil || !changed {
		t.Fatalf("rewrap: %v %v", changed, err)
	}
	if kid, _ := Kid(out); kid != newKid || kid == oldKid {
		t.Fatalf("kid after rewrap %q", kid)
	}
	if !bytes.Equal(out[:PrefixLen], rec[:PrefixLen]) {
		t.Fatal("prefix changed")
	}
	// Drop the old key entirely: the re-wrapped record still opens to the same key.
	if err := keyset.Retire(ks, oldKid); err != nil {
		t.Fatal(err)
	}
	var kept []*keyset.Key
	for _, k := range ks.Keys {
		if k.KidHex() != oldKid {
			kept = append(kept, k)
		}
	}
	dropped := &keyset.Keyset{Purpose: ks.Purpose, Keys: kept}
	got, gid, err := OpenDataKey(dropped, out, KindStream)
	if err != nil || !bytes.Equal(got, dk) || gid != id {
		t.Fatalf("open after drop: %v", err)
	}
	if _, _, err := OpenDataKey(dropped, rec, KindStream); err != pql.ErrOpen {
		t.Fatal("old record opened without its key")
	}
	if _, _, err := Rewrap(dropped, rec); err != pql.ErrOpen {
		t.Fatal("rewrap without the old key must fail")
	}
	// A record spliced with another record's envelope fails (id bound inside the envelope).
	rec2, _, _, _ := NewDataKey(ks, KindStream)
	splice := append(append([]byte(nil), rec[:PrefixLen]...), rec2[PrefixLen:]...)
	if _, _, err := OpenDataKey(ks, splice, KindStream); err != pql.ErrOpen {
		t.Fatal("spliced record opened")
	}
}

func TestRewrapAll(t *testing.T) {
	ks := newKS(t)
	var recs [][]byte
	for range 5 {
		r, _, _, _ := NewDataKey(ks, KindBatch)
		recs = append(recs, r)
	}
	recs = append(recs, []byte("junk"))
	kid, _ := keyset.Add(ks)
	_ = keyset.Promote(ks, kid)
	stored := map[int][]byte{}
	st, err := RewrapAll(ks, func(yield func([]byte) bool) {
		for _, r := range recs {
			if !yield(r) {
				return
			}
		}
	}, func(old, updated []byte) error {
		for i, r := range recs {
			if bytes.Equal(r, old) {
				stored[i] = updated
			}
		}
		return nil
	})
	if err != pql.ErrOpen || st.Seen != 6 || st.Rewrapped != 5 || st.Failed != 1 || len(stored) != 5 {
		t.Fatalf("stats %+v err %v", st, err)
	}
	for _, r := range stored {
		if k, _ := Kid(r); k != kid {
			t.Fatal("not under new primary")
		}
	}
}

// v0 records fit only a PQL-DEFAULT envelope: a PQL-HIGH or PQL-CNSA primary is refused before
// anything is sealed, and records under the old PQL-DEFAULT key still open from the mixed keyset.
func TestNonDefaultPrimary(t *testing.T) {
	for _, s := range []keyset.Suite{keyset.SuiteHigh, keyset.SuiteCNSA} {
		t.Run(s.String(), func(t *testing.T) {
			ks := newKS(t)
			rec, dk, id, err := NewDataKey(ks, KindBatch)
			if err != nil {
				t.Fatal(err)
			}
			kid, err := keyset.Add(ks, keyset.WithSuite(s))
			if err != nil {
				t.Fatal(err)
			}
			// Still a PQL-DEFAULT primary: records work with the extra key present.
			if _, _, _, err := NewDataKey(ks, KindBatch); err != nil {
				t.Fatalf("default primary in mixed keyset: %v", err)
			}
			if err := keyset.Promote(ks, kid); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := NewDataKey(ks, KindBatch); !errors.Is(err, pql.ErrKeyset) || err != errSuite {
				t.Fatalf("NewDataKey: want errSuite, got %v", err)
			}
			if _, _, _, err := NewDataKey(keyset.Public(ks), KindStream); err != errSuite {
				t.Fatalf("NewDataKey public: want errSuite, got %v", err)
			}
			if _, _, err := Rewrap(ks, rec); err != errSuite {
				t.Fatalf("Rewrap: want errSuite, got %v", err)
			}
			got, gid, err := OpenDataKey(ks, rec, KindBatch)
			if err != nil || !bytes.Equal(got, dk) || gid != id {
				t.Fatalf("old record must still open: %v", err)
			}
		})
	}
}
