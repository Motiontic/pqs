package sealbatch

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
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

func TestBatchRoundTrip(t *testing.T) {
	ks := newKS(t)
	var items []Item
	for i := range 50 {
		items = append(items,
			Item{Context{"customers", "email", fmt.Sprint(i)}, []byte(fmt.Sprintf("user%d@example.test", i))},
			Item{Context{"customers", "name", fmt.Sprint(i)}, []byte(fmt.Sprintf("Customer %d", i))})
	}
	items = append(items, Item{Context{"t", "c", "empty"}, nil})
	rec, fields, err := SealBatch(keyset.Public(ks), items)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) != rotate.RecordLen {
		t.Fatalf("record %d", len(rec))
	}
	ctxs := make([]Context, len(items))
	for i, it := range items {
		ctxs[i] = it.Context
		if len(fields[i]) != FieldOverhead+len(it.Plaintext) {
			t.Fatalf("field %d length %d", i, len(fields[i]))
		}
	}
	got, err := OpenBatch(ks, rec, ctxs, fields)
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		if !bytes.Equal(got[i], items[i].Plaintext) || got[i] == nil {
			t.Fatalf("item %d", i)
		}
	}
}

func TestContextBinding(t *testing.T) {
	ks := newKS(t)
	s, err := New(ks)
	if err != nil {
		t.Fatal(err)
	}
	a := Context{"customers", "email", "1"}
	f, _ := s.Seal(a, []byte("alice@example.test"))
	o, err := Open(ks, s.Record())
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := o.Open(a, f); err != nil || string(pt) != "alice@example.test" {
		t.Fatalf("open: %v", err)
	}
	for _, c := range []Context{
		{"customers", "email", "2"},  // moved to another row
		{"customers", "name", "1"},   // moved to another column
		{"accounts", "email", "1"},   // moved to another table
		{"customers", "emai", "l1"},  // boundary shift must not collide
		{"customers", "email", "1 "}, // trailing byte
	} {
		if _, err := o.Open(c, f); err != pql.ErrOpen {
			t.Fatalf("opened under %+v", c)
		}
	}
	// Truncation, bit flips, unknown version.
	for i := range f {
		bad := append([]byte(nil), f...)
		bad[i] ^= 0x80
		if _, err := o.Open(a, bad); err != pql.ErrOpen {
			t.Fatalf("flip %d opened", i)
		}
	}
	for _, n := range []int{0, 1, 13, FieldOverhead - 1, len(f) - 1} {
		if _, err := o.Open(a, f[:n]); err != pql.ErrOpen {
			t.Fatalf("truncated %d opened", n)
		}
	}
	// A field opened with another batch's key fails.
	other, _ := New(ks)
	o2, _ := Open(ks, other.Record())
	if _, err := o2.Open(a, f); err != pql.ErrOpen {
		t.Fatal("other batch opened")
	}
	// Record of the wrong kind (stream) is rejected.
	srec, dk, _, _ := rotate.NewDataKey(ks, rotate.KindStream)
	clear(dk)
	if _, err := Open(ks, srec); err != pql.ErrOpen {
		t.Fatal("stream record accepted as batch")
	}
}

func TestOpenBatchAllOrNothing(t *testing.T) {
	ks := newKS(t)
	items := []Item{{Context{"t", "c", "1"}, []byte("one")}, {Context{"t", "c", "2"}, []byte("two")}}
	rec, fields, _ := SealBatch(ks, items)
	if _, err := OpenBatch(ks, rec, []Context{items[0].Context, items[0].Context}, fields); err != pql.ErrOpen {
		t.Fatal("swapped context opened")
	}
	if _, err := OpenBatch(ks, rec, []Context{items[0].Context}, fields); err != pql.ErrOpen {
		t.Fatal("length mismatch opened")
	}
	if _, err := OpenBatch(keyset.Public(ks), rec, []Context{items[0].Context, items[1].Context}, fields); err != pql.ErrOpen {
		t.Fatal("public keyset opened")
	}
}

func TestRotationKeepsFieldsReadable(t *testing.T) {
	ks := newKS(t)
	ctx := Context{"t", "c", "r"}
	rec, fields, _ := SealBatch(ks, []Item{{ctx, []byte("v")}})
	kid, _ := keyset.Add(ks)
	_ = keyset.Promote(ks, kid)
	rec2, changed, err := rotate.Rewrap(ks, rec)
	if err != nil || !changed {
		t.Fatal(err)
	}
	got, err := OpenBatch(ks, rec2, []Context{ctx}, fields)
	if err != nil || string(got[0]) != "v" {
		t.Fatal(err)
	}
}

func TestLongContextRejected(t *testing.T) {
	ks := newKS(t)
	s, _ := New(ks)
	if _, err := s.Seal(Context{Row: strings.Repeat("x", 70000)}, nil); err == nil {
		t.Fatal("long context accepted")
	}
}

// Table, Column and Row must each be non-empty, on Seal and on Open (the same rule in every SDK).
func TestEmptyContextPartRefused(t *testing.T) {
	ks := newKS(t)
	s, err := New(ks)
	if err != nil {
		t.Fatal(err)
	}
	good := Context{"customers", "email", "1"}
	f, err := s.Seal(good, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := Open(ks, s.Record())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Context{
		"zero":   {},
		"table":  {"", "email", "1"},
		"column": {"customers", "", "1"},
		"row":    {"customers", "email", ""},
	} {
		if _, err := s.Seal(c, []byte("x")); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "empty Context") {
			t.Errorf("seal, empty %s: %v", name, err)
		}
		if _, _, err := SealBatch(ks, []Item{{c, []byte("x")}}); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("SealBatch, empty %s: %v", name, err)
		}
		if _, err := o.Open(c, f); err != pql.ErrOpen {
			t.Errorf("open, empty %s: %v", name, err)
		}
		if _, err := AAD(s.ID(), c); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("AAD, empty %s: %v", name, err)
		}
	}
	if pt, err := o.Open(good, f); err != nil || string(pt) != "x" {
		t.Fatalf("open: %v", err)
	}
}
