package seal_test

import (
	"encoding/binary"
	"errors"
	"testing"
	"unsafe"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	sealbatch "github.com/Motiontic/pqs/packages/go/seal_batch"
)

// TestLimitsOverMaxPlaintext is the one test that allocates past MaxPlaintext (spec/limits.md,
// SPEC item 9): a single buffer of MaxSealText + 1 bytes serves every seal-side and open-side
// limit + 1 check of seal and seal_batch.
func TestLimitsOverMaxPlaintext(t *testing.T) {
	fipstest.SkipDefaultSeal(t) // seal_batch records need a PQL-DEFAULT primary
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, pql.MaxSealText+1)

	// seal side: plaintext of MaxPlaintext + 1 bytes.
	over := buf[:pql.MaxPlaintext+1]
	if _, err := seal.Seal(ks, over); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("Seal over MaxPlaintext: %v", err)
	}
	if _, err := seal.SealText(ks, over); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("SealText over MaxPlaintext: %v", err)
	}
	s, err := sealbatch.New(ks)
	if err != nil {
		t.Fatal(err)
	}
	ctx := sealbatch.Context{Table: "t", Column: "c", Row: "1"}
	if _, err := s.Seal(ctx, over); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("seal_batch Seal over MaxPlaintext: %v", err)
	}
	if _, _, err := sealbatch.SealBatch(ks, []sealbatch.Item{{Context: ctx, Plaintext: over}}); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("SealBatch over MaxPlaintext: %v", err)
	}

	// open side: an envelope one byte over its suite's minimum + MaxPlaintext.
	copy(buf, "PQL1\x00")
	for suite, min := range map[uint16]int{1: 1195, 2: 1740, 3: 1643} {
		binary.BigEndian.PutUint16(buf[5:7], suite)
		if _, err := seal.Open(ks, buf[:min+pql.MaxPlaintext+1]); !errors.Is(err, pql.ErrOpen) {
			t.Fatalf("suite %d: Open over the limit: %v", suite, err)
		}
	}
	// seal_batch field one byte over FIELD_OVERHEAD + MaxPlaintext.
	o, err := sealbatch.Open(ks, s.Record())
	if err != nil {
		t.Fatal(err)
	}
	buf[0] = sealbatch.FieldVersion
	if _, err := o.Open(ctx, buf[:sealbatch.FieldOverhead+pql.MaxPlaintext+1]); !errors.Is(err, pql.ErrOpen) {
		t.Fatalf("seal_batch Open over the limit: %v", err)
	}

	// text: "pql1." + canonical base64url of MaxSealText + 1 characters. Without the length check
	// it would decode; with it, Decode fails before decoding. unsafe.String views buf without a
	// second ~89 MB copy.
	copy(buf, seal.TextPrefix)
	for i := len(seal.TextPrefix); i < len(buf); i++ {
		buf[i] = 'A'
	}
	text := unsafe.String(&buf[0], len(buf))
	if _, err := seal.Decode(text); !errors.Is(err, pql.ErrOpen) {
		t.Fatalf("Decode over MaxSealText: %v", err)
	}
	if _, err := seal.OpenText(ks, text); !errors.Is(err, pql.ErrOpen) {
		t.Fatalf("OpenText over MaxSealText: %v", err)
	}
}

// The size checks run before any work: one byte over the limit, Open and the seal_batch Opener
// return without allocating. The control, a same-shaped input exactly at the limit with a real
// header (right magic, suite and kid), goes on to decapsulation or the AEAD and does allocate.
// Removing a size check makes the over-limit case allocate too, so this fails.
func TestLimitsRejectBeforeWork(t *testing.T) {
	fipstest.SkipDefaultSeal(t)
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		t.Fatal(err)
	}
	env, err := seal.Seal(ks, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	limit := len(env) - 1 + pql.MaxPlaintext // the suite minimum is len(env) minus the 1-byte plaintext
	buf := make([]byte, limit+1)
	copy(buf, env)
	allocs := func(b []byte) float64 {
		return testing.AllocsPerRun(2, func() {
			if _, err := seal.Open(ks, b); !errors.Is(err, pql.ErrOpen) {
				t.Fatalf("Open of a %d-byte envelope: %v", len(b), err)
			}
		})
	}
	if a := allocs(buf[:limit]); a == 0 {
		t.Fatal("control: an envelope at the limit should reach decapsulation")
	}
	if a := allocs(buf); a != 0 {
		t.Fatalf("Open of an envelope over the limit allocated %v times: the size check is not first", a)
	}

	s, err := sealbatch.New(ks)
	if err != nil {
		t.Fatal(err)
	}
	o, err := sealbatch.Open(ks, s.Record())
	if err != nil {
		t.Fatal(err)
	}
	ctx := sealbatch.Context{Table: "t", Column: "c", Row: "1"}
	field := make([]byte, sealbatch.FieldOverhead+pql.MaxPlaintext+1)
	field[0] = sealbatch.FieldVersion
	fieldAllocs := func(b []byte) float64 {
		return testing.AllocsPerRun(2, func() {
			if _, err := o.Open(ctx, b); !errors.Is(err, pql.ErrOpen) {
				t.Fatalf("Opener.Open of a %d-byte field: %v", len(b), err)
			}
		})
	}
	if a := fieldAllocs(field[:len(field)-1]); a == 0 {
		t.Fatal("control: a field at the limit should reach the AEAD")
	}
	if a := fieldAllocs(field); a != 0 {
		t.Fatalf("Opener.Open of a field over the limit allocated %v times: the size check is not first", a)
	}
}
