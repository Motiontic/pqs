package stream

import (
	"bytes"
	"crypto/rand"
	"io"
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

func sealBytes(t *testing.T, ks *keyset.Keyset, pt []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := SealStream(ks, &out, bytes.NewReader(pt)); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func openBytes(ks *keyset.Keyset, s []byte) ([]byte, error) {
	var out bytes.Buffer
	_, err := OpenStream(ks, &out, bytes.NewReader(s))
	return out.Bytes(), err
}

func wireLen(n int) int {
	full := n / ChunkSize
	return HeaderLen + full*(ChunkSize+TagLen) + (n - full*ChunkSize) + TagLen
}

func TestRoundTripSizes(t *testing.T) {
	ks := newKS(t)
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3 * ChunkSize, 3*ChunkSize + 77} {
		pt := make([]byte, n)
		rand.Read(pt)
		s := sealBytes(t, keyset.Public(ks), pt)
		if len(s) != wireLen(n) {
			t.Fatalf("n=%d wire %d want %d", n, len(s), wireLen(n))
		}
		got, err := openBytes(ks, s)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
}

func TestSmallWrites(t *testing.T) {
	ks := newKS(t)
	pt := make([]byte, 2*ChunkSize+5)
	rand.Read(pt)
	var out bytes.Buffer
	w, err := NewWriter(ks, &out)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(pt); i += 1000 {
		end := min(i+1000, len(pt))
		if _, err := w.Write(pt[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := NewReader(ks, bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(iotest1(r))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatal(err)
	}
}

// iotest1 reads one byte at a time.
func iotest1(r io.Reader) io.Reader { return oneByte{r} }

type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func chunks(s []byte) [][]byte {
	body := s[HeaderLen:]
	var out [][]byte
	for len(body) > ChunkSize+TagLen {
		out = append(out, body[:ChunkSize+TagLen])
		body = body[ChunkSize+TagLen:]
	}
	return append(out, body)
}

func join(head []byte, cs [][]byte) []byte {
	out := append([]byte(nil), head...)
	for _, c := range cs {
		out = append(out, c...)
	}
	return out
}

func TestAttacks(t *testing.T) {
	ks := newKS(t)
	pt := make([]byte, 3*ChunkSize+100)
	rand.Read(pt)
	s := sealBytes(t, ks, pt)
	head := s[:HeaderLen]
	cs := chunks(s)
	if len(cs) != 4 {
		t.Fatalf("chunks %d", len(cs))
	}
	other := sealBytes(t, ks, pt)
	ocs := chunks(other)
	cases := map[string][]byte{
		"truncate mid-chunk":      s[:len(s)-50],
		"truncate at boundary":    join(head, cs[:3]),
		"drop the final chunk":    join(head, cs[:3]),
		"drop a middle chunk":     join(head, [][]byte{cs[0], cs[2], cs[3]}),
		"reorder":                 join(head, [][]byte{cs[1], cs[0], cs[2], cs[3]}),
		"duplicate":               join(head, [][]byte{cs[0], cs[0], cs[1], cs[2], cs[3]}),
		"swap from other stream":  join(head, [][]byte{cs[0], ocs[1], cs[2], cs[3]}),
		"other stream's header":   join(other[:HeaderLen], cs),
		"trailing bytes":          append(append([]byte(nil), s...), 0),
		"empty":                   nil,
		"header only":             head,
		"bit flip in chunk":       flip(s, HeaderLen+10),
		"bit flip in tag":         flip(s, len(s)-1),
		"bit flip in header":      flip(s, 8),
		"final chunk as non-last": join(head, [][]byte{cs[3]}),
	}
	for name, bad := range cases {
		if _, err := openBytes(ks, bad); err != pql.ErrOpen {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// Exact multiple: dropping the empty final chunk must fail too.
	pt2 := make([]byte, 2*ChunkSize)
	s2 := sealBytes(t, ks, pt2)
	if _, err := openBytes(ks, s2[:len(s2)-TagLen]); err != pql.ErrOpen {
		t.Error("dropped empty final chunk")
	}
	// A public keyset cannot open.
	if _, err := openBytes(keyset.Public(ks), s); err != pql.ErrOpen {
		t.Error("public keyset opened")
	}
}

func flip(s []byte, i int) []byte {
	out := append([]byte(nil), s...)
	out[i] ^= 1
	return out
}

func TestRotationRewrapsOnlyTheHeader(t *testing.T) {
	ks := newKS(t)
	old := ks.Primary().KidHex()
	pt := make([]byte, ChunkSize+3)
	rand.Read(pt)
	s := sealBytes(t, ks, pt)
	kid, _ := keyset.Add(ks)
	_ = keyset.Promote(ks, kid)
	rec, changed, err := rotate.Rewrap(ks, s[:HeaderLen])
	if err != nil || !changed {
		t.Fatal(err)
	}
	var kept []*keyset.Key
	for _, k := range ks.Keys {
		if k.KidHex() != old {
			kept = append(kept, k)
		}
	}
	dropped := &keyset.Keyset{Purpose: ks.Purpose, Keys: kept}
	got, err := openBytes(dropped, append(rec, s[HeaderLen:]...))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatal(err)
	}
}
