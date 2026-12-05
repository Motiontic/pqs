package rotate_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
	sealbatch "github.com/Motiontic/pqs/packages/go/seal_batch"
	"github.com/Motiontic/pqs/packages/go/stream"
)

// FIPS mode: data-key records need a PQL-DEFAULT key, so records, seal_batch, stream and rotate
// are refused (ErrKeyset naming FIPS mode), whatever the keyset's suite.
func TestFIPSRecordsRefused(t *testing.T) {
	fipstest.SkipUnlessFIPS(t)
	ks, err := keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteCNSA))
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, _, _, err = rotate.NewDataKey(ks, rotate.KindBatch)
	check("NewDataKey", err)
	_, err = sealbatch.New(ks)
	check("seal_batch New", err)
	_, _, err = sealbatch.SealBatch(ks, []sealbatch.Item{{Context: sealbatch.Context{Table: "t", Column: "c", Row: "1"}, Plaintext: []byte("x")}})
	check("SealBatch", err)
	var out bytes.Buffer
	_, err = stream.NewWriter(ks, &out)
	check("stream NewWriter", err)
	_, err = stream.SealStream(ks, &out, strings.NewReader("x"))
	check("SealStream", err)
	if out.Len() != 0 {
		t.Fatal("stream wrote bytes in FIPS mode")
	}
	// A record of the right shape does not open or rewrap: ErrOpen, never a data key.
	rec := append([]byte("PQLK\x00\x01"), make([]byte, rotate.RecordLen-6)...)
	if dk, _, err := rotate.OpenDataKey(ks, rec, rotate.KindBatch); err != pql.ErrOpen || dk != nil {
		t.Errorf("OpenDataKey: %v", err)
	}
	if _, _, err := rotate.Rewrap(ks, rec); err != pql.ErrOpen {
		t.Errorf("Rewrap: %v", err)
	}
}
