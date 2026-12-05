package sign

import (
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// MaxSigText (spec/limits.md): a PQL-HIGH signature text is exactly at the limit and verifies; one
// character more is rejected before decoding even though it is canonical base64url.
func TestSigTextLimit(t *testing.T) {
	ks, err := keyset.Create(keyset.Sign, keyset.WithSuite(keyset.SuiteHigh))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("m")
	text, err := SignText(ks, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(text) != pql.MaxSigText {
		t.Fatalf("PQL-HIGH text is %d characters, want MaxSigText %d", len(text), pql.MaxSigText)
	}
	if err := VerifyText(ks, msg, text); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	over := TextPrefix + strings.Repeat("A", pql.MaxSigText+1-len(TextPrefix))
	if _, err := Decode(over); !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("Decode over the limit: %v", err)
	}
	if err := VerifyText(ks, msg, over); !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("VerifyText over the limit: %v", err)
	}
}
