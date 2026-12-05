package webhooks

import (
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxWebhookHeaderBytes (spec/limits.md): a header over the limit is malformed before any parse.
func TestHeaderLimit(t *testing.T) {
	k, v := newPair(t)
	body := []byte("{}")
	h := mustSign(t, k, body, t0)
	if _, err := v.Verify(h, body); err != nil {
		t.Fatal(err)
	}
	over := h + strings.Repeat("A", pql.MaxWebhookHeaderBytes+1-len(h))
	if _, ok := parseHeader(over); ok {
		t.Fatal("parseHeader accepted a header over the limit")
	}
	_, err := v.Verify(over, body)
	wantReason(t, err, ReasonMalformed)
}

func TestSignedMessage(t *testing.T) {
	m, ok := signedMessage("0123456789abcdef", 1800000000, []byte("body"))
	if !ok || string(m) != "0123456789abcdef.1800000000.body" {
		t.Fatalf("got %q %v", m, ok)
	}
}
