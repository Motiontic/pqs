package webhooks

import (
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxWebhookHeaderBytes (spec/limits.md): a header over the limit is malformed before any parse.
//
// A valid header is at most about 3.3 KB (fixed kid and signature, at most 12 timestamp digits)
// and no field takes padding, so no header over the 8 KiB limit could ever parse: the result of
// parseHeader alone cannot tell the size check from the field checks. What can: a well-formed
// header with an over-long sig= reaches the split and the base64url decode (which allocate)
// unless the size check stops it first. At the limit the same shape allocates; one over, nothing.
func TestHeaderLimit(t *testing.T) {
	k, v := newPair(t)
	body := []byte("{}")
	h := mustSign(t, k, body, t0)
	if _, err := v.Verify(h, body); err != nil {
		t.Fatal(err)
	}
	prefix := h[:strings.Index(h, ",sig=")+len(",sig=")]
	// A header of lo..hi bytes whose sig= is base64url of a length 0 mod 4 (so it is decoded).
	sized := func(lo, hi int) string {
		for n := lo; n <= hi; n++ {
			if (n-len(prefix))%4 == 0 {
				return prefix + strings.Repeat("A", n-len(prefix))
			}
		}
		t.Fatalf("no length in [%d, %d]", lo, hi)
		return ""
	}
	at := sized(pql.MaxWebhookHeaderBytes-3, pql.MaxWebhookHeaderBytes)
	over := sized(pql.MaxWebhookHeaderBytes+1, pql.MaxWebhookHeaderBytes+4)

	if _, ok := parseHeader(at); ok {
		t.Fatal("parseHeader accepted an over-long signature")
	}
	if a := testing.AllocsPerRun(10, func() { parseHeader(at) }); a == 0 {
		t.Fatal("control: a header within the limit should reach the split and decode")
	}
	if _, ok := parseHeader(over); ok {
		t.Fatal("parseHeader accepted a header over the limit")
	}
	if a := testing.AllocsPerRun(10, func() { parseHeader(over) }); a != 0 {
		t.Fatalf("a header over the limit was split or decoded (%v allocs)", a)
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
