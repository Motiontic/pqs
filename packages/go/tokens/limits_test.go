package tokens

import (
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxTokenBytes (spec/limits.md): a token of exactly the limit checks; one byte more is rejected
// with ErrVerify before it is split or decoded. A cookie over the limit is malformed.
func TestTokenLimit(t *testing.T) {
	ks := newKS(t)
	issue := func(pad int) string {
		c := base()
		c["pad"] = strings.Repeat("p", pad)
		c["jti"] = "j"
		tok, err := Issue(ks, c, &IssueOptions{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	small := issue(0)
	pad := (pql.MaxTokenBytes - len(small)) * 3 / 4
	at := ""
	for p := pad - 4; p <= pad+4 && at == ""; p++ { // base64 skips some lengths; one of these hits
		if tok := issue(p); len(tok) == pql.MaxTokenBytes {
			at = tok
		}
	}
	if at == "" {
		t.Fatal("no token of exactly MaxTokenBytes")
	}
	if _, err := Check(ks, at, opts()); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := Check(ks, at+"A", opts()); !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, ok := ReferenceKey(RefPrefix + strings.Repeat("A", pql.MaxTokenBytes+1-len(RefPrefix))); ok {
		t.Fatal("cookie over the limit accepted")
	}
}

// Issue never mints a token that Check would reject for size.
func TestIssueRefusesOversizedToken(t *testing.T) {
	ks := newKS(t)
	c := base()
	c["pad"] = strings.Repeat("p", pql.MaxTokenBytes)
	if _, err := Issue(ks, c, &IssueOptions{Now: now}); err == nil {
		t.Fatal("Issue minted a token over MaxTokenBytes")
	}
}
