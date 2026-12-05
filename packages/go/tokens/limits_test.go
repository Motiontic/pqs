package tokens

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// mintRaw signs claims exactly as Issue does but without Issue's size guard, so a test can hold a
// correctly signed token longer than MaxTokenBytes.
func mintRaw(t *testing.T, ks *keyset.Keyset, claims Claims) string {
	t.Helper()
	k := ks.Primary()
	hb, _ := json.Marshal(header{Alg: Alg, Kid: core.B64(k.Kid[:]), Typ: "JWT"})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := core.B64(hb) + "." + core.B64(body)
	sig, err := k.TokPriv.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + core.B64(sig)
}

// MaxTokenBytes (spec/limits.md): a token of exactly the limit checks; a correctly signed token
// one to three bytes over (base64url skips lengths 1 mod 4) is rejected with ErrVerify, so it is
// the size check, not the signature or the encoding, that refuses it.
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

	raw := func(pad int) string {
		c := base()
		c["iat"], c["exp"], c["jti"] = now.Unix(), now.Unix()+600, "j"
		c["pad"] = strings.Repeat("p", pad)
		return mintRaw(t, ks, c)
	}
	if _, err := Check(ks, raw(0), opts()); err != nil { // mintRaw makes tokens Check accepts
		t.Fatalf("mintRaw: %v", err)
	}
	over := ""
	for p := pad - 4; p <= pad+12 && over == ""; p++ {
		if tok := raw(p); len(tok) > pql.MaxTokenBytes && len(tok) <= pql.MaxTokenBytes+3 {
			over = tok
		}
	}
	if over == "" {
		t.Fatal("no signed token of MaxTokenBytes+1..+3")
	}
	if _, err := Check(ks, over, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("over the limit (%d bytes): %v", len(over), err)
	}

	// A valid reference cookie has a fixed length far below MaxTokenBytes (refRE), so no valid
	// cookie over the limit exists: this only shows an oversized cookie is malformed.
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
