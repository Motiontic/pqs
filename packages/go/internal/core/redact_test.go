package core

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// secretForms are the ways a secret could show up in printed text.
func secretForms(secret []byte) []string {
	head := secret[:8] // a run of 8 bytes is enough to catch any partial dump
	dec := strings.Trim(fmt.Sprint(head), "[]")
	return []string{
		string(secret), string(head),
		hex.EncodeToString(secret), hex.EncodeToString(head),
		strings.ToUpper(hex.EncodeToString(head)),
		base64.RawURLEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret),
		base64.RawURLEncoding.EncodeToString(head[:6]), base64.StdEncoding.EncodeToString(head[:6]),
		dec, strings.ReplaceAll(dec, " ", ", "),
	}
}

var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v"}

// assertNoSecret prints v every way fmt and slog can and fails if any form of secret appears.
func assertNoSecret(t *testing.T, name string, v any, secret []byte, want string) {
	t.Helper()
	var outs []string
	for _, verb := range verbs {
		outs = append(outs, fmt.Sprintf(verb, v))
	}
	outs = append(outs, fmt.Sprint(v), fmt.Sprintln(v), fmt.Sprintf("%v", []any{v}), fmt.Sprintf("%+v", struct{ K any }{v}))
	if s, ok := v.(fmt.Stringer); ok {
		outs = append(outs, s.String())
	}
	if g, ok := v.(fmt.GoStringer); ok {
		outs = append(outs, g.GoString())
	}
	for _, json := range []bool{true, false} {
		var buf bytes.Buffer
		var h slog.Handler = slog.NewTextHandler(&buf, nil)
		if json {
			h = slog.NewJSONHandler(&buf, nil)
		}
		l := slog.New(h)
		l.Info("key", "k", v)
		l.Info("key", slog.Any("k", v))
		l.With("k", v).Info("with")
		outs = append(outs, buf.String())
	}
	all := strings.Join(outs, "\n")
	for _, f := range secretForms(secret) {
		if strings.Contains(all, f) {
			t.Fatalf("%s: secret form %q printed:\n%s", name, f, all)
		}
	}
	if !strings.Contains(all, Redacted) || !strings.Contains(all, want) {
		t.Fatalf("%s: want %q and %q in:\n%s", name, Redacted, want, all)
	}
}

func TestKeysNeverPrintSecrets(t *testing.T) {
	// Seal CNSA, sign and token keys are allowed in FIPS mode too.
	for _, c := range []struct {
		p Purpose
		s Suite
	}{{PurposeSeal, SuiteCNSA}, {PurposeSign, SuiteDefault}, {PurposeSign, SuiteHigh}, {PurposeToken, SuiteDefault}} {
		ks, err := CreateSuite(c.p, c.s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.Add(); err != nil {
			t.Fatal(err)
		}
		for _, k := range ks.Keys {
			name := string(c.p) + "/" + c.s.String()
			want := "kid: " + k.KidHex()
			assertNoSecret(t, name+" *Key", k, k.secret, want)
			assertNoSecret(t, name+" Key", *k, k.secret, want)
			assertNoSecret(t, name+" *Keyset", ks, k.secret, want)
			assertNoSecret(t, name+" Keyset", *ks, k.secret, want)
			assertNoSecret(t, name+" []*Key", ks.Keys, k.secret, want)
		}
	}
}

func TestKeyStringShape(t *testing.T) {
	ks, err := CreateSuite(PurposeSign, SuiteDefault)
	if err != nil {
		t.Fatal(err)
	}
	k := ks.Primary()
	want := "Key{kid: " + k.KidHex() + ", suite: PQL-DEFAULT, status: primary, secret: <redacted>}"
	if got := fmt.Sprintf("%v", k); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if got := fmt.Sprintf("%q", k); got != fmt.Sprintf("%q", want) {
		t.Fatalf("%%q: %s", got)
	}
	pub := ks.Public().Primary()
	if got := pub.String(); !strings.HasSuffix(got, "secret: none}") {
		t.Fatalf("public key: %s", got)
	}
	if got := fmt.Sprint(ks); got != "Keyset{purpose: sign, keys: ["+want+"]}" {
		t.Fatalf("keyset: %s", got)
	}
}
