package webhooks

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// A SigningKey never prints its seed, with any fmt verb or through slog.
func TestSigningKeyNeverPrintsSeed(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	seed := k.Seed()
	forms := []string{string(seed), base64.RawURLEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed)}
	for i := 0; i+8 <= len(seed); i += 8 {
		c := seed[i : i+8]
		dec := strings.Trim(fmt.Sprint(c), "[]")
		forms = append(forms, string(c), hex.EncodeToString(c), strings.ToUpper(hex.EncodeToString(c)),
			fmt.Sprintf("% x", c), base64.RawURLEncoding.EncodeToString(c[:6]), base64.StdEncoding.EncodeToString(c[:6]),
			dec, strings.ReplaceAll(dec, " ", ", "))
	}
	// Holders put the key where fmt cannot call its methods: by value in unexported fields.
	type holder struct {
		v   SigningKey
		p   *SigningKey
		V   SigningKey
		P   *SigningKey
		s   []SigningKey
		in  struct{ k SigningKey }
		any any
	}
	h := holder{v: *k, p: k, V: *k, P: k, s: []SigningKey{*k}, any: *k}
	h.in.k = *k
	var outs []string
	for _, v := range []any{k, *k, []*SigningKey{k}, []SigningKey{*k}, struct{ K *SigningKey }{k},
		struct{ k SigningKey }{*k}, h, &h, map[string]SigningKey{"k": *k}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10v", "%-v"} {
			outs = append(outs, fmt.Sprintf(verb, v))
		}
		for _, json := range []bool{true, false} {
			var buf bytes.Buffer
			var h slog.Handler = slog.NewTextHandler(&buf, nil)
			if json {
				h = slog.NewJSONHandler(&buf, nil)
			}
			slog.New(h).Info("key", "k", v)
			outs = append(outs, buf.String())
		}
	}
	outs = append(outs, k.String(), k.GoString())
	all := strings.Join(outs, "\n")
	for _, f := range forms {
		if strings.Contains(all, f) {
			t.Fatalf("seed form %q printed:\n%s", f, all)
		}
	}
	want := "SigningKey{kid: " + k.KeyID() + ", suite: ML-DSA-44, secret: <redacted>}"
	if fmt.Sprint(k) != want || !strings.Contains(all, `"secret":"<redacted>"`) {
		t.Fatalf("got %q\n%s", fmt.Sprint(k), all)
	}
}

// A zero-value SigningKey has no key: its accessors return empty values instead of panicking.
func TestZeroSigningKeyAccessors(t *testing.T) {
	var k SigningKey
	if k.KeyID() != "" || k.Public() != nil || k.Seed() != nil {
		t.Fatal("zero-value SigningKey returned key material")
	}
	var p *SigningKey
	if p.KeyID() != "" || p.Public() != nil || p.Seed() != nil {
		t.Fatal("nil *SigningKey returned key material")
	}
}
