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
	head := seed[:8]
	dec := strings.Trim(fmt.Sprint(head), "[]")
	forms := []string{string(seed), string(head), hex.EncodeToString(head), strings.ToUpper(hex.EncodeToString(head)),
		base64.RawURLEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed),
		base64.RawURLEncoding.EncodeToString(head[:6]), dec, strings.ReplaceAll(dec, " ", ", ")}
	var outs []string
	for _, v := range []any{k, *k, []*SigningKey{k}, struct{ K *SigningKey }{k}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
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
