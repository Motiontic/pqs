package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"
)

// secretForms are the ways the secret (and what is derived from it) could show up in printed
// text: every 8-byte chunk raw, in hex and as a decimal byte list; base64 of the whole and of
// chunks; and the decimal value of any 32- or 48-byte tail (how big.Int scalars print).
func secretForms(secret []byte) []string {
	var forms []string
	for i := 0; i+8 <= len(secret); i += 8 {
		c := secret[i : i+8]
		dec := strings.Trim(fmt.Sprint(c), "[]")
		forms = append(forms, string(c), hex.EncodeToString(c), strings.ToUpper(hex.EncodeToString(c)),
			fmt.Sprintf("% x", c), dec, strings.ReplaceAll(dec, " ", ", "))
	}
	for i := 0; i+6 <= len(secret); i += 6 {
		forms = append(forms, base64.RawURLEncoding.EncodeToString(secret[i:i+6]), base64.StdEncoding.EncodeToString(secret[i:i+6]))
	}
	for _, off := range []int{32, 48, 64} {
		if off < len(secret) {
			forms = append(forms, base64.RawURLEncoding.EncodeToString(secret[off:]))
		}
	}
	for i := 0; i < len(secret); i += 16 {
		for _, n := range []int{32, 48} {
			if i+n <= len(secret) {
				forms = append(forms, new(big.Int).SetBytes(secret[i:i+n]).String())
			}
		}
	}
	return forms
}

var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v", "%10v", "%-v"}

// render prints v every way fmt and slog can.
func render(v any) string {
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
		l.Info("group", slog.Group("g", "k", v))
		outs = append(outs, buf.String())
	}
	return strings.Join(outs, "\n")
}

func assertNoSecret(t *testing.T, name string, v any, forms []string) {
	t.Helper()
	all := render(v)
	for _, f := range forms {
		if strings.Contains(all, f) {
			t.Errorf("%s: secret form %q printed:\n%.600s", name, f, all)
			return
		}
	}
}

// key builds a private key of every (purpose, suite) pair from a random secret. It goes through
// KeyFromSecretSuite (what Load uses), so it works in FIPS mode too.
func key(t *testing.T, p Purpose, s Suite) (*Key, []byte) {
	t.Helper()
	for range 8 {
		secret := make([]byte, secretLen(p, s))
		rand.Read(secret)
		if k, err := KeyFromSecretSuite(p, s, secret, StatusPrimary, time.Now().UTC().Truncate(time.Second)); err == nil {
			return k, secret
		}
	}
	t.Fatal("could not draw a key")
	return nil, nil
}

// Holders: a Key, Keyset or private key held by value or pointer in exported and unexported
// fields. fmt cannot call Format on an unexported field, so these print through reflection.
type holders struct {
	key       Key
	keyPtr    *Key
	keyset    Keyset
	Key       Key
	priv      any
	Priv      any
	nested    struct{ k Key }
	keys      []Key
	keysetPtr *Keyset
}

func TestKeysNeverPrintSecrets(t *testing.T) {
	cases := []struct {
		p Purpose
		s Suite
	}{
		{PurposeSeal, SuiteDefault}, {PurposeSeal, SuiteHigh}, {PurposeSeal, SuiteCNSA},
		{PurposeSign, SuiteDefault}, {PurposeSign, SuiteHigh}, {PurposeSign, SuiteCNSA},
		{PurposeToken, SuiteDefault},
	}
	for _, c := range cases {
		name := string(c.p) + "/" + c.s.String()
		t.Run(name, func(t *testing.T) {
			k, secret := key(t, c.p, c.s)
			forms := secretForms(secret)
			if c.p == PurposeSeal && c.s == SuiteDefault { // the X-Wing seed expansion
				forms = append(forms, secretForms(sha3.SumSHAKE256(secret, 96))...)
			}
			ks := &Keyset{Purpose: c.p, Keys: []*Key{k}}
			var priv any
			switch {
			case k.SealPriv != nil:
				priv = k.SealPriv
			case k.SignPriv != nil:
				priv = k.SignPriv
			default:
				priv = k.TokPriv
			}
			values := map[string]any{
				"*Key": k, "Key": *k, "*Keyset": ks, "Keyset": *ks, "[]*Key": ks.Keys,
				"priv": priv, "secret field": k.secret, "*secret field": *k.secret,
				"holders": holders{key: *k, keyPtr: k, keyset: *ks, Key: *k, priv: priv, Priv: priv,
					nested: struct{ k Key }{*k}, keys: []Key{*k}, keysetPtr: ks},
				"&holders": &holders{key: *k, priv: priv, keyset: *ks},
			}
			// Each private-key type by value, as fmt sees it inside an unexported field.
			switch x := priv.(type) {
			case *XWingPrivate:
				values["priv value"], values["priv unexported"] = *x, struct{ p XWingPrivate }{*x}
			case *HighKEMPrivate:
				values["priv value"], values["priv unexported"] = *x, struct{ p HighKEMPrivate }{*x}
			case *CNSAKEMPrivate:
				values["priv value"], values["priv unexported"] = *x, struct{ p CNSAKEMPrivate }{*x}
			case *CompositePrivate:
				values["priv value"], values["priv unexported"] = *x, struct{ p CompositePrivate }{*x}
			case *Composite87Private:
				values["priv value"], values["priv unexported"] = *x, struct{ p Composite87Private }{*x}
			case *MLDSA87Private:
				values["priv value"], values["priv unexported"] = *x, struct{ p MLDSA87Private }{*x}
			case *TokenPrivate:
				values["priv value"], values["priv unexported"] = *x, struct{ p TokenPrivate }{*x}
			default:
				t.Fatalf("unknown private key type %T", priv)
			}
			for vn, v := range values {
				assertNoSecret(t, name+" "+vn, v, forms)
			}
			if all := render(k); !strings.Contains(all, Redacted) || !strings.Contains(all, "kid: "+k.KidHex()) {
				t.Fatalf("summary missing:\n%s", all)
			}
			if all := render(priv); !strings.Contains(all, Redacted) {
				t.Fatalf("private key summary missing:\n%s", all)
			}
		})
	}
}

// The forms check is not vacuous: printing the raw secret is caught.
func TestSecretFormsCatchALeak(t *testing.T) {
	_, secret := key(t, PurposeSign, SuiteDefault)
	forms := secretForms(secret)
	// The last one is why secrets sit two pointers deep: with %s, fmt prints the struct one
	// pointer away from an unexported field.
	// verbs[3] is "%s"; it is a variable, so vet allows the wrong-type verb.
	onePointer := struct{ s *struct{ b []byte } }{&struct{ b []byte }{secret}}
	for _, leak := range []string{fmt.Sprint(secret), fmt.Sprintf("%x", secret), base64.RawURLEncoding.EncodeToString(secret),
		fmt.Sprintf("%v", struct{ b []byte }{secret}), fmt.Sprintf(verbs[3], onePointer)} {
		found := false
		for _, f := range forms {
			found = found || strings.Contains(leak, f)
		}
		if !found {
			t.Fatalf("leak %q not detected", leak)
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
	if got := fmt.Sprint(k.SignPriv); got != "CompositePrivate{secret: <redacted>}" {
		t.Fatalf("private key: %s", got)
	}
}
