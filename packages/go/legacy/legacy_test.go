package legacy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/policy"
	"github.com/Motiontic/pqs/packages/go/tokens"
)

const iss, aud = "https://old-idp.test", "api.test"

var now = time.Unix(1_800_000_000, 0)

// verifyOnly turns legacy verification on; every verifying test passes it.
var verifyOnly = mustPolicy("legacy: verify-only\n")

func mustPolicy(s string) *policy.Policy {
	p, err := policy.Load([]byte(s))
	if err != nil {
		panic(err)
	}
	return p
}

func enc(v any) string { b, _ := json.Marshal(v); return core.B64(b) }

func pad(b []byte, n int) []byte { return append(make([]byte, n-len(b)), b...) }

func ecJWK(k *ecdsa.PublicKey, extra map[string]any) map[string]any {
	raw, _ := k.Bytes()
	m := map[string]any{"kty": "EC", "crv": "P-256", "x": core.B64(raw[1:33]), "y": core.B64(raw[33:])}
	for a, v := range extra {
		m[a] = v
	}
	return m
}

func rsaJWK(k *rsa.PublicKey, extra map[string]any) map[string]any {
	m := map[string]any{"kty": "RSA", "n": core.B64(k.N.Bytes()), "e": core.B64(big.NewInt(int64(k.E)).Bytes())}
	for a, v := range extra {
		m[a] = v
	}
	return m
}

// jwt plays the old issuer with the Go stdlib (test only).
func jwt(t *testing.T, h, c map[string]any, key crypto.Signer) string {
	in := enc(h) + "." + enc(c)
	if key == nil {
		return in + "."
	}
	d := sha256.Sum256([]byte(in))
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + core.B64(append(pad(r.Bytes(), 32), pad(s.Bytes(), 32)...))
	case *rsa.PrivateKey:
		sig, err := rsa.SignPKCS1v15(nil, k, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + core.B64(sig)
	}
	t.Fatal("bad key")
	return ""
}

func with(m map[string]any, kv ...any) map[string]any {
	o := map[string]any{}
	for k, v := range m {
		o[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(o, kv[i].(string))
		} else {
			o[kv[i].(string)] = kv[i+1]
		}
	}
	return o
}

func TestLegacy(t *testing.T) {
	ecK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaK, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecj := ecJWK(&ecK.PublicKey, map[string]any{"kid": "old-ec", "alg": "ES256", "use": "sig"})
	rsaj := rsaJWK(&rsaK.PublicKey, map[string]any{"kid": "old-rsa"})
	jwks, _ := json.Marshal(map[string]any{"keys": []any{ecj, rsaj}})
	keys, err := LoadJWKS(jwks)
	if err != nil || keys.Len() != 2 {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": iss, "sub": "u1", "aud": aud, "iat": now.Unix(), "exp": now.Unix() + 600}
	o := Options{Iss: iss, Aud: aud, Policy: verifyOnly, Now: now}

	for name, tok := range map[string]string{
		"es256":       jwt(t, map[string]any{"alg": "ES256", "kid": "old-ec"}, claims, ecK),
		"rs256":       jwt(t, map[string]any{"alg": "RS256", "kid": "old-rsa"}, claims, rsaK),
		"no kid":      jwt(t, map[string]any{"alg": "ES256"}, with(claims, "aud", []string{"x", aud}), ecK),
		"skew border": jwt(t, map[string]any{"alg": "ES256"}, with(claims, "exp", now.Unix()-59), ecK),
	} {
		c, err := VerifyJwt(tok, keys, o)
		if err != nil || c["sub"] != "u1" {
			t.Errorf("%s: %v", name, err)
		}
	}

	good := jwt(t, map[string]any{"alg": "ES256", "kid": "old-ec"}, claims, ecK)
	p := strings.Split(good, ".")
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hsIn := enc(map[string]any{"alg": "HS256", "kid": "old-ec"}) + "." + p[1]
	mac := hmac.New(sha256.New, jwks)
	mac.Write([]byte(hsIn))
	sig, _ := core.UnB64(p[2])
	sig[3] ^= 1
	pqKS, _ := keyset.Create(keyset.Purpose("token"))
	pqTok, _ := tokens.Issue(pqKS, tokens.Claims(claims), &tokens.IssueOptions{Now: now})
	bad := map[string]string{
		"alg none":     jwt(t, map[string]any{"alg": "none", "kid": "old-ec"}, claims, nil),
		"HS256":        hsIn + "." + core.B64(mac.Sum(nil)),
		"ML-DSA-65":    pqTok,
		"forged":       jwt(t, map[string]any{"alg": "ES256", "kid": "old-ec"}, claims, other),
		"forged nokid": jwt(t, map[string]any{"alg": "ES256"}, claims, other),
		"alg swapped":  enc(map[string]any{"alg": "RS256", "kid": "old-ec"}) + "." + p[1] + "." + p[2],
		"unknown kid":  jwt(t, map[string]any{"alg": "ES256", "kid": "nope"}, claims, ecK),
		"kid number":   jwt(t, map[string]any{"alg": "ES256", "kid": 5}, claims, ecK),
		"edited":       p[0] + "." + enc(with(claims, "sub", "admin")) + "." + p[2],
		"bit flip":     p[0] + "." + p[1] + "." + core.B64(sig),
		"truncated":    p[0] + "." + p[1] + "." + p[2][:40],
		"crit":         jwt(t, map[string]any{"alg": "ES256", "crit": []string{"b64"}, "b64": false}, claims, ecK),
		"expired":      jwt(t, map[string]any{"alg": "ES256"}, with(claims, "exp", now.Unix()-60), ecK),
		"no exp":       jwt(t, map[string]any{"alg": "ES256"}, with(claims, "exp", nil), ecK),
		"future iat":   jwt(t, map[string]any{"alg": "ES256"}, with(claims, "iat", now.Unix()+61), ecK),
		"future nbf":   jwt(t, map[string]any{"alg": "ES256"}, with(claims, "nbf", now.Unix()+61), ecK),
		"wrong iss":    jwt(t, map[string]any{"alg": "ES256"}, with(claims, "iss", "evil"), ecK),
		"wrong aud":    jwt(t, map[string]any{"alg": "ES256"}, with(claims, "aud", "other"), ecK),
		"padded":       good + "=",
		"two parts":    p[0] + "." + p[1],
	}
	for name, tok := range bad {
		if _, err := VerifyJwt(tok, keys, o); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := VerifyJwt(good, nil, o); !errors.Is(err, pql.ErrVerify) {
		t.Error("nil keys accepted")
	}
	// tokens.Check never accepts a classical token, even with legacy verification on
	pqKid := core.B64(pqKS.Primary().Kid[:])
	for alg, cl := range map[string]string{
		"ES256": jwt(t, map[string]any{"alg": "ES256", "kid": pqKid}, claims, ecK),
		"RS256": jwt(t, map[string]any{"alg": "RS256", "kid": pqKid}, claims, rsaK),
	} {
		if _, err := tokens.Check(pqKS, cl, tokens.CheckOptions{Iss: iss, Aud: aud, Now: now}); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("tokens.Check accepted %s", alg)
		}
	}
}

func TestLoadJWKSRejects(t *testing.T) {
	ecK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecj := ecJWK(&ecK.PublicKey, map[string]any{"kid": "a"})
	dBytes, _ := ecK.Bytes()
	for name, k := range map[string]any{
		"private ec":   with(ecj, "d", core.B64(dBytes)),
		"oct":          map[string]any{"kty": "oct", "k": "c2VjcmV0"},
		"alg mismatch": with(ecj, "alg", "RS256"),
		"use enc":      with(ecj, "use", "enc"),
		"key_ops":      with(ecj, "key_ops", []string{"sign"}),
		"short x":      with(ecj, "x", "AA"),
		"off curve":    with(ecj, "y", ecj["x"]),
		"okp":          map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AA"},
		"kid number":   with(ecj, "kid", 5),
	} {
		b, _ := json.Marshal(map[string]any{"keys": []any{k}})
		if _, err := LoadJWKS(b); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
	dup, _ := json.Marshal(map[string]any{"keys": []any{ecj, ecj}})
	for name, b := range map[string][]byte{"dup kid": dup, "empty": []byte(`{"keys":[]}`), "junk": []byte("x"), "null": []byte(`{"keys":[null]}`)} {
		if _, err := LoadJWKS(b); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
}

func TestVerifyJwtOffUnlessPolicySaysVerifyOnly(t *testing.T) {
	ecK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwks, _ := json.Marshal(map[string]any{"keys": []any{ecJWK(&ecK.PublicKey, map[string]any{"kid": "old-ec"})}})
	keys, err := LoadJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": iss, "sub": "u1", "aud": aud, "iat": now.Unix(), "exp": now.Unix() + 600}
	good := jwt(t, map[string]any{"alg": "ES256", "kid": "old-ec"}, claims, ecK)
	if policy.Default().Legacy != policy.LegacyDeny {
		t.Fatal("default policy must deny legacy")
	}
	refused := map[string]*policy.Policy{
		"nil policy":        nil,
		"policy.Default()":  policy.Default(),
		"empty policy file": mustPolicy(""),
		"explicit deny":     mustPolicy("legacy: deny\n"),
		"zero Policy":       {},
		"wrong case":        {Legacy: "Verify-Only"},
	}
	for name, p := range refused {
		// Refused before the token is read: a malformed or oversized token gets the same error.
		for _, tok := range []string{good, "not a jwt", strings.Repeat("A", pql.MaxJWTBytes+1)} {
			c, err := VerifyJwt(tok, keys, Options{Iss: iss, Aud: aud, Policy: p, Now: now})
			if c != nil || !errors.Is(err, pql.ErrPolicy) || !errors.Is(err, ErrLegacyOff) || errors.Is(err, pql.ErrVerify) {
				t.Errorf("%s: got %v, %v", name, c, err)
			}
		}
		// ... and before the keys are looked at.
		if _, err := VerifyJwt(good, nil, Options{Iss: iss, Aud: aud, Policy: p, Now: now}); err != ErrLegacyOff {
			t.Errorf("%s, nil keys: got %v", name, err)
		}
	}
	if c, err := VerifyJwt(good, keys, Options{Iss: iss, Aud: aud, Policy: verifyOnly, Now: now}); err != nil || c["sub"] != "u1" {
		t.Fatalf("verify-only: %v", err)
	}
}
