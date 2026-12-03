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

	pqs "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/tokens"
)

const iss, aud = "https://old-idp.test", "api.test"

var now = time.Unix(1_800_000_000, 0)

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
	o := Options{Iss: iss, Aud: aud, Now: now}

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
		if _, err := VerifyJwt(tok, keys, o); !errors.Is(err, pqs.ErrVerify) {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := VerifyJwt(good, nil, o); !errors.Is(err, pqs.ErrVerify) {
		t.Error("nil keys accepted")
	}
	// tokens.Check never accepts a classical token
	pqKid := core.B64(pqKS.Primary().Kid[:])
	cl := jwt(t, map[string]any{"alg": "ES256", "kid": pqKid}, claims, ecK)
	if _, err := tokens.Check(pqKS, cl, tokens.CheckOptions{Iss: iss, Aud: aud, Now: now}); !errors.Is(err, pqs.ErrVerify) {
		t.Error("tokens.Check accepted ES256")
	}
}

func TestLoadJWKSRejects(t *testing.T) {
	ecK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	raw384, _ := p384.PublicKey.Bytes()
	ecj := ecJWK(&ecK.PublicKey, map[string]any{"kid": "a"})
	dBytes, _ := ecK.Bytes()
	for name, k := range map[string]any{
		"private ec":   with(ecj, "d", core.B64(dBytes)),
		"oct":          map[string]any{"kty": "oct", "k": "c2VjcmV0"},
		"small rsa":    rsaJWK(&small.PublicKey, nil),
		"p384":         map[string]any{"kty": "EC", "crv": "P-384", "x": core.B64(raw384[1:49]), "y": core.B64(raw384[49:])},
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
