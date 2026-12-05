package legacy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

// Weak and out-of-range legacy keys are built as synthetic public JWKs: no key is generated, no
// private part exists (SPEC item 6). An RSA modulus of k bytes of 0xc3 has its top and low bits
// set, so it is exactly 8k bits and odd.
func rsaN(k int) string { return core.B64(bytes.Repeat([]byte{0xc3}, k)) }

func loadOne(t *testing.T, jwk map[string]any) error {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadJWKS(b)
	return err
}

func TestRSAKeySize(t *testing.T) {
	const e65537 = "AQAB"
	for _, tc := range []struct {
		bytes int
		ok    bool
	}{{128, false}, {255, false}, {256, true}, {1024, true}, {1025, false}} {
		err := loadOne(t, map[string]any{"kty": "RSA", "n": rsaN(tc.bytes), "e": e65537})
		if (err == nil) != tc.ok {
			t.Errorf("%d-bit modulus: ok=%v, err=%v", 8*tc.bytes, tc.ok, err)
		}
	}
}

func TestRSAExponent(t *testing.T) {
	for _, e := range []string{"01", "02", "80000001", "00"} { // 1, 2, 2^31 + 1, 0
		eb, _ := hex.DecodeString(e)
		if err := loadOne(t, map[string]any{"kty": "RSA", "n": rsaN(256), "e": core.B64(eb)}); err == nil {
			t.Errorf("exponent 0x%s accepted", e)
		}
	}
	for _, e := range []string{"03", "010001", "7fffffff"} { // 3, 65537, 2^31 - 1
		eb, _ := hex.DecodeString(e)
		if err := loadOne(t, map[string]any{"kty": "RSA", "n": rsaN(256), "e": core.B64(eb)}); err != nil {
			t.Errorf("exponent 0x%s rejected: %v", e, err)
		}
	}
}

// The published P-384 generator point (SEC 2) is a valid point on the wrong curve.
func TestP384Rejected(t *testing.T) {
	x, _ := hex.DecodeString("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")
	y, _ := hex.DecodeString("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
	if err := loadOne(t, map[string]any{"kty": "EC", "crv": "P-384", "x": core.B64(x), "y": core.B64(y)}); err == nil {
		t.Fatal("P-384 key accepted")
	}
}

// MaxJWKSBytes and MaxJWTBytes (spec/limits.md).
func TestJWKSAndJWTLimits(t *testing.T) {
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "n": rsaN(256), "e": "AQAB"}}})
	at := append(b, bytes.Repeat([]byte(" "), pql.MaxJWKSBytes-len(b))...)
	if _, err := LoadJWKS(at); err != nil {
		t.Fatalf("JWKS at the limit: %v", err)
	}
	if _, err := LoadJWKS(append(at, ' ')); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("JWKS over the limit: %v", err)
	}
	keys, err := LoadJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	tok := enc(map[string]any{"alg": "RS256"}) + "." + enc(map[string]any{"iss": iss}) + "."
	tok += strings.Repeat("A", pql.MaxJWTBytes+1-len(tok))
	if _, err := VerifyJwt(tok, keys, Options{Iss: iss, Aud: aud, Policy: verifyOnly, Now: now}); !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("JWT over the limit: %v", err)
	}
	// The size check runs first: one byte over, verify returns without allocating; the same token
	// at the limit is split and decoded (and allocates). Removing the check fails this.
	opts := Options{Iss: iss, Aud: aud, Now: now}
	if a := testing.AllocsPerRun(5, func() { verify(tok[:pql.MaxJWTBytes], keys, opts) }); a == 0 {
		t.Fatal("control: a JWT at the limit should reach the split and decode")
	}
	if a := testing.AllocsPerRun(5, func() { verify(tok, keys, opts) }); a != 0 {
		t.Fatalf("a JWT over the limit allocated %v times: the size check is not first", a)
	}
}
