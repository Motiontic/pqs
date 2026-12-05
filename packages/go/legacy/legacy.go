// Package legacy verifies classical RS256 / ES256 JWTs read-only during migration
// (spec/suites.md section 5, PQL-LEGACY). There is deliberately no issue or sign function, and
// LoadJWKS refuses JWKs carrying private key material, so this package can never mint a classical
// token. New tokens come only from package tokens (ML-DSA-65).
//
// VerifyJwt is off by default: it returns an error wrapping pql.ErrPolicy unless Options.Policy says
// "legacy: verify-only" (policy.Default says deny). Pass the policy the app loaded at startup.
package legacy

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/policy"
)

const (
	// MaxSkew is the allowed clock skew.
	MaxSkew = 60 * time.Second
	// MinRSABits and MaxRSABits bound the RSA modulus LoadJWKS accepts.
	MinRSABits = pql.MinRSABits
	MaxRSABits = pql.MaxRSABits
)

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

type key struct {
	kid    string
	hasKid bool
	alg    string // RS256 | ES256
	rsa    *rsa.PublicKey
	ec     *ecdsa.PublicKey
	sigLen int
}

// Keys are public classical verification keys loaded from a JWKS.
type Keys struct{ keys []key }

// Len returns the number of keys.
func (k *Keys) Len() int { return len(k.keys) }

// Claims are a legacy token's claims. Numbers decode as json.Number.
type Claims map[string]any

// Options are the expected issuer and audience, the app's policy, and the time to verify at
// (zero: now). VerifyJwt refuses unless Policy.Legacy is policy.LegacyVerifyOnly; a nil Policy is
// policy.Default, which says deny.
type Options struct {
	Iss    string
	Aud    string
	Policy *policy.Policy
	Now    time.Time
}

// ErrLegacyOff is returned by VerifyJwt when the policy does not say "legacy: verify-only".
// errors.Is(err, pql.ErrPolicy) is true for it; errors.Is(err, pql.ErrVerify) is not.
var ErrLegacyOff error = legacyOff{}

type legacyOff struct{}

func (legacyOff) Error() string {
	return "pql: legacy token verification is off: pass a policy that says legacy: verify-only (the default is deny)"
}

func (legacyOff) Is(target error) bool { return target == pql.ErrPolicy }

func errf(format string, a ...any) error { return fmt.Errorf("pql: "+format, a...) }

func b64Field(j map[string]any, name string) ([]byte, error) {
	s, _ := j[name].(string)
	b, err := core.UnB64(s)
	if err != nil || len(b) == 0 {
		return nil, errf("JWK member %s is not base64url", name)
	}
	return b, nil
}

func loadJWK(raw json.RawMessage) (key, error) {
	var j map[string]any
	if err := json.Unmarshal(raw, &j); err != nil || j == nil {
		return key{}, errf("JWK must be an object")
	}
	for _, m := range privateMembers {
		if _, ok := j[m]; ok {
			return key{}, errf("legacy keys are public only (JWK has private or symmetric material)")
		}
	}
	if u, ok := j["use"]; ok && u != "sig" {
		return key{}, errf("JWK use must be sig")
	}
	if ops, ok := j["key_ops"]; ok {
		arr, _ := ops.([]any)
		found := false
		for _, o := range arr {
			found = found || o == "verify"
		}
		if !found {
			return key{}, errf("JWK key_ops must allow verify")
		}
	}
	var k key
	if v, ok := j["kid"]; ok {
		s, ok := v.(string)
		if !ok {
			return key{}, errf("JWK kid must be a string")
		}
		k.kid, k.hasKid = s, true
	}
	alg, hasAlg := j["alg"]
	switch j["kty"] {
	case "RSA":
		if hasAlg && alg != "RS256" {
			return key{}, errf("RSA JWK alg must be RS256")
		}
		n, err := b64Field(j, "n")
		if err != nil {
			return key{}, err
		}
		e, err := b64Field(j, "e")
		if err != nil {
			return key{}, err
		}
		if n[0] == 0 {
			return key{}, errf("RSA modulus has a leading zero byte")
		}
		if len(n) > MaxRSABits/8 {
			return key{}, errf("RSA keys must be %d to %d bits", MinRSABits, MaxRSABits)
		}
		N := new(big.Int).SetBytes(n)
		if N.BitLen() < MinRSABits || N.BitLen() > MaxRSABits {
			return key{}, errf("RSA keys must be %d to %d bits", MinRSABits, MaxRSABits)
		}
		E := new(big.Int).SetBytes(e)
		if !E.IsInt64() || E.Int64() < 3 || E.Int64() > math.MaxInt32 || E.Bit(0) == 0 {
			return key{}, errf("bad RSA exponent")
		}
		k.alg, k.rsa, k.sigLen = "RS256", &rsa.PublicKey{N: N, E: int(E.Int64())}, len(n)
	case "EC":
		if hasAlg && alg != "ES256" {
			return key{}, errf("EC JWK alg must be ES256")
		}
		if j["crv"] != "P-256" {
			return key{}, errf("EC JWK curve must be P-256")
		}
		x, err := b64Field(j, "x")
		if err != nil {
			return key{}, err
		}
		y, err := b64Field(j, "y")
		if err != nil {
			return key{}, err
		}
		if len(x) != 32 || len(y) != 32 {
			return key{}, errf("bad P-256 coordinates")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return key{}, errf("bad P-256 point")
		}
		k.alg, k.ec, k.sigLen = "ES256", pub, 64
	default:
		return key{}, errf("JWK kty must be RSA or EC")
	}
	return k, nil
}

// LoadJWKS loads the public keys of a legacy issuer from a JWKS ({"keys": [...]}). Only RSA
// (2048 to 8192 bits, RS256) and EC P-256 (ES256) public keys; private members are refused.
func LoadJWKS(data []byte) (*Keys, error) {
	if len(data) > pql.MaxJWKSBytes {
		return nil, errf("JWKS larger than %d bytes", pql.MaxJWKSBytes)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil || len(set.Keys) == 0 {
		return nil, errf(`JWKS must be {"keys": [...]} with at least one key`)
	}
	out := &Keys{}
	kids := map[string]bool{}
	for _, raw := range set.Keys {
		k, err := loadJWK(raw)
		if err != nil {
			return nil, err
		}
		if k.hasKid {
			if kids[k.kid] {
				return nil, errf("duplicate JWK kid")
			}
			kids[k.kid] = true
		}
		out.keys = append(out.keys, k)
	}
	return out, nil
}

// VerifyJwt verifies a classical RS256 / ES256 JWT (read-only migration path) and returns its
// claims. Every failure returns pql.ErrVerify. alg must be exactly RS256 or ES256; no crit; the key
// is chosen by kid when present and must match the alg; iss equal, aud contains the expected
// audience; exp required, iat / nbf optional, 60 s skew.
//
// Before it looks at the token or the keys, VerifyJwt returns ErrLegacyOff (wrapping pql.ErrPolicy, never
// pql.ErrVerify) unless opts.Policy.Legacy is policy.LegacyVerifyOnly.
func VerifyJwt(token string, keys *Keys, opts Options) (Claims, error) {
	if opts.Policy == nil || opts.Policy.Legacy != policy.LegacyVerifyOnly {
		return nil, ErrLegacyOff
	}
	c, ok := verify(token, keys, opts)
	if !ok {
		return nil, pql.ErrVerify
	}
	return c, nil
}

func verify(token string, keys *Keys, opts Options) (Claims, bool) {
	if keys == nil || len(token) > pql.MaxJWTBytes {
		return nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	h, ok := decodeObject(parts[0])
	if !ok {
		return nil, false
	}
	claims, ok := decodeObject(parts[1])
	if !ok {
		return nil, false
	}
	alg, _ := h["alg"].(string)
	if alg != "RS256" && alg != "ES256" {
		return nil, false
	}
	if _, crit := h["crit"]; crit {
		return nil, false
	}
	kidV, hasKid := h["kid"]
	kid, isStr := kidV.(string)
	if hasKid && !isStr {
		return nil, false
	}
	sig, err := core.UnB64(parts[2])
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	verified := false
	for _, k := range keys.keys {
		if k.alg != alg || (hasKid && (!k.hasKid || k.kid != kid)) || len(sig) != k.sigLen {
			continue
		}
		if alg == "ES256" {
			r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
			verified = ecdsa.Verify(k.ec, digest[:], r, s)
		} else {
			verified = rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, digest[:], sig) == nil
		}
		if verified {
			break
		}
	}
	if !verified {
		return nil, false
	}
	if iss, ok := claims["iss"].(string); !ok || iss != opts.Iss {
		return nil, false
	}
	if !audContains(claims["aud"], opts.Aud) {
		return nil, false
	}
	now := time.Now().Unix()
	if !opts.Now.IsZero() {
		now = opts.Now.Unix()
	}
	skew := int64(MaxSkew / time.Second)
	exp, ok := intClaim(claims["exp"])
	if !ok || !(now < exp+skew) {
		return nil, false
	}
	for _, c := range []string{"iat", "nbf"} {
		v, present := claims[c]
		if !present {
			continue
		}
		t, ok := intClaim(v)
		if !ok || t > now+skew {
			return nil, false
		}
	}
	return Claims(claims), true
}

func decodeObject(part string) (map[string]any, bool) {
	b, err := core.UnB64(part)
	if err != nil || !utf8.Valid(b) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return m, true
}

const maxSafeInt = 1<<53 - 1

func intClaim(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
		return i, i <= maxSafeInt && i >= -maxSafeInt
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || f != math.Trunc(f) || math.Abs(f) > maxSafeInt {
		return 0, false
	}
	return int64(f), true
}

func audContains(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		found := false
		for _, x := range a {
			s, ok := x.(string)
			if !ok {
				return false
			}
			found = found || s == want
		}
		return found
	}
	return false
}
