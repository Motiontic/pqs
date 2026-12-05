// Package tokens implements PQL login tokens (spec/tokens.md): JWS compact tokens signed with
// ML-DSA-65 (RFC 9964, JOSE alg "ML-DSA-65"), and reference mode for cookies, where the browser
// holds only a 32-byte random id and the server stores the signed token under SHA-256(id).
// Classical RS256/ES256 tokens are read only by package legacy.
package tokens

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

const (
	// Alg is the JOSE alg of every PQL token.
	Alg = "ML-DSA-65"
	// MaxSkew is the allowed clock skew.
	MaxSkew = 60 * time.Second
	// DefaultTTL is the lifetime Issue gives a token without exp.
	DefaultTTL = 900 * time.Second
	// RefPrefix starts every reference cookie value.
	RefPrefix = "pqlr."
	// RefIDLen is the length of the random id in a reference cookie.
	RefIDLen = 32
)

// Claims are a token's claims. Numbers decode as json.Number.
type Claims map[string]any

// IssueOptions tune Issue. The zero value means now and DefaultTTL.
type IssueOptions struct {
	Now time.Time
	TTL time.Duration // used when claims has no exp
}

// CheckOptions are the expected issuer and audience, and the time to check at (zero: now). Iss
// and Aud are required: Check refuses every token when either is empty.
type CheckOptions struct {
	Iss string
	Aud string
	Now time.Time
}

func unixNow(t time.Time) int64 {
	if t.IsZero() {
		return time.Now().Unix()
	}
	return t.Unix()
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Issue signs claims with the primary key of a private token keyset. It fills iat, exp (iat +
// TTL) and jti when absent. Bad claims or a wrong keyset return an error wrapping pql.ErrKeyset
// (keyset problems) or a plain error (claims problems).
func Issue(ks *keyset.Keyset, claims Claims, opts *IssueOptions) (string, error) {
	if ks == nil || ks.Purpose != core.PurposeToken {
		return "", fmt.Errorf("%w: tokens need a keyset with purpose token", pql.ErrKeyset)
	}
	k := ks.Primary()
	if k == nil || k.TokPriv == nil {
		return "", fmt.Errorf("%w: the primary token key has no secret (public keyset)", pql.ErrKeyset)
	}
	if opts == nil {
		opts = &IssueOptions{}
	}
	ttl := opts.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	now := unixNow(opts.Now)
	// Normalise through JSON so any Go numeric type works and numbers become json.Number.
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("pql: claims: %v", err)
	}
	full, err := parseObject(raw)
	if err != nil {
		return "", errors.New("pql: claims must be an object")
	}
	if _, ok := full["iat"]; !ok {
		full["iat"] = now
	}
	if _, ok := full["exp"]; !ok {
		iat, ok := intClaim(full["iat"])
		if !ok {
			return "", errors.New("pql: claim iat must be an integer")
		}
		full["exp"] = iat + int64(ttl/time.Second)
	}
	if _, ok := full["jti"]; !ok {
		j := make([]byte, 16)
		rand.Read(j)
		full["jti"] = core.B64(j)
	}
	body, err := json.Marshal(full)
	if err != nil {
		return "", fmt.Errorf("pql: claims: %v", err)
	}
	// Validate exactly what will be signed, through the same parser Check uses.
	parsed, err := parseObject(body)
	if err != nil {
		return "", errors.New("pql: claims must be a JSON object")
	}
	if p := claimsProblem(parsed); p != "" {
		return "", errors.New("pql: " + p)
	}
	hb, _ := json.Marshal(header{Alg: Alg, Kid: core.B64(k.Kid[:]), Typ: "JWT"})
	input := core.B64(hb) + "." + core.B64(body)
	// A token Check would refuse is never minted (spec/limits.md); 4412 = base64url of the 3309-byte signature.
	if len(input) > pql.MaxTokenBytes-1-4412 {
		return "", errors.New("pql: claims too large for a token")
	}
	sig, err := k.TokPriv.Sign([]byte(input)) // pure ML-DSA-65, empty context, hedged
	if err != nil {
		return "", fmt.Errorf("pql: sign: %v", err)
	}
	return input + "." + core.B64(sig), nil
}

// Check verifies a token against any token key in the keyset (any status) and returns its claims.
// Every failure returns pql.ErrVerify (spec/tokens.md section 2). Empty opts.Iss or opts.Aud is a
// caller error: it returns an error wrapping pql.ErrVerify that says so, whatever the token.
func Check(ks *keyset.Keyset, token string, opts CheckOptions) (Claims, error) {
	if opts.Iss == "" || opts.Aud == "" {
		return nil, errNoIssAud
	}
	c, ok := check(ks, token, opts)
	if !ok {
		return nil, pql.ErrVerify
	}
	return c, nil
}

func check(ks *keyset.Keyset, token string, opts CheckOptions) (Claims, bool) {
	if ks == nil || ks.Purpose != core.PurposeToken || len(token) > pql.MaxTokenBytes {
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
	if alg, _ := h["alg"].(string); alg != Alg {
		return nil, false
	}
	if _, crit := h["crit"]; crit {
		return nil, false
	}
	kidS, _ := h["kid"].(string)
	kid, err := core.UnB64(kidS)
	if err != nil {
		return nil, false
	}
	k := ks.Find(kid)
	if k == nil || k.TokPub == nil {
		return nil, false
	}
	sig, err := core.UnB64(parts[2])
	if err != nil || len(sig) != core.MLDSA65SigLen {
		return nil, false
	}
	if mldsa.Verify(k.TokPub, []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
		return nil, false
	}
	if claimsProblem(claims) != "" {
		return nil, false
	}
	if iss, _ := claims["iss"].(string); iss != opts.Iss {
		return nil, false
	}
	if !audContains(claims["aud"], opts.Aud) {
		return nil, false
	}
	now := unixNow(opts.Now)
	skew := int64(MaxSkew / time.Second)
	exp, _ := intClaim(claims["exp"])
	iat, _ := intClaim(claims["iat"])
	if !(now < exp+skew) || !(iat <= now+skew) {
		return nil, false
	}
	return Claims(claims), true
}

func decodeObject(part string) (map[string]any, bool) {
	b, err := core.UnB64(part)
	if err != nil {
		return nil, false
	}
	m, err := parseObject(b)
	return m, err == nil
}

// parseObject decodes exactly one JSON object of valid UTF-8, numbers as json.Number.
func parseObject(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("invalid utf-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return m, nil
}

const maxSafeInt = 1<<53 - 1

var errNoIssAud = fmt.Errorf("%w: tokens.Check needs CheckOptions.Iss and CheckOptions.Aud", pql.ErrVerify)

// intClaim accepts integers representable exactly in a JSON number (|v| <= 2^53-1), like the TS SDK.
func intClaim(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
			return i, i <= maxSafeInt && i >= -maxSafeInt
		}
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil || math.IsInf(f, 0) || f != math.Trunc(f) || math.Abs(f) > maxSafeInt {
			return 0, false
		}
		return int64(f), true
	case int64:
		return n, n <= maxSafeInt && n >= -maxSafeInt
	}
	return 0, false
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

func claimsProblem(c map[string]any) string {
	if iss, ok := c["iss"].(string); !ok || iss == "" {
		return "claim iss must be a non-empty string"
	}
	if _, ok := c["sub"].(string); !ok {
		return "claim sub must be a string"
	}
	const audProblem = "claim aud must be a non-empty string or an array of non-empty strings"
	switch a := c["aud"].(type) {
	case string:
		if a == "" {
			return audProblem
		}
	case []any:
		if len(a) == 0 {
			return audProblem
		}
		for _, x := range a {
			if s, ok := x.(string); !ok || s == "" {
				return audProblem
			}
		}
	default:
		return audProblem
	}
	if _, ok := intClaim(c["iat"]); !ok {
		return "claim iat must be an integer"
	}
	if _, ok := intClaim(c["exp"]); !ok {
		return "claim exp must be an integer"
	}
	if j, ok := c["jti"].(string); !ok || j == "" {
		return "claim jti must be a non-empty string"
	}
	return ""
}

// ---------------------------------------------------------------------------------------------
// Reference mode (spec/tokens.md section 3)

// Store is the server-side token store. Keys are lowercase hex SHA-256(id) (ReferenceKey); values
// are signed tokens. Get returns ok=false for a missing or expired entry.
type Store interface {
	Get(ctx context.Context, key string) (token string, ok bool, err error)
	Set(ctx context.Context, key, token string, ttl time.Duration) error
	Delete(ctx context.Context, key string) error
}

// MemoryStore is an in-process Store with per-entry expiry, for one process (tests, demos).
// It is safe for concurrent use.
type MemoryStore struct {
	mu    sync.Mutex
	m     map[string]memEntry
	clock func() time.Time
}

type memEntry struct {
	token   string
	expires time.Time
}

// NewMemoryStore returns an empty MemoryStore. clock may be nil (time.Now).
func NewMemoryStore(clock func() time.Time) *MemoryStore {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryStore{m: map[string]memEntry{}, clock: clock}
}

// Get implements Store.
func (s *MemoryStore) Get(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	if !ok {
		return "", false, nil
	}
	if !s.clock().Before(e.expires) {
		delete(s.m, key)
		return "", false, nil
	}
	return e.token, true, nil
}

// Set implements Store.
func (s *MemoryStore) Set(_ context.Context, key, token string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for k, e := range s.m {
		if !now.Before(e.expires) {
			delete(s.m, k)
		}
	}
	s.m[key] = memEntry{token: token, expires: now.Add(ttl)}
	return nil
}

// Delete implements Store.
func (s *MemoryStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Len returns the number of entries (expired ones included until swept).
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

var refRE = regexp.MustCompile(`^pqlr\.[A-Za-z0-9_-]{43}$`)

// ReferenceKey returns the store key for a cookie value (lowercase hex SHA-256(id)); ok is false
// when the cookie is malformed.
func ReferenceKey(cookie string) (string, bool) {
	if len(cookie) > pql.MaxTokenBytes || !refRE.MatchString(cookie) {
		return "", false
	}
	id, err := core.UnB64(cookie[len(RefPrefix):])
	if err != nil || len(id) != RefIDLen {
		return "", false
	}
	h := sha256.Sum256(id)
	return hex.EncodeToString(h[:]), true
}

// Reference is an issued reference-mode token.
type Reference struct {
	Cookie string        // "pqlr." || b64u(32 random bytes)
	Token  string        // the signed token, server-side only
	TTL    time.Duration // how long the store keeps it (exp - now)
}

// IssueReference issues a token, stores it under SHA-256(id) and returns the cookie value.
func IssueReference(ctx context.Context, ks *keyset.Keyset, store Store, claims Claims, opts *IssueOptions) (*Reference, error) {
	if opts == nil {
		opts = &IssueOptions{}
	}
	o := *opts
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	tok, err := Issue(ks, claims, &o)
	if err != nil {
		return nil, err
	}
	body, _ := core.UnB64(strings.Split(tok, ".")[1])
	m, _ := parseObject(body)
	exp, _ := intClaim(m["exp"])
	life := exp - o.Now.Unix()
	if life <= 0 {
		return nil, errors.New("pql: reference token is already expired")
	}
	id := make([]byte, RefIDLen)
	rand.Read(id)
	cookie := RefPrefix + core.B64(id)
	key, _ := ReferenceKey(cookie)
	ttl := time.Duration(life) * time.Second
	if err := store.Set(ctx, key, tok, ttl); err != nil {
		return nil, fmt.Errorf("pql: reference store: %w", err)
	}
	return &Reference{Cookie: cookie, Token: tok, TTL: ttl}, nil
}

// CheckReference resolves a cookie value and runs the full Check on the stored token. Malformed
// cookies, unknown ids, store failures and every check failure return pql.ErrVerify.
func CheckReference(ctx context.Context, ks *keyset.Keyset, store Store, cookie string, opts CheckOptions) (Claims, error) {
	key, ok := ReferenceKey(cookie)
	if !ok {
		return nil, pql.ErrVerify
	}
	tok, ok, err := store.Get(ctx, key)
	if err != nil || !ok {
		return nil, pql.ErrVerify
	}
	return Check(ks, tok, opts)
}

// RevokeReference deletes the stored token (logout). A malformed cookie is a no-op.
func RevokeReference(ctx context.Context, store Store, cookie string) error {
	key, ok := ReferenceKey(cookie)
	if !ok {
		return nil
	}
	return store.Delete(ctx, key)
}

var cookieNameRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// SetCookieHeader returns the Set-Cookie value for a reference cookie: HttpOnly; Secure;
// SameSite=Lax (spec/tokens.md section 3).
func SetCookieHeader(name string, ref *Reference) (string, error) {
	if !cookieNameRE.MatchString(name) {
		return "", errors.New("pql: bad cookie name")
	}
	if ref == nil || ref.TTL < time.Second {
		return "", errors.New("pql: bad reference")
	}
	if _, ok := ReferenceKey(ref.Cookie); !ok {
		return "", errors.New("pql: bad reference cookie")
	}
	return fmt.Sprintf("%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Lax", name, ref.Cookie, int64(ref.TTL/time.Second)), nil
}
