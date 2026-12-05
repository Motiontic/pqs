// Package webhooks signs and verifies HTTP webhook deliveries with ML-DSA-44 (FIPS 204).
//
// The sender signs the key id, a Unix timestamp and the raw body and sends one header:
//
//	PQL-Webhook-Signature: t=<unix seconds>,kid=<16 hex>,sig=<base64url ML-DSA-44 signature>
//
// The receiver accepts a delivery only if the kid is one it trusts, the timestamp is within the
// tolerance (5 minutes by default) of its own clock, the signature verifies, and the same signed
// delivery has not been accepted before (replay cache).
//
// Wire format v1 (identical in packages/{go,py,ts}/webhooks):
//
//	secret  = 32-byte ML-DSA-44 seed (FIPS 204 xi)
//	public  = 1312-byte ML-DSA-44 public key
//	kid     = lowercase hex( SHA-256("PQL1 webhook kid" || public)[0:8] )
//	M       = kid || "." || t || "." || body          (t: ASCII decimal, no sign, no leading zeros)
//	sig     = ML-DSA-44.Sign(secret, M, context = "PQL webhook v1")   (2420 bytes, hedged)
//
// PQL never implements primitive math: ML-DSA-44 and SHA-256 are the Go standard library.
package webhooks

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

// Header is the HTTP header that carries the signature.
const Header = "PQL-Webhook-Signature"

// Context is the FIPS 204 context string every webhook signature is made with.
const Context = "PQL webhook v1"

// DefaultTolerance is the largest allowed difference between the signed timestamp and the
// receiver's clock, in either direction.
const DefaultTolerance = 5 * time.Minute

// DefaultCacheSize is the default maximum number of deliveries a ReplayCache remembers.
const DefaultCacheSize = 100_000

// Sizes (ML-DSA-44, FIPS 204).
const (
	SeedSize      = 32
	PublicKeySize = 1312
	SignatureSize = 2420
	kidHexLen     = 16
	maxTimeDigits = 12
)

var kidLabel = []byte("PQL1 webhook kid")

// Reasons a delivery is rejected. They are stable strings a receiver may log or return.
const (
	ReasonMalformed    = "malformed"     // header missing or not in the v1 format
	ReasonUnknownKey   = "unknown_key"   // kid is not one the verifier trusts
	ReasonExpired      = "expired"       // timestamp outside the tolerance window
	ReasonBadSignature = "bad_signature" // signature does not verify over kid, t and body
	ReasonReplay       = "replay"        // this signed delivery was already accepted
	ReasonCacheFull    = "cache_full"    // the replay cache is full; fail closed
)

// Error is returned by Verifier.Verify. errors.Is(err, pql.ErrVerify) is true for every Error.
type Error struct{ Reason string }

func (e *Error) Error() string { return "pql: webhook rejected: " + e.Reason }

// Unwrap makes every webhook rejection match pql.ErrVerify.
func (e *Error) Unwrap() error { return pql.ErrVerify }

func reject(reason string) error { return &Error{Reason: reason} }

// Reason returns the rejection reason of err, or "" if err is not a webhook rejection.
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// ---------- keys ----------

// SigningKey is a webhook sender's ML-DSA-44 key. It never prints its seed (see Format).
//
// The key material is two pointers away (embedded *signingKey, then the seed and engine key
// pointers): fmt cannot call Format on a SigningKey held by value in an unexported field, and
// prints it through reflection, then only addresses.
type SigningKey struct{ *signingKey }

type signingKey struct {
	seed   *[]byte
	sk     *mldsa.PrivateKey
	public []byte
	kid    string
}

// GenerateKey returns a new random signing key.
func GenerateKey() (*SigningKey, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return NewSigningKey(seed)
}

// NewSigningKey rebuilds a signing key from its 32-byte seed.
func NewSigningKey(seed []byte) (*SigningKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: webhook seed must be %d bytes", pql.ErrKeyset, SeedSize)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", pql.ErrKeyset, err)
	}
	pub := sk.PublicKey().Bytes()
	kid, err := KeyID(pub)
	if err != nil {
		return nil, err
	}
	sd := bytes.Clone(seed)
	return &SigningKey{&signingKey{seed: &sd, sk: sk, public: pub, kid: kid}}, nil
}

// KeyID returns the kid of an ML-DSA-44 public key (16 lowercase hex characters).
func KeyID(public []byte) (string, error) {
	if len(public) != PublicKeySize {
		return "", fmt.Errorf("%w: webhook public key must be %d bytes", pql.ErrKeyset, PublicKeySize)
	}
	h := sha256.New()
	h.Write(kidLabel)
	h.Write(public)
	return hex.EncodeToString(h.Sum(nil)[:kidHexLen/2]), nil
}

// KeyID returns the key's kid.
func (k *SigningKey) KeyID() string {
	if k == nil || k.signingKey == nil {
		return ""
	}
	return k.kid
}

// Public returns a copy of the 1312-byte public key.
func (k *SigningKey) Public() []byte {
	if k == nil || k.signingKey == nil {
		return nil
	}
	return bytes.Clone(k.public)
}

// Seed returns a copy of the 32-byte secret seed. It is a secret: never log or commit it.
func (k *SigningKey) Seed() []byte {
	if k == nil || k.signingKey == nil || k.seed == nil {
		return nil
	}
	return bytes.Clone(*k.seed)
}

// A SigningKey never prints its seed: every fmt verb, String, GoString and slog show only the kid,
// the algorithm and "secret: <redacted>". Value receivers cover a key printed by value too.

func (k SigningKey) summary() string {
	kid := ""
	if k.signingKey != nil {
		kid = k.kid
	}
	return "SigningKey{kid: " + kid + ", suite: ML-DSA-44, secret: <redacted>}"
}

// String describes the key without its seed.
func (k SigningKey) String() string { return k.summary() }

// GoString is String: %#v never dumps the fields.
func (k SigningKey) GoString() string { return k.summary() }

// Format writes the redacted description for every verb (%q quotes it).
func (k SigningKey) Format(f fmt.State, verb rune) {
	s := k.summary()
	if verb == 'q' {
		s = strconv.Quote(s)
	}
	fmt.Fprint(f, s)
}

// LogValue gives slog the kid, the algorithm and a redacted secret.
func (k SigningKey) LogValue() slog.Value {
	kid := ""
	if k.signingKey != nil {
		kid = k.kid
	}
	return slog.GroupValue(slog.String("kid", kid), slog.String("suite", "ML-DSA-44"), slog.String("secret", "<redacted>"))
}

// ---------- sign ----------

// signedMessage builds M = kid || "." || t || "." || body. The body has no PQL limit (the caller's
// HTTP server bounds it), so the length sum is guarded before the addition; ok is false only for a
// body so large the sum would overflow.
func signedMessage(kid string, t int64, body []byte) (m []byte, ok bool) {
	ts := strconv.FormatInt(t, 10)
	head := len(kid) + 1 + len(ts) + 1 // kid and ts are short and bounded
	if len(body) > math.MaxInt-head {
		return nil, false
	}
	m = make([]byte, 0, head+len(body))
	m = append(m, kid...)
	m = append(m, '.')
	m = append(m, ts...)
	m = append(m, '.')
	return append(m, body...), true
}

// Sign returns the PQL-Webhook-Signature header value for body, timestamped at.
func Sign(k *SigningKey, body []byte, at time.Time) (string, error) {
	if k == nil || k.signingKey == nil || k.sk == nil {
		return "", fmt.Errorf("%w: no webhook signing key", pql.ErrKeyset)
	}
	t := at.Unix()
	if t < 0 {
		return "", errors.New("pql: webhook timestamp before 1970")
	}
	m, ok := signedMessage(k.kid, t, body)
	if !ok {
		return "", errors.New("pql: webhook body too large")
	}
	sig, err := k.sk.Sign(rand.Reader, m, &mldsa.Options{Context: Context})
	if err != nil {
		return "", err
	}
	return "t=" + strconv.FormatInt(t, 10) + ",kid=" + k.kid + ",sig=" + core.B64(sig), nil
}

// ---------- header ----------

type parsed struct {
	t   int64
	kid string
	sig []byte
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// parseHeader parses "t=<digits>,kid=<16 hex>,sig=<b64url>" strictly: exactly these fields, in
// this order, no spaces, canonical numbers and base64url.
func parseHeader(h string) (parsed, bool) {
	if len(h) > pql.MaxWebhookHeaderBytes { // before any split or parse (spec/limits.md)
		return parsed{}, false
	}
	parts := strings.Split(h, ",")
	if len(parts) != 3 ||
		!strings.HasPrefix(parts[0], "t=") || !strings.HasPrefix(parts[1], "kid=") || !strings.HasPrefix(parts[2], "sig=") {
		return parsed{}, false
	}
	ts, kid, sig := parts[0][2:], parts[1][4:], parts[2][4:]
	if !isDigits(ts) || len(ts) > maxTimeDigits || (len(ts) > 1 && ts[0] == '0') {
		return parsed{}, false
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return parsed{}, false
	}
	if len(kid) != kidHexLen || !isLowerHex(kid) {
		return parsed{}, false
	}
	s, err := core.UnB64(sig)
	if err != nil || len(s) != SignatureSize {
		return parsed{}, false
	}
	return parsed{t: t, kid: kid, sig: s}, true
}

// ---------- replay cache ----------

// ReplayCache remembers accepted deliveries until their timestamp leaves the tolerance window.
// It is safe for concurrent use. The zero value is an empty cache of DefaultCacheSize, the same
// as NewReplayCache(0). A full cache rejects new deliveries (fail closed) rather than
// forgetting ones that could still be replayed.
type ReplayCache struct {
	mu   sync.Mutex
	max  int
	seen map[[32]byte]int64 // delivery digest -> unix time after which it can be forgotten
}

// NewReplayCache returns a cache holding at most max deliveries (DefaultCacheSize if max <= 0).
func NewReplayCache(max int) *ReplayCache {
	if max <= 0 {
		max = DefaultCacheSize
	}
	return &ReplayCache{max: max, seen: make(map[[32]byte]int64)}
}

// add records key until expires; it returns ReasonReplay if key is already present, or
// ReasonCacheFull if the cache is full after dropping expired entries.
func (c *ReplayCache) add(key [32]byte, expires, now int64) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[[32]byte]int64)
	}
	if c.max <= 0 {
		c.max = DefaultCacheSize
	}
	if exp, ok := c.seen[key]; ok && exp >= now {
		return ReasonReplay
	}
	if len(c.seen) >= c.max {
		for k, exp := range c.seen {
			if exp < now {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= c.max {
			return ReasonCacheFull
		}
	}
	c.seen[key] = expires
	return ""
}

// Len returns the number of remembered deliveries.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// ---------- verify ----------

// Verifier checks deliveries against a fixed set of trusted public keys.
type Verifier struct {
	keys      map[string]*mldsa.PublicKey
	tolerance time.Duration
	cache     *ReplayCache
	now       func() time.Time
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithTolerance sets the timestamp window (default 5 minutes). It must be positive.
func WithTolerance(d time.Duration) Option { return func(v *Verifier) { v.tolerance = d } }

// WithClock replaces time.Now (tests).
func WithClock(now func() time.Time) Option { return func(v *Verifier) { v.now = now } }

// NewVerifier trusts the given ML-DSA-44 public keys and records accepted deliveries in cache.
// The cache is required (a nil cache is an error): share one cache between every verifier and
// every process instance that accepts the same deliveries, or a delivery accepted by one can be
// replayed to another.
func NewVerifier(publics [][]byte, cache *ReplayCache, opts ...Option) (*Verifier, error) {
	if cache == nil {
		return nil, errors.New("pql: webhook verifier needs a replay cache (NewReplayCache)")
	}
	v := &Verifier{keys: make(map[string]*mldsa.PublicKey), tolerance: DefaultTolerance, cache: cache, now: time.Now}
	for _, o := range opts {
		o(v)
	}
	if v.tolerance <= 0 {
		return nil, errors.New("pql: webhook tolerance must be positive")
	}
	if len(publics) == 0 {
		return nil, fmt.Errorf("%w: no trusted webhook keys", pql.ErrKeyset)
	}
	for _, p := range publics {
		kid, err := KeyID(p)
		if err != nil {
			return nil, err
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", pql.ErrKeyset, err)
		}
		v.keys[kid] = pk
	}
	return v, nil
}

// Verify checks a delivery: header is the PQL-Webhook-Signature value, body the raw request body.
// It returns the signer's kid, or an *Error (matching pql.ErrVerify) naming the reason. Checks run
// in this order: header format, known kid, timestamp window, signature, replay. A delivery is only
// recorded in the replay cache after its signature verified.
func (v *Verifier) Verify(header string, body []byte) (string, error) {
	p, ok := parseHeader(header)
	if !ok {
		return "", reject(ReasonMalformed)
	}
	pk, ok := v.keys[p.kid]
	if !ok {
		return "", reject(ReasonUnknownKey)
	}
	now := v.now().Unix()
	tol := int64(v.tolerance / time.Second)
	if p.t > now+tol || p.t < now-tol {
		return "", reject(ReasonExpired)
	}
	m, ok := signedMessage(p.kid, p.t, body)
	if !ok {
		return "", reject(ReasonMalformed)
	}
	if err := mldsa.Verify(pk, m, p.sig, &mldsa.Options{Context: Context}); err != nil {
		return "", reject(ReasonBadSignature)
	}
	if r := v.cache.add(sha256.Sum256(m), p.t+tol, now); r != "" {
		return "", reject(r)
	}
	return p.kid, nil
}
