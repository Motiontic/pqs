package core

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"time"
	"unicode/utf8"

	pql "github.com/Motiontic/pqs/packages/go"
)

// Keyset constants (spec/keyset.md).
const (
	KidLen       = 8
	KeysetFormat = 0
)

// Purpose is a keyset purpose (spec/keyset.md section 1).
type Purpose string

// Purposes.
const (
	PurposeSeal  Purpose = "seal"
	PurposeSign  Purpose = "sign"
	PurposeToken Purpose = "token"
)

// Code returns the purpose code mixed into key ids, or 0 for an unknown purpose.
func (p Purpose) Code() byte {
	switch p {
	case PurposeSeal:
		return 0x01
	case PurposeSign:
		return 0x02
	case PurposeToken:
		return 0x03
	}
	return 0
}

// Status is a key status (spec/keyset.md section 3).
type Status string

// Statuses.
const (
	StatusPrimary Status = "primary"
	StatusActive  Status = "active"
	StatusRetired Status = "retired"
)

func (s Status) valid() bool {
	return s == StatusPrimary || s == StatusActive || s == StatusRetired
}

// Kid computes SHA-256("PQL1 kid" || u16(suite) || u8(purpose code) || public key)[0:8].
func Kid(suite Suite, purpose Purpose, public []byte) [KidLen]byte {
	h := sha256.New()
	h.Write([]byte("PQL1 kid"))
	h.Write([]byte{byte(suite >> 8), byte(suite), purpose.Code()})
	h.Write(public)
	var k [KidLen]byte
	copy(k[:], h.Sum(nil))
	return k
}

// KEMPublic is a seal public key of any suite.
type KEMPublic interface {
	Encaps() (ct, ss []byte, err error)
	Bytes() []byte
}

// KEMPrivate is a seal secret key of any suite.
type KEMPrivate interface {
	Decaps(ct []byte) ([]byte, error)
}

// SignerPublic is a sign public key of any suite; ctx is the 15-byte PQLG header.
type SignerPublic interface {
	Verify(ctx, msg, sig []byte) bool
	Bytes() []byte
}

// SignerPrivate is a sign secret key of any suite.
type SignerPrivate interface {
	Sign(ctx, msg []byte) ([]byte, error)
}

// Key is one key of a keyset. Material is parsed when the key is created or loaded, so a Key in a
// Keyset is always valid. Suite is per key: one keyset may mix suites (spec/keyset.md section 4).
type Key struct {
	Kid     [KidLen]byte
	Suite   Suite
	Status  Status
	Created time.Time
	public  []byte
	secret  *secretBytes // nil in a public keyset; see secretBytes for why it is a pointer

	SealPub  KEMPublic
	SealPriv KEMPrivate
	SignPub  SignerPublic
	SignPriv SignerPrivate
	TokPub   *mldsa.PublicKey
	TokPriv  *TokenPrivate
}

// KidHex returns the kid as lowercase hex.
func (k *Key) KidHex() string { return hex.EncodeToString(k.Kid[:]) }

// Public returns a copy of the public key bytes.
func (k *Key) Public() []byte { return append([]byte(nil), k.public...) }

// HasSecret reports whether the key holds secret material.
func (k *Key) HasSecret() bool { return k.secret != nil }

// Keyset is one purpose, one or more keys, exactly one primary (spec/keyset.md). Methods that change
// it (Add, Promote, Retire) are not safe to call concurrently with any other use.
type Keyset struct {
	Purpose Purpose
	Keys    []*Key
}

func errf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{pql.ErrKeyset}, a...)...)
}

// suiteFor checks that suite s is implemented for purpose p. Token keys exist only for
// PQL-DEFAULT in v0.1 (spec/suites.md).
func suiteFor(p Purpose, s Suite) error {
	if p.Code() == 0 {
		return errf("unknown purpose %q", p)
	}
	if !s.Known() {
		return errf("unsupported suite %s", s)
	}
	if p == PurposeToken && !suites[s].token {
		return errf("%s has no token keys in v0.1", s)
	}
	return nil
}

func secretLen(p Purpose, s Suite) int {
	switch p {
	case PurposeSeal:
		return suites[s].sealSecret
	case PurposeSign:
		return suites[s].signSecret
	case PurposeToken:
		return TokenSeedLen
	}
	return 0
}

// KeyFromSecret builds a PQL-DEFAULT key of the given purpose from its secret.
func KeyFromSecret(p Purpose, secret []byte, status Status, created time.Time) (*Key, error) {
	return KeyFromSecretSuite(p, SuiteDefault, secret, status, created)
}

// KeyFromSecretSuite builds a key of the given purpose and suite from its secret
// (spec/suites.md section 8 sizes).
func KeyFromSecretSuite(p Purpose, s Suite, secret []byte, status Status, created time.Time) (*Key, error) {
	if err := suiteFor(p, s); err != nil {
		return nil, err
	}
	if len(secret) != secretLen(p, s) {
		return nil, errf("bad secret for purpose %q suite %s", p, s)
	}
	k := &Key{Suite: s, Status: status, Created: created, secret: newSecretBytes(secret)}
	switch {
	case p == PurposeSeal && s == SuiteDefault:
		x, err := XWingFromSeed(secret)
		if err != nil {
			return nil, errf("bad seal secret")
		}
		k.SealPriv, k.SealPub, k.public = x, x.Public(), x.Public().Bytes()
	case p == PurposeSeal && s == SuiteHigh:
		x, err := HighKEMFromSecret(secret)
		if err != nil {
			return nil, errf("bad seal secret")
		}
		k.SealPriv, k.SealPub, k.public = x, x.pub, x.pub.Bytes()
	case p == PurposeSeal && s == SuiteCNSA:
		x, err := CNSAKEMFromSecret(secret)
		if err != nil {
			return nil, errf("bad seal secret")
		}
		k.SealPriv, k.SealPub, k.public = x, x.pub, x.pub.Bytes()
	case p == PurposeSign && s == SuiteDefault:
		c, err := CompositeFromSeed(secret)
		if err != nil {
			return nil, errf("bad sign secret")
		}
		k.SignPriv, k.SignPub, k.public = c, c.Public(), c.Public().Bytes()
	case p == PurposeSign && s == SuiteHigh:
		c, err := Composite87FromSecret(secret)
		if err != nil {
			return nil, errf("bad sign secret")
		}
		k.SignPriv, k.SignPub, k.public = c, c.Public(), c.Public().Bytes()
	case p == PurposeSign && s == SuiteCNSA:
		c, err := MLDSA87FromSeed(secret)
		if err != nil {
			return nil, errf("bad sign secret")
		}
		k.SignPriv, k.SignPub, k.public = c, c.Public(), c.Public().Bytes()
	case p == PurposeToken:
		sk, pub, err := TokenFromSeed(secret)
		if err != nil {
			return nil, errf("bad token secret")
		}
		k.TokPriv, k.TokPub, k.public = &TokenPrivate{&tokenPrivate{sk: sk}}, sk.PublicKey(), pub
	default:
		return nil, errf("unsupported suite %s for purpose %q", s, p)
	}
	k.Kid = Kid(s, p, k.public)
	return k, nil
}

// KeyFromPublic builds a public-only PQL-DEFAULT key of the given purpose.
func KeyFromPublic(p Purpose, public []byte, status Status, created time.Time) (*Key, error) {
	return KeyFromPublicSuite(p, SuiteDefault, public, status, created)
}

// KeyFromPublicSuite builds a public-only key of the given purpose and suite.
func KeyFromPublicSuite(p Purpose, s Suite, public []byte, status Status, created time.Time) (*Key, error) {
	if err := suiteFor(p, s); err != nil {
		return nil, err
	}
	k := &Key{Suite: s, Status: status, Created: created, public: append([]byte(nil), public...)}
	var err error
	switch {
	case p == PurposeSeal && s == SuiteDefault:
		var x *XWingPublic
		if x, err = ParseXWingPublic(public); err == nil {
			k.SealPub = x
		}
	case p == PurposeSeal && s == SuiteHigh:
		var x *HighKEMPublic
		if x, err = ParseHighKEMPublic(public); err == nil {
			k.SealPub = x
		}
	case p == PurposeSeal && s == SuiteCNSA:
		var x *CNSAKEMPublic
		if x, err = ParseCNSAKEMPublic(public); err == nil {
			k.SealPub = x
		}
	case p == PurposeSign && s == SuiteDefault:
		var c *CompositePublic
		if c, err = ParseCompositePublic(public); err == nil {
			k.SignPub = c
		}
	case p == PurposeSign && s == SuiteHigh:
		var c *Composite87Public
		if c, err = ParseComposite87Public(public); err == nil {
			k.SignPub = c
		}
	case p == PurposeSign && s == SuiteCNSA:
		var c *MLDSA87Public
		if c, err = ParseMLDSA87Public(public); err == nil {
			k.SignPub = c
		}
	case p == PurposeToken:
		k.TokPub, err = ParseTokenPublic(public)
	default:
		return nil, errf("unsupported suite %s for purpose %q", s, p)
	}
	if err != nil {
		return nil, errf("bad public key")
	}
	k.Kid = Kid(s, p, k.public)
	return k, nil
}

func newKey(p Purpose, s Suite, status Status) (*Key, error) {
	if err := suiteFor(p, s); err != nil {
		return nil, err
	}
	if p == PurposeSeal && !SealSuiteAllowed(s) {
		return nil, errFIPSSeal(s)
	}
	for range 8 {
		secret := make([]byte, secretLen(p, s))
		rand.Read(secret)
		k, err := KeyFromSecretSuite(p, s, secret, status, time.Now().UTC().Truncate(time.Second))
		clear(secret)
		// A random 48-byte P-384 scalar is >= n with probability about 2^-190; draw again.
		if err == nil || s != SuiteHigh {
			return k, err
		}
	}
	return nil, errf("could not draw a key")
}

// Create returns a new private keyset of the given purpose with one primary PQL-DEFAULT key.
func Create(p Purpose) (*Keyset, error) { return CreateSuite(p, SuiteDefault) }

// CreateSuite returns a new private keyset of the given purpose with one primary key of suite s.
func CreateSuite(p Purpose, s Suite) (*Keyset, error) {
	k, err := newKey(p, s, StatusPrimary)
	if err != nil {
		return nil, err
	}
	return &Keyset{Purpose: p, Keys: []*Key{k}}, nil
}

// Find returns the key with the given kid, or nil.
func (ks *Keyset) Find(kid []byte) *Key {
	if ks == nil || len(kid) != KidLen {
		return nil
	}
	for _, k := range ks.Keys {
		if bytes.Equal(k.Kid[:], kid) {
			return k
		}
	}
	return nil
}

// FindHex returns the key with the given lowercase-hex kid.
func (ks *Keyset) FindHex(kid string) *Key {
	b, err := hex.DecodeString(kid)
	if err != nil || hex.EncodeToString(b) != kid {
		return nil
	}
	return ks.Find(b)
}

// Primary returns the primary key, or nil.
func (ks *Keyset) Primary() *Key {
	if ks == nil {
		return nil
	}
	for _, k := range ks.Keys {
		if k.Status == StatusPrimary {
			return k
		}
	}
	return nil
}

// IsPrivate reports whether every key holds its secret.
func (ks *Keyset) IsPrivate() bool {
	if ks == nil || len(ks.Keys) == 0 {
		return false
	}
	for _, k := range ks.Keys {
		if !k.HasSecret() {
			return false
		}
	}
	return true
}

// Add appends a new active key of the primary key's suite and returns it. Only private keysets
// can grow.
func (ks *Keyset) Add() (*Key, error) {
	p := ks.Primary()
	if p == nil {
		return nil, errf("add needs a keyset with a primary key")
	}
	return ks.AddSuite(p.Suite)
}

// AddSuite appends a new active key of suite s and returns it. Only private keysets can grow.
func (ks *Keyset) AddSuite(s Suite) (*Key, error) {
	if !ks.IsPrivate() {
		return nil, errf("add needs a private keyset")
	}
	k, err := newKey(ks.Purpose, s, StatusActive)
	if err != nil {
		return nil, err
	}
	if ks.Find(k.Kid[:]) != nil {
		return nil, errf("duplicate kid")
	}
	ks.Keys = append(ks.Keys, k)
	return k, nil
}

// Promote makes the key with the given kid primary; the old primary becomes active.
func (ks *Keyset) Promote(kid []byte) error {
	k := ks.Find(kid)
	if k == nil {
		return errf("unknown kid")
	}
	if k.Status == StatusPrimary {
		return nil
	}
	if p := ks.Primary(); p != nil {
		p.Status = StatusActive
	}
	k.Status = StatusPrimary
	return nil
}

// Retire marks the key with the given kid retired. The primary cannot be retired.
func (ks *Keyset) Retire(kid []byte) error {
	k := ks.Find(kid)
	if k == nil {
		return errf("unknown kid")
	}
	if k.Status == StatusPrimary {
		return errf("cannot retire the primary key; promote another first")
	}
	k.Status = StatusRetired
	return nil
}

// Public returns a copy of the keyset without secret material.
func (ks *Keyset) Public() *Keyset {
	out := &Keyset{Purpose: ks.Purpose}
	for _, k := range ks.Keys {
		c := *k
		c.secret, c.SealPriv, c.SignPriv, c.TokPriv = nil, nil, nil, nil
		c.public = append([]byte(nil), k.public...)
		out.Keys = append(out.Keys, &c)
	}
	return out
}

// ---------- file format (spec/keyset.md section 4) ----------

type fileKey struct {
	Kid     string  `json:"kid"`
	Suite   string  `json:"suite"`
	Status  string  `json:"status"`
	Created string  `json:"created"`
	Public  string  `json:"public"`
	Secret  *string `json:"secret,omitempty"`
}

type fileKeyset struct {
	Format  *int      `json:"pql_keyset"`
	Purpose string    `json:"purpose"`
	Keys    []fileKey `json:"keys"`
}

// Member names a keyset file may use, exactly (case-sensitive). encoding/json matches struct
// fields case-insensitively, so Load checks the names itself before the struct decode.
var (
	fileKeysetMembers = map[string]bool{"pql_keyset": true, "purpose": true, "keys": true}
	fileKeyMembers    = map[string]bool{"kid": true, "suite": true, "status": true, "created": true, "public": true, "secret": true}
	// createdRE is the one created-time syntax every SDK accepts: UTC "Z", uppercase "T", at most
	// nine fractional digits. Load also refuses year 0000 (years are 0001-9999), and time.Parse
	// rejects dates that do not exist.
	createdRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

// checkMembers rejects a JSON object with any member name not exactly in allowed. Duplicates and
// null values were already refused by checkTokens.
func checkMembers(raw []byte, allowed map[string]bool) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errf("bad keyset json")
	}
	for name := range m {
		if !allowed[name] {
			return errf("unknown member %q", name)
		}
	}
	return nil
}

// checkTokens walks the whole document token by token and rejects a member name that appears
// twice in one object (at any depth) and any member whose value is null.
func checkTokens(data []byte) error {
	type frame struct {
		obj     bool
		wantKey bool
		names   map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errf("bad keyset json")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.obj && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name, ok := tok.(string)
			if !ok {
				return errf("bad keyset json")
			}
			if top.names[name] {
				return errf("duplicate member %q", name)
			}
			top.names[name] = true
			top.wantKey = false
			continue
		}
		// tok is a value (or the end of an array).
		if top != nil && top.obj {
			top.wantKey = true
			if tok == nil {
				return errf("member value is null")
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, wantKey: true, names: map[string]bool{}})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
	}
	return nil
}

// checkStrict applies the load rules (spec/keyset.md section 4.1) encoding/json does not: no
// BOM, valid UTF-8, no duplicate member names and no null member values at any depth, exact
// member names at the top level and in each key, and pql_keyset written as the integer literal 0.
func checkStrict(data []byte) error {
	if bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")) {
		return errf("keyset starts with a byte order mark")
	}
	if !utf8.Valid(data) {
		return errf("keyset is not valid UTF-8")
	}
	if err := checkTokens(data); err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return errf("bad keyset json")
	}
	if err := checkMembers(data, fileKeysetMembers); err != nil {
		return err
	}
	if v, ok := top["pql_keyset"]; !ok || string(v) != "0" {
		return errf("unsupported pql_keyset version")
	}
	var keys []json.RawMessage
	if err := json.Unmarshal(top["keys"], &keys); err != nil {
		return errf("bad keyset json")
	}
	for i, k := range keys {
		if err := checkMembers(k, fileKeyMembers); err != nil {
			return errf("key %d: %v", i, err)
		}
	}
	return nil
}

// Marshal writes the public keyset file: never any secret, whether or not the keys hold them.
// MarshalSecret writes the private file.
func (ks *Keyset) Marshal() ([]byte, error) { return ks.marshal(false) }

// MarshalSecret writes the private keyset file, secrets included. The keyset must be private.
// The result is a secret: write it with mode 0600 and never commit it.
func (ks *Keyset) MarshalSecret() ([]byte, error) {
	if !ks.IsPrivate() {
		return nil, errf("MarshalSecret needs a private keyset")
	}
	return ks.marshal(true)
}

func (ks *Keyset) marshal(secret bool) ([]byte, error) {
	if err := ks.validate(); err != nil {
		return nil, err
	}
	f := fileKeyset{Format: new(int), Purpose: string(ks.Purpose)}
	for _, k := range ks.Keys {
		fk := fileKey{
			Kid: k.KidHex(), Suite: k.Suite.String(), Status: string(k.Status),
			Created: k.Created.UTC().Format(time.RFC3339), Public: B64(k.public),
		}
		if secret && k.secret != nil {
			s := B64(*k.secret.p)
			fk.Secret = &s
		}
		f.Keys = append(f.Keys, fk)
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, errf("marshal")
	}
	return append(b, '\n'), nil
}

// validate checks the invariants every keyset must hold.
func (ks *Keyset) validate() error {
	if ks == nil || ks.Purpose.Code() == 0 {
		return errf("unknown purpose")
	}
	if len(ks.Keys) == 0 {
		return errf("no keys")
	}
	primaries, secrets := 0, 0
	seen := map[[KidLen]byte]bool{}
	for _, k := range ks.Keys {
		if !k.Status.valid() {
			return errf("unknown status %q", k.Status)
		}
		if k.Status == StatusPrimary {
			primaries++
		}
		if k.HasSecret() {
			secrets++
		}
		if seen[k.Kid] {
			return errf("duplicate kid %s", k.KidHex())
		}
		seen[k.Kid] = true
	}
	if primaries != 1 {
		return errf("need exactly one primary key, found %d", primaries)
	}
	if secrets != 0 && secrets != len(ks.Keys) {
		return errf("mixed public and private keys")
	}
	return nil
}

// Load parses and fully validates a keyset file: it recomputes public from secret and kid from
// public, and rejects any mismatch, a leading byte order mark, invalid UTF-8, a duplicate member
// name or a null member value at any depth, member names that are not exactly the spec's
// (case-sensitive), pql_keyset written other than as the literal 0, a created time outside
// YYYY-MM-DDTHH:MM:SS[.1-9 digits]Z, in year 0000 or not a real date, mixed public and private keys,
// unknown fields, duplicate kids, zero or several primaries,
// and any suite other than PQL-DEFAULT, PQL-HIGH or PQL-CNSA (token keys: PQL-DEFAULT only).
func Load(data []byte) (*Keyset, error) {
	if len(data) > pql.MaxKeysetBytes {
		return nil, errf("keyset larger than %d bytes", pql.MaxKeysetBytes)
	}
	if err := checkStrict(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f fileKeyset
	if err := dec.Decode(&f); err != nil {
		return nil, errf("bad keyset json")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errf("trailing data after keyset json")
	}
	if f.Format == nil || *f.Format != KeysetFormat {
		return nil, errf("unsupported pql_keyset version")
	}
	p := Purpose(f.Purpose)
	if p.Code() == 0 {
		return nil, errf("unknown purpose %q", f.Purpose)
	}
	ks := &Keyset{Purpose: p}
	for i, fk := range f.Keys {
		suite, ok := ParseSuite(fk.Suite)
		if !ok {
			return nil, errf("key %d: unsupported suite %q", i, fk.Suite)
		}
		if err := suiteFor(p, suite); err != nil {
			return nil, errf("key %d: %v", i, err)
		}
		st := Status(fk.Status)
		if !st.valid() {
			return nil, errf("key %d: unknown status %q", i, fk.Status)
		}
		if !createdRE.MatchString(fk.Created) || fk.Created[:4] == "0000" {
			return nil, errf("key %d: bad created time", i)
		}
		created, err := time.Parse(time.RFC3339Nano, fk.Created)
		if err != nil {
			return nil, errf("key %d: bad created time", i)
		}
		pub, err := UnB64(fk.Public)
		if err != nil {
			return nil, errf("key %d: bad public encoding", i)
		}
		var k *Key
		if fk.Secret != nil {
			sec, err := UnB64(*fk.Secret)
			if err != nil {
				return nil, errf("key %d: bad secret encoding", i)
			}
			k, err = KeyFromSecretSuite(p, suite, sec, st, created)
			clear(sec) // KeyFromSecretSuite keeps its own copy
			if err != nil {
				return nil, errf("key %d: bad secret", i)
			}
			if !bytes.Equal(k.public, pub) {
				return nil, errf("key %d: public does not match secret", i)
			}
		} else if k, err = KeyFromPublicSuite(p, suite, pub, st, created); err != nil {
			return nil, errf("key %d: bad public key", i)
		}
		if k.KidHex() != fk.Kid {
			return nil, errf("key %d: kid does not match public key", i)
		}
		ks.Keys = append(ks.Keys, k)
	}
	if err := ks.validate(); err != nil {
		return nil, err
	}
	return ks, nil
}
