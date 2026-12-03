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
	"time"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Suite ids (spec/suites.md).
const (
	SuiteDefault     uint16 = 0x0001
	SuiteLegacy      uint16 = 0x00FF
	SuiteDefaultName        = "PQS-DEFAULT"
	KidLen                  = 8
	KeysetFormat            = 0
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

// Kid computes SHA-256("PQS1 kid" || u16(suite) || u8(purpose code) || public key)[0:8].
func Kid(suite uint16, purpose Purpose, public []byte) [KidLen]byte {
	h := sha256.New()
	h.Write([]byte("PQS1 kid"))
	h.Write([]byte{byte(suite >> 8), byte(suite), purpose.Code()})
	h.Write(public)
	var k [KidLen]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Key is one key of a keyset. Material is parsed when the key is created or loaded, so a Key in a
// Keyset is always valid.
type Key struct {
	Kid     [KidLen]byte
	Status  Status
	Created time.Time
	public  []byte
	secret  []byte // nil in a public keyset

	SealPub  *XWingPublic
	SealPriv *XWingPrivate
	SignPub  *CompositePublic
	SignPriv *CompositePrivate
	TokPub   *mldsa.PublicKey
	TokPriv  *mldsa.PrivateKey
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
	return fmt.Errorf("%w: "+format, append([]any{pqs.ErrKeyset}, a...)...)
}

func secretLen(p Purpose) int {
	switch p {
	case PurposeSeal:
		return XWingSeedLen
	case PurposeSign:
		return CompositeSeedLen
	case PurposeToken:
		return TokenSeedLen
	}
	return 0
}

// KeyFromSecret builds a key of the given purpose from its secret seed.
func KeyFromSecret(p Purpose, secret []byte, status Status, created time.Time) (*Key, error) {
	if len(secret) != secretLen(p) || secretLen(p) == 0 {
		return nil, errf("bad secret for purpose %q", p)
	}
	k := &Key{Status: status, Created: created, secret: append([]byte(nil), secret...)}
	switch p {
	case PurposeSeal:
		x, err := XWingFromSeed(secret)
		if err != nil {
			return nil, errf("bad seal secret")
		}
		k.SealPriv, k.SealPub, k.public = x, x.Public(), x.Public().Bytes()
	case PurposeSign:
		c, err := CompositeFromSeed(secret)
		if err != nil {
			return nil, errf("bad sign secret")
		}
		k.SignPriv, k.SignPub, k.public = c, c.Public(), c.Public().Bytes()
	case PurposeToken:
		sk, pub, err := TokenFromSeed(secret)
		if err != nil {
			return nil, errf("bad token secret")
		}
		k.TokPriv, k.TokPub, k.public = sk, sk.PublicKey(), pub
	}
	k.Kid = Kid(SuiteDefault, p, k.public)
	return k, nil
}

// KeyFromPublic builds a public-only key of the given purpose.
func KeyFromPublic(p Purpose, public []byte, status Status, created time.Time) (*Key, error) {
	k := &Key{Status: status, Created: created, public: append([]byte(nil), public...)}
	var err error
	switch p {
	case PurposeSeal:
		k.SealPub, err = ParseXWingPublic(public)
	case PurposeSign:
		k.SignPub, err = ParseCompositePublic(public)
	case PurposeToken:
		k.TokPub, err = ParseTokenPublic(public)
	default:
		return nil, errf("unknown purpose %q", p)
	}
	if err != nil {
		return nil, errf("bad public key")
	}
	k.Kid = Kid(SuiteDefault, p, k.public)
	return k, nil
}

func newKey(p Purpose, status Status) (*Key, error) {
	n := secretLen(p)
	if n == 0 {
		return nil, errf("unknown purpose %q", p)
	}
	secret := make([]byte, n)
	rand.Read(secret)
	return KeyFromSecret(p, secret, status, time.Now().UTC().Truncate(time.Second))
}

// Create returns a new private keyset of the given purpose with one primary PQS-DEFAULT key.
func Create(p Purpose) (*Keyset, error) {
	k, err := newKey(p, StatusPrimary)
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

// Add appends a new active key and returns it. Only private keysets can grow.
func (ks *Keyset) Add() (*Key, error) {
	if !ks.IsPrivate() {
		return nil, errf("add needs a private keyset")
	}
	k, err := newKey(ks.Purpose, StatusActive)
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
	Format  *int      `json:"pqs_keyset"`
	Purpose string    `json:"purpose"`
	Keys    []fileKey `json:"keys"`
}

// Marshal writes the keyset file. Secrets are included when the keys hold them; call Public first
// for a public keyset file.
func (ks *Keyset) Marshal() ([]byte, error) {
	if err := ks.validate(); err != nil {
		return nil, err
	}
	f := fileKeyset{Format: new(int), Purpose: string(ks.Purpose)}
	for _, k := range ks.Keys {
		fk := fileKey{
			Kid: k.KidHex(), Suite: SuiteDefaultName, Status: string(k.Status),
			Created: k.Created.UTC().Format(time.RFC3339), Public: B64(k.public),
		}
		if k.secret != nil {
			s := B64(k.secret)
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
// public, and rejects any mismatch, unknown fields, duplicate kids, zero or several primaries,
// and any suite other than PQS-DEFAULT.
func Load(data []byte) (*Keyset, error) {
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
		return nil, errf("unsupported pqs_keyset version")
	}
	p := Purpose(f.Purpose)
	if p.Code() == 0 {
		return nil, errf("unknown purpose %q", f.Purpose)
	}
	ks := &Keyset{Purpose: p}
	for i, fk := range f.Keys {
		if fk.Suite != SuiteDefaultName {
			return nil, errf("key %d: unsupported suite %q", i, fk.Suite)
		}
		st := Status(fk.Status)
		if !st.valid() {
			return nil, errf("key %d: unknown status %q", i, fk.Status)
		}
		created, err := time.Parse(time.RFC3339, fk.Created)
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
			if k, err = KeyFromSecret(p, sec, st, created); err != nil {
				return nil, errf("key %d: bad secret", i)
			}
			if !bytes.Equal(k.public, pub) {
				return nil, errf("key %d: public does not match secret", i)
			}
		} else if k, err = KeyFromPublic(p, pub, st, created); err != nil {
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
