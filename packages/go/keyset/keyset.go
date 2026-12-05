// Package keyset implements PQL keysets (spec/keyset.md): one purpose, one or more keys, exactly
// one primary. Keyset files are JSON; a private keyset is a secret and must never be committed.
package keyset

import (
	"encoding/hex"
	"fmt"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

// Keyset is a loaded, validated keyset. Mutating methods (Add, Promote, Retire) must not run
// concurrently with any other use of the same keyset.
type Keyset = core.Keyset

// Key is one key of a keyset.
type Key = core.Key

// Purpose is a keyset purpose.
type Purpose = core.Purpose

// Status is a key status.
type Status = core.Status

// Suite is a PQL suite (spec/suites.md). Each key carries its own suite; a keyset may mix them.
type Suite = core.Suite

// Purposes, statuses and suites.
const (
	Seal  = core.PurposeSeal
	Sign  = core.PurposeSign
	Token = core.PurposeToken

	Primary = core.StatusPrimary
	Active  = core.StatusActive
	Retired = core.StatusRetired

	SuiteDefault = core.SuiteDefault // PQL-DEFAULT: X-Wing, ML-DSA-65 + Ed25519 (seal, sign, token)
	SuiteHigh    = core.SuiteHigh    // PQL-HIGH: ML-KEM-1024 + P-384, ML-DSA-87 + ECDSA-P384 (seal, sign)
	SuiteCNSA    = core.SuiteCNSA    // PQL-CNSA: ML-KEM-1024, ML-DSA-87 (seal, sign)
)

// ParseSuite returns the suite named s ("PQL-DEFAULT", "PQL-HIGH" or "PQL-CNSA").
func ParseSuite(s string) (Suite, error) {
	id, ok := core.ParseSuite(s)
	if !ok {
		return 0, fmt.Errorf("%w: unknown suite %q", pql.ErrKeyset, s)
	}
	return id, nil
}

// Option configures Create and Add.
type Option func(*options)

type options struct {
	suite Suite
	set   bool // WithSuite was given
}

// WithSuite picks the suite of the new key. Without it, Create makes a PQL-DEFAULT key and Add a
// key of the primary key's suite. Token keysets accept only PQL-DEFAULT in v0.1. In FIPS mode
// (package fips) seal keysets accept only PQL-CNSA.
func WithSuite(s Suite) Option { return func(o *options) { o.suite, o.set = s, true } }

func collect(opts []Option) options {
	o := options{suite: SuiteDefault}
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return o
}

// ParsePurpose returns the purpose named s ("seal", "sign" or "token").
func ParsePurpose(s string) (Purpose, error) {
	p := Purpose(s)
	if p.Code() == 0 {
		return "", fmt.Errorf("%w: unknown purpose %q", pql.ErrKeyset, s)
	}
	return p, nil
}

// Create returns a new private keyset of the given purpose with one primary key, of suite
// PQL-DEFAULT unless WithSuite says otherwise.
func Create(p Purpose, opts ...Option) (*Keyset, error) {
	return core.CreateSuite(p, collect(opts).suite)
}

// Load parses and validates a keyset file's bytes.
func Load(data []byte) (*Keyset, error) { return core.Load(data) }

// LoadFile reads and validates a keyset file. It reads at most pql.MaxKeysetBytes + 1 bytes.
func LoadFile(path string) (*Keyset, error) {
	b, err := core.ReadFileLimit(path, pql.MaxKeysetBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", pql.ErrKeyset, err)
	}
	return core.Load(b)
}

// Add adds a new active key to a private keyset and returns its kid (lowercase hex). The key has
// the primary key's suite unless WithSuite says otherwise; a keyset may mix suites (add a
// PQL-HIGH key, promote it, keep the old key to open old data).
func Add(ks *Keyset, opts ...Option) (string, error) {
	if ks == nil {
		return "", fmt.Errorf("%w: nil keyset", pql.ErrKeyset)
	}
	var k *Key
	var err error
	if o := collect(opts); o.set {
		k, err = ks.AddSuite(o.suite)
	} else {
		k, err = ks.Add()
	}
	if err != nil {
		return "", err
	}
	return k.KidHex(), nil
}

// Promote makes the key with the given kid (lowercase hex) primary; the old primary becomes active.
func Promote(ks *Keyset, kid string) error {
	b, err := parseKid(ks, kid)
	if err != nil {
		return err
	}
	return ks.Promote(b)
}

// Retire marks the key with the given kid (lowercase hex) retired. The primary cannot be retired.
func Retire(ks *Keyset, kid string) error {
	b, err := parseKid(ks, kid)
	if err != nil {
		return err
	}
	return ks.Retire(b)
}

// Marshal returns the PUBLIC keyset file bytes: secrets are never written, even when ks holds
// them. Use MarshalSecret for the private file.
func Marshal(ks *Keyset) ([]byte, error) {
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keyset", pql.ErrKeyset)
	}
	return ks.Marshal()
}

// MarshalSecret returns the PRIVATE keyset file bytes, secrets included. ks must be private. The
// result is a secret: write it with mode 0600, keep it in a secret store, never commit it.
func MarshalSecret(ks *Keyset) ([]byte, error) {
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keyset", pql.ErrKeyset)
	}
	return ks.MarshalSecret()
}

// Public returns a copy of ks without secret material: what an encrypt-only or verify-only
// service loads.
func Public(ks *Keyset) *Keyset { return ks.Public() }

func parseKid(ks *Keyset, kid string) ([]byte, error) {
	b, err := hex.DecodeString(kid)
	if ks == nil || err != nil || len(b) != core.KidLen || hex.EncodeToString(b) != kid {
		return nil, fmt.Errorf("%w: bad kid %q", pql.ErrKeyset, kid)
	}
	return b, nil
}
