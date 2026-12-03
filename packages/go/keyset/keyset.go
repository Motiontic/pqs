// Package keyset implements PQS keysets (spec/keyset.md): one purpose, one or more keys, exactly
// one primary. Keyset files are JSON; a private keyset is a secret and must never be committed.
package keyset

import (
	"encoding/hex"
	"fmt"
	"os"

	pqs "github.com/Motiontic/pqs/packages/go"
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

// Purposes and statuses.
const (
	Seal  = core.PurposeSeal
	Sign  = core.PurposeSign
	Token = core.PurposeToken

	Primary = core.StatusPrimary
	Active  = core.StatusActive
	Retired = core.StatusRetired
)

// ParsePurpose returns the purpose named s ("seal", "sign" or "token").
func ParsePurpose(s string) (Purpose, error) {
	p := Purpose(s)
	if p.Code() == 0 {
		return "", fmt.Errorf("%w: unknown purpose %q", pqs.ErrKeyset, s)
	}
	return p, nil
}

// Create returns a new private keyset of the given purpose with one primary PQS-DEFAULT key.
func Create(p Purpose) (*Keyset, error) { return core.Create(p) }

// Load parses and validates a keyset file's bytes.
func Load(data []byte) (*Keyset, error) { return core.Load(data) }

// LoadFile reads and validates a keyset file.
func LoadFile(path string) (*Keyset, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", pqs.ErrKeyset, err)
	}
	return core.Load(b)
}

// Add adds a new active key to a private keyset and returns its kid (lowercase hex).
func Add(ks *Keyset) (string, error) {
	if ks == nil {
		return "", fmt.Errorf("%w: nil keyset", pqs.ErrKeyset)
	}
	k, err := ks.Add()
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

// Marshal returns the keyset file bytes (secrets included when present).
func Marshal(ks *Keyset) ([]byte, error) {
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keyset", pqs.ErrKeyset)
	}
	return ks.Marshal()
}

// Public returns a copy of ks without secret material: what an encrypt-only or verify-only
// service loads.
func Public(ks *Keyset) *Keyset { return ks.Public() }

func parseKid(ks *Keyset, kid string) ([]byte, error) {
	b, err := hex.DecodeString(kid)
	if ks == nil || err != nil || len(b) != core.KidLen || hex.EncodeToString(b) != kid {
		return nil, fmt.Errorf("%w: bad kid %q", pqs.ErrKeyset, kid)
	}
	return b, nil
}
