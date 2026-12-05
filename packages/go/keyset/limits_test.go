package keyset

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxKeysetBytes (spec/limits.md): a keyset padded with trailing whitespace to exactly the limit
// loads, from bytes and from a file; one byte more fails with ErrKeyset.
func TestKeysetLimit(t *testing.T) {
	ks, err := Create(Sign) // file limits do not depend on the purpose; sign works in FIPS mode
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(Public(ks))
	if err != nil {
		t.Fatal(err)
	}
	at := append(b, bytes.Repeat([]byte(" "), pql.MaxKeysetBytes-len(b))...)
	over := append(bytes.Clone(at), ' ')
	dir := t.TempDir()
	atPath, overPath := filepath.Join(dir, "at.json"), filepath.Join(dir, "over.json")
	if err := os.WriteFile(atPath, at, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overPath, over, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(at); err != nil {
		t.Fatalf("Load at the limit: %v", err)
	}
	if _, err := LoadFile(atPath); err != nil {
		t.Fatalf("LoadFile at the limit: %v", err)
	}
	if _, err := Load(over); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("Load over the limit: %v", err)
	}
	if _, err := LoadFile(overPath); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("LoadFile over the limit: %v", err)
	}
}
