package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxPolicyBytes (spec/limits.md): a policy padded with a comment to exactly the limit loads, from
// bytes and from a file; one byte more fails with ErrPolicy.
func TestPolicyLimit(t *testing.T) {
	head := "suite: PQL-HIGH\n#"
	at := head + strings.Repeat("x", pql.MaxPolicyBytes-len(head))
	over := at + "x"
	dir := t.TempDir()
	atPath, overPath := filepath.Join(dir, "at.yaml"), filepath.Join(dir, "over.yaml")
	if err := os.WriteFile(atPath, []byte(at), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overPath, []byte(over), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := Load([]byte(at)); err != nil || p.Suite != "PQL-HIGH" {
		t.Fatalf("Load at the limit: %v", err)
	}
	if p, err := LoadFile(atPath); err != nil || p.Suite != "PQL-HIGH" {
		t.Fatalf("LoadFile at the limit: %v", err)
	}
	if _, err := Load([]byte(over)); !errors.Is(err, pql.ErrPolicy) {
		t.Fatalf("Load over the limit: %v", err)
	}
	if _, err := LoadFile(overPath); !errors.Is(err, pql.ErrPolicy) {
		t.Fatalf("LoadFile over the limit: %v", err)
	}
}
