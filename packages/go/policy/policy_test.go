package policy

import (
	"crypto/fips140"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/fips"
)

func TestLoadExample(t *testing.T) {
	src := `# pql.policy.yaml: one file controls the whole app
suite: PQL-DEFAULT       # hybrid: X25519+ML-KEM-768, Ed25519+ML-DSA-65, AES-256-GCM
fips: false              # true = only the FIPS-validated engine may run
legacy: verify-only      # old RSA/ECC data can be read, never created
rotate_every: 90d
cbom: "./cbom.json"      # every key and algorithm in use
`
	p, err := Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{Suite: "PQL-DEFAULT", FIPS: false, Legacy: LegacyVerifyOnly, RotateEvery: 90 * 24 * time.Hour, CBOM: "./cbom.json"}
	if *p != want {
		t.Fatalf("got %+v, want %+v", *p, want)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if p2, err := LoadFile(path); err != nil || *p2 != want {
		t.Fatalf("LoadFile: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	for _, src := range []string{"", "\n# only comments\n", "fips: false\r\n"} {
		p, err := Load([]byte(src))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if p.Suite != "PQL-DEFAULT" || p.Legacy != LegacyDeny {
			t.Fatalf("%q: defaults %+v", src, p)
		}
	}
}

// fips: true is enforced: it turns FIPS mode on, and fails when the Go Cryptographic Module is
// not in FIPS 140-3 mode (run the suite with GODEBUG=fips140=on to cover the other branch).
func TestFIPS(t *testing.T) {
	p, err := Load([]byte("fips: true\r\n"))
	if !fips140.Enabled() {
		if !errors.Is(err, pql.ErrPolicy) || !strings.Contains(err.Error(), "FIPS mode") {
			t.Fatalf("fips: true without crypto/fips140: want ErrPolicy naming FIPS mode, got %v", err)
		}
		if fips.Enabled() {
			t.Fatal("a failed policy load turned FIPS mode on")
		}
		return
	}
	if err != nil || !p.FIPS {
		t.Fatalf("CRLF fips: true: %v %+v", err, p)
	}
	if !fips.Enabled() {
		t.Fatal("fips: true did not turn FIPS mode on")
	}
	if p, err := Load([]byte("fips: false\n")); err != nil || p.FIPS || !fips.Enabled() {
		t.Fatalf("fips: false must not turn FIPS mode off: %v %+v", err, p)
	}
}

// PQL-HIGH and PQL-CNSA are implemented since v0.1 (spec/suites.md sections 6-7).
func TestSuites(t *testing.T) {
	for _, name := range []string{"PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"} {
		p, err := Load([]byte("suite: " + name + "\n"))
		if err != nil || p.Suite != name {
			t.Errorf("%s: %v %+v", name, err, p)
		}
	}
}

func TestRejects(t *testing.T) {
	for _, src := range []string{
		"suite: PQL-LEGACY",
		"suite: pql-high",
		"suite: PQL-UNKNOWN",
		"suite: pql-default",
		"fips: yes",
		"fips: 1",
		"legacy: allow",
		"rotate_every: 90",
		"rotate_every: 0d",
		"rotate_every: -1d",
		"rotate_every: 1w",
		"rotate_every: 99999999999999d",
		"unknown: x",
		"suite: PQL-DEFAULT\nsuite: PQL-DEFAULT",
		"  suite: PQL-DEFAULT",
		"suite:",
		"suite: # nothing",
		"suite PQL-DEFAULT",
		"cbom: [a, b]",
		"cbom: \"unterminated",
		"cbom: \"a\" b",
		"cbom: \"a\\nb\"",
		"cbom: &anchor x",
		"- suite: PQL-DEFAULT",
	} {
		if _, err := Load([]byte(src)); !errors.Is(err, pql.ErrPolicy) {
			t.Errorf("%q: want ErrPolicy, got %v", src, err)
		}
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); !errors.Is(err, pql.ErrPolicy) {
		t.Errorf("missing file: %v", err)
	}
}
