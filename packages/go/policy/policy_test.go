package policy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	pqs "github.com/Motiontic/pqs/packages/go"
)

func TestLoadExample(t *testing.T) {
	src := `# pqs.policy.yaml: one file controls the whole app
suite: PQS-DEFAULT       # hybrid: X25519+ML-KEM-768, Ed25519+ML-DSA-65, AES-256-GCM
fips: false              # true = only the FIPS-validated engine may run
legacy: verify-only      # old RSA/ECC data can be read, never created
rotate_every: 90d
cbom: "./cbom.json"      # every key and algorithm in use
`
	p, err := Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{Suite: "PQS-DEFAULT", FIPS: false, Legacy: LegacyVerifyOnly, RotateEvery: 90 * 24 * time.Hour, CBOM: "./cbom.json"}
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
	for _, src := range []string{"", "\n# only comments\n", "fips: true\r\n"} {
		p, err := Load([]byte(src))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if p.Suite != "PQS-DEFAULT" || p.Legacy != LegacyDeny {
			t.Fatalf("%q: defaults %+v", src, p)
		}
	}
	if p, _ := Load([]byte("fips: true\r\n")); !p.FIPS {
		t.Fatal("CRLF fips: true not read")
	}
}

// PQS-HIGH and PQS-CNSA are implemented since v0.1 (spec/suites.md sections 6-7).
func TestSuites(t *testing.T) {
	for _, name := range []string{"PQS-DEFAULT", "PQS-HIGH", "PQS-CNSA"} {
		p, err := Load([]byte("suite: " + name + "\n"))
		if err != nil || p.Suite != name {
			t.Errorf("%s: %v %+v", name, err, p)
		}
	}
}

func TestRejects(t *testing.T) {
	for _, src := range []string{
		"suite: PQS-LEGACY",
		"suite: pqs-high",
		"suite: PQS-UNKNOWN",
		"suite: pqs-default",
		"fips: yes",
		"fips: 1",
		"legacy: allow",
		"rotate_every: 90",
		"rotate_every: 0d",
		"rotate_every: -1d",
		"rotate_every: 1w",
		"rotate_every: 99999999999999d",
		"unknown: x",
		"suite: PQS-DEFAULT\nsuite: PQS-DEFAULT",
		"  suite: PQS-DEFAULT",
		"suite:",
		"suite: # nothing",
		"suite PQS-DEFAULT",
		"cbom: [a, b]",
		"cbom: \"unterminated",
		"cbom: \"a\" b",
		"cbom: \"a\\nb\"",
		"cbom: &anchor x",
		"- suite: PQS-DEFAULT",
	} {
		if _, err := Load([]byte(src)); !errors.Is(err, pqs.ErrPolicy) {
			t.Errorf("%q: want ErrPolicy, got %v", src, err)
		}
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); !errors.Is(err, pqs.ErrPolicy) {
		t.Errorf("missing file: %v", err)
	}
}
