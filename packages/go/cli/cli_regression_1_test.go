package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression: ISSUE-001 — `pql keys public KEYSET -o PUBLIC`, the form the usage text documents,
// was rejected with "wrong number of arguments" because flags after a positional were not parsed.
// Found by /qa on 2026-12-04
// Report: .loops/runs/pqs-l03-core-go/2026-12-03T19-39-31-499Z/proof/qa.md
func TestFlagsAfterPositional(t *testing.T) {
	d := t.TempDir()
	ks, pub := filepath.Join(d, "s.key"), filepath.Join(d, "s.pub")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks))
	must(t, run(t, "", "keys", "public", ks, "-o", pub)) // documented order
	b, err := os.ReadFile(pub)
	if err != nil || bytes.Contains(b, []byte(`"secret"`)) {
		t.Fatalf("public keyset not written or has secrets: %v", err)
	}

	in, env, back := filepath.Join(d, "in"), filepath.Join(d, "in.pql1"), filepath.Join(d, "back")
	os.WriteFile(in, []byte("x"), 0o600)
	must(t, run(t, "", "seal", in, "-k", pub, "-o", env))
	must(t, run(t, "", "open", env, "-k", ks, "-o", back))
	if got, _ := os.ReadFile(back); string(got) != "x" {
		t.Fatalf("round trip %q", got)
	}

	// "--" still ends flag parsing: a file named "-o" after it is the input, not a flag.
	dash := filepath.Join(d, "-o")
	os.WriteFile(dash, []byte("y"), 0o600)
	t.Chdir(d)
	r := must(t, run(t, "", "seal", "-k", pub, "--text", "--", "-o"))
	if !strings.HasPrefix(r.stdout, "pql1.") {
		t.Fatalf("seal of file named -o: %q", r.stdout)
	}

	// Too many positionals are still a usage error.
	if r := run(t, "", "keys", "public", ks, ks, "-o", pub); r.code != ExitUsage {
		t.Fatalf("extra positional: exit %d", r.code)
	}
}
