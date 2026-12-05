package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// open -o into an existing world-readable file: the plaintext lands in a fresh 0600 file that
// replaces it (temp file + rename); no temp file is left behind.
func TestOpenOutputIsPrivate(t *testing.T) {
	d := t.TempDir()
	ks := filepath.Join(d, "k.key")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks))
	env := must(t, run(t, "secret plaintext", "seal", "-k", ks)).stdout
	envPath, out := filepath.Join(d, "e.pql1"), filepath.Join(d, "out.txt")
	os.WriteFile(envPath, []byte(env), 0o600)
	if err := os.WriteFile(out, []byte("old contents, longer than the plaintext"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(out, 0o644)
	must(t, run(t, "", "open", "-k", ks, "-o", out, envPath))
	if got, _ := os.ReadFile(out); string(got) != "secret plaintext" {
		t.Fatalf("content %q", got)
	}
	if m := mode(t, out); m != 0o600 {
		t.Fatalf("existing output file mode %v, want 0600", m)
	}
	entries, _ := os.ReadDir(d)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pql-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// A failed open never touches the existing file.
	os.WriteFile(envPath, []byte("pql1.AAAA"), 0o600)
	if r := run(t, "", "open", "-k", ks, "-o", out, envPath); r.code != ExitFail {
		t.Fatal("bad envelope opened")
	}
	if got, _ := os.ReadFile(out); string(got) != "secret plaintext" {
		t.Fatal("output changed on failure")
	}
}

// The private keyset file has the secrets (keyset.MarshalSecret), the public one none.
func TestKeysetFilesPrivateAndPublic(t *testing.T) {
	d := t.TempDir()
	ks, pub := filepath.Join(d, "k.key"), filepath.Join(d, "k.pub")
	must(t, run(t, "", "keys", "new", "--purpose", "sign", "--out", ks, "--public-out", pub))
	priv, _ := os.ReadFile(ks)
	pb, _ := os.ReadFile(pub)
	if !bytes.Contains(priv, []byte(`"secret"`)) || bytes.Contains(pb, []byte(`"secret"`)) {
		t.Fatalf("private has secret: %v, public has secret: %v", bytes.Contains(priv, []byte(`"secret"`)), bytes.Contains(pb, []byte(`"secret"`)))
	}
	if mode(t, ks) != 0o600 || mode(t, pub) != 0o600 {
		t.Fatal("keyset file modes")
	}
	must(t, run(t, "", "keys", "add", ks))
	if l, err := keyset.LoadFile(ks); err != nil || !l.IsPrivate() || len(l.Keys) != 2 {
		t.Fatalf("after add: %v", err)
	}
}

// keys add keeps the primary key's suite; --suite picks another; keys new --suite works.
func TestKeysAddKeepsSuite(t *testing.T) {
	d := t.TempDir()
	ks := filepath.Join(d, "k.key")
	must(t, run(t, "", "keys", "new", "--purpose", "sign", "--suite", "PQL-HIGH", "--out", ks))
	kid := strings.TrimSpace(must(t, run(t, "", "keys", "add", ks)).stdout)
	other := strings.TrimSpace(must(t, run(t, "", "keys", "add", "--suite", "PQL-CNSA", ks)).stdout)
	l, err := keyset.LoadFile(ks)
	if err != nil {
		t.Fatal(err)
	}
	if l.FindHex(kid).Suite != keyset.SuiteHigh || l.FindHex(other).Suite != keyset.SuiteCNSA {
		t.Fatalf("suites %s %s", l.FindHex(kid).Suite, l.FindHex(other).Suite)
	}
	for _, args := range [][]string{
		{"keys", "new", "--purpose", "sign", "--suite", "PQL-LEGACY", "--out", filepath.Join(d, "x")},
		{"keys", "add", "--suite", "pql-high", ks},
	} {
		if r := run(t, "", args...); r.code != ExitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
}

// FIPS mode: the CLI refuses non-CNSA seal keysets, with an error naming FIPS mode.
func TestCLIFIPS(t *testing.T) {
	fipstest.SkipUnlessFIPS(t)
	d := t.TempDir()
	for _, suite := range []string{"PQL-DEFAULT", "PQL-HIGH"} {
		r := run(t, "", "keys", "new", "--purpose", "seal", "--suite", suite, "--out", filepath.Join(d, suite))
		if r.code != ExitFail || !strings.Contains(r.stderr, "FIPS mode") {
			t.Errorf("keys new seal %s: %+v", suite, r)
		}
	}
	if r := run(t, "", "keys", "new", "--purpose", "seal", "--out", filepath.Join(d, "dflt")); r.code != ExitFail || !strings.Contains(r.stderr, "FIPS mode") {
		t.Errorf("keys new seal (default suite): %+v", r)
	}
	ks := filepath.Join(d, "cnsa.key")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", "PQL-CNSA", "--out", ks))
	if r := run(t, "", "keys", "add", "--suite", "PQL-DEFAULT", ks); r.code != ExitFail || !strings.Contains(r.stderr, "FIPS mode") {
		t.Errorf("keys add PQL-DEFAULT: %+v", r)
	}
	must(t, run(t, "", "keys", "add", ks))
	env := must(t, run(t, "fips data", "seal", "-k", ks, "--text")).stdout
	if got := must(t, run(t, env, "open", "-k", ks)).stdout; got != "fips data" {
		t.Fatalf("CNSA round trip: %q", got)
	}
	must(t, run(t, "", "keys", "new", "--purpose", "sign", "--out", filepath.Join(d, "sign.key")))
}
