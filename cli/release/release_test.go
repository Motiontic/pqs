package release

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Motiontic/pqs/packages/go/cli"
	"github.com/Motiontic/pqs/packages/go/sign"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

type fixture struct {
	dir, priv, pub, wrong, file string
}

func setup(t *testing.T) fixture {
	t.Helper()
	d := t.TempDir()
	f := fixture{dir: d, priv: filepath.Join(d, "release.key"), pub: filepath.Join(d, "release.pub.json"), wrong: filepath.Join(d, "wrong.key"), file: filepath.Join(d, "app-1.0.0.tar.gz")}
	if c, _, e := run(t, "keys", "new", "--purpose", "sign", "--out", f.priv, "--public-out", f.pub); c != 0 {
		t.Fatal(e)
	}
	if c, _, e := run(t, "keys", "new", "--purpose", "sign", "--out", f.wrong); c != 0 {
		t.Fatal(e)
	}
	if err := os.WriteFile(f.file, []byte("release artifact bytes\x00\x01\x02"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSignReleaseWritesDetachedPqlsig(t *testing.T) {
	f := setup(t)
	code, out, e := run(t, "sign", "--release", "-k", f.priv, f.file)
	if code != 0 {
		t.Fatalf("sign: %d %s", code, e)
	}
	sigPath := f.file + Ext
	if strings.TrimSpace(out) != sigPath {
		t.Fatalf("stdout %q", out)
	}
	b, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), sign.TextPrefix) || !strings.HasSuffix(string(b), "\n") {
		t.Fatalf("not a text-form signature: %.20q", b)
	}
	st, _ := os.Stat(sigPath)
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	// The detached signature is a plain PQLG over the file bytes: the base verify accepts it too.
	if c, out, e := run(t, "verify", "-k", f.pub, "--sig", sigPath, f.file); c != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("base verify: %d %s %s", c, out, e)
	}
	if c, out, e := run(t, "verify", "--release", "-k", f.pub, f.file); c != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("release verify: %d %s %s", c, out, e)
	}
	// Flags after FILE work too.
	if c, _, e := run(t, "verify", f.file, "--release", "--keyset", f.pub, "--sig", sigPath); c != 0 {
		t.Fatalf("flags after file: %s", e)
	}
}

func TestReleaseRefusesOverwriteWithoutForce(t *testing.T) {
	f := setup(t)
	if c, _, e := run(t, "sign", "--release", "-k", f.priv, f.file); c != 0 {
		t.Fatal(e)
	}
	if c, _, e := run(t, "sign", "--release", "-k", f.priv, f.file); c != cli.ExitFail || !strings.Contains(e, "exists") {
		t.Fatalf("overwrite: %d %s", c, e)
	}
	if c, _, e := run(t, "sign", "--release", "--force", "-k", f.priv, f.file); c != 0 {
		t.Fatalf("force: %s", e)
	}
	other := filepath.Join(f.dir, "custom.sig")
	if c, out, e := run(t, "sign", "--release", "-k", f.priv, "-o", other, f.file); c != 0 || strings.TrimSpace(out) != other {
		t.Fatalf("-o: %s", e)
	}
	if c, _, _ := run(t, "verify", "--release", "-k", f.pub, "--sig", other, f.file); c != 0 {
		t.Fatal("custom sig path")
	}
}

func TestReleaseVerifyRejects(t *testing.T) {
	f := setup(t)
	if c, _, e := run(t, "sign", "--release", "-k", f.priv, f.file); c != 0 {
		t.Fatal(e)
	}
	sigPath := f.file + Ext
	text, _ := os.ReadFile(sigPath)
	raw, err := sign.Decode(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	artifact, _ := os.ReadFile(f.file)

	write := func(name string, b []byte) string {
		p := filepath.Join(f.dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	flipped := bytes.Clone(artifact)
	flipped[3] ^= 0x01
	flippedFile := write("flipped.tar.gz", flipped)
	if err := os.WriteFile(flippedFile+Ext, text, 0o644); err != nil {
		t.Fatal(err)
	}

	wrongSig := filepath.Join(f.dir, "wrong.pqlsig")
	if c, _, e := run(t, "sign", "--release", "-k", f.wrong, "-o", wrongSig, f.file); c != 0 {
		t.Fatal(e)
	}
	stripped := write("stripped.pqlsig", []byte(sign.Encode(raw[:len(raw)-64])+"\n"))
	zeroed := bytes.Clone(raw)
	copy(zeroed[len(zeroed)-64:], make([]byte, 64))
	zeroedSig := write("zeroed.pqlsig", []byte(sign.Encode(zeroed)+"\n"))
	sigFlip := bytes.Clone(raw)
	sigFlip[100] ^= 0x80
	sigFlipped := write("sigflip.pqlsig", []byte(sign.Encode(sigFlip)+"\n"))
	garbage := write("garbage.pqlsig", []byte("not a signature\n"))

	cases := map[string][]string{
		"flipped byte in file":      {"--sig", sigPath, flippedFile},
		"flipped byte default sig":  {flippedFile},
		"wrong key":                 {"--sig", wrongSig, f.file},
		"stripped classic half":     {"--sig", stripped, f.file},
		"zeroed classic half":       {"--sig", zeroedSig, f.file},
		"flipped byte in signature": {"--sig", sigFlipped, f.file},
		"garbage signature":         {"--sig", garbage, f.file},
	}
	for name, extra := range cases {
		args := append([]string{"verify", "--release", "-k", f.pub}, extra...)
		c, out, e := run(t, args...)
		if c != cli.ExitFail || strings.Contains(out, "ok") || !strings.Contains(e, "verification failed") {
			t.Errorf("%s: exit %d out %q err %q", name, c, out, e)
		}
	}
	// A seal keyset is not a sign keyset.
	sealKS := filepath.Join(f.dir, "seal.key")
	if c, _, e := run(t, "keys", "new", "--purpose", "seal", "--out", sealKS); c != 0 {
		t.Fatal(e)
	}
	if c, _, _ := run(t, "verify", "--release", "-k", sealKS, f.file); c != cli.ExitFail {
		t.Error("seal keyset accepted")
	}
	// A public keyset cannot sign.
	if c, _, _ := run(t, "sign", "--release", "--force", "-k", f.pub, f.file); c != cli.ExitFail {
		t.Error("public keyset signed")
	}
}

func TestReleaseUsageErrors(t *testing.T) {
	f := setup(t)
	for name, args := range map[string][]string{
		"no file":        {"sign", "--release", "-k", f.priv},
		"stdin":          {"sign", "--release", "-k", f.priv, "-"},
		"two files":      {"sign", "--release", "-k", f.priv, f.file, f.file},
		"no keyset":      {"sign", "--release", f.file},
		"stdout sig":     {"sign", "--release", "-k", f.priv, "-o", "-", f.file},
		"verify no file": {"verify", "--release", "-k", f.pub},
		"verify stdin":   {"verify", "--release", "-k", f.pub, "--sig", "-", f.file},
		"unknown flag":   {"sign", "--release", "--nope", "-k", f.priv, f.file},
	} {
		if c, _, _ := run(t, args...); c != cli.ExitUsage {
			t.Errorf("%s: exit %d", name, c)
		}
	}
	// Missing signature file is a failure, not success.
	if c, _, _ := run(t, "verify", "--release", "-k", f.pub, f.file); c != cli.ExitFail {
		t.Error("missing .pqlsig accepted")
	}
}

func TestPassThrough(t *testing.T) {
	f := setup(t)
	// Without --release, sign is the base command (writes to stdout).
	c, out, e := run(t, "sign", "--text", "-k", f.priv, f.file)
	if c != 0 || !strings.HasPrefix(out, sign.TextPrefix) {
		t.Fatalf("base sign: %d %s", c, e)
	}
	// --release after "--" is a file name, not the flag.
	if hasRelease([]string{"-k", "x", "--", "--release"}) {
		t.Fatal("--release after -- treated as flag")
	}
	if c, _, e := run(t, "help"); c != 0 || !strings.Contains(e, "--release") || !strings.Contains(e, "pql keys new") {
		t.Fatalf("help: %d %s", c, e)
	}
	if c, _, _ := run(t); c != cli.ExitUsage {
		t.Fatal("no args")
	}
}
