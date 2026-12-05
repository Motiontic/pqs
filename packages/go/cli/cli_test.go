package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Motiontic/pqs/packages/go/fips"
)

// sealSuite is the suite CLI tests create seal keysets with: PQL-CNSA in FIPS mode (the only one
// allowed), else PQL-DEFAULT.
func sealSuite() string {
	if fips.Enabled() {
		return "PQL-CNSA"
	}
	return "PQL-DEFAULT"
}

type result struct {
	code           int
	stdout, stderr string
}

func run(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(args, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

func must(t *testing.T, r result) result {
	t.Helper()
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	return r
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestSealOpenFiles(t *testing.T) {
	d := t.TempDir()
	ks, pub := filepath.Join(d, "data.key"), filepath.Join(d, "data.pub.json")
	kid := strings.TrimSpace(must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks, "--public-out", pub)).stdout)
	if len(kid) != 16 {
		t.Fatalf("kid %q", kid)
	}
	if mode(t, ks) != 0o600 {
		t.Fatalf("private keyset mode %v", mode(t, ks))
	}
	if r := run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks); r.code != ExitFail {
		t.Fatal("keys new overwrote an existing keyset")
	}
	b, _ := os.ReadFile(pub)
	if bytes.Contains(b, []byte(`"secret"`)) {
		t.Fatal("public keyset has secrets")
	}

	in, env, txt, back := filepath.Join(d, "in.bin"), filepath.Join(d, "out.pql1"), filepath.Join(d, "out.txt"), filepath.Join(d, "back.bin")
	data := bytes.Repeat([]byte{0, 1, 2, 0xff}, 5000)
	os.WriteFile(in, data, 0o600)
	must(t, run(t, "", "seal", "-k", pub, "-o", env, in)) // a public keyset can seal
	must(t, run(t, "", "seal", "-k", pub, "--text", "-o", txt, in))
	for _, f := range []string{env, txt} {
		os.Remove(back)
		must(t, run(t, "", "open", "-k", ks, "-o", back, f))
		got, _ := os.ReadFile(back)
		if !bytes.Equal(got, data) {
			t.Fatalf("%s: round trip mismatch", f)
		}
		if mode(t, back) != 0o600 {
			t.Fatalf("plaintext output mode %v", mode(t, back))
		}
	}
	if r := run(t, "", "open", "-k", pub, env); r.code != ExitFail || r.stdout != "" {
		t.Fatal("public keyset opened")
	}

	// Tampering: one flipped byte fails, prints the single error and writes nothing.
	e, _ := os.ReadFile(env)
	e[len(e)/2] ^= 1
	os.WriteFile(env, e, 0o644)
	os.Remove(back)
	r := run(t, "", "open", "-k", ks, "-o", back, env)
	if r.code != ExitFail || strings.TrimSpace(r.stderr) != "pql: open failed" {
		t.Fatalf("tampered: exit %d %q", r.code, r.stderr)
	}
	if _, err := os.Stat(back); !os.IsNotExist(err) {
		t.Fatal("output written on open failure")
	}

	// stdin / stdout.
	r = must(t, run(t, "hello", "seal", "-k", ks, "--text"))
	if !strings.HasPrefix(r.stdout, "pql1.") {
		t.Fatalf("text form %q", r.stdout[:10])
	}
	if got := must(t, run(t, r.stdout, "open", "-k", ks)).stdout; got != "hello" {
		t.Fatalf("stdin open: %q", got)
	}
}

func TestKeysRotation(t *testing.T) {
	d := t.TempDir()
	ks := filepath.Join(d, "k.json")
	first := strings.TrimSpace(must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks)).stdout)
	old := must(t, run(t, "old data", "seal", "-k", ks)).stdout
	second := strings.TrimSpace(must(t, run(t, "", "keys", "add", ks)).stdout)
	if second == first || len(second) != 16 {
		t.Fatalf("add printed %q", second)
	}
	if mode(t, ks) != 0o600 {
		t.Fatalf("mode after add %v", mode(t, ks))
	}
	must(t, run(t, "", "keys", "promote", ks, second))
	b, _ := os.ReadFile(ks)
	if !strings.Contains(string(b), `"kid": "`+second+`",`+"\n"+`      "suite": "`+sealSuite()+`",`+"\n"+`      "status": "primary"`) {
		t.Fatalf("promote did not take: %s", b)
	}
	if got := must(t, run(t, old, "open", "-k", ks)).stdout; got != "old data" {
		t.Fatal("old envelope no longer opens after rotation")
	}
	pub := must(t, run(t, "", "keys", "public", ks)).stdout
	if strings.Contains(pub, "secret") || !strings.Contains(pub, second) {
		t.Fatal("keys public output")
	}
	pubPath := filepath.Join(d, "pub.json")
	os.WriteFile(pubPath, []byte(pub), 0o644)
	if r := run(t, "", "keys", "promote", pubPath, first); r.code != ExitFail {
		t.Fatal("promote on a public keyset")
	}
	if r := run(t, "", "keys", "add", pubPath); r.code != ExitFail {
		t.Fatal("add on a public keyset")
	}
	if r := run(t, "", "keys", "promote", ks, "0000000000000000"); r.code != ExitFail {
		t.Fatal("promote unknown kid")
	}
	entries, _ := os.ReadDir(d)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pql-keyset-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestSignVerifyFiles(t *testing.T) {
	d := t.TempDir()
	ks, pub := filepath.Join(d, "rel.key"), filepath.Join(d, "rel.pub")
	must(t, run(t, "", "keys", "new", "--purpose", "sign", "--out", ks, "--public-out", pub))
	art, sig, sigTxt := filepath.Join(d, "release.tar"), filepath.Join(d, "release.sig"), filepath.Join(d, "release.sig.txt")
	os.WriteFile(art, []byte("tarball bytes"), 0o644)
	must(t, run(t, "", "sign", "-k", ks, "-o", sig, art))
	must(t, run(t, "", "sign", "-k", ks, "--text", "-o", sigTxt, art))
	for _, s := range []string{sig, sigTxt} {
		if r := must(t, run(t, "", "verify", "-k", pub, "--sig", s, art)); strings.TrimSpace(r.stdout) != "ok" {
			t.Fatalf("verify output %q", r.stdout)
		}
	}
	if r := run(t, "", "sign", "-k", pub, art); r.code != ExitFail {
		t.Fatal("public keyset signed")
	}
	// Edited artifact, flipped signature, stripped classic half, wrong keyset.
	os.WriteFile(art, []byte("tarball bytez"), 0o644)
	if r := run(t, "", "verify", "-k", pub, "--sig", sig, art); r.code != ExitFail || strings.TrimSpace(r.stderr) != "pql: verification failed" {
		t.Fatalf("edited artifact: %d %q", r.code, r.stderr)
	}
	os.WriteFile(art, []byte("tarball bytes"), 0o644)
	s, _ := os.ReadFile(sig)
	os.WriteFile(sig, s[:len(s)-64], 0o644)
	if r := run(t, "", "verify", "-k", pub, "--sig", sig, art); r.code != ExitFail {
		t.Fatal("stripped signature verified")
	}
	other := filepath.Join(d, "other.key")
	must(t, run(t, "", "keys", "new", "--purpose", "sign", "--out", other))
	if r := run(t, "", "verify", "-k", other, "--sig", sigTxt, art); r.code != ExitFail {
		t.Fatal("wrong keyset verified")
	}
	sealKS := filepath.Join(d, "seal.key")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", sealKS))
	if r := run(t, "", "verify", "-k", sealKS, "--sig", sigTxt, art); r.code != ExitFail {
		t.Fatal("seal keyset verified")
	}
	if r := run(t, "x", "sign", "-k", sealKS); r.code != ExitFail {
		t.Fatal("seal keyset signed")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"frobnicate"},
		{"keys"},
		{"keys", "rotate"},
		{"keys", "new", "--purpose", "seal"},
		{"keys", "new", "--purpose", "tls", "--out", "x"},
		{"keys", "new", "--purpose", "seal", "--out", "-"},
		{"keys", "add"},
		{"keys", "promote", "only-one-arg"},
		{"seal", "a", "b"},
		{"seal", "--nope"},
		{"open"},
		{"verify", "-k", "x"},
	} {
		if r := run(t, "", args...); r.code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, r.code, ExitUsage)
		}
	}
	if r := run(t, "", "help"); r.code != ExitOK || !strings.Contains(r.stderr, "pql keys new") {
		t.Error("help")
	}
	if r := run(t, "", "seal", "-k", filepath.Join(t.TempDir(), "missing.json")); r.code != ExitFail {
		t.Error("missing keyset")
	}
}
