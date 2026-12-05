package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/sign"
)

// The CLI reads its inputs bounded (spec/limits.md): limit + 1 bytes at most.
func TestReadBounded(t *testing.T) {
	e := &env{stdin: strings.NewReader("abcde")}
	if _, err := e.read("-", 4); !errors.Is(err, core.ErrTooLarge) {
		t.Fatalf("stdin over the limit: %v", err)
	}
	e = &env{stdin: strings.NewReader("abcd")}
	if b, err := e.read("", 4); err != nil || string(b) != "abcd" {
		t.Fatalf("stdin at the limit: %q %v", b, err)
	}
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("abcde"), 0o600)
	if _, err := e.read(p, 4); !errors.Is(err, core.ErrTooLarge) {
		t.Fatalf("file over the limit: %v", err)
	}
	if b, err := e.read(p, 5); err != nil || string(b) != "abcde" {
		t.Fatalf("file at the limit: %q %v", b, err)
	}
	if maxOpenInput <= pql.MaxSealText || maxVerifySig <= pql.MaxSigText {
		t.Fatal("CLI read limits must leave room for a trailing \\r\\n")
	}
}

// pql verify --sig: a PQL-HIGH text signature with "\r\n" (MaxSigText + 2 bytes) verifies; one
// byte more fails with the verify error. pql keys: a keyset file over MaxKeysetBytes fails.
func TestCLIFileLimits(t *testing.T) {
	d := t.TempDir()
	ks, err := keyset.Create(keyset.Sign, keyset.WithSuite(keyset.SuiteHigh))
	if err != nil {
		t.Fatal(err)
	}
	pubJSON, _ := keyset.Marshal(keyset.Public(ks))
	pub, msg, sig := filepath.Join(d, "pub.json"), filepath.Join(d, "msg"), filepath.Join(d, "sig")
	os.WriteFile(pub, pubJSON, 0o600)
	os.WriteFile(msg, []byte("m"), 0o600)
	text, err := sign.SignText(ks, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(sig, []byte(text+"\r\n"), 0o600)
	must(t, run(t, "", "verify", "-k", pub, "--sig", sig, msg))
	if len(text) != pql.MaxSigText {
		t.Fatalf("PQL-HIGH text signature is %d bytes, want MaxSigText", len(text))
	}
	os.WriteFile(sig, []byte(text+"\r\n\n"), 0o600)
	if r := run(t, "", "verify", "-k", pub, "--sig", sig, msg); r.code != ExitFail || strings.TrimSpace(r.stderr) != pql.ErrVerify.Error() {
		t.Fatalf("signature file over the limit: %+v", r)
	}
	// No valid signature file of MaxSigText + 3 bytes exists (textForm trims one "\r\n" only), so
	// the result above cannot tell the size limit from the text parser. The order can: verify reads
	// the signature before the message, so with a missing message file a signature within the
	// limit reaches the message read and reports its error, while one over the limit is refused
	// first with the plain verify error.
	missing := filepath.Join(d, "missing")
	os.WriteFile(sig, []byte(text+"\r\n"), 0o600)
	if r := run(t, "", "verify", "-k", pub, "--sig", sig, missing); r.code == ExitOK || !strings.Contains(r.stderr, "missing") {
		t.Fatalf("control: a signature within the limit should reach the message read: %+v", r)
	}
	os.WriteFile(sig, []byte(text+"\r\n\n"), 0o600)
	if r := run(t, "", "verify", "-k", pub, "--sig", sig, missing); r.code != ExitFail || strings.TrimSpace(r.stderr) != pql.ErrVerify.Error() {
		t.Fatalf("signature file over the limit was not refused before the message read: %+v", r)
	}

	big := filepath.Join(d, "big.json")
	os.WriteFile(big, append(pubJSON, bytes.Repeat([]byte(" "), pql.MaxKeysetBytes+1-len(pubJSON))...), 0o600)
	if r := run(t, "", "keys", "public", big); r.code != ExitFail || !strings.Contains(r.stderr, pql.ErrKeyset.Error()) {
		t.Fatalf("keyset over the limit: %+v", r)
	}
}
