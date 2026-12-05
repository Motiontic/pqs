package release

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// The .pqlsig is read bounded (spec/limits.md): MaxSigText + "\r\n" at most; more fails with the
// verify error before it is decoded.
func TestReadSigBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	at := bytes.Repeat([]byte("A"), pql.MaxSigText+2)
	os.WriteFile(p, at, 0o600)
	if b, err := readSig(p); err != nil || len(b) != len(at) {
		t.Fatalf("at the limit: %d %v", len(b), err)
	}
	os.WriteFile(p, append(at, 'A'), 0o600)
	if _, err := readSig(p); !errors.Is(err, errSigTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	f := setup(t)
	if c, _, e := run(t, "verify", "--release", "-k", f.pub, "--sig", p, f.file); c != 1 || strings.TrimSpace(e) != pql.ErrVerify.Error() {
		t.Fatalf("verify --release with an oversized signature: %d %q", c, e)
	}
}
