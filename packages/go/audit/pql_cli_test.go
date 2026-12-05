package audit_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Motiontic/pqs/packages/go/audit"
	"github.com/Motiontic/pqs/packages/go/cli"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

// `pql audit verify` is reachable through the pql command table.
func TestPqlAuditVerify(t *testing.T) {
	ks, err := keyset.Create(keyset.Sign)
	if err != nil {
		t.Fatal(err)
	}
	l := audit.NewLog(ks)
	for _, ev := range []string{`{"n":0}`, `{"n":1}`, `{"n":2}`} {
		if _, err := l.Append(ev, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	pub, _ := keyset.Marshal(keyset.Public(ks))
	pubPath := filepath.Join(dir, "pub.json")
	logPath := filepath.Join(dir, "audit.jsonl")
	_ = os.WriteFile(pubPath, pub, 0o600)
	_ = os.WriteFile(logPath, bytes.Replace(l.Bytes(), []byte(`{\"n\":2}`), []byte(`{\"n\":3}`), 1), 0o600)
	var out, errb bytes.Buffer
	code := cli.Main([]string{"audit", "verify", "-k", pubPath, "--unanchored", logPath}, strings.NewReader(""), &out, &errb)
	if code != 1 || out.String() != "bad entry 2: hash\n" {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
	out.Reset()
	head, n := l.Head()
	code = cli.Main([]string{"audit", "verify", "-k", pubPath, "--length", strconv.Itoa(n), "--head", head}, bytes.NewReader(l.Bytes()), &out, &errb)
	if code != 0 || !strings.HasPrefix(out.String(), "ok 3 ") {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
}
