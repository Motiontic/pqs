package cli

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Motiontic/pqs/packages/go/keyset"
)

// Regression: ISSUE-002 — concurrent `pql keys add` on one keyset each printed a kid and exited 0,
// but the last writer won, so the other new keys were silently lost (8 adds left 1 new key).
// Found by /qa on 2026-12-04
// Report: .loops/runs/pqs-l03-core-go/2026-12-03T19-39-31-499Z/proof/qa.md
func TestConcurrentKeysAddKeepsEveryKey(t *testing.T) {
	d := t.TempDir()
	ks := filepath.Join(d, "c.key")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks))

	const n = 8
	kids := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := run(t, "", "keys", "add", ks)
			if r.code != ExitOK {
				t.Errorf("keys add: exit %d: %s", r.code, r.stderr)
				return
			}
			kids[i] = strings.TrimSpace(r.stdout)
		}()
	}
	wg.Wait()

	if _, err := keyset.LoadFile(ks); err != nil {
		t.Fatal(err)
	}
	for _, kid := range kids {
		if kid == "" {
			continue
		}
		if r := run(t, "", "keys", "promote", ks, kid); r.code != ExitOK {
			t.Errorf("kid %s printed by keys add is missing from the keyset: %s", kid, r.stderr)
		}
	}
	if _, err := os.Stat(ks + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("lock file left behind: %v", err)
	}
}

// A lock left by a crashed process fails closed with a message naming the lock file.
func TestKeysAddStaleLock(t *testing.T) {
	d := t.TempDir()
	ks := filepath.Join(d, "c.key")
	must(t, run(t, "", "keys", "new", "--purpose", "seal", "--suite", sealSuite(), "--out", ks))
	before, _ := os.ReadFile(ks)
	os.WriteFile(ks+".lock", nil, 0o600)
	r := run(t, "", "keys", "add", ks)
	if r.code != ExitFail || !strings.Contains(r.stderr, ks+".lock") {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if after, _ := os.ReadFile(ks); string(after) != string(before) {
		t.Fatal("keyset changed while locked")
	}
}
