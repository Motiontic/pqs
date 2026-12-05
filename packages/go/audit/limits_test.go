package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
)

// MaxAuditCallBytes (spec/limits.md): a call padded with trailing whitespace to exactly the limit
// parses; one byte more is malformed.
func TestCallLimit(t *testing.T) {
	keys(t)
	c, err := SignCall(agentKS, "agent-1", "echo", `"hi"`, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	at := append(raw, bytes.Repeat([]byte(" "), pql.MaxAuditCallBytes-len(raw))...)
	if _, err := ParseCall(at); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := ParseCall(append(at, ' ')); !errors.Is(err, errMalformed) {
		t.Fatalf("over the limit: %v", err)
	}
}

// MaxAuditLineBytes (spec/limits.md): a valid entry padded to exactly the limit verifies, in
// Verify and through the CLI reader; one byte more is a malformed entry / a read error.
func TestLogLineLimit(t *testing.T) {
	_, b := writeLog(t, 1)
	line := bytes.TrimSuffix(b, []byte("\n"))
	at := append(append([]byte{}, line...), bytes.Repeat([]byte(" "), pql.MaxAuditLineBytes-len(line))...)
	over := append(append([]byte{}, at...), ' ')
	if r := Verify(logPublicKS, append(at, '\n'), Anchor{}); !r.OK || r.Entries != 1 {
		t.Fatalf("at the limit: %+v", r)
	}
	if r := Verify(logPublicKS, over, Anchor{}); r.OK || r.FirstBad != 0 || r.Reason != "malformed" {
		t.Fatalf("over the limit: %+v", r)
	}
	for _, in := range [][]byte{at, append(append([]byte{}, at...), '\n'), append(append(append([]byte{}, b...), at...), '\n')} {
		if got, err := readLog(bytes.NewReader(in)); err != nil || !bytes.Equal(got, in) {
			t.Fatalf("readLog at the limit: %v", err)
		}
	}
	for _, in := range [][]byte{over, append(append([]byte{}, over...), '\n'), append(append([]byte{}, b...), over...)} {
		if _, err := readLog(bytes.NewReader(in)); err == nil || !strings.Contains(err.Error(), "longer than") {
			t.Fatalf("readLog over the limit: %v", err)
		}
	}
}
