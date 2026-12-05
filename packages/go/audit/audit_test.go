package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Motiontic/pqs/packages/go/keyset"
)

var (
	ksOnce              sync.Once
	agentKS, otherKS    *keyset.Keyset
	logKS, logPublicKS  *keyset.Keyset
	agentPublic, sealKS *keyset.Keyset
)

func keys(t *testing.T) {
	t.Helper()
	ksOnce.Do(func() {
		var err error
		must := func(ks *keyset.Keyset, e error) *keyset.Keyset {
			if e != nil {
				err = e
			}
			return ks
		}
		agentKS = must(keyset.Create(keyset.Sign))
		otherKS = must(keyset.Create(keyset.Sign))
		logKS = must(keyset.Create(keyset.Sign))
		sealKS = must(keyset.Create(keyset.Seal, keyset.WithSuite(keyset.SuiteCNSA))) // CNSA: allowed in FIPS mode too
		if err != nil {
			panic(err)
		}
		agentPublic = keyset.Public(agentKS)
		logPublicKS = keyset.Public(logKS)
	})
}

func opts(now time.Time, r *ReplayCache) VerifyOptions {
	return VerifyOptions{
		KeysFor: func(a string) *keyset.Keyset {
			if a == "agent-1" {
				return agentPublic
			}
			return nil
		},
		Now: now, Replay: r,
	}
}

func reason(err error) string {
	var ce *CallError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	if err == nil {
		return "accepted"
	}
	return "other: " + err.Error()
}

func TestCallRoundTripAndRefusals(t *testing.T) {
	keys(t)
	now := time.UnixMilli(1_800_000_000_000)
	c, err := SignCall(agentKS, "agent-1", "add", `{"a":1,"b":2}`, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	parsed, err := ParseCall(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReplayCache()
	if got := reason(VerifyCall(parsed, opts(now, r))); got != "accepted" {
		t.Fatalf("valid call: %s", got)
	}
	if got := reason(VerifyCall(parsed, opts(now, r))); got != ReasonReplay {
		t.Fatalf("replay: %s", got)
	}

	cases := map[string]struct {
		edit func(c *Call)
		want string
	}{
		"edited args":         {func(c *Call) { c.Args = `{"a":1,"b":3}` }, ReasonArgs},
		"edited args + hash":  {func(c *Call) { c.Args = `{"a":9}`; c.ArgsSHA256 = sha256Hex([]byte(c.Args)) }, ReasonSignature},
		"edited tool":         {func(c *Call) { c.Tool = "delete" }, ReasonSignature},
		"edited ts":           {func(c *Call) { c.TS++ }, ReasonSignature},
		"edited nonce":        {func(c *Call) { c.Nonce = strings.Repeat("a", 32) }, ReasonSignature},
		"unknown agent":       {func(c *Call) { c.Agent = "agent-2" }, ReasonAgent},
		"no signature":        {func(c *Call) { c.Sig = "" }, ReasonMalformed},
		"garbage signature":   {func(c *Call) { c.Sig = "pqlg.AAAA" }, ReasonSignature},
		"bad version":         {func(c *Call) { c.V = "pql-call/v1" }, ReasonMalformed},
		"newline in tool":     {func(c *Call) { c.Tool = "add\nx" }, ReasonMalformed},
		"uppercase args hash": {func(c *Call) { c.ArgsSHA256 = strings.ToUpper(c.ArgsSHA256) }, ReasonMalformed},
	}
	for name, tc := range cases {
		cc := *c
		tc.edit(&cc)
		if got := reason(VerifyCall(&cc, opts(now, NewReplayCache()))); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}

	// A different key signing for agent-1 is a forgery.
	forged, _ := SignCall(otherKS, "agent-1", "add", `{"a":1,"b":2}`, now)
	if got := reason(VerifyCall(forged, opts(now, NewReplayCache()))); got != ReasonSignature {
		t.Errorf("forged: %s", got)
	}
	// Freshness.
	if got := reason(VerifyCall(c, opts(now.Add(3*time.Minute), NewReplayCache()))); got != ReasonStale {
		t.Errorf("old: %s", got)
	}
	if got := reason(VerifyCall(c, opts(now.Add(-3*time.Minute), NewReplayCache()))); got != ReasonStale {
		t.Errorf("future: %s", got)
	}
	// A refused call never enters the replay cache.
	r2 := NewReplayCache()
	bad := *c
	bad.Args = "{}"
	_ = VerifyCall(&bad, opts(now, r2))
	if got := reason(VerifyCall(c, opts(now, r2))); got != "accepted" {
		t.Errorf("after refused: %s", got)
	}
	// Expired replay entries are dropped (and the call is stale by then anyway).
	if len(r2.seen) != 1 {
		t.Fatalf("cache size %d", len(r2.seen))
	}
	c2, _ := SignCall(agentKS, "agent-1", "add", "{}", now.Add(10*time.Minute))
	_ = VerifyCall(c2, opts(now.Add(10*time.Minute), r2))
	if len(r2.seen) != 1 {
		t.Fatalf("expired entry kept: %d", len(r2.seen))
	}
}

func TestParseCallStrict(t *testing.T) {
	keys(t)
	c, _ := SignCall(agentKS, "agent-1", "echo", `"hi"`, time.Time{})
	raw, _ := json.Marshal(c)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	mutate := func(f func(map[string]any)) []byte {
		cp := map[string]any{}
		for k, v := range m {
			cp[k] = v
		}
		f(cp)
		b, _ := json.Marshal(cp)
		return b
	}
	for name, b := range map[string][]byte{
		"extra member":  mutate(func(x map[string]any) { x["extra"] = 1 }),
		"missing sig":   mutate(func(x map[string]any) { delete(x, "sig") }),
		"ts as string":  mutate(func(x map[string]any) { x["ts"] = "1" }),
		"ts fraction":   mutate(func(x map[string]any) { x["ts"] = 1.5 }),
		"args object":   mutate(func(x map[string]any) { x["args"] = map[string]any{} }),
		"null agent":    mutate(func(x map[string]any) { x["agent"] = nil }),
		"array":         []byte(`[]`),
		"trailing data": append(append([]byte{}, raw...), []byte(` {}`)...),
	} {
		if _, err := ParseCall(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := ParseCall(append(raw, '\n')); err != nil {
		t.Errorf("trailing newline: %v", err)
	}
}

func writeLog(t *testing.T, n int) (*Log, []byte) {
	t.Helper()
	keys(t)
	l := NewLog(logKS)
	for i := range n {
		if _, err := l.Append(`{"i":`+string(rune('0'+i))+`,"note":"<&>"}`, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	return l, l.Bytes()
}

func TestLogVerifies(t *testing.T) {
	l, b := writeLog(t, 4)
	head, n := l.Head()
	r := Verify(logPublicKS, b, Anchor{Length: 4, Head: head})
	if !r.OK || r.Entries != 4 || r.Head != head || n != 4 || r.FirstBad != -1 {
		t.Fatalf("%+v", r)
	}
	if !bytes.Contains(b, []byte(`<&>`)) {
		t.Fatalf("event HTML-escaped: %s", b)
	}
	if r := Verify(logPublicKS, nil, Anchor{Unanchored: true}); !r.OK || r.Entries != 0 || r.Head != zeroHash {
		t.Fatalf("empty: %+v", r)
	}
	if r := Verify(logPublicKS, nil, Anchor{Length: 0, Head: zeroHash}); !r.OK || r.Entries != 0 {
		t.Fatalf("empty, anchored: %+v", r)
	}
}

// Verify fails closed without an anchor: the zero Anchor, a Length without a Head, or a
// malformed Head is refused unless Unanchored says so explicitly, and Unanchored cannot carry a
// Length or Head.
func TestLogVerifyNeedsAnchor(t *testing.T) {
	l, b := writeLog(t, 3)
	head, _ := l.Head()
	for name, a := range map[string]Anchor{
		"zero":                {},
		"length":              {Length: 3},
		"bad head":            {Length: 3, Head: "abc"},
		"upper head":          {Length: 3, Head: strings.ToUpper(head)},
		"negative":            {Length: -1, Head: head},
		"unanchored + length": {Unanchored: true, Length: 3},
		"unanchored + head":   {Unanchored: true, Head: head},
		"unanchored + both":   {Unanchored: true, Length: 3, Head: head},
	} {
		if r := Verify(logPublicKS, b, a); r.OK || r.Reason != ReasonAnchor {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := Verify(logPublicKS, b, Anchor{Length: 3, Head: head}); !r.OK {
		t.Errorf("anchored: %+v", r)
	}
	// Anchored: a log cut after entry 1 is caught by length even with the right old head.
	cut := b[:bytes.IndexByte(b, '\n')+1]
	if r := Verify(logPublicKS, cut, Anchor{Length: 3, Head: head}); r.OK || r.Reason != "length" {
		t.Errorf("cut: %+v", r)
	}
	if r := Verify(logPublicKS, cut, Anchor{Unanchored: true}); !r.OK {
		t.Errorf("unanchored cut: %+v", r)
	}
	// Length 0 means the log must be empty: a non-empty log fails even with its own head.
	if r := Verify(logPublicKS, b, Anchor{Length: 0, Head: head}); r.OK || r.Reason != "length" {
		t.Errorf("length 0 on a 3-entry log: %+v", r)
	}
	// The head is checked even when the length matches.
	if r := Verify(logPublicKS, b, Anchor{Length: 3, Head: zeroHash}); r.OK || r.Reason != "head" {
		t.Errorf("wrong head: %+v", r)
	}
}

// VerifyCall fails closed without a replay cache.
func TestVerifyCallNeedsReplayCache(t *testing.T) {
	keys(t)
	now := time.UnixMilli(1_800_000_000_000)
	c, err := SignCall(agentKS, "agent-1", "add", "{}", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCall(c, opts(now, nil)); !errors.Is(err, ErrNoReplayCache) {
		t.Fatalf("no cache: %v", err)
	}
	if err := VerifyCall(c, opts(now, NewReplayCache())); err != nil {
		t.Fatalf("with cache: %v", err)
	}
}

func TestLogFindsFirstBadEntry(t *testing.T) {
	l5, b := writeLog(t, 5)
	head5, _ := l5.Head()
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	join := func(ls []string) []byte { return []byte(strings.Join(ls, "\n") + "\n") }
	edit := func(i int, f func(m map[string]any)) []byte {
		ls := append([]string(nil), lines...)
		var m map[string]any
		d := json.NewDecoder(strings.NewReader(ls[i]))
		d.UseNumber()
		_ = d.Decode(&m)
		f(m)
		nb, _ := json.Marshal(m)
		ls[i] = string(nb)
		return join(ls)
	}
	type tc struct {
		log    []byte
		bad    int
		reason string
	}
	cases := map[string]tc{
		"edited event": {edit(2, func(m map[string]any) { m["event"] = `{"i":9}` }), 2, "hash"},
		"edited event, rehashed": {edit(2, func(m map[string]any) {
			m["event"] = `{"i":9}`
			n, _ := m["seq"].(json.Number).Int64()
			ts, _ := m["ts"].(json.Number).Int64()
			m["hash"] = sha256Hex(EntryMessage(n, ts, m["prev"].(string), `{"i":9}`))
		}), 2, "signature"},
		"edited ts":        {edit(1, func(m map[string]any) { m["ts"] = json.Number("1") }), 1, "ts"},
		"bad seq":          {edit(3, func(m map[string]any) { m["seq"] = json.Number("7") }), 3, "seq"},
		"extra member":     {edit(1, func(m map[string]any) { m["x"] = true }), 1, "malformed"},
		"deleted entry":    {join(append(append([]string{}, lines[:1]...), lines[2:]...)), 1, "seq"},
		"swapped entries":  {join([]string{lines[0], lines[2], lines[1], lines[3], lines[4]}), 1, "seq"},
		"blank line":       {[]byte(lines[0] + "\n\n" + strings.Join(lines[1:], "\n") + "\n"), 1, "malformed"},
		"truncated anchor": {join(lines[:3]), 3, "length"},
	}
	for name, c := range cases {
		anchor := Anchor{Unanchored: true}
		if name == "truncated anchor" {
			anchor = Anchor{Length: 5, Head: head5}
		}
		r := Verify(logPublicKS, c.log, anchor)
		if r.OK || r.FirstBad != c.bad || r.Reason != c.reason {
			t.Errorf("%s: got %+v, want entry %d %s", name, r, c.bad, c.reason)
		}
	}
	// Without an anchor a truncated log still verifies; with one it does not.
	if r := Verify(logPublicKS, join(lines[:3]), Anchor{Unanchored: true}); !r.OK {
		t.Errorf("truncated without anchor: %+v", r)
	}
	if r := Verify(logPublicKS, join(lines[:3]), Anchor{Length: 3, Head: strings.Repeat("ab", 32)}); r.OK || r.Reason != "head" || r.FirstBad != 2 {
		t.Errorf("head anchor: %+v", r)
	}
	// The wrong keyset fails at entry 0.
	if r := Verify(agentPublic, join(lines), Anchor{Unanchored: true}); r.OK || r.FirstBad != 0 || r.Reason != "signature" {
		t.Errorf("wrong key: %+v", r)
	}
}

func TestLogResignedByOtherKey(t *testing.T) {
	keys(t)
	// An attacker with their own key rebuilds a whole valid-looking chain: still rejected at 0.
	l := NewLog(otherKS)
	_, _ = l.Append("evil", time.Time{})
	if r := Verify(logPublicKS, l.Bytes(), Anchor{Unanchored: true}); r.OK || r.FirstBad != 0 || r.Reason != "signature" {
		t.Fatalf("%+v", r)
	}
}

func TestCLI(t *testing.T) {
	keys(t)
	dir := t.TempDir()
	pub, _ := keyset.Marshal(logPublicKS)
	pubPath := filepath.Join(dir, "log.pub.json")
	sealPub, _ := keyset.Marshal(keyset.Public(sealKS))
	sealPath := filepath.Join(dir, "seal.pub.json")
	_ = os.WriteFile(pubPath, pub, 0o600)
	_ = os.WriteFile(sealPath, sealPub, 0o600)
	l, b := writeLog(t, 3)
	head, _ := l.Head()
	logPath := filepath.Join(dir, "audit.jsonl")
	_ = os.WriteFile(logPath, b, 0o600)
	tampered := bytes.Replace(b, []byte(`{\"i\":1`), []byte(`{\"i\":7`), 1)
	if bytes.Equal(tampered, b) {
		t.Fatal("tamper did not apply")
	}
	badPath := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badPath, tampered, 0o600)

	run := func(stdin string, args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := RunCLI(args, strings.NewReader(stdin), &out, &errb)
		return code, out.String() + errb.String()
	}
	cases := []struct {
		args []string
		in   string
		code int
		want string
	}{
		{[]string{"verify", "-k", pubPath, "--unanchored", logPath}, "", 0, "ok 3 " + head},
		{[]string{"verify", logPath, "-k", pubPath, "--length", "3", "--head", head}, "", 0, "ok 3"},
		{[]string{"verify", "-k", pubPath, "--unanchored"}, string(b), 0, "ok 3"},
		{[]string{"verify", "-k", pubPath, "--unanchored", "--", logPath}, "", 0, "ok 3"},
		{[]string{"verify", "-k", pubPath, "--unanchored", badPath}, "", 1, "bad entry 1: hash"},
		{[]string{"verify", "-k", pubPath, "--length", "4", "--head", head, logPath}, "", 1, "bad entry 3: length"},
		{[]string{"verify", "-k", pubPath, "--unanchored", "--length", "4", logPath}, "", 2, "cannot be combined"},
		{[]string{"verify", "-k", pubPath, "--unanchored", "--head", head, logPath}, "", 2, "cannot be combined"},
		{[]string{"verify", "-k", pubPath, logPath}, "", 2, "--length and --head are required"},
		{[]string{"verify", "-k", pubPath, "--length", "3", logPath}, "", 2, "--length and --head are required"},
		{[]string{"verify", "-k", pubPath, "--head", head, logPath}, "", 2, "--length and --head are required"},
		{[]string{"verify", "-k", sealPath, "--unanchored", logPath}, "", 1, "sign keyset"},
		{[]string{"verify", "-k", filepath.Join(dir, "missing"), "--unanchored", logPath}, "", 1, ""},
		{[]string{"verify", logPath}, "", 2, "-k KEYSET is required"},
		{[]string{"verify", "-k", pubPath, "a", "b"}, "", 2, "at most one LOG"},
		{[]string{"verify", "-k", pubPath, "--head", "XYZ", logPath}, "", 2, "--head"},
		{[]string{"frobnicate"}, "", 2, "unknown subcommand"},
		{nil, "", 2, "want a subcommand"},
	}
	for _, c := range cases {
		code, out := run(c.in, c.args...)
		if code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%v: code %d out %q, want %d %q", c.args, code, out, c.code, c.want)
		}
	}
}

// A zero-value ReplayCache works like NewReplayCache(): no panic, replays refused.
func TestZeroReplayCache(t *testing.T) {
	keys(t)
	now := time.UnixMilli(1_800_000_000_000)
	c, err := SignCall(agentKS, "agent-1", "add", "{}", now)
	if err != nil {
		t.Fatal(err)
	}
	var r ReplayCache
	if got := reason(VerifyCall(c, opts(now, &r))); got != "accepted" {
		t.Fatalf("first: %s", got)
	}
	if got := reason(VerifyCall(c, opts(now, &r))); got != ReasonReplay {
		t.Fatalf("replay: %s", got)
	}
}
