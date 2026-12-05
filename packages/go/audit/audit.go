// Package audit implements PQL signed agent tool calls and the hash-chained, signed audit log
// (pql-call/v0 and pql-audit/v0, see FORMAT.md in this folder). Signatures are PQLG composite
// ML-DSA-65 + Ed25519 from the sign package; hashes are SHA-256. No new primitives.
package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/sign"
)

// Format identifiers.
const (
	CallVersion = "pql-call/v0"
	LogVersion  = "pql-audit/v0"

	// MaxArgsBytes is the largest args text a call may carry.
	MaxArgsBytes = 65536
	// DefaultMaxSkew is the default freshness window for calls.
	DefaultMaxSkew = 120 * time.Second
	// maxSafeInt is 2^53 - 1, the largest integer every SDK's JSON parser keeps exactly.
	maxSafeInt = 1<<53 - 1
)

var (
	idRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	hex64RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nonceRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	zeroHash = strings.Repeat("0", 64)
)

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ---------- signed tool calls ----------

// Call is a signed tool call (FORMAT.md section 1). Marshal it with encoding/json.
type Call struct {
	V          string `json:"v"`
	Agent      string `json:"agent"`
	Tool       string `json:"tool"`
	Args       string `json:"args"`
	ArgsSHA256 string `json:"args_sha256"`
	Nonce      string `json:"nonce"`
	TS         int64  `json:"ts"`
	Sig        string `json:"sig"`
}

// CallMessage returns the bytes a call signature covers.
func CallMessage(agent, tool, argsSHA256, nonce string, ts int64) []byte {
	return []byte("PQL-CALL v0\n" + agent + "\n" + tool + "\n" + argsSHA256 + "\n" + nonce + "\n" + strconv.FormatInt(ts, 10) + "\n")
}

// SignCall signs a call to tool with args (JSON text) as agent, using the primary key of a private
// sign keyset. now is the signing time (time.Now() when zero).
func SignCall(ks *keyset.Keyset, agent, tool, args string, now time.Time) (*Call, error) {
	if !idRE.MatchString(agent) || !idRE.MatchString(tool) {
		return nil, errors.New("pql: audit: bad agent or tool id")
	}
	if len(args) > MaxArgsBytes || !utf8.ValidString(args) {
		return nil, errors.New("pql: audit: args must be valid UTF-8 of at most 65536 bytes")
	}
	if now.IsZero() {
		now = time.Now()
	}
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return nil, err
	}
	c := &Call{V: CallVersion, Agent: agent, Tool: tool, Args: args, ArgsSHA256: sha256Hex([]byte(args)),
		Nonce: hex.EncodeToString(n[:]), TS: now.UnixMilli()}
	sig, err := sign.SignText(ks, CallMessage(c.Agent, c.Tool, c.ArgsSHA256, c.Nonce, c.TS))
	if err != nil {
		return nil, err
	}
	c.Sig = sig
	return c, nil
}

// Refusal reasons for calls, in the order they are checked.
const (
	ReasonMalformed = "malformed"
	ReasonArgs      = "args"
	ReasonAgent     = "agent"
	ReasonSignature = "signature"
	ReasonStale     = "stale"
	ReasonReplay    = "replay"
)

// CallError is returned by VerifyCall when a call is refused.
type CallError struct{ Reason string }

func (e *CallError) Error() string { return "pql: call refused: " + e.Reason }

// ReplayCache remembers accepted (agent, nonce) pairs for the freshness window. Safe for
// concurrent use. The zero value is an empty cache, the same as NewReplayCache().
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64 // agent "\n" nonce -> expiry (ms)
}

// NewReplayCache returns an empty cache.
func NewReplayCache() *ReplayCache { return &ReplayCache{seen: map[string]int64{}} }

// add records the pair and reports whether it was new. Expired pairs are dropped first.
func (r *ReplayCache) add(agent, nonce string, expiry, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]int64{}
	}
	for k, exp := range r.seen {
		if exp < now {
			delete(r.seen, k)
		}
	}
	k := agent + "\n" + nonce
	if _, ok := r.seen[k]; ok {
		return false
	}
	r.seen[k] = expiry
	return true
}

// VerifyOptions configure VerifyCall.
type VerifyOptions struct {
	// KeysFor returns the public sign keyset for an agent id, or nil if the agent is unknown.
	KeysFor func(agent string) *keyset.Keyset
	// Now is the verification time (time.Now() when zero).
	Now time.Time
	// MaxSkew is the freshness window (DefaultMaxSkew when zero).
	MaxSkew time.Duration
	// Replay refuses an (agent, nonce) pair seen before and records accepted ones. Required:
	// VerifyCall fails closed (ErrNoReplayCache) without it.
	Replay *ReplayCache
}

// ErrNoReplayCache is returned by VerifyCall when VerifyOptions.Replay is nil.
var ErrNoReplayCache = errors.New("pql: audit: VerifyCall needs a replay cache (VerifyOptions.Replay)")

// ParseCall strictly decodes a call's JSON: exactly the FORMAT.md members, right types.
func ParseCall(data []byte) (*Call, error) {
	if len(data) > pql.MaxAuditCallBytes {
		return nil, errMalformed
	}
	m, err := strictObject(data, []string{"v", "agent", "tool", "args", "args_sha256", "nonce", "ts", "sig"})
	if err != nil {
		return nil, err
	}
	c := &Call{}
	for _, f := range []struct {
		k string
		p *string
	}{{"v", &c.V}, {"agent", &c.Agent}, {"tool", &c.Tool}, {"args", &c.Args}, {"args_sha256", &c.ArgsSHA256}, {"nonce", &c.Nonce}, {"sig", &c.Sig}} {
		if *f.p, err = jsonString(m[f.k]); err != nil {
			return nil, err
		}
	}
	if c.TS, err = jsonInt(m["ts"]); err != nil {
		return nil, err
	}
	return c, nil
}

// VerifyCall checks a call (FORMAT.md section 1) and returns nil if it is accepted, else a
// *CallError naming the first failed check. opt.Replay is required: without it VerifyCall
// returns ErrNoReplayCache and accepts nothing.
func VerifyCall(c *Call, opt VerifyOptions) error {
	if opt.Replay == nil {
		return ErrNoReplayCache
	}
	refuse := func(r string) error { return &CallError{Reason: r} }
	if c == nil || c.V != CallVersion || !idRE.MatchString(c.Agent) || !idRE.MatchString(c.Tool) ||
		len(c.Args) > MaxArgsBytes || !utf8.ValidString(c.Args) || !hex64RE.MatchString(c.ArgsSHA256) ||
		!nonceRE.MatchString(c.Nonce) || c.TS < 0 || c.TS > maxSafeInt || !strings.HasPrefix(c.Sig, sign.TextPrefix) {
		return refuse(ReasonMalformed)
	}
	if sha256Hex([]byte(c.Args)) != c.ArgsSHA256 {
		return refuse(ReasonArgs)
	}
	var ks *keyset.Keyset
	if opt.KeysFor != nil {
		ks = opt.KeysFor(c.Agent)
	}
	if ks == nil {
		return refuse(ReasonAgent)
	}
	if sign.VerifyText(ks, CallMessage(c.Agent, c.Tool, c.ArgsSHA256, c.Nonce, c.TS), c.Sig) != nil {
		return refuse(ReasonSignature)
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opt.MaxSkew
	if skew <= 0 {
		skew = DefaultMaxSkew
	}
	nowMs, skewMs := now.UnixMilli(), skew.Milliseconds()
	if d := nowMs - c.TS; d > skewMs || -d > skewMs {
		return refuse(ReasonStale)
	}
	if !opt.Replay.add(c.Agent, c.Nonce, c.TS+skewMs, nowMs) {
		return refuse(ReasonReplay)
	}
	return nil
}

// ---------- audit log ----------

// Entry is one audit log line (FORMAT.md section 2).
type Entry struct {
	V     string `json:"v"`
	Seq   int64  `json:"seq"`
	TS    int64  `json:"ts"`
	Prev  string `json:"prev"`
	Event string `json:"event"`
	Hash  string `json:"hash"`
	Sig   string `json:"sig"`
}

// EntryMessage returns the bytes an entry's hash and signature cover.
func EntryMessage(seq, ts int64, prev, event string) []byte {
	return []byte("PQL-AUDIT v0\n" + strconv.FormatInt(seq, 10) + "\n" + strconv.FormatInt(ts, 10) + "\n" + prev + "\n" + sha256Hex([]byte(event)) + "\n")
}

// Log is an append-only audit log writer held in memory. Safe for concurrent use.
type Log struct {
	mu     sync.Mutex
	ks     *keyset.Keyset
	lines  [][]byte
	head   string
	lastTS int64
}

// NewLog returns an empty log that signs with the primary key of a private sign keyset.
func NewLog(ks *keyset.Keyset) *Log { return &Log{ks: ks, head: zeroHash} }

var errEventTooLarge = errors.New("pql: audit: event too large for one log line")

// Append signs and chains event (usually JSON text) and returns the new entry.
func (l *Log) Append(event string, now time.Time) (*Entry, error) {
	if !utf8.ValidString(event) {
		return nil, errors.New("pql: audit: event must be valid UTF-8")
	}
	if now.IsZero() {
		now = time.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// The writer never produces a line that Verify would reject (spec/limits.md): the event is
	// checked before signing, and the finished line (without its newline) before it is added.
	if len(event) > pql.MaxAuditLineBytes {
		return nil, errEventTooLarge
	}
	ts := max(now.UnixMilli(), l.lastTS)
	seq := int64(len(l.lines))
	msg := EntryMessage(seq, ts, l.head, event)
	sig, err := sign.SignText(l.ks, msg)
	if err != nil {
		return nil, err
	}
	e := &Entry{V: LogVersion, Seq: seq, TS: ts, Prev: l.head, Event: event, Hash: sha256Hex(msg), Sig: sig}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	if buf.Len()-1 > pql.MaxAuditLineBytes { // Encode ends the line with "\n"
		return nil, errEventTooLarge
	}
	l.lines = append(l.lines, buf.Bytes())
	l.head, l.lastTS = e.Hash, ts
	return e, nil
}

// Bytes returns the log as JSON Lines.
func (l *Log) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Join(l.lines, nil)
}

// Head returns the hash of the last entry (64 zeros for an empty log) and the entry count.
func (l *Log) Head() (string, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head, len(l.lines)
}

// Anchor is what a verifier kept elsewhere (the writer's Log.Head) to detect a truncated or
// rolled-back log. Unless Unanchored is true, Verify checks both: Length (0 means the log must be
// empty) and Head (64 lowercase hex; 64 zeros for an empty log). An empty or malformed Head, or a
// negative Length, is refused (ReasonAnchor). Unanchored: true skips both checks, and then a log
// cut after any entry still verifies; it must come with zero Length and empty Head.
type Anchor struct {
	Length     int    // expected entry count
	Head       string // expected hash of the last entry
	Unanchored bool   // explicitly verify without an anchor (truncation is not detected)
}

// ReasonAnchor is the Result.Reason when Verify gets an unusable anchor: no valid Head or a
// negative Length without Unanchored, or Unanchored together with a Length or Head.
const ReasonAnchor = "anchor"

// Result is the outcome of Verify. When OK is false, FirstBad is the 0-based index of the first bad
// entry and Reason says why.
type Result struct {
	OK       bool   `json:"ok"`
	Entries  int    `json:"entries"`
	Head     string `json:"head"`
	FirstBad int    `json:"first_bad"`
	Reason   string `json:"reason,omitempty"`
}

// Verify checks an audit log (JSON Lines) with the writer's public sign keyset and returns the
// first bad entry, if any (FORMAT.md section 2).
func Verify(ks *keyset.Keyset, log []byte, anchor Anchor) Result {
	if anchor.Unanchored && (anchor.Length != 0 || anchor.Head != "") ||
		!anchor.Unanchored && (anchor.Length < 0 || !hex64RE.MatchString(anchor.Head)) {
		// Fail closed before reading anything: without an anchor a truncated log looks valid.
		return Result{OK: false, Head: zeroHash, FirstBad: 0, Reason: ReasonAnchor}
	}
	lines := splitLines(log)
	prev, lastTS := zeroHash, int64(0)
	bad := func(i int, r string) Result {
		return Result{OK: false, Entries: len(lines), Head: prev, FirstBad: i, Reason: r}
	}
	for i, line := range lines {
		if len(line) > pql.MaxAuditLineBytes {
			return bad(i, "malformed")
		}
		e, err := parseEntry(line)
		switch {
		case err != nil || e.V != LogVersion || !hex64RE.MatchString(e.Prev) || !hex64RE.MatchString(e.Hash) ||
			e.TS < 0 || e.TS > maxSafeInt || !utf8.ValidString(e.Event):
			return bad(i, "malformed")
		case e.Seq != int64(i):
			return bad(i, "seq")
		case e.Prev != prev:
			return bad(i, "chain")
		case e.TS < lastTS:
			return bad(i, "ts")
		}
		msg := EntryMessage(e.Seq, e.TS, e.Prev, e.Event)
		if sha256Hex(msg) != e.Hash {
			return bad(i, "hash")
		}
		if sign.VerifyText(ks, msg, e.Sig) != nil {
			return bad(i, "signature")
		}
		prev, lastTS = e.Hash, e.TS
	}
	n := len(lines)
	if !anchor.Unanchored && n != anchor.Length {
		return bad(min(n, anchor.Length), "length")
	}
	if !anchor.Unanchored && prev != anchor.Head {
		return bad(max(n-1, 0), "head")
	}
	return Result{OK: true, Entries: n, Head: prev, FirstBad: -1}
}

// splitLines splits JSON Lines; one final "\n" is allowed, every other "\n" separates entries.
func splitLines(b []byte) [][]byte {
	if len(b) == 0 {
		return nil
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.Split(b, []byte("\n"))
}

func parseEntry(line []byte) (*Entry, error) {
	m, err := strictObject(line, []string{"v", "seq", "ts", "prev", "event", "hash", "sig"})
	if err != nil {
		return nil, err
	}
	e := &Entry{}
	for _, f := range []struct {
		k string
		p *string
	}{{"v", &e.V}, {"prev", &e.Prev}, {"event", &e.Event}, {"hash", &e.Hash}, {"sig", &e.Sig}} {
		if *f.p, err = jsonString(m[f.k]); err != nil {
			return nil, err
		}
	}
	if e.Seq, err = jsonInt(m["seq"]); err != nil {
		return nil, err
	}
	if e.TS, err = jsonInt(m["ts"]); err != nil {
		return nil, err
	}
	return e, nil
}

var errMalformed = errors.New("pql: audit: malformed JSON")

// strictObject decodes a JSON object that has exactly the given members.
func strictObject(data []byte, keys []string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errMalformed
	}
	if _, err := dec.Token(); err != io.EOF { // anything but whitespace after the object
		return nil, errMalformed
	}
	if len(m) != len(keys) {
		return nil, errMalformed
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return nil, errMalformed
		}
	}
	return m, nil
}

func jsonString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", errMalformed
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errMalformed
	}
	return s, nil
}

func jsonInt(raw json.RawMessage) (int64, error) {
	s := string(raw)
	if s == "" || (s != "0" && (s[0] < '1' || s[0] > '9')) {
		return 0, errMalformed
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, errMalformed
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > maxSafeInt {
		return 0, errMalformed
	}
	return n, nil
}
