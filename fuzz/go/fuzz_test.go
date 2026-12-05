// Native Go fuzzing (go test -fuzz) of the Go SDK's parsers and openers. Run one target at a time,
// time-boxed:
//
//	go test -run '^$' -fuzz '^FuzzOpen$' -fuzztime 30s .
//
// Without -fuzz, `go test .` replays the seeds (fuzz/corpus, the committed vectors and the inputs
// generated below) as unit tests. ClusterFuzzLite builds the same functions as libFuzzer targets
// (.clusterfuzzlite/build.sh); there the whole Fuzz function runs once per input and f.Add is a
// no-op, so every fixture is built once (sync.Once) and a setup failure panics instead of calling
// f.Fatal. No fuzz function name may be a prefix of another (compile_native_go_fuzzer greps for
// "func <name>").
//
// Keys: the labelled test keys in spec/vectors, plus keys generated in memory at start (webhook
// ML-DSA-44, legacy P-256 and RSA-2048); no private key is committed. Contract checked on every
// input: each call fails only with its module's documented error (ErrOpen, ErrVerify, ErrKeyset,
// ErrPolicy, *webhooks.Error, *audit.CallError, ...) and nothing else, never panics, and succeeds
// only for an unmodified known-valid input (or, where the format allows equivalent encodings such
// as JSON whitespace, only with the known content).
package fuzz

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/audit"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/legacy"
	"github.com/Motiontic/pqs/packages/go/policy"
	"github.com/Motiontic/pqs/packages/go/rotate"
	"github.com/Motiontic/pqs/packages/go/seal"
	sealbatch "github.com/Motiontic/pqs/packages/go/seal_batch"
	"github.com/Motiontic/pqs/packages/go/sign"
	"github.com/Motiontic/pqs/packages/go/stream"
	"github.com/Motiontic/pqs/packages/go/tokens"
	"github.com/Motiontic/pqs/packages/go/webhooks"
)

// ---------- setup helpers (panic on failure: see the package comment) ----------

func must[T any](v T, err error) T {
	if err != nil {
		panic(fmt.Sprintf("fuzz setup: %v", err))
	}
	return v
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

var root = sync.OnceValue(func() string {
	// PQL_FUZZ_ROOT, else the repo (go test runs in fuzz/go), else the copy build.sh ships next to
	// the ClusterFuzzLite binaries ($OUT/pql-fuzz-root).
	if r := os.Getenv("PQL_FUZZ_ROOT"); r != "" {
		return r
	}
	if fileExists("../../spec/vectors/keys.json") {
		return "../.."
	}
	if exe, err := os.Executable(); err == nil {
		r := filepath.Join(filepath.Dir(exe), "pql-fuzz-root")
		if fileExists(filepath.Join(r, "spec/vectors/keys.json")) {
			return r
		}
	}
	panic("fuzz setup: cannot find spec/vectors (set PQL_FUZZ_ROOT to the repo root)")
})

func readJSON(rel string, v any) {
	b := must(os.ReadFile(filepath.Join(root(), rel)))
	if err := json.Unmarshal(b, v); err != nil {
		panic(fmt.Sprintf("fuzz setup: %s: %v", rel, err))
	}
}

func unhex(s string) []byte { return must(hex.DecodeString(s)) }

var corpusCache sync.Map // target -> [][]byte

func corpus(target string) [][]byte {
	if v, ok := corpusCache.Load(target); ok {
		return v.([][]byte)
	}
	dir := filepath.Join(root(), "fuzz/corpus", target)
	ents, _ := os.ReadDir(dir)
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out [][]byte
	for _, n := range names {
		out = append(out, must(os.ReadFile(filepath.Join(dir, n))))
	}
	corpusCache.Store(target, out)
	return out
}

// ---------- fixtures from spec/vectors ----------

type vkey struct {
	Label, Purpose, Suite, Kid, Seed, Public string
}

type fixture struct {
	sealKS, signKS, tokenKS *keyset.Keyset
	rewrapKS                *keyset.Keyset    // the seal keys with seal-b as primary
	envelopes               map[string]string // envelope hex -> plaintext hex
	envPairs                [][2][]byte       // (envelope, plaintext)
	sigs                    map[string]bool   // message hex + ":" + signature hex
	sigPairs                [][2][]byte
	keysetJSON              map[string][]byte // purpose -> private keyset JSON
	token                   struct {
		Token, Iss, Aud string
		Now             int64
	}
}

// keysetFile builds a keyset file from the vector keys of one purpose; the key labelled primary
// comes first (status primary), the others are active.
func keysetFile(all []vkey, purpose, primary string) []byte {
	type kj struct {
		Kid     string `json:"kid"`
		Suite   string `json:"suite"`
		Status  string `json:"status"`
		Created string `json:"created"`
		Public  string `json:"public"`
		Secret  string `json:"secret"`
	}
	file := struct {
		V       int    `json:"pql_keyset"`
		Purpose string `json:"purpose"`
		Keys    []kj   `json:"keys"`
	}{0, purpose, nil}
	var ks []vkey
	for _, k := range all {
		if k.Purpose == purpose && k.Label == primary {
			ks = append(ks, k)
		}
	}
	for _, k := range all {
		if k.Purpose == purpose && k.Label != primary {
			ks = append(ks, k)
		}
	}
	b64 := base64.RawURLEncoding.EncodeToString
	for i, k := range ks {
		status := "active"
		if i == 0 {
			status = "primary"
		}
		file.Keys = append(file.Keys, kj{k.Kid, k.Suite, status, "2026-12-03T16:00:00Z", b64(unhex(k.Public)), b64(unhex(k.Seed))})
	}
	return must(json.Marshal(file))
}

var fx = sync.OnceValue(func() *fixture {
	var keys, suites struct {
		Keys []vkey
		Seal []struct{ Envelope, Plaintext string }
		Sign []struct{ Message, Signature string }
	}
	readJSON("spec/vectors/keys.json", &keys)
	readJSON("spec/vectors/suites.json", &suites)
	all := append(keys.Keys, suites.Keys...)
	fx := &fixture{envelopes: map[string]string{}, sigs: map[string]bool{}, keysetJSON: map[string][]byte{}}
	firstOf := func(purpose string) string {
		for _, k := range all {
			if k.Purpose == purpose {
				return k.Label
			}
		}
		panic("fuzz setup: no " + purpose + " key")
	}
	for _, p := range []string{"seal", "sign", "token"} {
		fx.keysetJSON[p] = keysetFile(all, p, firstOf(p))
	}
	fx.sealKS = must(keyset.Load(fx.keysetJSON["seal"]))
	fx.signKS = must(keyset.Load(fx.keysetJSON["sign"]))
	fx.tokenKS = must(keyset.Load(fx.keysetJSON["token"]))
	fx.rewrapKS = must(keyset.Load(keysetFile(all, "seal", "seal-b")))
	var sealV struct {
		Vectors []struct{ Envelope, Plaintext string }
	}
	var signV struct {
		Vectors []struct{ Message, Signature string }
	}
	readJSON("spec/vectors/seal.json", &sealV)
	readJSON("spec/vectors/sign.json", &signV)
	for _, v := range append(sealV.Vectors, suites.Seal...) {
		fx.envelopes[v.Envelope] = v.Plaintext
		fx.envPairs = append(fx.envPairs, [2][]byte{unhex(v.Envelope), unhex(v.Plaintext)})
	}
	for _, v := range append(signV.Vectors, suites.Sign...) {
		fx.sigs[v.Message+":"+v.Signature] = true
		fx.sigPairs = append(fx.sigPairs, [2][]byte{unhex(v.Message), unhex(v.Signature)})
	}
	var tok struct {
		Valid []struct {
			Token, Iss, Aud string
			Now             int64
		}
	}
	readJSON("spec/vectors/tokens.json", &tok)
	fx.token.Token, fx.token.Iss, fx.token.Aud, fx.token.Now = tok.Valid[0].Token, tok.Valid[0].Iss, tok.Valid[0].Aud, tok.Valid[0].Now
	return fx
})

// ---------- generated material ----------
//
// Inputs that need a fresh key or fresh randomness (webhook and legacy keys, hedged signatures,
// data-key records, streams) are generated in memory once per run; no private key is written
// anywhere, only these public inputs. `go test -fuzz` runs the coordinator and its workers as
// separate processes, and a worker must know the same inputs as the coordinator that seeded it
// (a record the coordinator made opens in the worker too, with the same vector keyset), so the
// coordinator saves them to a temp file named after its pid and the workers read it.

// T0 is the fixed clock of every generated input (webhooks, legacy tokens, audit).
var T0 = time.Unix(1_800_000_000, 0)

type generated struct {
	WebhookPublic, WebhookBody []byte
	WebhookKid, WebhookHeader  string
	JWKS                       [][]byte
	JWTs                       []string
	CallJSON, Log              []byte
	Heads                      []string // Heads[i] = hash of entry i-1 (Heads[0] = 64 zeros)
	BatchRecord                []byte
	BatchFields, BatchPts      [][]byte
	Records, RecordKeys        [][]byte
	RecordKinds                []byte
	Streams, StreamPts         [][]byte
}

func flagValue(name string) string {
	if f := flag.Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

func sharedFile(pid int) string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("pql-fuzz-go-%d.json", pid))
}

var gen = sync.OnceValue(func() *generated {
	if flagValue("test.fuzzworker") == "true" {
		g := &generated{}
		if err := json.Unmarshal(must(os.ReadFile(sharedFile(os.Getppid()))), g); err != nil {
			panic(fmt.Sprintf("fuzz setup: %v", err))
		}
		return g
	}
	g := generate()
	if flagValue("test.fuzz") != "" { // coordinator: share with the workers it is about to start
		if err := os.WriteFile(sharedFile(os.Getpid()), must(json.Marshal(g)), 0o600); err != nil {
			panic(fmt.Sprintf("fuzz setup: %v", err))
		}
	}
	return g
})

// shareCleanup removes the coordinator's shared file when its fuzz run ends (a no-op elsewhere).
func shareCleanup(f *testing.F) {
	if flagValue("test.fuzz") != "" && flagValue("test.fuzzworker") != "true" {
		f.Cleanup(func() { os.Remove(sharedFile(os.Getpid())) })
	}
}

func generate() *generated {
	f := fx()
	g := &generated{}

	// Webhooks: a fresh ML-DSA-44 key; only its public half is kept.
	wk := must(webhooks.GenerateKey())
	g.WebhookPublic, g.WebhookKid, g.WebhookBody = wk.Public(), wk.KeyID(), []byte(`{"event":"invoice.paid","id":42}`)
	g.WebhookHeader = must(webhooks.Sign(wk, g.WebhookBody, T0))

	// Legacy: fresh P-256 and RSA-2048 keys; the stdlib signs one ES256 and one RS256 token.
	ec := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	rk := must(rsa.GenerateKey(rand.Reader, 2048))
	b64 := base64.RawURLEncoding.EncodeToString
	pt := must(ec.PublicKey.Bytes()) // 0x04 || X || Y
	ecJWK := map[string]any{"kty": "EC", "crv": "P-256", "x": b64(pt[1:33]), "y": b64(pt[33:65]), "kid": "ec-1", "alg": "ES256", "use": "sig"}
	rsaJWK := map[string]any{"kty": "RSA", "n": b64(rk.N.Bytes()), "e": b64(big.NewInt(int64(rk.E)).Bytes()), "kid": "rsa-1", "alg": "RS256"}
	for _, ks := range [][]any{{ecJWK, rsaJWK}, {ecJWK}, {rsaJWK}} {
		g.JWKS = append(g.JWKS, must(json.Marshal(map[string]any{"keys": ks})))
	}
	claims := b64(must(json.Marshal(map[string]any{"iss": legacyIss, "aud": []string{"other", legacyAud}, "exp": T0.Unix() + 3600, "iat": T0.Unix(), "sub": "user-7"})))
	for _, alg := range []string{"ES256", "RS256"} {
		kid := map[string]string{"ES256": "ec-1", "RS256": "rsa-1"}[alg]
		head := b64(must(json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})))
		digest := sha256.Sum256([]byte(head + "." + claims))
		var sig []byte
		if alg == "ES256" { // P1363 encoding: r || s, 32 bytes each
			r, s := must2(ecdsa.Sign(rand.Reader, ec, digest[:]))
			sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		} else {
			sig = must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:]))
		}
		g.JWTs = append(g.JWTs, head+"."+claims+"."+b64(sig))
	}

	// Audit: one signed call and a three-entry log, signed with the vector sign keyset.
	c := must(audit.SignCall(f.signKS, "agent-1", "db.query", `{"sql":"select 1","limit":10}`, T0))
	g.CallJSON = must(json.Marshal(c))
	g.Heads = []string{strings.Repeat("0", 64)}
	l := audit.NewLog(f.signKS)
	for i, ev := range []string{`{"op":"login","user":"u1"}`, `{"op":"read","rows":[1,2,3]}`, "plain text évent"} {
		g.Heads = append(g.Heads, must(l.Append(ev, T0.Add(time.Duration(i)*time.Second))).Hash)
	}
	g.Log = l.Bytes()

	// seal_batch: one batch of three fields (contexts in batchContexts).
	s := must(sealbatch.New(f.sealKS))
	g.BatchRecord = s.Record()
	g.BatchPts = [][]byte{[]byte("alice@example.com"), {}, bytes.Repeat([]byte("0123456789"), 100)}
	for i, ctx := range batchContexts {
		g.BatchFields = append(g.BatchFields, must(s.Seal(ctx, g.BatchPts[i])))
	}

	// rotate: a record of each kind, and the same data keys rewrapped to seal-b.
	for _, kind := range []rotate.Kind{rotate.KindBatch, rotate.KindStream} {
		rec, dk, _ := must3(rotate.NewDataKey(f.sealKS, kind))
		re, changed := must2(rotate.Rewrap(f.rewrapKS, rec))
		if !changed {
			panic("fuzz setup: rewrap did not change the record")
		}
		for _, r := range [][]byte{rec, re} {
			g.Records, g.RecordKeys, g.RecordKinds = append(g.Records, r), append(g.RecordKeys, dk), append(g.RecordKinds, byte(kind))
		}
	}

	// stream: empty, short, exactly one chunk, one chunk and a bit.
	for _, n := range []int{0, 100, stream.ChunkSize, stream.ChunkSize + 7} {
		p := make([]byte, n)
		for i := range p {
			p[i] = byte(i * 7)
		}
		var buf bytes.Buffer
		must(stream.SealStream(f.sealKS, &buf, bytes.NewReader(p)))
		g.Streams, g.StreamPts = append(g.Streams, buf.Bytes()), append(g.StreamPts, p)
	}
	return g
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(fmt.Sprintf("fuzz setup: %v", err))
	}
	return a, b
}

func must3[A, B, C any](a A, b B, c C, err error) (A, B, C) {
	if err != nil {
		panic(fmt.Sprintf("fuzz setup: %v", err))
	}
	return a, b, c
}

// ---------- per-target views of the generated material ----------

const (
	legacyIss = "https://legacy.example"
	legacyAud = "pql-fuzz"
)

var batchContexts = []sealbatch.Context{{Table: "users", Column: "email", Row: "42"}, {Table: "users", Column: "ssn", Row: "42"}, {Table: "orders", Column: "note", Row: "7"}}

type webhookFx struct {
	public []byte
	kid    string
	header string
	body   []byte
}

var whFx = sync.OnceValue(func() *webhookFx {
	g := gen()
	return &webhookFx{public: g.WebhookPublic, kid: g.WebhookKid, header: g.WebhookHeader, body: g.WebhookBody}
})

type legacyFx struct {
	jwks   [][]byte
	keys   *legacy.Keys
	tokens map[string]bool
	list   []string
	opts   legacy.Options
}

// legacyOn turns legacy JWT verification on (the default policy says deny).
var legacyOn = must(policy.Load([]byte("legacy: verify-only\n")))

var lgFx = sync.OnceValue(func() *legacyFx {
	g := gen()
	lf := &legacyFx{jwks: g.JWKS, keys: must(legacy.LoadJWKS(g.JWKS[0])), tokens: map[string]bool{}, list: g.JWTs,
		opts: legacy.Options{Iss: legacyIss, Aud: legacyAud, Policy: legacyOn, Now: T0}}
	for _, t := range g.JWTs {
		lf.tokens[t] = true
	}
	return lf
})

type auditFx struct {
	call     *audit.Call
	callJSON []byte
	opts     audit.VerifyOptions
	log      []byte
	heads    []string
}

// verifyOpts returns the fixture options with a fresh replay cache, so the known call is
// accepted on every fuzz input (a shared cache would refuse it as a replay after the first).
func (af *auditFx) verifyOpts() audit.VerifyOptions {
	o := af.opts
	o.Replay = audit.NewReplayCache()
	return o
}

var adFx = sync.OnceValue(func() *auditFx {
	g := gen()
	ks := fx().signKS
	af := &auditFx{call: &audit.Call{}, callJSON: g.CallJSON, log: g.Log, heads: g.Heads}
	if err := json.Unmarshal(g.CallJSON, af.call); err != nil {
		panic(fmt.Sprintf("fuzz setup: %v", err))
	}
	af.opts = audit.VerifyOptions{
		KeysFor: func(agent string) *keyset.Keyset {
			if agent == "agent-1" {
				return ks
			}
			return nil
		},
		Now: T0,
	}
	return af
})

var policySeeds = []string{
	"",
	"suite: PQL-HIGH\nfips: false\nlegacy: verify-only\nrotate_every: 90d\ncbom: out/cbom.json\n",
	"# comment\nsuite: \"PQL-CNSA\" # trailing\r\nlegacy: 'deny'\n",
	"rotate_every: 12h\n",
	"suite: PQL-DEFAULT\nsuite: PQL-HIGH\n",
	"  suite: PQL-HIGH\n",
	"unknown: 1\n",
}

type batchFx struct {
	opener   *sealbatch.Opener
	contexts []sealbatch.Context
	fields   [][]byte
	pts      [][]byte
}

var btFx = sync.OnceValue(func() *batchFx {
	g := gen()
	return &batchFx{opener: must(sealbatch.Open(fx().sealKS, g.BatchRecord)), contexts: batchContexts, fields: g.BatchFields, pts: g.BatchPts}
})

type rotRec struct {
	kind    rotate.Kind
	dataKey []byte
}

type rotateFx struct {
	records map[string]rotRec
	list    [][]byte
	primary string // kid (hex) of the rewrap keyset's primary
}

var rtFx = sync.OnceValue(func() *rotateFx {
	g := gen()
	rf := &rotateFx{records: map[string]rotRec{}, list: g.Records, primary: hex.EncodeToString(fx().rewrapKS.Primary().Kid[:])}
	for i, r := range g.Records {
		rf.records[string(r)] = rotRec{rotate.Kind(g.RecordKinds[i]), g.RecordKeys[i]}
	}
	return rf
})

type streamFx struct {
	streams map[string][]byte // stream bytes -> plaintext
	list    [][]byte
}

var stFx = sync.OnceValue(func() *streamFx {
	g := gen()
	sf := &streamFx{streams: map[string][]byte{}, list: g.Streams}
	for i, s := range g.Streams {
		sf.streams[string(s)] = g.StreamPts[i]
	}
	return sf
})

// ---------- existing targets: envelope, text, signature, token, keyset ----------

func FuzzOpen(f *testing.F) {
	fx := fx()
	for _, c := range corpus("envelope") {
		f.Add(c)
	}
	for _, p := range fx.envPairs {
		f.Add(p[0])
	}
	f.Fuzz(func(t *testing.T, env []byte) {
		pt, err := seal.Open(fx.sealKS, env)
		if err != nil {
			if !errors.Is(err, pql.ErrOpen) || err.Error() != pql.ErrOpen.Error() {
				t.Fatalf("open returned %v, want exactly ErrOpen", err)
			}
			if pt != nil {
				t.Fatal("plaintext returned with an error")
			}
			return
		}
		if want, ok := fx.envelopes[hex.EncodeToString(env)]; !ok || want != hex.EncodeToString(pt) {
			t.Fatalf("a modified envelope opened (%d bytes)", len(env))
		}
	})
}

// FuzzTextOpen is the pql1. text form (was FuzzOpenText: renamed so no target name is a prefix of
// another, which compile_native_go_fuzzer requires).
func FuzzTextOpen(f *testing.F) {
	fx := fx()
	for _, c := range corpus("envelope-text") {
		f.Add(string(c))
	}
	f.Fuzz(func(t *testing.T, text string) {
		pt, err := seal.OpenText(fx.sealKS, text)
		if err != nil {
			if err.Error() != pql.ErrOpen.Error() {
				t.Fatalf("open text returned %v, want exactly ErrOpen", err)
			}
			if pt != nil {
				t.Fatal("plaintext returned with an error")
			}
			return
		}
		// Look the envelope up with ok: a missing entry reads as "", which equals the hex of an
		// empty plaintext, so a modified envelope opening to nothing would otherwise pass.
		bin, derr := seal.Decode(text)
		want, ok := fx.envelopes[hex.EncodeToString(bin)]
		if derr != nil || !ok || want != hex.EncodeToString(pt) {
			t.Fatal("a modified text envelope opened")
		}
	})
}

func FuzzVerify(f *testing.F) {
	fx := fx()
	for _, c := range corpus("signature") {
		f.Add(uint8(0), c, false)
	}
	for i, p := range fx.sigPairs {
		f.Add(uint8(i), p[1], false)
		f.Add(uint8(i), p[1], true)
	}
	f.Fuzz(func(t *testing.T, which uint8, sig []byte, editMsg bool) {
		msg := bytes.Clone(fx.sigPairs[int(which)%len(fx.sigPairs)][0])
		if editMsg {
			msg = append(msg, 0x00)
		}
		err := sign.Verify(fx.signKS, msg, sig)
		if err != nil {
			if err.Error() != pql.ErrVerify.Error() {
				t.Fatalf("verify returned %v, want exactly ErrVerify", err)
			}
			return
		}
		if !fx.sigs[hex.EncodeToString(msg)+":"+hex.EncodeToString(sig)] {
			t.Fatal("a forged signature verified")
		}
	})
}

func FuzzTokenCheck(f *testing.F) {
	fx := fx()
	for _, c := range corpus("token") {
		f.Add(string(c))
	}
	f.Add(fx.token.Token)
	opts := tokens.CheckOptions{Iss: fx.token.Iss, Aud: fx.token.Aud, Now: time.Unix(fx.token.Now, 0)}
	f.Fuzz(func(t *testing.T, tok string) {
		claims, err := tokens.Check(fx.tokenKS, tok, opts)
		if err != nil {
			if err.Error() != pql.ErrVerify.Error() {
				t.Fatalf("check returned %v, want exactly ErrVerify", err)
			}
			if claims != nil {
				t.Fatal("claims returned with an error")
			}
			return
		}
		if tok != fx.token.Token {
			t.Fatal("a modified token checked")
		}
	})
}

func FuzzKeysetLoad(f *testing.F) {
	for _, c := range corpus("keyset") {
		f.Add(c)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ks, err := keyset.Load(data)
		if err != nil {
			if !errors.Is(err, pql.ErrKeyset) {
				t.Fatalf("load returned %v, which does not wrap ErrKeyset", err)
			}
			return
		}
		marshal := keyset.MarshalSecret // round-trip the full form: secrets too, if it has them
		if _, err := keyset.MarshalSecret(ks); err != nil {
			marshal = keyset.Marshal
		}
		once, err := marshal(ks)
		if err != nil {
			t.Fatalf("marshal of a loaded keyset failed: %v", err)
		}
		again, err := keyset.Load(once)
		if err != nil {
			t.Fatalf("re-load of a marshalled keyset failed: %v", err)
		}
		twice, _ := marshal(again)
		if !bytes.Equal(once, twice) {
			t.Fatalf("keyset round trip unstable:\n%s\n%s", once, twice)
		}
	})
}

// ---------- webhooks ----------

func webhookVerify(header string, body []byte) (string, error) {
	w := whFx()
	// A fresh replay cache per call, so the known delivery is accepted every time.
	v := must(webhooks.NewVerifier([][]byte{w.public}, webhooks.NewReplayCache(0), webhooks.WithClock(func() time.Time { return T0 })))
	return v.Verify(header, body)
}

func FuzzWebhookVerify(f *testing.F) {
	shareCleanup(f)
	w := whFx()
	f.Add(w.header, w.body)
	f.Add(w.header, append(bytes.Clone(w.body), ' '))
	f.Add(strings.Replace(w.header, "t=", "t=0", 1), w.body)
	f.Add("t=1,kid=0000000000000000,sig=AAAA", []byte{})
	f.Fuzz(func(t *testing.T, header string, body []byte) {
		kid, err := webhookVerify(header, body)
		if err != nil {
			var we *webhooks.Error
			if !errors.As(err, &we) || !errors.Is(err, pql.ErrVerify) || kid != "" {
				t.Fatalf("verify returned (%q, %v), want a *webhooks.Error", kid, err)
			}
			return
		}
		if header != w.header || !bytes.Equal(body, w.body) || kid != w.kid {
			t.Fatalf("a modified delivery verified (kid %q)", kid)
		}
	})
}

// ---------- legacy JWKS and JWT ----------

func FuzzLegacyJWKS(f *testing.F) {
	shareCleanup(f)
	for _, j := range lgFx().jwks {
		f.Add(j)
	}
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"","y":"","d":"AA"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := legacy.LoadJWKS(data)
		if err != nil {
			if keys != nil || !strings.HasPrefix(err.Error(), "pql: ") {
				t.Fatalf("load returned (%v, %v), want (nil, a pql error)", keys, err)
			}
			return
		}
		if keys.Len() == 0 {
			t.Fatal("an empty JWKS loaded")
		}
	})
}

func FuzzLegacyJWT(f *testing.F) {
	shareCleanup(f)
	lf := lgFx()
	for _, tok := range lf.list {
		f.Add(tok)
	}
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(t *testing.T, tok string) {
		claims, err := legacy.VerifyJwt(tok, lf.keys, lf.opts)
		if err != nil {
			if err != pql.ErrVerify || claims != nil {
				t.Fatalf("verify returned (%v, %v), want exactly ErrVerify", claims, err)
			}
			return
		}
		if !lf.tokens[tok] {
			t.Fatal("a modified legacy token verified")
		}
	})
}

// ---------- audit: signed calls and the log ----------

func FuzzAuditCall(f *testing.F) {
	shareCleanup(f)
	af := adFx()
	f.Add(af.callJSON)
	f.Add(bytes.ReplaceAll(af.callJSON, []byte(`","`), []byte(`", "`)))
	f.Add([]byte(`{"v":"pql-call/v0"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := audit.ParseCall(data)
		if err != nil {
			if c != nil || !strings.HasPrefix(err.Error(), "pql: audit: ") {
				t.Fatalf("parse returned (%v, %v), want (nil, the audit error)", c, err)
			}
			return
		}
		if err := audit.VerifyCall(c, af.verifyOpts()); err != nil {
			var ce *audit.CallError
			if !errors.As(err, &ce) {
				t.Fatalf("verify call returned %v, want a *audit.CallError", err)
			}
			return
		}
		// JSON spacing, escapes and member order may differ; the content may not.
		if *c != *af.call {
			t.Fatalf("a modified call verified: %+v", c)
		}
	})
}

var auditReasons = map[string]bool{"malformed": true, "seq": true, "chain": true, "ts": true, "hash": true, "signature": true, "length": true, "head": true}

func checkAuditLog(t *testing.T, log []byte, anchored bool) audit.Result {
	t.Helper()
	af := adFx()
	n := len(af.heads) - 1
	a := audit.Anchor{Unanchored: true}
	if anchored {
		a = audit.Anchor{Length: n, Head: af.heads[n]}
	}
	r := audit.Verify(fx().signKS, log, a)
	if !r.OK {
		if !auditReasons[r.Reason] || r.FirstBad < 0 {
			t.Fatalf("verify returned a bad result %+v", r)
		}
		return r
	}
	// Accepted: the log must be the known chain (anchored) or a prefix of it (unanchored, since
	// only an anchor detects truncation).
	if r.Entries > n || r.Head != af.heads[r.Entries] || (anchored && r.Entries != n) {
		t.Fatalf("a modified log verified: %+v", r)
	}
	return r
}

func FuzzAuditLog(f *testing.F) {
	shareCleanup(f)
	af := adFx()
	f.Add(af.log, false)
	f.Add(af.log, true)
	f.Add(bytes.TrimSuffix(af.log, []byte("\n")), true)
	f.Add(bytes.ReplaceAll(af.log, []byte(`","`), []byte(`" , "`)), false)
	f.Fuzz(func(t *testing.T, log []byte, anchored bool) {
		checkAuditLog(t, log, anchored)
	})
}

// ---------- policy ----------

func FuzzPolicyLoad(f *testing.F) {
	for _, s := range policySeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := policy.Load(data)
		if err != nil {
			if p != nil || !errors.Is(err, pql.ErrPolicy) {
				t.Fatalf("load returned (%v, %v), want (nil, ErrPolicy)", p, err)
			}
			return
		}
		switch {
		case p.Suite != "PQL-DEFAULT" && p.Suite != "PQL-HIGH" && p.Suite != "PQL-CNSA":
			t.Fatalf("loaded an unknown suite %q", p.Suite)
		case p.Legacy != policy.LegacyDeny && p.Legacy != policy.LegacyVerifyOnly:
			t.Fatalf("loaded an unknown legacy mode %q", p.Legacy)
		case p.RotateEvery < 0:
			t.Fatalf("loaded a negative rotate_every %v", p.RotateEvery)
		}
	})
}

// ---------- seal_batch field ----------

func FuzzBatchField(f *testing.F) {
	shareCleanup(f)
	bf := btFx()
	for i, fl := range bf.fields {
		f.Add(uint8(i), fl)
		f.Add(uint8(i+1), fl) // the right field under the wrong context
	}
	f.Fuzz(func(t *testing.T, which uint8, field []byte) {
		i := int(which) % len(bf.contexts)
		pt, err := bf.opener.Open(bf.contexts[i], field)
		if err != nil {
			if err != pql.ErrOpen || pt != nil {
				t.Fatalf("open field returned (%d bytes, %v), want exactly ErrOpen", len(pt), err)
			}
			return
		}
		if !bytes.Equal(field, bf.fields[i]) || !bytes.Equal(pt, bf.pts[i]) {
			t.Fatal("a modified field opened")
		}
	})
}

// ---------- rotate record (PQLK, exactly rotate.RecordLen bytes) ----------

func FuzzRotateRecord(f *testing.F) {
	shareCleanup(f)
	rf := rtFx()
	for _, r := range rf.list {
		f.Add(r, false, false)
		f.Add(r, true, true)
	}
	f.Add(make([]byte, rotate.RecordLen), false, true)
	f.Fuzz(func(t *testing.T, rec []byte, streamKind, doRewrap bool) {
		fx := fx()
		kind := rotate.KindBatch
		if streamKind {
			kind = rotate.KindStream
		}
		known, isKnown := rf.records[string(rec)]
		dk, id, err := rotate.OpenDataKey(fx.sealKS, rec, kind)
		if err != nil {
			if err != pql.ErrOpen || dk != nil {
				t.Fatalf("open data key returned %v, want exactly ErrOpen", err)
			}
		} else if !isKnown || known.kind != kind || !bytes.Equal(dk, known.dataKey) || !bytes.Equal(id[:], rec[6:rotate.PrefixLen]) {
			t.Fatal("a modified record opened")
		}
		if _, err := sealbatch.Open(fx.sealKS, rec); err != nil {
			if err != pql.ErrOpen {
				t.Fatalf("sealbatch.Open returned %v, want exactly ErrOpen", err)
			}
		} else if !isKnown || known.kind != rotate.KindBatch {
			t.Fatal("a modified batch record opened")
		}
		if !doRewrap {
			return
		}
		out, changed, err := rotate.Rewrap(fx.rewrapKS, rec)
		if err != nil {
			if err != pql.ErrOpen || out != nil {
				t.Fatalf("rewrap returned %v, want exactly ErrOpen", err)
			}
			return
		}
		if !isKnown {
			t.Fatal("a modified record rewrapped")
		}
		kid, _ := rotate.Kid(rec)
		if changed == (kid == rf.primary) || len(out) != rotate.RecordLen || (!changed && !bytes.Equal(out, rec)) {
			t.Fatalf("rewrap returned changed=%v for a record under %s", changed, kid)
		}
		if dk2, _, err := rotate.OpenDataKey(fx.rewrapKS, out, known.kind); err != nil || !bytes.Equal(dk2, known.dataKey) {
			t.Fatal("a rewrapped record lost its data key")
		}
	})
}

// ---------- stream reader ----------

// pieces hands out data n bytes at a time, so chunk boundaries fall anywhere.
type pieces struct {
	data []byte
	n    int
}

func (p *pieces) Read(b []byte) (int, error) {
	if len(p.data) == 0 {
		return 0, io.EOF
	}
	k := min(len(b), p.n, len(p.data))
	copy(b, p.data[:k])
	p.data = p.data[k:]
	return k, nil
}

func FuzzStreamReader(f *testing.F) {
	shareCleanup(f)
	sf := stFx()
	for _, s := range sf.list {
		f.Add(s, uint16(0))
		f.Add(s, uint16(4095))
	}
	f.Fuzz(func(t *testing.T, data []byte, split uint16) {
		r, err := stream.NewReader(fx().sealKS, &pieces{data, 1 + int(split)})
		if err != nil {
			if err != pql.ErrOpen || r != nil {
				t.Fatalf("new reader returned %v, want exactly ErrOpen", err)
			}
			return
		}
		out, err := io.ReadAll(r)
		if err != nil {
			if err != pql.ErrOpen {
				t.Fatalf("read returned %v, want exactly ErrOpen", err)
			}
			return
		}
		if want, ok := sf.streams[string(data)]; !ok || !bytes.Equal(out, want) {
			t.Fatal("a modified stream opened")
		}
	})
}

// ---------- base64url ----------

// refB64 is an independent reference decoder for canonical unpadded base64url (RFC 4648 section 5,
// spec/envelope.md section 4): alphabet only, no padding or whitespace, length % 4 != 1, and the
// unused trailing bits zero. internal/core.UnB64 is not importable from here, so FuzzBase64url
// reaches it through the public text decoders (seal.Decode, sign.Decode) and compares.
func refB64(s string) ([]byte, bool) {
	if len(s)%4 == 1 {
		return nil, false
	}
	out := make([]byte, 0, len(s)*3/4)
	var acc uint32
	bits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		var v byte
		switch {
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a' + 26
		case c >= '0' && c <= '9':
			v = c - '0' + 52
		case c == '-':
			v = 62
		case c == '_':
			v = 63
		default:
			return nil, false
		}
		acc = acc<<6 | uint32(v)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	return out, acc == 0
}

func FuzzBase64url(f *testing.F) {
	for _, s := range []string{"", "aGVsbG8", "aGVsbG9", "aGVsbG8=", "aGVs bG8", "aGVs\nbG8", "aGVs\r\nbG8", "a+/b", "A", "AA", "AB", "AAA", "AAB", "_-_-", "AAAA====", "éAAA"} {
		f.Add([]byte(s), s)
	}
	f.Fuzz(func(t *testing.T, raw []byte, text string) {
		// Round trip of arbitrary bytes, the encoder checked against the stdlib.
		enc := seal.Encode(raw)
		if enc != seal.TextPrefix+base64.RawURLEncoding.EncodeToString(raw) {
			t.Fatalf("encode(%x) = %q", raw, enc)
		}
		if got, err := seal.Decode(enc); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("round trip of %x failed: %v", raw, err)
		}
		// Arbitrary text: accepted exactly when the reference accepts it, with the same bytes.
		want, ok := refB64(text)
		got, err := seal.Decode(seal.TextPrefix + text)
		if err != nil && err != pql.ErrOpen {
			t.Fatalf("seal.Decode returned %v, want exactly ErrOpen", err)
		}
		if ok != (err == nil) || (ok && !bytes.Equal(got, want)) {
			t.Fatalf("seal.Decode(%q): got (%x, %v), reference (%x, %v)", text, got, err, want, ok)
		}
		if len(sign.TextPrefix)+len(text) <= pql.MaxSigText {
			got, err := sign.Decode(sign.TextPrefix + text)
			if err != nil && err != pql.ErrVerify {
				t.Fatalf("sign.Decode returned %v, want exactly ErrVerify", err)
			}
			if ok != (err == nil) || (ok && !bytes.Equal(got, want)) {
				t.Fatalf("sign.Decode(%q): got (%x, %v), reference (%x, %v)", text, got, err, want, ok)
			}
		}
	})
}
