// Deterministic "grow past the limit" checks: the Go counterpart of the TS/Python mutators' grow
// mutation (Go's fuzzing engine caps its own inputs well below most limits). For every input with
// a spec/limits.md limit, a known-valid input is padded to exactly the limit (where padding keeps
// it valid: JSON or YAML whitespace, which proves the boundary is inclusive) and then to limit+1,
// +2 and +16, which must fail with the module's normal error. For signed or authenticated inputs
// (tokens, JWTs, webhook headers, binary envelopes, batch fields) the padded input is invalid anyway,
// so those checks show only that a huge input is refused cleanly; the exact boundary of every limit
// is pinned by the SDK unit tests (packages/go/*/limits_test.go). The limits are the SDK's own
// pql.Max* constants, never numbers written here. Runs with `go test .` (the seed replay step of make fuzz).
//
// This file is a _test.go file that is not the fuzz file, so ClusterFuzzLite's build never compiles
// it; it may use anything from package testing.
package fuzz

import (
	"bytes"
	"errors"
	"io"
	"strings"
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
	"github.com/Motiontic/pqs/packages/go/stream"
	"github.com/Motiontic/pqs/packages/go/tokens"
	"github.com/Motiontic/pqs/packages/go/webhooks"
)

var over = []int{1, 2, 16}

// padJSON inserts spaces before the final '}' so the text is exactly n bytes (still valid JSON).
func padJSON(t *testing.T, b []byte, n int) []byte {
	t.Helper()
	b = bytes.TrimRight(b, " \n")
	if len(b) > n || b[len(b)-1] != '}' {
		t.Fatalf("cannot pad %d bytes to %d", len(b), n)
	}
	out := make([]byte, 0, n)
	out = append(out, b[:len(b)-1]...)
	out = append(out, bytes.Repeat([]byte(" "), n-len(b))...)
	return append(out, '}')
}

func TestGrowKeyset(t *testing.T) {
	src := fx().keysetJSON["seal"]
	if _, err := keyset.Load(padJSON(t, src, pql.MaxKeysetBytes)); err != nil {
		t.Fatalf("a valid keyset of exactly MaxKeysetBytes was refused: %v", err)
	}
	for _, k := range over {
		if _, err := keyset.Load(padJSON(t, src, pql.MaxKeysetBytes+k)); !errors.Is(err, pql.ErrKeyset) {
			t.Fatalf("limit+%d: load returned %v, want ErrKeyset", k, err)
		}
	}
}

func TestGrowLegacyJWKS(t *testing.T) {
	src := lgFx().jwks[0]
	if _, err := legacy.LoadJWKS(padJSON(t, src, pql.MaxJWKSBytes)); err != nil {
		t.Fatalf("a valid JWKS of exactly MaxJWKSBytes was refused: %v", err)
	}
	for _, k := range over {
		if keys, err := legacy.LoadJWKS(padJSON(t, src, pql.MaxJWKSBytes+k)); err == nil || keys != nil {
			t.Fatalf("limit+%d: a JWKS over the limit loaded", k)
		}
	}
}

func TestGrowAuditCall(t *testing.T) {
	af := adFx()
	c, err := audit.ParseCall(padJSON(t, af.callJSON, pql.MaxAuditCallBytes))
	if err != nil || audit.VerifyCall(c, af.verifyOpts()) != nil {
		t.Fatalf("a valid call of exactly MaxAuditCallBytes was refused: %v", err)
	}
	for _, k := range over {
		if c, err := audit.ParseCall(padJSON(t, af.callJSON, pql.MaxAuditCallBytes+k)); err == nil || c != nil {
			t.Fatalf("limit+%d: a call over the limit parsed", k)
		}
	}
}

func TestGrowAuditLine(t *testing.T) {
	af := adFx()
	lines := bytes.SplitAfter(af.log, []byte("\n"))
	grow := func(n int) []byte { // line 0 padded to n bytes, without its "\n"
		l := append(padJSON(t, lines[0], n), '\n')
		return bytes.Join(append([][]byte{l}, lines[1:]...), nil)
	}
	if r := checkAuditLog(t, grow(pql.MaxAuditLineBytes), true); !r.OK {
		t.Fatalf("a valid line of exactly MaxAuditLineBytes was refused: %+v", r)
	}
	for _, k := range over {
		if r := checkAuditLog(t, grow(pql.MaxAuditLineBytes+k), true); r.OK || r.FirstBad != 0 || r.Reason != "malformed" {
			t.Fatalf("limit+%d: verify returned %+v, want malformed at line 0", k, r)
		}
	}
}

func TestGrowPolicy(t *testing.T) {
	src := policySeeds[1]
	pad := func(n int) []byte { return []byte(src + strings.Repeat("\n", n-len(src))) }
	if _, err := policy.Load(pad(pql.MaxPolicyBytes)); err != nil {
		t.Fatalf("a valid policy of exactly MaxPolicyBytes was refused: %v", err)
	}
	for _, k := range over {
		if p, err := policy.Load(pad(pql.MaxPolicyBytes + k)); !errors.Is(err, pql.ErrPolicy) || p != nil {
			t.Fatalf("limit+%d: load returned %v, want ErrPolicy", k, err)
		}
	}
}

func TestGrowToken(t *testing.T) {
	f := fx()
	opts := tokens.CheckOptions{Iss: f.token.Iss, Aud: f.token.Aud}
	for _, k := range over {
		tok := f.token.Token + strings.Repeat("A", pql.MaxTokenBytes+k-len(f.token.Token))
		if c, err := tokens.Check(f.tokenKS, tok, opts); err == nil || err.Error() != pql.ErrVerify.Error() || c != nil {
			t.Fatalf("limit+%d: check returned %v, want exactly ErrVerify", k, err)
		}
	}
}

func TestGrowLegacyJWT(t *testing.T) {
	lf := lgFx()
	for _, k := range over {
		tok := lf.list[0] + strings.Repeat("A", pql.MaxJWTBytes+k-len(lf.list[0]))
		if c, err := legacy.VerifyJwt(tok, lf.keys, lf.opts); err != pql.ErrVerify || c != nil {
			t.Fatalf("limit+%d: verify returned %v, want exactly ErrVerify", k, err)
		}
	}
}

func TestGrowWebhookHeader(t *testing.T) {
	w := whFx()
	for _, k := range over {
		h := w.header + strings.Repeat("A", pql.MaxWebhookHeaderBytes+k-len(w.header))
		if _, err := webhookVerify(h, w.body); webhooks.Reason(err) != webhooks.ReasonMalformed {
			t.Fatalf("limit+%d: verify returned %v, want malformed", k, err)
		}
	}
}

// The 64 MiB-class limits: one input each (limit+1), to keep the test fast.

func TestGrowEnvelope(t *testing.T) {
	f := fx()
	env, pt := f.envPairs[0][0], f.envPairs[0][1]
	limit := len(env) - len(pt) + pql.MaxPlaintext // the suite's minimum length + MaxPlaintext
	big := append(bytes.Clone(env), make([]byte, limit+1-len(env))...)
	if p, err := seal.Open(f.sealKS, big); err == nil || err.Error() != pql.ErrOpen.Error() || p != nil {
		t.Fatalf("limit+1: open returned %v, want exactly ErrOpen", err)
	}
}

func TestGrowEnvelopeText(t *testing.T) {
	text := seal.TextPrefix + strings.Repeat("A", pql.MaxSealText+1-len(seal.TextPrefix))
	if p, err := seal.OpenText(fx().sealKS, text); err == nil || err.Error() != pql.ErrOpen.Error() || p != nil {
		t.Fatalf("limit+1: open text returned %v, want exactly ErrOpen", err)
	}
	if b, err := seal.Decode(text); err != pql.ErrOpen || b != nil {
		t.Fatalf("limit+1: decode returned %v, want exactly ErrOpen", err)
	}
}

func TestGrowBatchField(t *testing.T) {
	bf := btFx()
	big := append(bytes.Clone(bf.fields[0]), make([]byte, sealbatch.FieldOverhead+pql.MaxPlaintext+1-len(bf.fields[0]))...)
	if p, err := bf.opener.Open(bf.contexts[0], big); err != pql.ErrOpen || p != nil {
		t.Fatalf("limit+1: open field returned %v, want exactly ErrOpen", err)
	}
}

// TestKnownInputsAccepted keeps the fuzz contracts honest: each target's "accepted only for the
// known input" branch is reachable, because the known inputs are in fact accepted.
func TestKnownInputsAccepted(t *testing.T) {
	f := fx()
	w := whFx()
	if kid, err := webhookVerify(w.header, w.body); err != nil || kid != w.kid {
		t.Fatalf("webhook: %v", err)
	}
	lf := lgFx()
	for _, tok := range lf.list {
		if _, err := legacy.VerifyJwt(tok, lf.keys, lf.opts); err != nil {
			t.Fatalf("legacy %s: %v", tok[:20], err)
		}
	}
	af := adFx()
	if c, err := audit.ParseCall(af.callJSON); err != nil || audit.VerifyCall(c, af.verifyOpts()) != nil {
		t.Fatalf("audit call: %v", err)
	}
	if r := checkAuditLog(t, af.log, true); !r.OK || r.Entries != len(af.heads)-1 {
		t.Fatalf("audit log: %+v", r)
	}
	bf := btFx()
	for i, fl := range bf.fields {
		if pt, err := bf.opener.Open(bf.contexts[i], fl); err != nil || !bytes.Equal(pt, bf.pts[i]) {
			t.Fatalf("batch field %d: %v", i, err)
		}
	}
	for _, r := range rtFx().list {
		k := rtFx().records[string(r)].kind
		if _, _, err := rotate.OpenDataKey(f.sealKS, r, k); err != nil {
			t.Fatalf("rotate record: %v", err)
		}
	}
	for _, s := range stFx().list {
		r, err := stream.NewReader(f.sealKS, bytes.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := io.ReadAll(r); err != nil || !bytes.Equal(out, stFx().streams[string(s)]) {
			t.Fatalf("stream: %v", err)
		}
	}
	// A stale committed corpus (regenerate with node fuzz/make-corpus.mjs) fails here.
	for _, c := range corpus("keyset") {
		if _, err := keyset.Load(c); err != nil {
			t.Fatalf("corpus keyset: %v", err)
		}
	}
	if _, err := tokens.Check(f.tokenKS, f.token.Token, tokens.CheckOptions{Iss: f.token.Iss, Aud: f.token.Aud, Now: time.Unix(f.token.Now, 0)}); err != nil {
		t.Fatalf("vector token: %v", err)
	}
	for _, s := range policySeeds[:4] {
		if _, err := policy.Load([]byte(s)); err != nil {
			t.Fatalf("policy %q: %v", s, err)
		}
	}
}
