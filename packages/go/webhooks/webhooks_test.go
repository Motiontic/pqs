package webhooks

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

var t0 = time.Unix(1_800_000_000, 0)

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func newPair(t *testing.T, opts ...Option) (*SigningKey, *Verifier) {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier([][]byte{k.Public()}, NewReplayCache(0), append([]Option{WithClock(fixedClock(t0))}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return k, v
}

func mustSign(t *testing.T, k *SigningKey, body []byte, at time.Time) string {
	t.Helper()
	h, err := Sign(k, body, at)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	if Reason(err) != reason {
		t.Fatalf("want reason %q, got %v", reason, err)
	}
	if !errors.Is(err, pql.ErrVerify) {
		t.Fatalf("rejection must match pql.ErrVerify: %v", err)
	}
}

func TestSignVerify(t *testing.T) {
	k, v := newPair(t)
	body := []byte(`{"type":"invoice.paid"}`)
	h := mustSign(t, k, body, t0)
	if !strings.HasPrefix(h, "t=1800000000,kid="+k.KeyID()+",sig=") {
		t.Fatalf("header %q", h)
	}
	kid, err := v.Verify(h, body)
	if err != nil || kid != k.KeyID() {
		t.Fatalf("verify: %q %v", kid, err)
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k, _ := newPair(t)
	k2, err := NewSigningKey(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if k2.KeyID() != k.KeyID() || string(k2.Public()) != string(k.Public()) {
		t.Fatal("seed does not reproduce the key")
	}
	if len(k.Public()) != PublicKeySize || len(k.KeyID()) != 16 {
		t.Fatal("sizes")
	}
	if _, err := NewSigningKey(make([]byte, 31)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatal("short seed accepted")
	}
	if _, err := NewVerifier(nil, NewReplayCache(0)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatal("empty verifier accepted")
	}
	if _, err := NewVerifier([][]byte{make([]byte, 10)}, NewReplayCache(0)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatal("bad public accepted")
	}
}

func TestReplayRejected(t *testing.T) {
	k, v := newPair(t)
	body := []byte("hello")
	h := mustSign(t, k, body, t0)
	if _, err := v.Verify(h, body); err != nil {
		t.Fatal(err)
	}
	_, err := v.Verify(h, body)
	wantReason(t, err, ReasonReplay)
	// A fresh signature over the same body and timestamp is the same delivery: still a replay.
	_, err = v.Verify(mustSign(t, k, body, t0), body)
	wantReason(t, err, ReasonReplay)
	// A new timestamp is a new delivery.
	if _, err := v.Verify(mustSign(t, k, body, t0.Add(time.Second)), body); err != nil {
		t.Fatal(err)
	}
}

func TestEditedBodyRejected(t *testing.T) {
	k, v := newPair(t)
	h := mustSign(t, k, []byte(`{"amount":10}`), t0)
	_, err := v.Verify(h, []byte(`{"amount":99}`))
	wantReason(t, err, ReasonBadSignature)
	// A forged attempt is not recorded: the genuine delivery still goes through once.
	if _, err := v.Verify(h, []byte(`{"amount":10}`)); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedFieldsRejected(t *testing.T) {
	k, v := newPair(t)
	body := []byte("x")
	h := mustSign(t, k, body, t0)
	// Changing the timestamp breaks the signature.
	moved := strings.Replace(h, "t=1800000000", "t=1800000001", 1)
	_, err := v.Verify(moved, body)
	wantReason(t, err, ReasonBadSignature)
	// Flip a bit in the signature.
	p, _ := parseHeader(h)
	p.sig[100] ^= 1
	flipped := "t=1800000000,kid=" + k.KeyID() + ",sig=" + core.B64(p.sig)
	_, err = v.Verify(flipped, body)
	wantReason(t, err, ReasonBadSignature)
}

func TestUnknownKeyRejected(t *testing.T) {
	_, v := newPair(t)
	rogue, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(mustSign(t, rogue, []byte("x"), t0), []byte("x"))
	wantReason(t, err, ReasonUnknownKey)
	// Claiming a trusted kid with a rogue signature fails the signature check.
	trusted := mustSign(t, rogue, []byte("x"), t0)
	for kid := range v.keys {
		trusted = strings.Replace(trusted, "kid="+rogue.KeyID(), "kid="+kid, 1)
	}
	_, err = v.Verify(trusted, []byte("x"))
	wantReason(t, err, ReasonBadSignature)
}

func TestWindow(t *testing.T) {
	k, v := newPair(t)
	for _, d := range []time.Duration{-5 * time.Minute, 5 * time.Minute, -4 * time.Minute, 0} {
		b := []byte(d.String())
		if _, err := v.Verify(mustSign(t, k, b, t0.Add(d)), b); err != nil {
			t.Fatalf("%v inside window rejected: %v", d, err)
		}
	}
	for _, d := range []time.Duration{-5*time.Minute - time.Second, 5*time.Minute + time.Second, -time.Hour, 24 * time.Hour} {
		b := []byte(d.String())
		_, err := v.Verify(mustSign(t, k, b, t0.Add(d)), b)
		wantReason(t, err, ReasonExpired)
	}
}

func TestMalformedHeaders(t *testing.T) {
	k, v := newPair(t)
	good := mustSign(t, k, nil, t0)
	p, _ := parseHeader(good)
	sig := core.B64(p.sig)
	bad := []string{
		"",
		"garbage",
		good + ",",
		" " + good,
		strings.Replace(good, "t=", "T=", 1),
		"kid=" + k.KeyID() + ",t=1800000000,sig=" + sig,  // wrong order
		"t=01800000000,kid=" + k.KeyID() + ",sig=" + sig, // leading zero
		"t=-1,kid=" + k.KeyID() + ",sig=" + sig,
		"t=1800000000,kid=" + strings.ToUpper(k.KeyID()) + ",sig=" + sig,
		"t=1800000000,kid=" + k.KeyID()[:15] + ",sig=" + sig,
		"t=1800000000,kid=" + k.KeyID() + ",sig=" + sig + "=",
		"t=1800000000,kid=" + k.KeyID() + ",sig=" + sig[:len(sig)-4],
		"t=1800000000000,kid=" + k.KeyID() + ",sig=" + sig,
	}
	for _, h := range bad {
		_, err := v.Verify(h, nil)
		wantReason(t, err, ReasonMalformed)
	}
	if _, err := v.Verify(good, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReplayCacheFullFailsClosedAndExpires(t *testing.T) {
	now := t0
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier([][]byte{k.Public()}, NewReplayCache(2), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		b := []byte{byte(i)}
		if _, err := v.Verify(mustSign(t, k, b, now), b); err != nil {
			t.Fatal(err)
		}
	}
	_, err = v.Verify(mustSign(t, k, []byte{9}, now), []byte{9})
	wantReason(t, err, ReasonCacheFull)
	// Once the earlier deliveries leave the window they are dropped and room frees up.
	now = now.Add(5*time.Minute + time.Second)
	if _, err := v.Verify(mustSign(t, k, []byte{9}, now), []byte{9}); err != nil {
		t.Fatal(err)
	}
	if v.cache.Len() != 1 {
		t.Fatalf("cache len %d", v.cache.Len())
	}
}

func TestConcurrentReplayAcceptsOnce(t *testing.T) {
	k, v := newPair(t)
	body := []byte("once")
	h := mustSign(t, k, body, t0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(h, body); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("accepted %d times", ok)
	}
}

func TestToleranceOption(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewVerifier([][]byte{k.Public()}, NewReplayCache(0), WithTolerance(0)); err == nil {
		t.Fatal("zero tolerance accepted")
	}
	v, err := NewVerifier([][]byte{k.Public()}, NewReplayCache(0), WithTolerance(time.Minute), WithClock(fixedClock(t0)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(mustSign(t, k, nil, t0.Add(-2*time.Minute)), nil)
	wantReason(t, err, ReasonExpired)
}

// A verifier cannot be built without a replay cache, and a cache shared by two verifiers stops a
// delivery accepted by one from being replayed to the other.
func TestVerifierNeedsReplayCache(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewVerifier([][]byte{k.Public()}, nil); err == nil {
		t.Fatal("nil replay cache accepted")
	}
	shared := NewReplayCache(0)
	a, err := NewVerifier([][]byte{k.Public()}, shared, WithClock(fixedClock(t0)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewVerifier([][]byte{k.Public()}, shared, WithClock(fixedClock(t0)))
	if err != nil {
		t.Fatal(err)
	}
	h := mustSign(t, k, []byte("x"), t0)
	if _, err := a.Verify(h, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_, err = b.Verify(h, []byte("x"))
	wantReason(t, err, ReasonReplay)
}

// A zero-value ReplayCache works like NewReplayCache(0): no panic, replays refused, not "full".
func TestZeroReplayCache(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var c ReplayCache
	v, err := NewVerifier([][]byte{k.Public()}, &c, WithClock(fixedClock(t0)))
	if err != nil {
		t.Fatal(err)
	}
	h := mustSign(t, k, []byte("z"), t0)
	if _, err := v.Verify(h, []byte("z")); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(h, []byte("z"))
	wantReason(t, err, ReasonReplay)
	if c.Len() != 1 {
		t.Fatalf("len %d", c.Len())
	}
}
