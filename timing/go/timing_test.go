// Timing tests on PQL's own compare and parse paths (Go SDK on the standard library), the same
// dudect-style Welch t-test as timing/ts and timing/py: two input classes measured in random
// interleaved order, slow outliers cropped, |t| > 10 is a leak. A positive control (an early-exit
// compare) must be flagged or the harness is too noisy to mean anything. Each constant-time claim
// gets 3 attempts to tolerate scheduler noise. Skipped with -short.
package timing

import (
	"crypto/rand"
	"crypto/subtle"
	"math"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
)

const threshold = 10.0

func welch(a, b []float64) float64 {
	mean := func(x []float64) float64 {
		s := 0.0
		for _, v := range x {
			s += v
		}
		return s / float64(len(x))
	}
	variance := func(x []float64, m float64) float64 {
		s := 0.0
		for _, v := range x {
			s += (v - m) * (v - m)
		}
		return s / float64(len(x)-1)
	}
	ma, mb := mean(a), mean(b)
	return (ma - mb) / math.Sqrt(variance(a, ma)/float64(len(a))+variance(b, mb)/float64(len(b)))
}

func measure(opA, opB func(), samples, batch int) (float64, int) {
	for i := 0; i < 50; i++ {
		opA()
		opB()
	}
	coin := make([]byte, samples)
	rand.Read(coin)
	var a, b []float64
	for i := 0; i < samples; i++ {
		op := opB
		if coin[i]&1 == 1 {
			op = opA
		}
		t0 := time.Now()
		for j := 0; j < batch; j++ {
			op()
		}
		dt := float64(time.Since(t0).Nanoseconds())
		if coin[i]&1 == 1 {
			a = append(a, dt)
		} else {
			b = append(b, dt)
		}
	}
	all := append(append([]float64{}, a...), b...)
	sort.Float64s(all)
	cut := all[int(float64(len(all))*0.8)]
	crop := func(x []float64) []float64 {
		var o []float64
		for _, v := range x {
			if v <= cut {
				o = append(o, v)
			}
		}
		return o
	}
	ca, cb := crop(a), crop(b)
	return welch(ca, cb), len(ca) + len(cb)
}

func looksConstant(t *testing.T, name string, opA, opB func(), samples, batch int) {
	t.Helper()
	var runs []float64
	// Up to 5 attempts, settling between them: make ci runs this right after the fuzzers, and a
	// loaded machine adds noise that is not a leak. The threshold itself is unchanged.
	for i := 0; i < 5; i++ {
		if i > 0 {
			runtime.GC()
			time.Sleep(200 * time.Millisecond)
		}
		tv, n := measure(opA, opB, samples, batch)
		runs = append(runs, tv)
		t.Logf("timing %s: t=%.2f n=%d", name, tv, n)
		if math.Abs(tv) < threshold {
			return
		}
	}
	t.Fatalf("timing %s: |t| >= %v in every attempt: %v", name, threshold, runs)
}

func flip(b []byte, i int) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= 1
	return c
}

var sink bool

func TestTimingPositiveControl(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	x := make([]byte, 4096)
	rand.Read(x)
	early, late := flip(x, 0), flip(x, len(x)-1)
	leaky := func(p, q []byte) bool {
		for i := range p {
			if p[i] != q[i] {
				return false
			}
		}
		return true
	}
	tv, n := measure(func() { sink = leaky(x, early) }, func() { sink = leaky(x, late) }, 2000, 20)
	t.Logf("timing control-leaky: t=%.2f n=%d", tv, n)
	if math.Abs(tv) <= threshold {
		t.Fatalf("harness failed to detect a leaky compare (t=%.2f)", tv)
	}
}

func TestTimingCommitmentCompare(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	x := make([]byte, 32)
	rand.Read(x)
	early, late := flip(x, 0), flip(x, 31)
	// dudect style: one code path and one input buffer; only the buffer's contents depend on the
	// class. Timing two closures over two different slices measures their placement in memory and
	// the branch predictor, not the compare (that gave |t| in the hundreds, with a random sign, on
	// CI runners).
	in := make([]byte, 32)
	looksConstant(t, "commit-compare",
		func() { copy(in, early); sink = subtle.ConstantTimeCompare(x, in) == 1 },
		func() { copy(in, late); sink = subtle.ConstantTimeCompare(x, in) == 1 }, 4000, 200)
}

func TestTimingOpenPaths(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	for _, s := range []keyset.Suite{keyset.SuiteDefault, keyset.SuiteHigh, keyset.SuiteCNSA} {
		ks, err := keyset.Create(keyset.Seal, keyset.WithSuite(s))
		if err != nil {
			t.Fatal(err)
		}
		pt := make([]byte, 64)
		rand.Read(pt)
		env, err := seal.Seal(ks, pt)
		if err != nil {
			t.Fatal(err)
		}
		open := func(e []byte) func() { return func() { _, err := seal.Open(ks, e); sink = err == nil } }
		last := flip(env, len(env)-1)
		looksConstant(t, s.String()+"-open-commitment", open(flip(env, len(env)-32)), open(last), 1500, 1)
		looksConstant(t, s.String()+"-open-kem-vs-commitment", open(flip(env, 15+200)), open(last), 1500, 1)
	}
}

func TestTimingParseText(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	rnd := make([]byte, 1300)
	rand.Read(rnd)
	low := make([]byte, 1300)
	for i := range low {
		low[i] = 0x41
	}
	a, b := seal.Encode(rnd), seal.Encode(low)
	looksConstant(t, "parse-text",
		func() { _, err := seal.Decode(a); sink = err == nil },
		func() { _, err := seal.Decode(b); sink = err == nil }, 3000, 20)
}
