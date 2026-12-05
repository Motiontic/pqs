package core

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
)

// The text limits follow from the largest suite (spec/limits.md).
func TestTextLimitsMatchSuites(t *testing.T) {
	maxSeal, maxSig := 0, 0
	for _, s := range []Suite{SuiteDefault, SuiteHigh, SuiteCNSA} {
		maxSeal, maxSig = max(maxSeal, SealMinLenFor(s)), max(maxSig, SigLenFor(s))
	}
	textLen := func(n int) int { return 5 + (4*n+2)/3 } // 5 + ceil(4n/3)
	if got := textLen(maxSeal + pql.MaxPlaintext); got != pql.MaxSealText {
		t.Errorf("MaxSealText = %d, suites give %d", pql.MaxSealText, got)
	}
	if got := textLen(maxSig); got != pql.MaxSigText {
		t.Errorf("MaxSigText = %d, suites give %d", pql.MaxSigText, got)
	}
}

// UnB64 sizes its output n/4*3 + (n%4)*3/4 (no overflow); that equals the old n*3/4 for every
// valid length (n%4 in {0, 2, 3}), and the decoded length is exact.
func TestUnB64OutputLength(t *testing.T) {
	for n := 0; n <= 64; n++ {
		if n%4 == 1 {
			continue
		}
		b, err := UnB64(strings.Repeat("A", n))
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if len(b) != n*3/4 || len(b) != n/4*3+(n%4)*3/4 {
			t.Fatalf("n=%d: decoded %d bytes, want %d", n, len(b), n*3/4)
		}
	}
	for _, src := range [][]byte{{1, 2, 3}, {1, 2, 3, 4}, {1, 2, 3, 4, 5}} { // n%4 = 0, 2, 3
		got, err := UnB64(B64(src))
		if err != nil || !bytes.Equal(got, src) {
			t.Fatalf("%x: got %x, %v", src, got, err)
		}
	}
}

func TestReadLimit(t *testing.T) {
	if b, err := ReadLimit(strings.NewReader("abcd"), 4); err != nil || string(b) != "abcd" {
		t.Fatalf("at the limit: %q, %v", b, err)
	}
	if _, err := ReadLimit(strings.NewReader("abcde"), 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
}

func TestDecodeTextLimit(t *testing.T) {
	if _, ok := DecodeText("p.", "p.AAAA", 6); !ok {
		t.Fatal("at the limit rejected")
	}
	if _, ok := DecodeText("p.", "p.AAAAAA", 7); ok { // canonical, so only the limit rejects it
		t.Fatal("over the limit accepted")
	}
}
