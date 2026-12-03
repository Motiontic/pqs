package core

import (
	"bytes"
	"testing"
)

// spec/suites.md section 6.1: 1 <= d < n checked on the bytes, uncompressed 0x04 points only.
func TestP384Encodings(t *testing.T) {
	nMinus1 := bytes.Clone(p384N)
	nMinus1[len(nMinus1)-1]--
	one := make([]byte, P384ScalarLen)
	one[P384ScalarLen-1] = 1
	ff := bytes.Repeat([]byte{0xff}, P384ScalarLen)
	for name, c := range map[string]struct {
		d  []byte
		ok bool
	}{
		"one": {one, true}, "n-1": {nMinus1, true}, "zero": {make([]byte, P384ScalarLen), false},
		"n": {p384N, false}, "all-ff": {ff, false}, "short": {one[1:], false}, "long": {append([]byte{0}, one...), false},
	} {
		if got := checkP384Scalar(c.d) == nil; got != c.ok {
			t.Errorf("scalar %s: ok=%v, want %v", name, got, c.ok)
		}
		secret := append(make([]byte, MLDSA87SeedLen), c.d...)
		if _, err := Composite87FromSecret(secret); (err == nil) != c.ok {
			t.Errorf("sign secret %s: %v", name, err)
		}
		secret = append(make([]byte, MLKEM1024SeedLen), c.d...)
		if _, err := HighKEMFromSecret(secret); (err == nil) != c.ok {
			t.Errorf("seal secret %s: %v", name, err)
		}
	}
	k, err := HighKEMFromSecret(append(make([]byte, MLKEM1024SeedLen), one...))
	if err != nil {
		t.Fatal(err)
	}
	pt := k.pub.pkE.Bytes() // uncompressed generator
	if _, err := p384ECDHPublic(pt); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []byte{0x00, 0x02, 0x03, 0x06, 0x07} {
		bad := bytes.Clone(pt)
		bad[0] = prefix
		if _, err := p384ECDHPublic(bad); err == nil {
			t.Errorf("prefix 0x%02x accepted", prefix)
		}
	}
	compressed := append([]byte{0x02 | pt[96]&1}, pt[1:49]...)
	if _, err := p384ECDHPublic(compressed); err == nil {
		t.Error("49-byte compressed point accepted")
	}
}

func TestB64urlCharMatchesAlphabet(t *testing.T) {
	for c := 0; c < 256; c++ {
		want := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if (b64urlChar(byte(c)) == 1) != want {
			t.Fatalf("byte %#x: got %d", c, b64urlChar(byte(c)))
		}
	}
}
