package core

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// Cross-check UnB64 against encoding/base64 (strict, then re-encoded) on many inputs.
func TestUnB64MatchesStdlib(t *testing.T) {
	ref := func(s string) ([]byte, bool) {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
			return nil, false
		}
		return b, true
	}
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \n."
	buf := make([]byte, 64)
	for it := 0; it < 50000; it++ {
		rand.Read(buf)
		n := int(buf[0]) % 24
		var s []byte
		if it%2 == 0 { // valid-looking
			raw := make([]byte, n)
			rand.Read(raw)
			s = []byte(base64.RawURLEncoding.EncodeToString(raw))
			if it%6 == 0 && len(s) > 0 {
				s[int(buf[1])%len(s)] = alpha[int(buf[2])%len(alpha)]
			}
		} else {
			for i := 0; i < n; i++ {
				s = append(s, alpha[int(buf[i+1])%len(alpha)])
			}
		}
		want, wok := ref(string(s))
		got, err := UnB64(string(s))
		if wok != (err == nil) || (wok && string(got) != string(want)) {
			t.Fatalf("%q: ref ok=%v got err=%v", s, wok, err)
		}
	}
}
