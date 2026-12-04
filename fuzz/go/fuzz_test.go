// Native Go fuzzing (go test -fuzz) of the Go SDK's parsers: PQL1 envelopes (binary and text),
// PQLG signatures, keyset files and ML-DSA tokens. Run one target at a time, time-boxed:
//
//	go test -run '^$' -fuzz '^FuzzOpen$' -fuzztime 30s .
//
// Without -fuzz, `go test .` replays the seeds (fuzz/corpus, the committed vectors) as unit tests.
// Keys are the labelled public test keys from spec/vectors. Contract checked on every input:
// Open returns plaintext only for an unmodified known envelope, otherwise ErrOpen and nothing else;
// Verify succeeds only for an unmodified known (message, signature), otherwise ErrVerify; Check
// returns claims only for the unmodified valid token, otherwise ErrVerify; Load fails only with an
// error wrapping ErrKeyset, and a loaded keyset re-marshals stably. A panic is a crash.
package fuzz

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
	"github.com/Motiontic/pqs/packages/go/tokens"
)

const root = "../.."

type vkey struct {
	Label, Purpose, Suite, Kid, Seed, Public string
}

func readJSON(t testing.TB, rel string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func corpus(t testing.TB, target string) [][]byte {
	t.Helper()
	dir := filepath.Join(root, "fuzz/corpus", target)
	ents, _ := os.ReadDir(dir)
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out [][]byte
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

type fixture struct {
	sealKS, signKS, tokenKS *keyset.Keyset
	envelopes               map[string]string // envelope hex -> plaintext hex
	sigs                    map[string]bool   // message hex + ":" + signature hex
	sigPairs                [][2][]byte
	token                   struct {
		Token, Iss, Aud string
		Now             int64
	}
}

func load(t testing.TB) *fixture {
	t.Helper()
	var keys, suites struct {
		Keys []vkey
		Seal []struct{ Envelope, Plaintext string }
		Sign []struct{ Message, Signature string }
	}
	readJSON(t, "spec/vectors/keys.json", &keys)
	readJSON(t, "spec/vectors/suites.json", &suites)
	all := append(keys.Keys, suites.Keys...)
	ks := func(purpose string) *keyset.Keyset {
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
		for _, k := range all {
			if k.Purpose != purpose {
				continue
			}
			status := "active"
			if len(file.Keys) == 0 {
				status = "primary"
			}
			b64 := base64.RawURLEncoding.EncodeToString
			file.Keys = append(file.Keys, kj{k.Kid, k.Suite, status, "2026-12-03T16:00:00Z", b64(unhex(t, k.Public)), b64(unhex(t, k.Seed))})
		}
		b, _ := json.Marshal(file)
		out, err := keyset.Load(b)
		if err != nil {
			t.Fatalf("load %s keyset: %v", purpose, err)
		}
		return out
	}
	fx := &fixture{sealKS: ks("seal"), signKS: ks("sign"), tokenKS: ks("token"), envelopes: map[string]string{}, sigs: map[string]bool{}}
	var sealV struct {
		Vectors []struct{ Envelope, Plaintext string }
	}
	var signV struct {
		Vectors []struct{ Message, Signature string }
	}
	readJSON(t, "spec/vectors/seal.json", &sealV)
	readJSON(t, "spec/vectors/sign.json", &signV)
	for _, v := range append(sealV.Vectors, suites.Seal...) {
		fx.envelopes[v.Envelope] = v.Plaintext
	}
	for _, v := range append(signV.Vectors, suites.Sign...) {
		fx.sigs[v.Message+":"+v.Signature] = true
		fx.sigPairs = append(fx.sigPairs, [2][]byte{unhex(t, v.Message), unhex(t, v.Signature)})
	}
	var tok struct {
		Valid []struct {
			Token, Iss, Aud string
			Now             int64
		}
	}
	readJSON(t, "spec/vectors/tokens.json", &tok)
	fx.token.Token, fx.token.Iss, fx.token.Aud, fx.token.Now = tok.Valid[0].Token, tok.Valid[0].Iss, tok.Valid[0].Aud, tok.Valid[0].Now
	return fx
}

func FuzzOpen(f *testing.F) {
	fx := load(f)
	for _, c := range corpus(f, "envelope") {
		f.Add(c)
	}
	for h := range fx.envelopes {
		f.Add(unhex(f, h))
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

func FuzzOpenText(f *testing.F) {
	fx := load(f)
	for _, c := range corpus(f, "envelope-text") {
		f.Add(string(c))
	}
	f.Fuzz(func(t *testing.T, text string) {
		pt, err := seal.OpenText(fx.sealKS, text)
		if err != nil {
			if err.Error() != pql.ErrOpen.Error() {
				t.Fatalf("open text returned %v, want exactly ErrOpen", err)
			}
			return
		}
		bin, derr := seal.Decode(text)
		if derr != nil || fx.envelopes[hex.EncodeToString(bin)] != hex.EncodeToString(pt) {
			t.Fatal("a modified text envelope opened")
		}
	})
}

func FuzzVerify(f *testing.F) {
	fx := load(f)
	for _, c := range corpus(f, "signature") {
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
	fx := load(f)
	for _, c := range corpus(f, "token") {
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
	for _, c := range corpus(f, "keyset") {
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
		once, err := keyset.Marshal(ks)
		if err != nil {
			t.Fatalf("marshal of a loaded keyset failed: %v", err)
		}
		again, err := keyset.Load(once)
		if err != nil {
			t.Fatalf("re-load of a marshalled keyset failed: %v", err)
		}
		twice, _ := keyset.Marshal(again)
		if !bytes.Equal(once, twice) {
			t.Fatalf("keyset round trip unstable:\n%s\n%s", once, twice)
		}
	})
}
