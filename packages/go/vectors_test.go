// Spec vector runner for the Go SDK (conformance/run.sh runs `go test -run Vectors .`).
// It checks keys.json, seal.json, seal-negative.json, sign.json and sign-negative.json.
// tokens.json belongs to the tokens module (L05); here only the token key derivation is checked.
package pqs_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	pqs "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
)

const vecDir = "../../spec/vectors"

func readVec(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vecDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

type vecKey struct {
	Label, Purpose, Suite, Status, Kid, Seed, Public string
}

type vecKeys map[string]*core.Key

func (vk vecKeys) purpose(label string) core.Purpose { return vecPurposes[label] }

var vecPurposes = map[string]core.Purpose{}

func loadVecKeys(t *testing.T) vecKeys {
	t.Helper()
	var f struct{ Keys []vecKey }
	readVec(t, "keys.json", &f)
	out := vecKeys{}
	for _, k := range f.Keys {
		p := core.Purpose(k.Purpose)
		key, err := core.KeyFromSecret(p, unhex(t, k.Seed), core.Status(k.Status), time.Unix(0, 0))
		if err != nil {
			t.Fatalf("keys/%s: %v", k.Label, err)
		}
		out[k.Label] = key
		vecPurposes[k.Label] = p
	}
	return out
}

// keyset builds the keyset a vector names. Every label must share one purpose.
func (vk vecKeys) keyset(t *testing.T, labels []string) *core.Keyset {
	t.Helper()
	ks := &core.Keyset{Purpose: vk.purpose(labels[0])}
	for _, l := range labels {
		k, ok := vk[l]
		if !ok || vk.purpose(l) != ks.Purpose {
			t.Fatalf("bad keyset labels %v", labels)
		}
		ks.Keys = append(ks.Keys, k)
	}
	return ks
}

func TestVectorsKeys(t *testing.T) {
	var f struct{ Keys []vecKey }
	readVec(t, "keys.json", &f)
	if len(f.Keys) != 5 {
		t.Fatalf("want 5 keys, got %d", len(f.Keys))
	}
	for _, k := range f.Keys {
		t.Run(k.Label, func(t *testing.T) {
			key, err := core.KeyFromSecret(core.Purpose(k.Purpose), unhex(t, k.Seed), core.Status(k.Status), time.Unix(0, 0))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key.Public(), unhex(t, k.Public)) {
				t.Error("public key mismatch")
			}
			if key.KidHex() != k.Kid {
				t.Errorf("kid %s, want %s", key.KidHex(), k.Kid)
			}
			// The public key alone must give the same kid.
			pub, err := core.KeyFromPublic(core.Purpose(k.Purpose), key.Public(), core.Status(k.Status), time.Unix(0, 0))
			if err != nil || pub.KidHex() != k.Kid {
				t.Errorf("public-only kid mismatch: %v", err)
			}
		})
	}
}

func TestVectorsSeal(t *testing.T) {
	keys := loadVecKeys(t)
	var f struct {
		Keyset  []string
		Vectors []struct {
			Name, Key, Kid, Plaintext, Commitment, Envelope, Text string
			Hooks                                                 struct {
				KemCiphertext string `json:"kem_ciphertext"`
				SharedSecret  string `json:"shared_secret"`
				Nonce         string
			}
			Intermediates struct {
				HeaderSHA256 string `json:"header_sha256"`
				Dek          string
			}
		}
	}
	readVec(t, "seal.json", &f)
	if len(f.Vectors) != 5 {
		t.Fatalf("want 5 seal vectors, got %d", len(f.Vectors))
	}
	ks := keys.keyset(t, f.Keyset)
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			env, pt := unhex(t, v.Envelope), unhex(t, v.Plaintext)
			got, err := seal.Open(ks, env)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("open: %v", err)
			}
			got, err = seal.OpenText(ks, v.Text)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("open text: %v", err)
			}
			if seal.Encode(env) != v.Text {
				t.Error("text form mismatch")
			}
			// Seal with the test-only inputs reproduces the envelope byte for byte.
			sealed, err := core.SealWith(keys[v.Key], pt, unhex(t, v.Hooks.KemCiphertext), unhex(t, v.Hooks.SharedSecret), unhex(t, v.Hooks.Nonce))
			if err != nil || !bytes.Equal(sealed, env) {
				t.Fatalf("seal with hooks: envelope mismatch (%v)", err)
			}
			// Intermediates: the recorded encapsulation decapsulates to the recorded secret,
			// and the key schedule matches.
			ss, err := keys[v.Key].SealPriv.Decaps(unhex(t, v.Hooks.KemCiphertext))
			if err != nil || !bytes.Equal(ss, unhex(t, v.Hooks.SharedSecret)) {
				t.Fatal("x-wing decaps mismatch")
			}
			dek, commit := core.SealKeys(ss, env[:core.SealHeaderLen])
			if hex.EncodeToString(dek) != v.Intermediates.Dek || hex.EncodeToString(commit) != v.Commitment {
				t.Error("dek/commitment mismatch")
			}
			if keys[v.Key].KidHex() != v.Kid {
				t.Error("kid mismatch")
			}
		})
	}
	// Fresh (random) seals round-trip through the public API.
	for _, n := range []int{0, 1, 31, 32, 1024} {
		pt := bytes.Repeat([]byte{0x5a}, n)
		env, err := seal.Seal(ks, pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(env) != core.SealMinLen+n {
			t.Fatalf("len %d, want %d", len(env), core.SealMinLen+n)
		}
		got, err := seal.Open(ks, env)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("round trip %d: %v", n, err)
		}
	}
}

func TestVectorsSealNegative(t *testing.T) {
	keys := loadVecKeys(t)
	var f struct {
		Vectors []struct {
			Name, Envelope string
			Text           *string
			Keyset         []string
		}
	}
	readVec(t, "seal-negative.json", &f)
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			ks := keys.keyset(t, v.Keyset)
			var pt []byte
			var err error
			if v.Text != nil {
				pt, err = seal.OpenText(ks, *v.Text)
			} else {
				pt, err = seal.Open(ks, unhex(t, v.Envelope))
			}
			if err != pqs.ErrOpen || pt != nil {
				t.Fatalf("want exactly pqs.ErrOpen and no plaintext, got %v, %d bytes", err, len(pt))
			}
		})
	}
}

func TestVectorsSign(t *testing.T) {
	keys := loadVecKeys(t)
	var f struct {
		Keyset  []string
		Vectors []struct {
			Name, Key, Kid, Message, Signature, Text string
			Intermediates                            struct {
				CompositeMessage string `json:"composite_message"`
			}
		}
	}
	readVec(t, "sign.json", &f)
	if len(f.Vectors) != 3 {
		t.Fatalf("want 3 sign vectors, got %d", len(f.Vectors))
	}
	ks := keys.keyset(t, f.Keyset)
	pub := ks.Public()
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			msg, sig := unhex(t, v.Message), unhex(t, v.Signature)
			if err := sign.Verify(ks, msg, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if err := sign.Verify(pub, msg, sig); err != nil {
				t.Fatalf("verify with public keyset: %v", err)
			}
			if err := sign.VerifyText(ks, msg, v.Text); err != nil {
				t.Fatalf("verify text: %v", err)
			}
			if sign.Encode(sig) != v.Text {
				t.Error("text form mismatch")
			}
			mp, err := core.CompositeMessage(sig[:core.SigHeaderLen], msg)
			if err != nil || hex.EncodeToString(mp) != v.Intermediates.CompositeMessage {
				t.Error("composite message M' mismatch")
			}
			// Our own signature with the same key verifies (ML-DSA is hedged, so bytes differ).
			own := keys.keyset(t, []string{v.Key})
			own.Keys[0].Status = core.StatusPrimary
			s, err := sign.Sign(own, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(s[:core.SigHeaderLen], sig[:core.SigHeaderLen]) || len(s) != core.SigLen {
				t.Error("own signature header/length mismatch")
			}
			if err := sign.Verify(ks, msg, s); err != nil {
				t.Fatalf("own signature: %v", err)
			}
		})
	}
}

func TestVectorsSignNegative(t *testing.T) {
	keys := loadVecKeys(t)
	var f struct {
		Vectors []struct {
			Name, Message, Signature string
			Keyset                   []string
		}
	}
	readVec(t, "sign-negative.json", &f)
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			ks := keys.keyset(t, v.Keyset)
			if err := sign.Verify(ks, unhex(t, v.Message), unhex(t, v.Signature)); err != pqs.ErrVerify {
				t.Fatalf("want exactly pqs.ErrVerify, got %v", err)
			}
		})
	}
}

// Domain separation (spec/keyset.md section 1): a keyset of the wrong purpose never seals,
// opens, signs or verifies.
func TestVectorsWrongPurpose(t *testing.T) {
	keys := loadVecKeys(t)
	var sf struct {
		Vectors []struct{ Envelope string }
	}
	readVec(t, "seal.json", &sf)
	var gf struct {
		Vectors []struct{ Message, Signature string }
	}
	readVec(t, "sign.json", &gf)
	sealKS := keys.keyset(t, []string{"seal-a", "seal-b"})
	signKS := keys.keyset(t, []string{"sign-a", "sign-b"})
	tokKS := keys.keyset(t, []string{"token-a"})
	env := unhex(t, sf.Vectors[0].Envelope)
	msg, sig := unhex(t, gf.Vectors[0].Message), unhex(t, gf.Vectors[0].Signature)
	for name, ks := range map[string]*core.Keyset{"sign": signKS, "token": tokKS} {
		if _, err := seal.Open(ks, env); err != pqs.ErrOpen {
			t.Errorf("%s keyset opened: %v", name, err)
		}
		if _, err := seal.Seal(ks, []byte("x")); !errors.Is(err, pqs.ErrKeyset) {
			t.Errorf("%s keyset sealed: %v", name, err)
		}
	}
	for name, ks := range map[string]*core.Keyset{"seal": sealKS, "token": tokKS} {
		if err := sign.Verify(ks, msg, sig); err != pqs.ErrVerify {
			t.Errorf("%s keyset verified: %v", name, err)
		}
		if _, err := sign.Sign(ks, msg); !errors.Is(err, pqs.ErrKeyset) {
			t.Errorf("%s keyset signed: %v", name, err)
		}
	}
}
