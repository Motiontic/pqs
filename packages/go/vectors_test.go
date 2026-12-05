// Spec vector runner for the Go SDK (conformance/run.sh runs `go test -run Vectors .`).
// It checks keys.json, seal.json, seal-negative.json, sign.json, sign-negative.json and suites.json
// (PQL-HIGH and PQL-CNSA).
// tokens.json belongs to the tokens module (L05); here only the token key derivation is checked.
package pql_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/fips"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
)

const vecDir = "../../spec/vectors"

// isOpenFailure is the fail-closed check for negative vectors: exactly pql.ErrOpen, or in FIPS
// mode an error wrapping it (the FIPS refusal names FIPS mode).
func isOpenFailure(err error) bool {
	if fips.Enabled() {
		return errors.Is(err, pql.ErrOpen)
	}
	return err == pql.ErrOpen
}

// fipsRefusesVector checks, in FIPS mode, that a vector of a non-CNSA suite is refused at every
// seal entry point with the module's normal error naming FIPS mode. It reports whether it did.
func fipsRefusesVector(t *testing.T, ks *core.Keyset, key *core.Key, env, pt, kemCT, ss, nonce []byte, text string) bool {
	t.Helper()
	if core.SealSuiteAllowed(key.Suite) {
		return false
	}
	if got, err := seal.Open(ks, env); !errors.Is(err, pql.ErrOpen) || got != nil || !strings.Contains(err.Error(), "FIPS mode") {
		t.Fatalf("FIPS mode opened a %s envelope: %v", key.Suite, err)
	}
	if got, err := seal.OpenText(ks, text); !errors.Is(err, pql.ErrOpen) || got != nil {
		t.Fatalf("FIPS mode opened a %s text envelope: %v", key.Suite, err)
	}
	if _, err := core.SealWith(key, pt, kemCT, ss, nonce); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
		t.Fatalf("FIPS mode sealed to a %s key with hooks: %v", key.Suite, err)
	}
	primary := *key
	primary.Status = core.StatusPrimary
	own := &core.Keyset{Purpose: core.PurposeSeal, Keys: []*core.Key{&primary}}
	if _, err := seal.Seal(own, pt); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
		t.Fatalf("FIPS mode sealed to a %s key: %v", key.Suite, err)
	}
	return true
}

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
			if fipsRefusesVector(t, ks, keys[v.Key], env, pt, unhex(t, v.Hooks.KemCiphertext), unhex(t, v.Hooks.SharedSecret), unhex(t, v.Hooks.Nonce), v.Text) {
				return
			}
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
	if !core.SealSuiteAllowed(core.SuiteDefault) {
		return
	}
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
			if !isOpenFailure(err) || pt != nil {
				t.Fatalf("want exactly pql.ErrOpen and no plaintext, got %v, %d bytes", err, len(pt))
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
			if err := sign.Verify(ks, unhex(t, v.Message), unhex(t, v.Signature)); err != pql.ErrVerify {
				t.Fatalf("want exactly pql.ErrVerify, got %v", err)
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
		if _, err := seal.Open(ks, env); err != pql.ErrOpen {
			t.Errorf("%s keyset opened: %v", name, err)
		}
		if _, err := seal.Seal(ks, []byte("x")); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("%s keyset sealed: %v", name, err)
		}
	}
	for name, ks := range map[string]*core.Keyset{"seal": sealKS, "token": tokKS} {
		if err := sign.Verify(ks, msg, sig); err != pql.ErrVerify {
			t.Errorf("%s keyset verified: %v", name, err)
		}
		if _, err := sign.Sign(ks, msg); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("%s keyset signed: %v", name, err)
		}
	}
}

// ---------- suites.json: PQL-HIGH (0x0002) and PQL-CNSA (0x0003) ----------

type suitesFile struct {
	Keys       []vecKey
	SealKeyset []string `json:"seal_keyset"`
	Seal       []struct {
		Name, Suite, Key, Kid, Plaintext, Commitment, Envelope, Text string
		Hooks                                                        struct {
			KemCiphertext string `json:"kem_ciphertext"`
			SharedSecret  string `json:"shared_secret"`
			Nonce         string
		}
		Intermediates struct {
			HeaderSHA384 string `json:"header_sha384"`
			Dek          string
		}
	}
	SealNegative []struct {
		Name, Envelope string
		Text           *string
		Keyset         []string
	} `json:"seal_negative"`
	SignKeyset []string `json:"sign_keyset"`
	Sign       []struct {
		Name, Suite, Key, Kid, Message, Signature, Text string
		Intermediates                                   struct {
			CompositeMessage string `json:"composite_message"`
		}
	}
	SignNegative []struct {
		Name, Message, Signature string
		Keyset                   []string
	} `json:"sign_negative"`
	KeysetNegative []struct {
		Name   string
		Keyset json.RawMessage
	} `json:"keyset_negative"`
}

func loadSuites(t *testing.T) (*suitesFile, vecKeys) {
	t.Helper()
	var f suitesFile
	readVec(t, "suites.json", &f)
	keys := vecKeys{}
	for _, k := range f.Keys {
		s, ok := core.ParseSuite(k.Suite)
		if !ok {
			t.Fatalf("keys/%s: suite %q", k.Label, k.Suite)
		}
		p := core.Purpose(k.Purpose)
		key, err := core.KeyFromSecretSuite(p, s, unhex(t, k.Seed), core.Status(k.Status), time.Unix(0, 0))
		if err != nil {
			t.Fatalf("keys/%s: %v", k.Label, err)
		}
		keys[k.Label] = key
		vecPurposes[k.Label] = p
	}
	return &f, keys
}

func TestVectorsSuitesKeys(t *testing.T) {
	f, _ := loadSuites(t)
	if len(f.Keys) != 6 {
		t.Fatalf("want 6 keys, got %d", len(f.Keys))
	}
	for _, k := range f.Keys {
		t.Run(k.Label, func(t *testing.T) {
			s, _ := core.ParseSuite(k.Suite)
			p := core.Purpose(k.Purpose)
			key, err := core.KeyFromSecretSuite(p, s, unhex(t, k.Seed), core.Status(k.Status), time.Unix(0, 0))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key.Public(), unhex(t, k.Public)) {
				t.Error("public key mismatch")
			}
			if key.KidHex() != k.Kid || key.Suite != s {
				t.Errorf("kid %s, want %s", key.KidHex(), k.Kid)
			}
			pub, err := core.KeyFromPublicSuite(p, s, key.Public(), core.Status(k.Status), time.Unix(0, 0))
			if err != nil || pub.KidHex() != k.Kid {
				t.Errorf("public-only kid mismatch: %v", err)
			}
			// The same secret under another suite label never yields this kid.
			for _, other := range []core.Suite{core.SuiteDefault, core.SuiteHigh, core.SuiteCNSA} {
				if other == s {
					continue
				}
				if o, err := core.KeyFromSecretSuite(p, other, unhex(t, k.Seed), core.StatusPrimary, time.Unix(0, 0)); err == nil && o.KidHex() == k.Kid {
					t.Errorf("kid collides under %s", other)
				}
			}
		})
	}
}

func TestVectorsSuitesSeal(t *testing.T) {
	f, keys := loadSuites(t)
	if len(f.Seal) != 5 {
		t.Fatalf("want 5 seal vectors, got %d", len(f.Seal))
	}
	ks := keys.keyset(t, f.SealKeyset)
	for _, v := range f.Seal {
		t.Run(v.Name, func(t *testing.T) {
			suite, _ := core.ParseSuite(v.Suite)
			key := keys[v.Key]
			if key.Suite != suite || key.KidHex() != v.Kid {
				t.Fatal("vector key suite/kid mismatch")
			}
			env, pt := unhex(t, v.Envelope), unhex(t, v.Plaintext)
			if fipsRefusesVector(t, ks, key, env, pt, unhex(t, v.Hooks.KemCiphertext), unhex(t, v.Hooks.SharedSecret), unhex(t, v.Hooks.Nonce), v.Text) {
				return
			}
			got, err := seal.Open(ks, env)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("open: %v", err)
			}
			if got, err = seal.OpenText(ks, v.Text); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("open text: %v", err)
			}
			if seal.Encode(env) != v.Text {
				t.Error("text form mismatch")
			}
			kemCT, ss := unhex(t, v.Hooks.KemCiphertext), unhex(t, v.Hooks.SharedSecret)
			sealed, err := core.SealWith(key, pt, kemCT, ss, unhex(t, v.Hooks.Nonce))
			if err != nil || !bytes.Equal(sealed, env) {
				t.Fatalf("seal with hooks: envelope mismatch (%v)", err)
			}
			dss, err := key.SealPriv.Decaps(kemCT)
			if err != nil || !bytes.Equal(dss, ss) {
				t.Fatal("kem decaps mismatch")
			}
			header := env[:core.SealHeaderLenFor(suite)]
			th := sha512.Sum384(header)
			if hex.EncodeToString(th[:]) != v.Intermediates.HeaderSHA384 {
				t.Error("header SHA-384 mismatch")
			}
			dek, commit := core.SealKeysFor(suite, ss, header)
			if hex.EncodeToString(dek) != v.Intermediates.Dek || hex.EncodeToString(commit) != v.Commitment {
				t.Error("dek/commitment mismatch")
			}
			// Own fresh seal to this key (public keyset with it as primary) round-trips.
			own := &core.Keyset{Purpose: core.PurposeSeal, Keys: []*core.Key{key}}
			ownPub := own.Public()
			ownPub.Keys[0].Status = core.StatusPrimary
			fresh, err := seal.Seal(ownPub, pt)
			if err != nil || len(fresh) != core.SealMinLenFor(suite)+len(pt) || !bytes.Equal(fresh[:15], env[:15]) {
				t.Fatalf("own seal: %v", err)
			}
			if got, err := seal.Open(ks, fresh); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("own seal round trip: %v", err)
			}
		})
	}
}

func TestVectorsSuitesSealNegative(t *testing.T) {
	f, keys := loadSuites(t)
	if len(f.SealNegative) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.SealNegative {
		t.Run(v.Name, func(t *testing.T) {
			ks := keys.keyset(t, v.Keyset)
			var pt []byte
			var err error
			if v.Text != nil {
				pt, err = seal.OpenText(ks, *v.Text)
			} else {
				pt, err = seal.Open(ks, unhex(t, v.Envelope))
			}
			if !isOpenFailure(err) || pt != nil {
				t.Fatalf("want exactly pql.ErrOpen and no plaintext, got %v, %d bytes", err, len(pt))
			}
		})
	}
}

func TestVectorsSuitesSign(t *testing.T) {
	f, keys := loadSuites(t)
	if len(f.Sign) != 5 {
		t.Fatalf("want 5 sign vectors, got %d", len(f.Sign))
	}
	ks := keys.keyset(t, f.SignKeyset)
	pub := ks.Public()
	for _, v := range f.Sign {
		t.Run(v.Name, func(t *testing.T) {
			suite, _ := core.ParseSuite(v.Suite)
			key := keys[v.Key]
			if key.Suite != suite || key.KidHex() != v.Kid {
				t.Fatal("vector key suite/kid mismatch")
			}
			msg, sig := unhex(t, v.Message), unhex(t, v.Signature)
			if len(sig) != core.SigLenFor(suite) {
				t.Fatalf("vector length %d", len(sig))
			}
			if err := sign.Verify(ks, msg, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if err := sign.Verify(pub, msg, sig); err != nil {
				t.Fatalf("verify with public keyset: %v", err)
			}
			if err := sign.VerifyText(pub, msg, v.Text); err != nil {
				t.Fatalf("verify text: %v", err)
			}
			if sign.Encode(sig) != v.Text {
				t.Error("text form mismatch")
			}
			if suite == core.SuiteHigh {
				mp, err := core.Composite87Message(sig[:core.SigHeaderLen], msg)
				if err != nil || hex.EncodeToString(mp) != v.Intermediates.CompositeMessage {
					t.Error("composite message M' mismatch")
				}
			}
			// Our own signature with the same key verifies (signing is randomized).
			own := &core.Keyset{Purpose: core.PurposeSign, Keys: []*core.Key{key}}
			saved := key.Status
			key.Status = core.StatusPrimary
			s, err := sign.Sign(own, msg)
			key.Status = saved
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(s[:core.SigHeaderLen], sig[:core.SigHeaderLen]) || len(s) != len(sig) {
				t.Error("own signature header/length mismatch")
			}
			if err := sign.Verify(pub, msg, s); err != nil {
				t.Fatalf("own signature: %v", err)
			}
		})
	}
}

func TestVectorsSuitesSignNegative(t *testing.T) {
	f, keys := loadSuites(t)
	if len(f.SignNegative) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.SignNegative {
		t.Run(v.Name, func(t *testing.T) {
			ks := keys.keyset(t, v.Keyset)
			if err := sign.Verify(ks, unhex(t, v.Message), unhex(t, v.Signature)); err != pql.ErrVerify {
				t.Fatalf("want exactly pql.ErrVerify, got %v", err)
			}
		})
	}
}

func TestVectorsSuitesKeysetNegative(t *testing.T) {
	f, _ := loadSuites(t)
	if len(f.KeysetNegative) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.KeysetNegative {
		t.Run(v.Name, func(t *testing.T) {
			if _, err := keyset.Load(v.Keyset); !errors.Is(err, pql.ErrKeyset) {
				t.Fatalf("want ErrKeyset, got %v", err)
			}
		})
	}
	// The same file shape with real vector keys loads: the negatives fail for their stated
	// reason, not because the loader rejects PQL-HIGH / PQL-CNSA files.
	_, keys := loadSuites(t)
	for _, labels := range [][]string{f.SealKeyset, f.SignKeyset} {
		b, err := keys.keyset(t, labels).MarshalSecret()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keyset.Load(b); err != nil {
			t.Fatalf("vector keyset %v does not load: %v", labels, err)
		}
	}
}
