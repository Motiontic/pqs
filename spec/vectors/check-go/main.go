// Independent check of the seal half of spec/vectors with the Go standard library, plus the
// suites.json (PQS-HIGH, PQS-CNSA) key derivations and seal vectors.
// It shares no code with the Node reference (spec/vectors/ref), so a bug in one composition
// shows up as a mismatch here. Run by `make vectors` when Go is installed.
//
//	go run . ../
//
// The go1.27 build line raises this file's language version (crypto/mldsa, ecdsa raw encodings)
// without changing go.mod; spec/suites.md requires Go >= 1.27.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	headerLen = 4 + 1 + 2 + 8 + 1120 + 12
	minLen    = headerLen + 16 + 32
)

var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

type key struct {
	Label, Purpose, Seed, Public, Kid string
}

type sealVec struct {
	Name, Key, Kid, Plaintext, Commitment, Envelope, Text string
	Hooks                                                 struct {
		KemCiphertext string `json:"kem_ciphertext"`
		SharedSecret  string `json:"shared_secret"`
		Nonce         string `json:"nonce"`
	} `json:"hooks"`
	Intermediates struct{ Dek string } `json:"intermediates"`
}

type negVec struct {
	Name, Envelope string
	Text           *string
	Keyset         []string
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type xwing struct {
	dk  *mlkem.DecapsulationKey768
	skX *ecdh.PrivateKey
	pk  []byte
}

func expand(seed []byte) (*xwing, error) {
	exp := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(exp[:64])
	if err != nil {
		return nil, err
	}
	skX, err := ecdh.X25519().NewPrivateKey(exp[64:96])
	if err != nil {
		return nil, err
	}
	pk := append(append([]byte{}, dk.EncapsulationKey().Bytes()...), skX.PublicKey().Bytes()...)
	return &xwing{dk, skX, pk}, nil
}

func (x *xwing) decaps(ct []byte) ([]byte, error) {
	ssM, err := x.dk.Decapsulate(ct[:1088])
	if err != nil {
		return nil, err
	}
	ctX := ct[1088:]
	pub, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}
	ssX, err := x.skX.ECDH(pub)
	if err != nil {
		return nil, err
	}
	h := sha3.New256()
	for _, p := range [][]byte{ssM, ssX, ctX, x.pk[1184:], xwingLabel} {
		h.Write(p)
	}
	return h.Sum(nil), nil
}

func kid(purpose byte, pub []byte) []byte { return kidSuite(1, purpose, pub) }

func kidSuite(suite uint16, purpose byte, pub []byte) []byte {
	h := sha256.New()
	h.Write([]byte("PQS1 kid"))
	h.Write([]byte{byte(suite >> 8), byte(suite), purpose})
	h.Write(pub)
	return h.Sum(nil)[:8]
}

func derive(ss, header []byte) (dek, commit []byte) {
	th := sha256.Sum256(header)
	dek, _ = hkdf.Key(sha256.New, ss, []byte("PQS1 v0 seal"), "PQS1 dek"+string(th[:]), 32)
	commit, _ = hkdf.Key(sha256.New, ss, []byte("PQS1 v0 seal"), "PQS1 commit"+string(th[:]), 32)
	return
}

type entry struct {
	kid []byte
	x   *xwing
}

func open(keys []entry, env []byte) ([]byte, error) {
	if len(env) < minLen || !bytes.Equal(env[:4], []byte("PQS1")) || env[4] != 0 || binary.BigEndian.Uint16(env[5:7]) != 1 {
		return nil, errors.New("bad envelope")
	}
	var k *entry
	for i := range keys {
		if bytes.Equal(keys[i].kid, env[7:15]) {
			k = &keys[i]
		}
	}
	if k == nil {
		return nil, errors.New("unknown key")
	}
	header := env[:headerLen]
	ss, err := k.x.decaps(env[15 : 15+1120])
	if err != nil {
		return nil, err
	}
	dek, commit := derive(ss, header)
	if subtle.ConstantTimeCompare(commit, env[len(env)-32:]) != 1 {
		return nil, errors.New("bad commitment")
	}
	blk, _ := aes.NewCipher(dek)
	g, _ := cipher.NewGCM(blk)
	return g.Open(nil, header[headerLen-12:], env[headerLen:len(env)-32], header)
}

func parseText(s string) ([]byte, error) {
	if !strings.HasPrefix(s, "pqs1.") {
		return nil, errors.New("bad prefix")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s[5:])
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(b) != s[5:] {
		return nil, errors.New("non-canonical")
	}
	return b, nil
}

// ---------- suites.json (spec/suites.md sections 6-8) ----------

var p384N, _ = hex.DecodeString("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")

// scalarOK checks 1 <= d < n on the bytes (section 6.1).
func scalarOK(d []byte) bool {
	return len(d) == 48 && !bytes.Equal(d, make([]byte, 48)) && bytes.Compare(d, p384N) < 0
}

// p384Point parses a 97-byte SEC1 uncompressed point; other forms are rejected.
func p384Point(p []byte) (*ecdh.PublicKey, error) {
	if len(p) != 97 || p[0] != 0x04 {
		return nil, errors.New("bad p-384 point")
	}
	return ecdh.P384().NewPublicKey(p)
}

// suiteKey is a v0.1 seal key: decaps(ct) -> ss.
type suiteKey struct {
	suite  uint16
	kid    []byte
	decaps func(ct []byte) ([]byte, error)
}

var suiteIDs = map[string]uint16{"PQS-HIGH": 2, "PQS-CNSA": 3}
var kemCTLen = map[uint16]int{2: 1568 + 97, 3: 1568}

// suitePublic derives (public key, decaps) for a suites.json key. decaps is nil for sign keys.
func suitePublic(suite uint16, purpose string, sk []byte) ([]byte, func([]byte) ([]byte, error), error) {
	switch {
	case purpose == "seal" && suite == 2:
		if len(sk) != 112 || !scalarOK(sk[64:]) {
			return nil, nil, errors.New("bad secret")
		}
		dk, err := mlkem.NewDecapsulationKey1024(sk[:64])
		if err != nil {
			return nil, nil, err
		}
		e, err := ecdh.P384().NewPrivateKey(sk[64:])
		if err != nil {
			return nil, nil, err
		}
		pkE := e.PublicKey().Bytes()
		pub := append(append([]byte{}, dk.EncapsulationKey().Bytes()...), pkE...)
		return pub, func(ct []byte) ([]byte, error) {
			ssM, err := dk.Decapsulate(ct[:1568])
			if err != nil {
				return nil, err
			}
			peer, err := p384Point(ct[1568:])
			if err != nil {
				return nil, err
			}
			ssE, err := e.ECDH(peer)
			if err != nil {
				return nil, err
			}
			h := sha3.New256()
			for _, p := range [][]byte{ssM, ssE, ct[1568:], pkE, []byte("PQS-HIGH MLKEM1024-P384")} {
				h.Write(p)
			}
			return h.Sum(nil), nil
		}, nil
	case purpose == "seal" && suite == 3:
		if len(sk) != 64 {
			return nil, nil, errors.New("bad secret")
		}
		dk, err := mlkem.NewDecapsulationKey1024(sk)
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), func(ct []byte) ([]byte, error) { return dk.Decapsulate(ct) }, nil
	case purpose == "sign" && suite == 2:
		if len(sk) != 80 || !scalarOK(sk[32:]) {
			return nil, nil, errors.New("bad secret")
		}
		d, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sk[:32])
		if err != nil {
			return nil, nil, err
		}
		e, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), sk[32:])
		if err != nil {
			return nil, nil, err
		}
		pe, err := e.PublicKey.Bytes()
		if err != nil {
			return nil, nil, err
		}
		return append(append([]byte{}, d.PublicKey().Bytes()...), pe...), nil, nil
	case purpose == "sign" && suite == 3:
		d, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sk)
		if err != nil {
			return nil, nil, err
		}
		return d.PublicKey().Bytes(), nil, nil
	}
	return nil, nil, errors.New("unsupported purpose/suite")
}

func derive384(ss, header []byte) (dek, commit []byte) {
	th := sha512.Sum384(header)
	dek, _ = hkdf.Key(sha512.New384, ss, []byte("PQS1 v0 seal"), "PQS1 dek"+string(th[:]), 32)
	commit, _ = hkdf.Key(sha512.New384, ss, []byte("PQS1 v0 seal"), "PQS1 commit"+string(th[:]), 32)
	return
}

func openSuite(keys []suiteKey, env []byte) ([]byte, error) {
	if len(env) < 7 || !bytes.Equal(env[:4], []byte("PQS1")) || env[4] != 0 {
		return nil, errors.New("bad envelope")
	}
	suite := binary.BigEndian.Uint16(env[5:7])
	c, ok := kemCTLen[suite]
	if !ok {
		return nil, errors.New("unsupported suite")
	}
	hl := 15 + c + 12
	if len(env) < hl+48 {
		return nil, errors.New("truncated")
	}
	var k *suiteKey
	for i := range keys {
		if bytes.Equal(keys[i].kid, env[7:15]) {
			k = &keys[i]
		}
	}
	if k == nil || k.suite != suite {
		return nil, errors.New("unknown key or suite mismatch")
	}
	ss, err := k.decaps(env[15 : 15+c])
	if err != nil {
		return nil, err
	}
	header := env[:hl]
	dek, commit := derive384(ss, header)
	if subtle.ConstantTimeCompare(commit, env[len(env)-32:]) != 1 {
		return nil, errors.New("bad commitment")
	}
	blk, _ := aes.NewCipher(dek)
	g, _ := cipher.NewGCM(blk)
	return g.Open(nil, header[hl-12:], env[hl:len(env)-32], header)
}

type suitesVec struct {
	Keys []struct {
		Label, Purpose, Suite, Seed, Public, Kid string
	}
	SealKeyset []string `json:"seal_keyset"`
	Seal       []struct {
		Name, Suite, Key, Plaintext, Commitment, Envelope, Text string
		Hooks                                                   struct {
			KemCiphertext string `json:"kem_ciphertext"`
			SharedSecret  string `json:"shared_secret"`
			Nonce         string `json:"nonce"`
		} `json:"hooks"`
		Intermediates struct{ Dek string } `json:"intermediates"`
	}
	SealNegative []negVec `json:"seal_negative"`
}

// checkSuites runs the suites.json checks and returns (passed, failed).
func checkSuites(read func(string, any)) (pass, fails int) {
	fail := func(f string, a ...any) { fails++; fmt.Printf("  FAIL "+f+"\n", a...) }
	var f suitesVec
	read("suites.json", &f)
	keys := map[string]suiteKey{}
	for _, k := range f.Keys {
		suite, ok := suiteIDs[k.Suite]
		purpose := map[string]byte{"seal": 1, "sign": 2}[k.Purpose]
		if !ok || purpose == 0 {
			fail("suites/keys/%s: suite %q purpose %q", k.Label, k.Suite, k.Purpose)
			continue
		}
		pub, dec, err := suitePublic(suite, k.Purpose, unhex(k.Seed))
		if err != nil || !bytes.Equal(pub, unhex(k.Public)) || !bytes.Equal(kidSuite(suite, purpose, pub), unhex(k.Kid)) {
			fail("suites/keys/%s: derivation mismatch (%v)", k.Label, err)
			continue
		}
		pass++
		if dec != nil {
			keys[k.Label] = suiteKey{suite, unhex(k.Kid), dec}
		}
	}
	ks := func(labels []string) (out []suiteKey) {
		for _, l := range labels {
			if e, ok := keys[l]; ok {
				out = append(out, e)
			}
		}
		return
	}
	for _, v := range f.Seal {
		k, ok := keys[v.Key]
		if !ok {
			fail("suites/seal/%s: unknown key", v.Name)
			continue
		}
		env := unhex(v.Envelope)
		ss, err := k.decaps(unhex(v.Hooks.KemCiphertext))
		if err != nil || !bytes.Equal(ss, unhex(v.Hooks.SharedSecret)) {
			fail("suites/seal/%s: kem shared secret", v.Name)
			continue
		}
		hl := 15 + kemCTLen[k.suite] + 12
		dek, commit := derive384(ss, env[:hl])
		pt, err := openSuite(ks(f.SealKeyset), env)
		t, terr := parseText(v.Text)
		switch {
		case !bytes.Equal(env[15:hl-12], unhex(v.Hooks.KemCiphertext)) || !bytes.Equal(env[hl-12:hl], unhex(v.Hooks.Nonce)):
			fail("suites/seal/%s: hooks not in envelope", v.Name)
		case !bytes.Equal(dek, unhex(v.Intermediates.Dek)):
			fail("suites/seal/%s: dek", v.Name)
		case !bytes.Equal(commit, unhex(v.Commitment)):
			fail("suites/seal/%s: commitment", v.Name)
		case err != nil || !bytes.Equal(pt, unhex(v.Plaintext)):
			fail("suites/seal/%s: open: %v", v.Name, err)
		case terr != nil || !bytes.Equal(t, env):
			fail("suites/seal/%s: text form", v.Name)
		default:
			pass++
		}
	}
	for _, v := range f.SealNegative {
		var env []byte
		var err error
		if v.Text != nil {
			env, err = parseText(*v.Text)
		} else {
			env = unhex(v.Envelope)
		}
		if err == nil {
			_, err = openSuite(ks(v.Keyset), env)
		}
		if err == nil {
			fail("suites/seal_negative/%s: accepted", v.Name)
		} else {
			pass++
		}
	}
	return pass, fails
}

func main() {
	dir := "."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	read := func(n string, v any) {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			panic(err)
		}
	}
	var kf struct{ Keys []key }
	read("keys.json", &kf)
	keys := map[string]entry{}
	fails, pass := 0, 0
	fail := func(f string, a ...any) { fails++; fmt.Printf("  FAIL "+f+"\n", a...) }
	for _, k := range kf.Keys {
		if k.Purpose != "seal" {
			continue
		}
		x, err := expand(unhex(k.Seed))
		if err != nil || !bytes.Equal(x.pk, unhex(k.Public)) || !bytes.Equal(kid(1, x.pk), unhex(k.Kid)) {
			fail("keys/%s: derivation mismatch", k.Label)
			continue
		}
		pass++
		keys[k.Label] = entry{unhex(k.Kid), x}
	}
	var sf struct {
		Keyset  []string
		Vectors []sealVec
	}
	read("seal.json", &sf)
	ks := func(labels []string) (out []entry) {
		for _, l := range labels {
			if e, ok := keys[l]; ok {
				out = append(out, e)
			}
		}
		return
	}
	for _, v := range sf.Vectors {
		env := unhex(v.Envelope)
		ss, err := keys[v.Key].x.decaps(unhex(v.Hooks.KemCiphertext))
		if err != nil || !bytes.Equal(ss, unhex(v.Hooks.SharedSecret)) {
			fail("seal/%s: x-wing shared secret", v.Name)
			continue
		}
		dek, commit := derive(ss, env[:headerLen])
		pt, err := open(ks(sf.Keyset), env)
		t, terr := parseText(v.Text)
		switch {
		case !bytes.Equal(dek, unhex(v.Intermediates.Dek)):
			fail("seal/%s: dek", v.Name)
		case !bytes.Equal(commit, unhex(v.Commitment)):
			fail("seal/%s: commitment", v.Name)
		case err != nil || !bytes.Equal(pt, unhex(v.Plaintext)):
			fail("seal/%s: open: %v", v.Name, err)
		case terr != nil || !bytes.Equal(t, env):
			fail("seal/%s: text form", v.Name)
		default:
			pass++
		}
	}
	var nf struct{ Vectors []negVec }
	read("seal-negative.json", &nf)
	for _, v := range nf.Vectors {
		var env []byte
		var err error
		if v.Text != nil {
			env, err = parseText(*v.Text)
		} else {
			env = unhex(v.Envelope)
		}
		if err == nil {
			_, err = open(ks(v.Keyset), env)
		}
		if err == nil {
			fail("seal-negative/%s: accepted", v.Name)
		} else {
			pass++
		}
	}
	suitePass, suiteFail := checkSuites(read)
	pass, fails = pass+suitePass, fails+suiteFail
	fmt.Printf("vectors (go, seal half + suites.json keys/seal): %d passed, %d failed\n", pass, fails)
	if fails > 0 {
		os.Exit(1)
	}
}
