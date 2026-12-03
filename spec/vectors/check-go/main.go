// Independent check of the seal half of spec/vectors with the Go standard library.
// It shares no code with the Node reference (spec/vectors/ref), so a bug in one composition
// shows up as a mismatch here. Run by `make vectors` when Go is installed.
//
//	go run . ../
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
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

func kid(purpose byte, pub []byte) []byte {
	h := sha256.New()
	h.Write([]byte("PQS1 kid"))
	h.Write([]byte{0x00, 0x01, purpose})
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
	fmt.Printf("vectors (go, seal half): %d passed, %d failed\n", pass, fails)
	if fails > 0 {
		os.Exit(1)
	}
}
