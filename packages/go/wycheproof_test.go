// Wycheproof runner for the Go SDK (vectors/wycheproof, C2SP/wycheproof testvectors_v1, pinned).
// Each test group goes through PQL's own wrapper where one exists, so a wrong flag, encoding or check
// there fails here. Where PQL inlines the standard-library call, the runner repeats that call with
// PQL's algorithm and parameters: that tests the engine, not PQL's copy of the call, which the spec
// vectors and the three-SDK conformance matrix pin instead. Per primitive:
//
//	ML-KEM-1024          core.KeyFromSecretSuite(seal, PQL-CNSA) Decaps, core.ParseCNSAKEMPublic Encaps
//	ML-KEM-768           core.ParseXWingPublic Encaps, core.XWingFromSeed Decaps; the seed keygen and
//	                     decaps vectors use crypto/mlkem's calls exactly as XWingFromSeed / Decaps do
//	ML-DSA-44            the webhooks Verifier's key import and mldsa.Verify call (context as given)
//	ML-DSA-65            core.ParseTokenPublic + mldsa.Verify (tokens: no context; composite: context)
//	ML-DSA-87            core.ParseMLDSA87Public + Verify (PQL-CNSA)
//	X25519               crypto/ecdh calls exactly as XWingPrivate.Decaps makes them
//	Ed25519              the composite's ed25519.Verify (key length fixed by core.ParseCompositePublic)
//	AES-256-GCM          the envelope's aes.NewCipher + cipher.NewGCM Open / Seal
//	ECDH P-384           core.KeyFromSecretSuite(seal, PQL-HIGH) Decaps, ct_E = vector point
//	ECDSA P-384 SHA-512  core.ParseComposite87Public (point checks) + the composite87 ecdsa.Verify call
//	ECDSA P-256 (ES256)  legacy.LoadJWKS (import and limits) + the legacy ecdsa.Verify call
//	RSA PKCS#1 v1.5      legacy.LoadJWKS (import and limits) + the legacy rsa.VerifyPKCS1v15 call
//	HKDF-SHA256 / 384    hkdf.Key as core.SealKeys / SealKeysFor call it
//
// valid must pass, invalid must be rejected, acceptable must match the allow-lists below; skips
// are counted and printed by reason. The manifest hash of every file is checked before it is used.
package pql_test

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/legacy"
	"github.com/Motiontic/pqs/packages/go/webhooks"
)

const wpDir = "../../vectors/wycheproof"

type wpCase struct {
	TcID    int      `json:"tcId"`
	Result  string   `json:"result"`
	Flags   []string `json:"flags"`
	Comment string   `json:"comment"`
	// Every hex / scalar field any of the files uses.
	Seed, Ek, C, K, M, Dk, Msg, Ctx, Sig, Private, Public, Shared, Key, Iv, Aad, Ct, Tag, Ikm, Salt, Info, Okm string
	Size                                                                                                       int
}

type wpGroup struct {
	Type          string          `json:"type"`
	Curve         string          `json:"curve"`
	Encoding      string          `json:"encoding"`
	Sha           string          `json:"sha"`
	KeySize       int             `json:"keySize"`
	IvSize        int             `json:"ivSize"`
	TagSize       int             `json:"tagSize"`
	PublicKeyRaw  json.RawMessage `json:"publicKey"`
	KeyJwk        json.RawMessage `json:"keyJwk"`
	Tests         []wpCase        `json:"tests"`
	publicKeyHex  string          // ML-DSA: publicKey is a hex string
	publicKeyInfo struct {        // ECDSA / EdDSA: publicKey is an object
		Curve        string `json:"curve"`
		Uncompressed string `json:"uncompressed"`
		Pk           string `json:"pk"`
	}
}

type wpFile struct {
	NumberOfTests int       `json:"numberOfTests"`
	TestGroups    []wpGroup `json:"testGroups"`
}

// wpLoad gunzips a vendored file, checks its MANIFEST.json SHA-256 (uncompressed), and parses it.
func wpLoad(t *testing.T, name string) *wpFile {
	t.Helper()
	var man struct {
		Commit string            `json:"commit"`
		Files  map[string]string `json:"files"`
	}
	mb, err := os.ReadFile(filepath.Join(wpDir, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mb, &man); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(man.Commit) {
		t.Fatal("wycheproof: MANIFEST.json has no pinned commit")
	}
	want, ok := man.Files[name]
	if !ok {
		t.Fatalf("wycheproof: %s is not in MANIFEST.json", name)
	}
	f, err := os.Open(filepath.Join(wpDir, name+".json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != want {
		t.Fatalf("wycheproof: %s.json does not match its MANIFEST.json hash; run vectors/wycheproof/fetch.sh", name)
	}
	var out wpFile
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for i := range out.TestGroups {
		g := &out.TestGroups[i]
		if len(g.PublicKeyRaw) > 0 && g.PublicKeyRaw[0] == '"' {
			_ = json.Unmarshal(g.PublicKeyRaw, &g.publicKeyHex)
		} else if len(g.PublicKeyRaw) > 0 {
			_ = json.Unmarshal(g.PublicKeyRaw, &g.publicKeyInfo)
		}
	}
	return &out
}

func wpHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("wycheproof: bad hex in vector")
	}
	return b
}

// wpOutcome is (accepted, correct) or a skip reason.
type wpOutcome struct {
	accepted, correct bool
	skip              string
}

func skip(reason string) wpOutcome { return wpOutcome{skip: reason} }
func verdict(ok bool) wpOutcome    { return wpOutcome{accepted: ok, correct: true} }
func rejected() wpOutcome          { return wpOutcome{correct: true} }
func computed(out []byte, err error, want []byte) wpOutcome {
	if err != nil {
		return rejected()
	}
	return wpOutcome{accepted: true, correct: bytes.Equal(out, want)}
}

// wpAllow: the first listed flag present on an acceptable case decides what this SDK must do.
type wpAllow []struct{ flag, expect string }

type wpRunner struct {
	run   func(g *wpGroup, tc *wpCase) wpOutcome
	allow wpAllow
	notes map[string]func(tc *wpCase) bool
}

func wpRunFile(t *testing.T, name string, r wpRunner) {
	data := wpLoad(t, name)
	var passed, rej, total int
	acceptable, skipped, noted := map[string]int{}, map[string]int{}, map[string]int{}
	var failures []string
	for gi := range data.TestGroups {
		g := &data.TestGroups[gi]
		for ci := range g.Tests {
			tc := &g.Tests[ci]
			total++
			o := r.run(g, tc)
			if o.skip != "" {
				skipped[o.skip]++
				continue
			}
			for n, when := range r.notes {
				if when(tc) {
					noted[n]++
				}
			}
			what := fmt.Sprintf("tcId %d (%s %s: %s)", tc.TcID, tc.Result, strings.Join(tc.Flags, ","), tc.Comment)
			switch {
			case o.accepted && !o.correct:
				failures = append(failures, what+": accepted with a WRONG output")
			case tc.Result == "valid":
				if o.accepted {
					passed++
				} else {
					failures = append(failures, what+": valid case REJECTED")
				}
			case tc.Result == "invalid":
				if !o.accepted {
					rej++
				} else {
					failures = append(failures, what+": invalid case ACCEPTED")
				}
			default:
				got := "reject"
				if o.accepted {
					got = "accept"
				}
				i := slices.IndexFunc(r.allow, func(a struct{ flag, expect string }) bool { return slices.Contains(tc.Flags, a.flag) })
				switch {
				case i < 0:
					failures = append(failures, what+": acceptable case ("+got+") has no allow-list entry")
				case r.allow[i].expect != got:
					failures = append(failures, fmt.Sprintf("%s: allow-list says %s for %s, got %s", what, r.allow[i].expect, r.allow[i].flag, got))
				default:
					acceptable[r.allow[i].flag+":"+got]++
				}
			}
		}
	}
	sum := func(m map[string]int) (n int) {
		for _, v := range m {
			n += v
		}
		return n
	}
	f := func(m map[string]int) string {
		if len(m) == 0 {
			return ""
		}
		var ks []string
		for k, v := range m {
			ks = append(ks, fmt.Sprintf("%s: %d", k, v))
		}
		sort.Strings(ks)
		return " [" + strings.Join(ks, "; ") + "]"
	}
	notes := ""
	if len(noted) > 0 {
		notes = ", notes" + f(noted)
	}
	t.Logf("wycheproof go %s: passed %d, rejected-as-expected %d, acceptable %d%s, skipped %d%s%s",
		name, passed, rej, sum(acceptable), f(acceptable), sum(skipped), f(skipped), notes)
	if total != data.NumberOfTests {
		t.Errorf("%s: numberOfTests %d but %d cases", name, data.NumberOfTests, total)
	}
	if passed+rej+sum(acceptable)+sum(skipped)+len(failures) != total {
		t.Errorf("%s: a case was neither counted nor failed", name)
	}
	for _, s := range failures {
		t.Errorf("%s: REAL FAILURE %s", name, s)
	}
}

// ---- fixed keys for routing a primitive through a composed wrapper ------------------------------

var (
	fixedXSk, _    = ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x42}, 32))
	fixedXPk       = fixedXSk.PublicKey().Bytes()
	fixedM1024Seed = func() []byte {
		b := make([]byte, 64)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}()
	fixedXWing, _   = core.XWingFromSeed(bytes.Repeat([]byte{7}, 32))
	fixedCtX, _     = ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x24}, 32))
	highKEMLabel    = []byte("PQL-HIGH MLKEM1024-P384")
	p384SpkiAlg     = wpHexConst("301006072a8648ce3d020106052b81040022") // ecPublicKey, secp384r1
	expandedDK      = "MLKEMDecapsValidationTest with an expanded dk: PQL keys are 64-byte seeds, there is no expanded-key import"
	fixedMNote      = "valid MLKEMEncapsTest: ek import + randomized encaps checked; K/c with the fixed m not expressible (no derandomized encaps API)"
	dkNote          = "dk (expanded) not compared: PQL keeps only the seed"
	created         = time.Unix(0, 0)
	isValid         = func(tc *wpCase) bool { return tc.Result == "valid" }
	always          = func(*wpCase) bool { return true }
	mldsa65Prefix   = func() []byte { _, pk, _ := core.TokenFromSeed(make([]byte, 32)); return pk }()
	mldsa87Prefix   = func() []byte { k, _ := core.MLDSA87FromSeed(make([]byte, 32)); return k.Public().Bytes() }()
	fixedHighCt     []byte
	fixedHighSsM    []byte
	fixedCNSAKey, _ = core.KeyFromSecretSuite(core.PurposeSeal, core.SuiteCNSA, fixedM1024Seed, core.StatusPrimary, created)
)

func wpHexConst(s string) []byte { b, _ := hex.DecodeString(s); return b }

func init() {
	fixedHighCt, fixedHighSsM, _ = fixedCNSAKey.SealPub.Encaps() // ML-KEM-1024 half for P-384 cases
}

func sha3Concat(parts ...[]byte) []byte {
	h := sha3.New256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ---- ML-KEM ----------------------------------------------------------------------------------

func mlkemDecaps(bits int) wpRunner {
	return wpRunner{run: func(_ *wpGroup, tc *wpCase) wpOutcome {
		seed, c := wpHex(tc.Seed), wpHex(tc.C)
		if bits == 1024 {
			k, err := core.KeyFromSecretSuite(core.PurposeSeal, core.SuiteCNSA, seed, core.StatusPrimary, created)
			if err != nil {
				return rejected()
			}
			if !bytes.Equal(k.Public(), wpHex(tc.Ek)) {
				return wpOutcome{accepted: true}
			}
			ss, err := k.SealPriv.Decaps(c)
			return computed(ss, err, wpHex(tc.K))
		}
		// crypto/mlkem calls as XWingFromSeed / XWingPrivate.Decaps make them.
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return rejected()
		}
		if !bytes.Equal(dk.EncapsulationKey().Bytes(), wpHex(tc.Ek)) {
			return wpOutcome{accepted: true}
		}
		ss, err := dk.Decapsulate(c)
		return computed(ss, err, wpHex(tc.K))
	}}
}

func mlkemEncaps(bits int) wpRunner {
	return wpRunner{notes: map[string]func(*wpCase) bool{fixedMNote: isValid}, run: func(_ *wpGroup, tc *wpCase) wpOutcome {
		ek := wpHex(tc.Ek)
		// Encaps through PQL's parser: a bad ek (length, non-reduced coefficient) must fail there.
		var pub core.KEMPublic
		var err error
		ctLen := core.MLKEM1024CTLen
		if bits == 1024 {
			pub, err = core.ParseCNSAKEMPublic(ek)
		} else {
			pub, err = core.ParseXWingPublic(append(slices.Clip(ek), fixedXPk...))
			ctLen = core.XWingCTLen
		}
		if err != nil {
			return rejected()
		}
		ct, ss, err := pub.Encaps()
		if err != nil {
			return rejected()
		}
		return verdict(len(ct) == ctLen && len(ss) == 32)
	}}
}

func mlkemKeygen(bits int) wpRunner {
	return wpRunner{notes: map[string]func(*wpCase) bool{dkNote: always}, run: func(_ *wpGroup, tc *wpCase) wpOutcome {
		seed := wpHex(tc.Seed)
		if bits == 1024 {
			k, err := core.KeyFromSecretSuite(core.PurposeSeal, core.SuiteCNSA, seed, core.StatusPrimary, created)
			if err != nil {
				return rejected()
			}
			return computed(k.Public(), nil, wpHex(tc.Ek))
		}
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return rejected()
		}
		return computed(dk.EncapsulationKey().Bytes(), nil, wpHex(tc.Ek))
	}}
}

func mlkemSemi(bits int) wpRunner {
	return wpRunner{run: func(_ *wpGroup, tc *wpCase) wpOutcome {
		// Only the ciphertext-length cases are expressible: PQL's decaps must reject them with any key.
		if !slices.Contains(tc.Flags, "IncorrectCiphertextLength") {
			return skip(expandedDK)
		}
		c := wpHex(tc.C)
		if bits == 1024 {
			_, err := fixedCNSAKey.SealPriv.Decaps(c)
			return computed(nil, err, nil)
		}
		_, err := fixedXWing.Decaps(append(slices.Clip(c), fixedCtX.PublicKey().Bytes()...))
		return computed(nil, err, nil)
	}}
}

// ---- ML-DSA ----------------------------------------------------------------------------------

func mldsaVerify(level int) wpRunner {
	return wpRunner{run: func(g *wpGroup, tc *wpCase) wpOutcome {
		pkb, msg, sig, ctx := wpHex(g.publicKeyHex), wpHex(tc.Msg), wpHex(tc.Sig), wpHex(tc.Ctx)
		switch level {
		case 44: // webhooks: NewVerifier's key import, SignatureSize check, mldsa.Verify with a context
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pkb)
			if err != nil || len(sig) != webhooks.SignatureSize {
				return rejected()
			}
			return verdict(mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil)
		case 65: // tokens (no context) / composite (context = label): same import and call
			pk, err := core.ParseTokenPublic(pkb)
			if err != nil || len(sig) != core.MLDSA65SigLen {
				return rejected()
			}
			if len(ctx) == 0 {
				return verdict(mldsa.Verify(pk, msg, sig, nil) == nil)
			}
			return verdict(mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil)
		default: // PQL-CNSA
			pk, err := core.ParseMLDSA87Public(pkb)
			if err != nil {
				return rejected()
			}
			return verdict(pk.Verify(ctx, msg, sig))
		}
	}}
}

// ---- X25519 ----------------------------------------------------------------------------------

// crypto/ecdh refuses an all-zero X25519 output, so X-Wing decaps errors; spec/suites.md section 2
// allows that. Every other acceptable class is computed per RFC 7748 and checked against the vector.
var x25519Allow = wpAllow{
	{"ZeroSharedSecret", "reject"}, // all-zero output refused by crypto/ecdh; X-Wing open fails
	{"LowOrderPublic", "reject"},   // low-order points give the all-zero output above
	{"Twist", "accept"},            // RFC 7748 X25519 is defined on the twist; no validation required
	{"NonCanonicalPublic", "accept"},
	{"SmallPublicKey", "accept"},
	{"SpecialPublicKey", "accept"},
	{"EdgeCaseShared", "accept"},
	{"EdgeCaseMultiplication", "accept"},
	{"Ktv", "accept"},
}

func x25519Run(g *wpGroup, tc *wpCase) wpOutcome {
	if g.Curve != "curve25519" {
		return skip("curve " + g.Curve)
	}
	// The calls XWingPrivate.Decaps makes on sk_X and ct_X (XWingPrivate's fields are unexported).
	sk, err := ecdh.X25519().NewPrivateKey(wpHex(tc.Private))
	if err != nil {
		return rejected()
	}
	peer, err := ecdh.X25519().NewPublicKey(wpHex(tc.Public))
	if err != nil {
		return rejected()
	}
	ss, err := sk.ECDH(peer)
	return computed(ss, err, wpHex(tc.Shared))
}

// ---- Ed25519 ---------------------------------------------------------------------------------

// RFC 8032 leaves small- and mixed-order public keys to the verifier. PQL refuses small-order public
// keys itself in ParseCompositePublic (a constant table, the same in every SDK), so the answer does
// not depend on the engine. Otherwise crypto/ed25519 verifies cofactorless.
var ed25519Allow = wpAllow{
	{"SmallOrderPublicKey", "reject"},
	{"MixedOrderPublicKey", "accept"},
}

func ed25519Run(g *wpGroup, tc *wpCase) wpOutcome {
	pkb, sig := wpHex(g.publicKeyInfo.Pk), wpHex(tc.Sig)
	cp, err := core.ParseCompositePublic(append(slices.Clip(mldsa65Prefix), pkb...))
	if err != nil || cp == nil || len(sig) != core.Ed25519SigLen { // the composite splits at fixed offsets
		return rejected()
	}
	return verdict(ed25519.Verify(ed25519.PublicKey(pkb), wpHex(tc.Msg), sig))
}

// ---- AES-256-GCM -----------------------------------------------------------------------------

func aesGCMRun(g *wpGroup, tc *wpCase) wpOutcome {
	if g.KeySize != 256 || g.IvSize != 96 || g.TagSize != 128 {
		what := fmt.Sprintf("AES-%d", g.KeySize)
		if g.KeySize == 256 {
			what = fmt.Sprintf("iv not 96/tag %d", g.TagSize)
		}
		return skip(what + ": PQL uses only AES-256, 96-bit nonce, 128-bit tag")
	}
	blk, err := aes.NewCipher(wpHex(tc.Key))
	if err != nil {
		return rejected()
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return rejected()
	}
	iv, aad := wpHex(tc.Iv), wpHex(tc.Aad)
	body := append(wpHex(tc.Ct), wpHex(tc.Tag)...)
	pt, err := aead.Open(nil, iv, body, aad) // core.Open
	if err != nil {
		return rejected()
	}
	if !bytes.Equal(aead.Seal(nil, iv, pt, aad), body) { // core.SealWith
		return wpOutcome{accepted: true}
	}
	return computed(pt, nil, wpHex(tc.Msg))
}

// ---- P-384 ECDH through PQL-HIGH decaps ------------------------------------------------------

func derTLV(b []byte, o int) (tag byte, start, end int, ok bool) {
	if o+2 > len(b) {
		return 0, 0, 0, false
	}
	n, start := int(b[o+1]), o+2
	switch {
	case n == 0x81 && o+3 <= len(b):
		n, start = int(b[o+2]), o+3
	case n == 0x82 && o+4 <= len(b):
		n, start = int(b[o+2])<<8|int(b[o+3]), o+4
	case n > 0x7f:
		return 0, 0, 0, false
	}
	if start+n > len(b) {
		return 0, 0, 0, false
	}
	return b[o], start, start + n, true
}

// p384PointFromSPKI returns the BIT STRING of a DER SubjectPublicKeyInfo whose algorithm is P-384
// named-curve, or nil.
func p384PointFromSPKI(der []byte) []byte {
	tag, s, e, ok := derTLV(der, 0)
	if !ok || tag != 0x30 || e != len(der) {
		return nil
	}
	_, _, ae, ok := derTLV(der, s)
	if !ok || !bytes.Equal(der[s:ae], p384SpkiAlg) {
		return nil
	}
	tag, bs, be, ok := derTLV(der, ae)
	if !ok || tag != 0x03 || be != e || be-bs < 1 || der[bs] != 0 {
		return nil
	}
	return der[bs+1 : be]
}

// PQL carries P-384 points as raw SEC1 with the curve fixed by the suite, so SPKI-level cases (ASN.1
// encoding, explicit or other curves) are not expressible and are skipped by flag. A compressed point
// reaches PQL's decoder and is refused there (spec/suites.md section 6.1: uncompressed only).
var ecdhAllow = wpAllow{{"CompressedPublic", "reject"}}

func ecdhRun(g *wpGroup, tc *wpCase) wpOutcome {
	if g.Curve != "secp384r1" || g.Encoding != "asn" {
		return skip("curve " + g.Curve + "/" + g.Encoding)
	}
	if slices.Contains(tc.Flags, "InvalidAsn") {
		return skip("InvalidAsn: SPKI ASN.1 parsing; PQL carries raw SEC1 points")
	}
	point := p384PointFromSPKI(wpHex(tc.Public))
	if point == nil {
		why := strings.Join(tc.Flags, ",")
		for _, f := range []string{"UnnamedCurve", "WrongCurve", "ModifiedGroup"} {
			if slices.Contains(tc.Flags, f) {
				why = f
				break
			}
		}
		return skip(why + ": not a P-384 named-curve SPKI; PQL's encoding has no curve parameters")
	}
	d := new(big.Int).SetBytes(wpHex(tc.Private))
	if d.BitLen() > 384 {
		return rejected()
	}
	secret := append(slices.Clip(fixedM1024Seed), d.FillBytes(make([]byte, 48))...)
	// PQL's own scalar range check and point checks run inside KeyFromSecretSuite / Decaps.
	k, err := core.KeyFromSecretSuite(core.PurposeSeal, core.SuiteHigh, secret, core.StatusPrimary, created)
	if err != nil {
		return rejected()
	}
	ss, err := k.SealPriv.Decaps(append(slices.Clip(fixedHighCt), point...))
	pkE := k.Public()[core.MLKEM1024PKLen:]
	return computed(ss, err, sha3Concat(fixedHighSsM, wpHex(tc.Shared), point, pkE, highKEMLabel))
}

// ---- ECDSA -----------------------------------------------------------------------------------

func ecdsaP384Run(g *wpGroup, tc *wpCase) wpOutcome {
	if g.publicKeyInfo.Curve != "secp384r1" || g.Sha != "SHA-512" {
		return skip(g.publicKeyInfo.Curve + "/" + g.Sha)
	}
	point, sig := wpHex(g.publicKeyInfo.Uncompressed), wpHex(tc.Sig)
	// PQL's point checks (ParseComposite87Public), then the ECDSA half of Composite87Public.Verify.
	if _, err := core.ParseComposite87Public(append(slices.Clip(mldsa87Prefix), point...)); err != nil {
		return rejected()
	}
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
	if err != nil || len(sig) != core.P384SigLen {
		return rejected()
	}
	h := sha512.Sum512(wpHex(tc.Msg))
	r, s := new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])
	return verdict(ecdsa.Verify(pk, h[:], r, s))
}

// legacyKey loads one JWK through legacy.LoadJWKS (PQL's import, including its RSA and P-256 limits)
// and rebuilds the same engine key LoadJWKS builds (its key type is unexported).
func legacyKey(jwk map[string]string) (rsaKey *rsa.PublicKey, ecKey *ecdsa.PublicKey, sigLen int, err error) {
	set, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	if _, err = legacy.LoadJWKS(set); err != nil {
		return nil, nil, 0, err
	}
	b := func(k string) []byte { v, _ := base64.RawURLEncoding.DecodeString(jwk[k]); return v }
	if jwk["kty"] == "RSA" {
		n, e := b("n"), new(big.Int).SetBytes(b("e"))
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(e.Int64())}, nil, len(n), nil
	}
	ecKey, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, b("x")...), b("y")...))
	return nil, ecKey, 64, err
}

func ecdsaP256Run(g *wpGroup, tc *wpCase) wpOutcome {
	if g.publicKeyInfo.Curve != "secp256r1" || g.Sha != "SHA-256" {
		return skip(g.publicKeyInfo.Curve + "/" + g.Sha)
	}
	pt := wpHex(g.publicKeyInfo.Uncompressed) // some groups carry no publicKeyJwk
	enc := base64.RawURLEncoding.EncodeToString
	_, pk, sigLen, err := legacyKey(map[string]string{"kty": "EC", "crv": "P-256", "x": enc(pt[1:33]), "y": enc(pt[33:])})
	sig := wpHex(tc.Sig)
	if err != nil || len(sig) != sigLen {
		return rejected()
	}
	digest := sha256.Sum256(wpHex(tc.Msg))
	return verdict(ecdsa.Verify(pk, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])))
}

// The standard library compares the full DER DigestInfo; one without the NULL parameter is refused.
var rsaAllow = wpAllow{{"MissingNull", "reject"}}

func rsaRun(g *wpGroup, tc *wpCase) wpOutcome {
	if g.Sha != "SHA-256" {
		return skip(g.Sha)
	}
	var jwk map[string]string
	if err := json.Unmarshal(g.KeyJwk, &jwk); err != nil {
		return rejected()
	}
	pk, _, sigLen, err := legacyKey(jwk)
	sig := wpHex(tc.Sig)
	if err != nil || len(sig) != sigLen {
		return rejected()
	}
	digest := sha256.Sum256(wpHex(tc.Msg))
	return verdict(rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], sig) == nil)
}

// ---- HKDF ------------------------------------------------------------------------------------

func hkdfRun(h func() hash.Hash) wpRunner {
	return wpRunner{run: func(_ *wpGroup, tc *wpCase) wpOutcome {
		okm, err := hkdf.Key(h, wpHex(tc.Ikm), wpHex(tc.Salt), string(wpHex(tc.Info)), tc.Size)
		return computed(okm, err, wpHex(tc.Okm))
	}}
}

// ---- the runner ------------------------------------------------------------------------------

func TestWycheproof(t *testing.T) {
	files := map[string]wpRunner{
		"mlkem_768_test":                       mlkemDecaps(768),
		"mlkem_768_encaps_test":                mlkemEncaps(768),
		"mlkem_768_keygen_seed_test":           mlkemKeygen(768),
		"mlkem_768_semi_expanded_decaps_test":  mlkemSemi(768),
		"mlkem_1024_test":                      mlkemDecaps(1024),
		"mlkem_1024_encaps_test":               mlkemEncaps(1024),
		"mlkem_1024_keygen_seed_test":          mlkemKeygen(1024),
		"mlkem_1024_semi_expanded_decaps_test": mlkemSemi(1024),
		"mldsa_44_verify_test":                 mldsaVerify(44),
		"mldsa_65_verify_test":                 mldsaVerify(65),
		"mldsa_87_verify_test":                 mldsaVerify(87),
		"x25519_test":                          {run: x25519Run, allow: x25519Allow},
		"ed25519_test":                         {run: ed25519Run, allow: ed25519Allow},
		"aes_gcm_test":                         {run: aesGCMRun},
		"ecdh_secp384r1_test":                  {run: ecdhRun, allow: ecdhAllow},
		"ecdsa_secp384r1_sha512_p1363_test":    {run: ecdsaP384Run},
		"ecdsa_secp256r1_sha256_p1363_test":    {run: ecdsaP256Run},
		"hkdf_sha256_test":                     hkdfRun(sha256.New),
		"hkdf_sha384_test":                     hkdfRun(sha512.New384),
		"rsa_signature_2048_sha256_test":       {run: rsaRun, allow: rsaAllow},
		"rsa_signature_3072_sha256_test":       {run: rsaRun, allow: rsaAllow},
		"rsa_signature_4096_sha256_test":       {run: rsaRun, allow: rsaAllow},
		"rsa_signature_8192_sha256_test":       {run: rsaRun, allow: rsaAllow},
	}
	if fixedXWing == nil || fixedCNSAKey == nil || fixedXSk == nil || fixedCtX == nil {
		t.Fatal("wycheproof: fixed keys failed to build")
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var man struct {
		Files map[string]string `json:"files"`
	}
	if b, err := os.ReadFile(filepath.Join(wpDir, "MANIFEST.json")); err != nil || json.Unmarshal(b, &man) != nil {
		t.Fatal("wycheproof: cannot read MANIFEST.json")
	}
	vendored := make([]string, 0, len(man.Files))
	for n := range man.Files {
		vendored = append(vendored, n)
	}
	sort.Strings(vendored)
	if !slices.Equal(names, vendored) {
		t.Fatalf("wycheproof: runner covers %v but MANIFEST.json lists %v", names, vendored)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) { wpRunFile(t, name, files[name]) })
	}
}
