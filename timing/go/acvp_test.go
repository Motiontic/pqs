// NIST ACVP vectors (FIPS 203 ML-KEM, FIPS 204 ML-DSA) through the Go standard library, the Go
// engine PQS wraps. Vendored subset: timing/acvp/acvp-subset.json (source URL inside).
//
// Engine coverage (gaps in timing/acvp/README.md):
//
//	ML-KEM keyGen (d || z -> ek)              yes (NewDecapsulationKey768/1024)
//	ML-KEM encapsulationKeyCheck             yes (NewEncapsulationKey768/1024 accepts / rejects)
//	ML-KEM decapsulation (expanded dk)       no: crypto/mlkem imports seeds only (gap)
//	ML-KEM encapsulation (ek, m -> c, k)     no derandomized Encapsulate; round trip instead
//	ML-DSA keyGen (seed -> pk)               yes
//	ML-DSA sigVer, external / pure, context  yes
package timing

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type acvp struct {
	MlkemKeygen []struct {
		Set      string
		TcID     int `json:"tcId"`
		D, Z, Ek string
	} `json:"mlkem_keygen"`
	MlkemEkCheck []struct {
		Set        string
		TcID       int `json:"tcId"`
		TestPassed bool
		Reason, Ek string
	} `json:"mlkem_ek_check"`
	MldsaKeygen []struct {
		Set      string
		TcID     int `json:"tcId"`
		Seed, Pk string
	} `json:"mldsa_keygen"`
	MldsaSigver []struct {
		Set                                     string
		TcID                                    int `json:"tcId"`
		TestPassed                              bool
		Reason, Pk, Message, Context, Signature string
	} `json:"mldsa_sigver"`
}

func loadACVP(t *testing.T) *acvp {
	t.Helper()
	b, err := os.ReadFile("../acvp/acvp-subset.json")
	if err != nil {
		t.Fatal(err)
	}
	var a acvp
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type kemKey interface {
	Encapsulate() (sharedKey, ciphertext []byte)
	Bytes() []byte
}

func mlkemFromSeed(set string, seed []byte) (ek []byte, decaps func([]byte) ([]byte, error), err error) {
	if set == "ML-KEM-768" {
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
}

func mlkemEK(set string, ek []byte) (kemKey, error) {
	if set == "ML-KEM-768" {
		return mlkem.NewEncapsulationKey768(ek)
	}
	return mlkem.NewEncapsulationKey1024(ek)
}

func dsaParams(set string) mldsa.Parameters {
	if set == "ML-DSA-65" {
		return mldsa.MLDSA65()
	}
	return mldsa.MLDSA87()
}

func TestACVPMLKEMKeyGen(t *testing.T) {
	for _, v := range loadACVP(t).MlkemKeygen {
		ek, decaps, err := mlkemFromSeed(v.Set, h(t, v.D+v.Z))
		if err != nil {
			t.Fatalf("%s tc%d: %v", v.Set, v.TcID, err)
		}
		if !strings.EqualFold(hex.EncodeToString(ek), v.Ek) {
			t.Fatalf("%s tc%d: ek mismatch", v.Set, v.TcID)
		}
		// Encapsulation round trip to the ACVP key.
		pub, err := mlkemEK(v.Set, h(t, v.Ek))
		if err != nil {
			t.Fatal(err)
		}
		ss, ct := pub.Encapsulate()
		got, err := decaps(ct)
		if err != nil || !bytes.Equal(got, ss) {
			t.Fatalf("%s tc%d: encaps round trip failed", v.Set, v.TcID)
		}
	}
}

func TestACVPMLKEMEncapsulationKeyCheck(t *testing.T) {
	for _, v := range loadACVP(t).MlkemEkCheck {
		_, err := mlkemEK(v.Set, h(t, v.Ek))
		if (err == nil) != v.TestPassed {
			t.Fatalf("%s tc%d (%s): accepted=%v", v.Set, v.TcID, v.Reason, err == nil)
		}
	}
}

func TestACVPMLDSAKeyGen(t *testing.T) {
	for _, v := range loadACVP(t).MldsaKeygen {
		sk, err := mldsa.NewPrivateKey(dsaParams(v.Set), h(t, v.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.EqualFold(hex.EncodeToString(sk.PublicKey().Bytes()), v.Pk) {
			t.Fatalf("%s tc%d: pk mismatch", v.Set, v.TcID)
		}
	}
}

func TestACVPMLDSASigVer(t *testing.T) {
	for _, v := range loadACVP(t).MldsaSigver {
		pk, err := mldsa.NewPublicKey(dsaParams(v.Set), h(t, v.Pk))
		if err != nil {
			t.Fatal(err)
		}
		err = mldsa.Verify(pk, h(t, v.Message), h(t, v.Signature), &mldsa.Options{Context: string(h(t, v.Context))})
		if (err == nil) != v.TestPassed {
			t.Fatalf("%s tc%d (%s): verified=%v", v.Set, v.TcID, v.Reason, err == nil)
		}
	}
}
