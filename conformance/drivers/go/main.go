// Command go is the conformance matrix driver for the Go SDK (conformance/matrix.mjs builds and
// runs it).
//
//	driver produce JOB.json   keygen + seal + sign every job input
//	driver consume JOB.json   open + verify every job task, write results
//
// The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
// public SDK surface; it never judges results (the orchestrator does).
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
)

type keysets struct {
	SealPrivate string `json:"seal_private"`
	SealPublic  string `json:"seal_public"`
	SignPrivate string `json:"sign_private"`
	SignPublic  string `json:"sign_public"`
}

type produceCase struct {
	Input   string `json:"input"`
	OutBin  string `json:"out_bin"`
	OutText string `json:"out_text"`
}

type openTask struct {
	Envelope string `json:"envelope"`
	Text     bool   `json:"text"`
}

type verifyTask struct {
	Signature string `json:"signature"`
	Message   string `json:"message"`
	Text      bool   `json:"text"`
}

type job struct {
	Suite   string        `json:"suite"` // "PQL-DEFAULT" (or absent), "PQL-HIGH", "PQL-CNSA"
	Keysets keysets       `json:"keysets"`
	Seal    []produceCase `json:"seal"`
	Sign    []produceCase `json:"sign"`
	Open    []openTask    `json:"open"`
	Verify  []verifyTask  `json:"verify"`
	Results string        `json:"results"`
}

type result struct {
	OK        bool   `json:"ok"`
	Plaintext string `json:"plaintext"`
	Error     string `json:"error,omitempty"`
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "produce" && os.Args[1] != "consume") {
		fmt.Fprintln(os.Stderr, "usage: driver produce|consume JOB.json")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[2])
	if err != nil {
		die(err)
	}
	var j job
	if err := json.Unmarshal(b, &j); err != nil {
		die(err)
	}
	if os.Args[1] == "produce" {
		err = produce(&j)
	} else {
		err = consume(&j)
	}
	if err != nil {
		die(err)
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "go driver:", err)
	os.Exit(1)
}

func writeKeysets(ks *keyset.Keyset, private, public string) error {
	priv, err := keyset.MarshalSecret(ks) // Marshal writes only the public form
	if err != nil {
		return err
	}
	if err := os.WriteFile(private, priv, 0o600); err != nil {
		return err
	}
	pub, err := keyset.Marshal(keyset.Public(ks))
	if err != nil {
		return err
	}
	return os.WriteFile(public, pub, 0o644)
}

func produce(j *job) error {
	name := j.Suite
	if name == "" {
		name = "PQL-DEFAULT"
	}
	suite, err := keyset.ParseSuite(name)
	if err != nil {
		return err
	}
	sealKs, err := keyset.Create(keyset.Seal, keyset.WithSuite(suite))
	if err != nil {
		return err
	}
	signKs, err := keyset.Create(keyset.Sign, keyset.WithSuite(suite))
	if err != nil {
		return err
	}
	if err := writeKeysets(sealKs, j.Keysets.SealPrivate, j.Keysets.SealPublic); err != nil {
		return err
	}
	if err := writeKeysets(signKs, j.Keysets.SignPrivate, j.Keysets.SignPublic); err != nil {
		return err
	}
	// Seal with the public (encrypt-only) keyset as reloaded from its file, like a real sender.
	sealPub, err := keyset.LoadFile(j.Keysets.SealPublic)
	if err != nil {
		return err
	}
	for _, c := range j.Seal {
		pt, err := os.ReadFile(c.Input)
		if err != nil {
			return err
		}
		env, err := seal.Seal(sealPub, pt)
		if err != nil {
			return err
		}
		if err := os.WriteFile(c.OutBin, env, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(c.OutText, []byte(seal.Encode(env)), 0o644); err != nil {
			return err
		}
	}
	signPriv, err := keyset.LoadFile(j.Keysets.SignPrivate)
	if err != nil {
		return err
	}
	for _, c := range j.Sign {
		msg, err := os.ReadFile(c.Input)
		if err != nil {
			return err
		}
		sig, err := sign.Sign(signPriv, msg)
		if err != nil {
			return err
		}
		if err := os.WriteFile(c.OutBin, sig, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(c.OutText, []byte(sign.Encode(sig)), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func consume(j *job) error {
	sealPriv, err := keyset.LoadFile(j.Keysets.SealPrivate)
	if err != nil {
		return err
	}
	signPub, err := keyset.LoadFile(j.Keysets.SignPublic)
	if err != nil {
		return err
	}
	out := struct {
		Open   []result `json:"open"`
		Verify []result `json:"verify"`
	}{Open: []result{}, Verify: []result{}}
	for _, t := range j.Open {
		raw, err := os.ReadFile(t.Envelope)
		if err != nil {
			return err
		}
		var pt []byte
		if t.Text {
			pt, err = seal.OpenText(sealPriv, string(raw))
		} else {
			pt, err = seal.Open(sealPriv, raw)
		}
		if err != nil {
			out.Open = append(out.Open, result{Error: err.Error()})
			continue
		}
		out.Open = append(out.Open, result{OK: true, Plaintext: base64.StdEncoding.EncodeToString(pt)})
	}
	for _, t := range j.Verify {
		raw, err := os.ReadFile(t.Signature)
		if err != nil {
			return err
		}
		msg, err := os.ReadFile(t.Message)
		if err != nil {
			return err
		}
		if t.Text {
			err = sign.VerifyText(signPub, msg, string(raw))
		} else {
			err = sign.Verify(signPub, msg, raw)
		}
		if err != nil {
			out.Verify = append(out.Verify, result{Error: err.Error()})
			continue
		}
		out.Verify = append(out.Verify, result{OK: true})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return os.WriteFile(j.Results, b, 0o644)
}
