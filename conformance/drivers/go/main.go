// Command go is the conformance matrix driver for the Go SDK (conformance/matrix.mjs builds and
// runs it).
//
//	driver produce JOB.json   keygen + seal + sign every job input
//	driver consume JOB.json   open + verify every job task, write results
//	driver issue JOB.json     create a token keyset, issue every job token
//	driver batch CONFIG.json  differential fuzzing (conformance/diff.mjs): JSON lines on stdin/stdout
//
// The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
// public SDK surface; it never judges results (the orchestrator does).
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"time"
	"unicode/utf16"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
	"github.com/Motiontic/pqs/packages/go/sign"
	"github.com/Motiontic/pqs/packages/go/tokens"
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
	if len(os.Args) != 3 || (os.Args[1] != "produce" && os.Args[1] != "consume" && os.Args[1] != "issue" && os.Args[1] != "batch") {
		fmt.Fprintln(os.Stderr, "usage: driver produce|consume|issue|batch JOB.json")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[2])
	if err != nil {
		die(err)
	}
	switch os.Args[1] {
	case "issue":
		err = issue(b)
	case "batch":
		err = batch(b)
	default:
		var j job
		if err := json.Unmarshal(b, &j); err != nil {
			die(err)
		}
		if os.Args[1] == "produce" {
			err = produce(&j)
		} else {
			err = consume(&j)
		}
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

// issue: differential fuzzer setup (conformance/diff.mjs): a token keyset and one token per claims set.
func issue(b []byte) error {
	var j struct {
		Keysets struct {
			TokenPrivate string `json:"token_private"`
			TokenPublic  string `json:"token_public"`
		} `json:"keysets"`
		Now    int64 `json:"now"`
		Tokens []struct {
			Claims json.RawMessage `json:"claims"`
			Out    string          `json:"out"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	ks, err := keyset.Create(keyset.Token)
	if err != nil {
		return err
	}
	if err := writeKeysets(ks, j.Keysets.TokenPrivate, j.Keysets.TokenPublic); err != nil {
		return err
	}
	priv, err := keyset.LoadFile(j.Keysets.TokenPrivate)
	if err != nil {
		return err
	}
	for _, t := range j.Tokens {
		dec := json.NewDecoder(bytes.NewReader(t.Claims))
		dec.UseNumber()
		var c tokens.Claims
		if err := dec.Decode(&c); err != nil {
			return err
		}
		tok, err := tokens.Issue(priv, c, &tokens.IssueOptions{Now: time.Unix(j.Now, 0)})
		if err != nil {
			return err
		}
		if err := os.WriteFile(t.Out, []byte(tok), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Batch mode (protocol in conformance/README.md): one JSON request per stdin line, one JSON result
// per stdout line, in order. The driver reports; the orchestrator judges.
type batchConfig struct {
	Keysets map[string]struct {
		Seal string `json:"seal"`
		Sign string `json:"sign"`
	} `json:"keysets"`
	Token string `json:"token"`
	Iss   string `json:"iss"`
	Aud   string `json:"aud"`
	Now   int64  `json:"now"`
}

type batchReq struct {
	Op    string `json:"op"`
	Suite string `json:"suite"`
	Text  bool   `json:"text"`
	Data  string `json:"data"`
	Msg   string `json:"msg"`
}

type batchRes struct {
	R   string `json:"r"`
	H   string `json:"h,omitempty"`
	E   string `json:"e,omitempty"`
	Cls string `json:"cls,omitempty"`
	Msg string `json:"msg,omitempty"`
}

var expected = map[string]struct {
	err  error
	name string
}{
	"open":   {pql.ErrOpen, "open-error"},
	"verify": {pql.ErrVerify, "verify-error"},
	"check":  {pql.ErrVerify, "verify-error"},
	"load":   {pql.ErrKeyset, "keyset-error"},
}

func batch(b []byte) error {
	var cfg batchConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	load := func(p string) (*keyset.Keyset, error) {
		if p == "" {
			return nil, nil
		}
		return keyset.LoadFile(p)
	}
	type pair struct{ seal, sign *keyset.Keyset }
	kss := map[string]pair{}
	for suite, f := range cfg.Keysets {
		se, err := load(f.Seal)
		if err != nil {
			return err
		}
		si, err := load(f.Sign)
		if err != nil {
			return err
		}
		kss[suite] = pair{se, si}
	}
	tok, err := load(cfg.Token)
	if err != nil {
		return err
	}
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriter(os.Stdout)
	for {
		line, rerr := in.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var q batchReq
			if err := json.Unmarshal(line, &q); err != nil {
				return err
			}
			res := run1(&q, kss[q.Suite].seal, kss[q.Suite].sign, tok, &cfg)
			rb, _ := json.Marshal(res)
			out.Write(append(rb, '\n'))
			if in.Buffered() == 0 {
				if err := out.Flush(); err != nil {
					return err
				}
			}
		}
		if rerr == io.EOF {
			return out.Flush()
		}
		if rerr != nil {
			return rerr
		}
	}
}

// run1 runs one input; a panic is reported as an unexpected error ("other"), never a crash.
func run1(q *batchReq, sealKs, signKs, tok *keyset.Keyset, cfg *batchConfig) (res batchRes) {
	defer func() {
		if p := recover(); p != nil {
			res = batchRes{R: "reject", E: "other", Cls: "panic", Msg: fmt.Sprint(p)}
		}
	}()
	h, err := op1(q, sealKs, signKs, tok, cfg)
	if err == nil {
		return batchRes{R: "accept", H: h}
	}
	want, ok := expected[q.Op]
	if ok && errors.Is(err, want.err) {
		return batchRes{R: "reject", E: want.name, Cls: reflect.TypeOf(err).String()}
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return batchRes{R: "reject", E: "other", Cls: reflect.TypeOf(err).String(), Msg: msg}
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func op1(q *batchReq, sealKs, signKs, tok *keyset.Keyset, cfg *batchConfig) (string, error) {
	data, err := base64.StdEncoding.DecodeString(q.Data)
	if err != nil {
		return "", fmt.Errorf("driver: bad data: %v", err)
	}
	need := func(k *keyset.Keyset) error {
		if k == nil {
			return errors.New("driver: no keyset for this input")
		}
		return nil
	}
	switch q.Op {
	case "open":
		if err := need(sealKs); err != nil {
			return "", err
		}
		var pt []byte
		if q.Text {
			pt, err = seal.OpenText(sealKs, string(data))
		} else {
			pt, err = seal.Open(sealKs, data)
		}
		if err != nil {
			return "", err
		}
		return sha(pt), nil
	case "verify":
		if err := need(signKs); err != nil {
			return "", err
		}
		msg, err := base64.StdEncoding.DecodeString(q.Msg)
		if err != nil {
			return "", fmt.Errorf("driver: bad msg: %v", err)
		}
		if q.Text {
			err = sign.VerifyText(signKs, msg, string(data))
		} else {
			err = sign.Verify(signKs, msg, data)
		}
		return "", err
	case "check":
		if err := need(tok); err != nil {
			return "", err
		}
		c, err := tokens.Check(tok, string(data), tokens.CheckOptions{Iss: cfg.Iss, Aud: cfg.Aud, Now: time.Unix(cfg.Now, 0)})
		if err != nil {
			return "", err
		}
		s, err := canon(map[string]any(c))
		if err != nil {
			return "", err
		}
		return sha([]byte(s)), nil
	case "load":
		k, err := keyset.Load(data)
		if err != nil {
			return "", err
		}
		keys := make([]any, 0, len(k.Keys))
		for _, x := range k.Keys {
			// created as YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ, so the SDKs must agree on the instant.
			created := x.Created.UTC().Format("2006-01-02T15:04:05.000000000Z")
			keys = append(keys, map[string]any{"kid": x.KidHex(), "suite": x.Suite.String(), "status": string(x.Status), "created": created, "secret": x.HasSecret()})
		}
		s, err := canon(map[string]any{"purpose": string(k.Purpose), "keys": keys})
		if err != nil {
			return "", err
		}
		return sha([]byte(s)), nil
	}
	return "", fmt.Errorf("driver: unknown op %q", q.Op)
}

// canon is canonical JSON: sorted keys (code point order), no spaces, non-ASCII and controls as
// \uXXXX (UTF-16 escapes, like Python's json.dumps(ensure_ascii=True)). Integers are written in
// decimal; other numbers keep their JSON text.
func canon(v any) (string, error) {
	var o bytes.Buffer
	var w func(v any) error
	w = func(v any) error {
		switch x := v.(type) {
		case nil:
			o.WriteString("null")
		case bool:
			o.WriteString(strconv.FormatBool(x))
		case json.Number:
			if i, err := x.Int64(); err == nil {
				o.WriteString(strconv.FormatInt(i, 10))
			} else {
				o.WriteString(x.String())
			}
		case float64:
			o.WriteString(strconv.FormatFloat(x, 'f', -1, 64))
		case string:
			o.WriteByte('"')
			for _, r := range x {
				switch {
				case r == '"':
					o.WriteString(`\"`)
				case r == '\\':
					o.WriteString(`\\`)
				case r == '\n':
					o.WriteString(`\n`)
				case r == '\r':
					o.WriteString(`\r`)
				case r == '\t':
					o.WriteString(`\t`)
				case r == '\b':
					o.WriteString(`\b`)
				case r == '\f':
					o.WriteString(`\f`)
				case r < 0x20 || r > 0x7e:
					if r > 0xffff {
						a, b := utf16.EncodeRune(r)
						fmt.Fprintf(&o, `\u%04x\u%04x`, a, b)
					} else {
						fmt.Fprintf(&o, `\u%04x`, r)
					}
				default:
					o.WriteRune(r)
				}
			}
			o.WriteByte('"')
		case []any:
			o.WriteByte('[')
			for i, e := range x {
				if i > 0 {
					o.WriteByte(',')
				}
				if err := w(e); err != nil {
					return err
				}
			}
			o.WriteByte(']')
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys) // byte order of UTF-8 = code point order
			o.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					o.WriteByte(',')
				}
				if err := w(k); err != nil {
					return err
				}
				o.WriteByte(':')
				if err := w(x[k]); err != nil {
					return err
				}
			}
			o.WriteByte('}')
		default:
			return fmt.Errorf("canon: unsupported %T", v)
		}
		return nil
	}
	if err := w(v); err != nil {
		return "", err
	}
	return o.String(), nil
}
