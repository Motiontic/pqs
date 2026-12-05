package keyset

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
)

func mustCreate(t *testing.T, p Purpose) *Keyset {
	t.Helper()
	if p == Seal {
		fipstest.SkipDefaultSeal(t)
	}
	ks, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// mustMarshal writes the private file for a private keyset and the public file otherwise.
func mustMarshal(t *testing.T, ks *Keyset) []byte {
	t.Helper()
	marshal := Marshal
	if ks.IsPrivate() {
		marshal = MarshalSecret
	}
	b, err := marshal(ks)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCreateLoadRoundTrip(t *testing.T) {
	for _, p := range []Purpose{Seal, Sign, Token} {
		t.Run(string(p), func(t *testing.T) {
			ks := mustCreate(t, p)
			if len(ks.Keys) != 1 || ks.Primary() == nil || !ks.IsPrivate() {
				t.Fatal("create: want one private primary key")
			}
			b := mustMarshal(t, ks)
			ks2, err := Load(b)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if !bytes.Equal(mustMarshal(t, ks2), b) {
				t.Fatal("marshal(load(x)) != x")
			}
			pub := mustMarshal(t, Public(ks))
			if bytes.Contains(pub, []byte(`"secret"`)) {
				t.Fatal("public keyset leaks secret")
			}
			pks, err := Load(pub)
			if err != nil || pks.IsPrivate() || pks.Primary().KidHex() != ks.Primary().KidHex() {
				t.Fatalf("public load: %v", err)
			}
			if !ks.IsPrivate() {
				t.Fatal("Public() mutated the original keyset")
			}
		})
	}
}

func TestAddPromoteRetire(t *testing.T) {
	ks := mustCreate(t, Sign)
	first := ks.Primary().KidHex()
	kid, err := Add(ks)
	if err != nil {
		t.Fatal(err)
	}
	if ks.FindHex(kid).Status != Active {
		t.Fatal("added key must be active")
	}
	if err := Promote(ks, kid); err != nil {
		t.Fatal(err)
	}
	if ks.Primary().KidHex() != kid || ks.FindHex(first).Status != Active {
		t.Fatal("promote: new primary / old primary active")
	}
	if err := Retire(ks, kid); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("retiring the primary must fail, got %v", err)
	}
	if err := Retire(ks, first); err != nil || ks.FindHex(first).Status != Retired {
		t.Fatalf("retire: %v", err)
	}
	for _, bad := range []string{"", "00", "zz", strings.Repeat("0", 16), strings.ToUpper(first)} {
		if err := Promote(ks, bad); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("promote %q: want ErrKeyset, got %v", bad, err)
		}
	}
	if _, err := Load(mustMarshal(t, ks)); err != nil {
		t.Fatalf("reload after ops: %v", err)
	}
	if _, err := Add(Public(ks)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("add to public keyset must fail, got %v", err)
	}
	if _, err := ParsePurpose("tls"); !errors.Is(err, pql.ErrKeyset) {
		t.Fatal("unknown purpose accepted")
	}
}

// edit loads a marshalled keyset as generic JSON, applies f and re-encodes it.
func edit(t *testing.T, b []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func key0(m map[string]any) map[string]any { return m["keys"].([]any)[0].(map[string]any) }

func TestLoadRejects(t *testing.T) {
	base := mustCreate(t, Sign) // sign: the same file rules, and allowed in FIPS mode
	if _, err := Add(base); err != nil {
		t.Fatal(err)
	}
	good := mustMarshal(t, base)
	other := mustMarshal(t, mustCreate(t, Sign))
	cnsaSeal, err := Create(Seal, WithSuite(SuiteCNSA))
	if err != nil {
		t.Fatal(err)
	}
	sealB := mustMarshal(t, cnsaSeal)
	cases := map[string][]byte{
		"empty":             nil,
		"not json":          []byte("pql"),
		"trailing data":     append(append([]byte{}, good...), []byte("{}")...),
		"missing version":   edit(t, good, func(m map[string]any) { delete(m, "pql_keyset") }),
		"version 1":         edit(t, good, func(m map[string]any) { m["pql_keyset"] = 1 }),
		"unknown top field": edit(t, good, func(m map[string]any) { m["extra"] = true }),
		"unknown key field": edit(t, good, func(m map[string]any) { key0(m)["extra"] = true }),
		"unknown purpose":   edit(t, good, func(m map[string]any) { m["purpose"] = "tls" }),
		"purpose relabel":   edit(t, good, func(m map[string]any) { m["purpose"] = "token" }),
		"version 0.0":       bytes.Replace(good, []byte(`"pql_keyset": 0`), []byte(`"pql_keyset": 0.0`), 1),
		"no keys":           edit(t, good, func(m map[string]any) { m["keys"] = []any{} }),
		"legacy suite":      edit(t, good, func(m map[string]any) { key0(m)["suite"] = "PQL-LEGACY" }),
		"unknown suite":     edit(t, good, func(m map[string]any) { key0(m)["suite"] = "PQL-ULTRA" }),
		"lowercase suite":   edit(t, good, func(m map[string]any) { key0(m)["suite"] = "pql-default" }),
		"default as high":   edit(t, good, func(m map[string]any) { key0(m)["suite"] = "PQL-HIGH" }),
		"default as cnsa":   edit(t, good, func(m map[string]any) { key0(m)["suite"] = "PQL-CNSA" }),
		"unknown status":    edit(t, good, func(m map[string]any) { key0(m)["status"] = "destroyed" }),
		"zero primaries":    edit(t, good, func(m map[string]any) { key0(m)["status"] = "active" }),
		"two primaries": edit(t, good, func(m map[string]any) {
			m["keys"].([]any)[1].(map[string]any)["status"] = "primary"
		}),
		"duplicate kid": edit(t, good, func(m map[string]any) {
			ks := m["keys"].([]any)
			c := map[string]any{}
			for k, v := range ks[0].(map[string]any) {
				c[k] = v
			}
			c["status"] = "active"
			m["keys"] = append(ks, c)
		}),
		"kid mismatch":   edit(t, good, func(m map[string]any) { key0(m)["kid"] = "0000000000000000" }),
		"kid uppercase":  edit(t, good, func(m map[string]any) { key0(m)["kid"] = strings.ToUpper(key0(m)["kid"].(string)) }),
		"bad created":    edit(t, good, func(m map[string]any) { key0(m)["created"] = "yesterday" }),
		"padded public":  edit(t, good, func(m map[string]any) { key0(m)["public"] = key0(m)["public"].(string) + "=" }),
		"bad secret b64": edit(t, good, func(m map[string]any) { key0(m)["secret"] = "!!" }),
		"short secret":   edit(t, good, func(m map[string]any) { key0(m)["secret"] = "AAAA" }),
		"public from another key": edit(t, good, func(m map[string]any) {
			var o map[string]any
			_ = json.Unmarshal(other, &o)
			key0(m)["public"] = key0(o)["public"]
		}),
		"secret from another key": edit(t, good, func(m map[string]any) {
			var o map[string]any
			_ = json.Unmarshal(other, &o)
			key0(m)["secret"] = key0(o)["secret"]
		}),
		"mixed public and private": edit(t, good, func(m map[string]any) { delete(key0(m), "secret") }),
		"seal key labelled sign":   edit(t, sealB, func(m map[string]any) { m["purpose"] = "sign" }),
		"sign key labelled seal":   edit(t, good, func(m map[string]any) { m["purpose"] = "seal" }),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(b); !errors.Is(err, pql.ErrKeyset) {
				t.Fatalf("want ErrKeyset, got %v", err)
			}
		})
	}
}

// Every (purpose, suite) pair this SDK implements: create, marshal, load, public load.
func TestSuitesCreateLoad(t *testing.T) {
	for _, p := range []Purpose{Seal, Sign} {
		for _, s := range []Suite{SuiteDefault, SuiteHigh, SuiteCNSA} {
			t.Run(string(p)+"/"+s.String(), func(t *testing.T) {
				if p == Seal {
					fipstest.SkipSeal(t, s)
				}
				ks, err := Create(p, WithSuite(s))
				if err != nil {
					t.Fatal(err)
				}
				if ks.Primary().Suite != s {
					t.Fatalf("suite %s, want %s", ks.Primary().Suite, s)
				}
				b := mustMarshal(t, ks)
				if !bytes.Contains(b, []byte(`"suite": "`+s.String()+`"`)) {
					t.Fatal("suite not written")
				}
				ks2, err := Load(b)
				if err != nil || !bytes.Equal(mustMarshal(t, ks2), b) {
					t.Fatalf("load: %v", err)
				}
				pks, err := Load(mustMarshal(t, Public(ks)))
				if err != nil || pks.Primary().Suite != s || pks.Primary().KidHex() != ks.Primary().KidHex() {
					t.Fatalf("public load: %v", err)
				}
				// The kid includes the suite id: relabelling the key's suite is rejected.
				for _, other := range []Suite{SuiteDefault, SuiteHigh, SuiteCNSA} {
					if other == s {
						continue
					}
					relabel := edit(t, b, func(m map[string]any) { key0(m)["suite"] = other.String() })
					if _, err := Load(relabel); !errors.Is(err, pql.ErrKeyset) {
						t.Errorf("relabelled %s -> %s accepted: %v", s, other, err)
					}
				}
			})
		}
	}
}

// Token keysets exist only for PQL-DEFAULT in v0.1.
func TestTokenSuites(t *testing.T) {
	for _, s := range []Suite{SuiteHigh, SuiteCNSA, Suite(0x00FF)} {
		if _, err := Create(Token, WithSuite(s)); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("token %s: want ErrKeyset, got %v", s, err)
		}
	}
	ks := mustCreate(t, Token)
	if _, err := Add(ks, WithSuite(SuiteHigh)); !errors.Is(err, pql.ErrKeyset) || len(ks.Keys) != 1 {
		t.Fatalf("token add PQL-HIGH: want ErrKeyset, got %v", err)
	}
	for _, name := range []string{"PQL-HIGH", "PQL-CNSA", "PQL-DEFAULT"} {
		if _, err := ParseSuite(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"PQL-LEGACY", "", "pql-high"} {
		if _, err := ParseSuite(name); !errors.Is(err, pql.ErrKeyset) {
			t.Errorf("%q accepted", name)
		}
	}
}

// A keyset may mix suites: add a PQL-HIGH key to a PQL-DEFAULT keyset, promote it, keep the old
// key. The file round-trips with a suite per key.
func TestMixedSuites(t *testing.T) {
	ks := mustCreate(t, Seal)
	old := ks.Primary().KidHex()
	kid, err := Add(ks, WithSuite(SuiteHigh))
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := Add(ks, WithSuite(SuiteCNSA))
	if err != nil {
		t.Fatal(err)
	}
	if err := Promote(ks, kid); err != nil {
		t.Fatal(err)
	}
	ks2, err := Load(mustMarshal(t, ks))
	if err != nil {
		t.Fatal(err)
	}
	if ks2.Primary().Suite != SuiteHigh || ks2.FindHex(old).Suite != SuiteDefault || ks2.FindHex(cnsa).Suite != SuiteCNSA {
		t.Fatal("per-key suites lost on reload")
	}
	if _, err := Add(ks, WithSuite(Suite(0x00FF))); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("PQL-LEGACY add: want ErrKeyset, got %v", err)
	}
}
