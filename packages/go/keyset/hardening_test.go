package keyset

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/fips"
	"github.com/Motiontic/pqs/packages/go/internal/fipstest"
)

// Marshal writes the public form even for a private keyset; MarshalSecret writes the secrets and
// refuses a public keyset.
func TestMarshalIsPublicUnlessSecret(t *testing.T) {
	ks := mustCreate(t, Sign)
	pub, err := Marshal(ks)
	if err != nil || bytes.Contains(pub, []byte(`"secret"`)) {
		t.Fatalf("Marshal(private) wrote a secret or failed: %v", err)
	}
	if l, err := Load(pub); err != nil || l.IsPrivate() {
		t.Fatalf("Marshal output does not load as public: %v", err)
	}
	priv, err := MarshalSecret(ks)
	if err != nil || bytes.Count(priv, []byte(`"secret"`)) != 1 {
		t.Fatalf("MarshalSecret: %v", err)
	}
	if l, err := Load(priv); err != nil || !l.IsPrivate() {
		t.Fatalf("MarshalSecret output does not load as private: %v", err)
	}
	if _, err := MarshalSecret(Public(ks)); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("MarshalSecret(public): want ErrKeyset, got %v", err)
	}
	if _, err := MarshalSecret(nil); !errors.Is(err, pql.ErrKeyset) {
		t.Fatalf("MarshalSecret(nil): %v", err)
	}
}

// Add without WithSuite keeps the primary key's suite, never PQL-DEFAULT.
func TestAddKeepsPrimarySuite(t *testing.T) {
	for _, c := range []struct {
		p Purpose
		s Suite
	}{{Sign, SuiteHigh}, {Sign, SuiteCNSA}, {Seal, SuiteHigh}, {Seal, SuiteCNSA}} {
		t.Run(string(c.p)+"/"+c.s.String(), func(t *testing.T) {
			if c.p == Seal {
				fipstest.SkipSeal(t, c.s)
			}
			ks, err := Create(c.p, WithSuite(c.s))
			if err != nil {
				t.Fatal(err)
			}
			kid, err := Add(ks)
			if err != nil {
				t.Fatal(err)
			}
			if got := ks.FindHex(kid).Suite; got != c.s {
				t.Fatalf("Add without suite made %s, want %s", got, c.s)
			}
			// After promoting a key of another suite, Add follows the new primary.
			other := SuiteDefault
			if c.p == Seal {
				other = SuiteCNSA
				if c.s == SuiteCNSA {
					return
				}
			}
			k2, err := Add(ks, WithSuite(other))
			if err != nil {
				t.Fatal(err)
			}
			if err := Promote(ks, k2); err != nil {
				t.Fatal(err)
			}
			k3, err := Add(ks)
			if err != nil || ks.FindHex(k3).Suite != other {
				t.Fatalf("Add after promote: %v", err)
			}
		})
	}
}

// One strict load rule, the same in every SDK (found by the differential fuzzer).
func TestLoadStrictRules(t *testing.T) {
	good := mustMarshal(t, mustCreate(t, Sign))
	if _, err := Load(good); err != nil {
		t.Fatal(err)
	}
	created := func(v string) []byte {
		return edit(t, good, func(m map[string]any) { key0(m)["created"] = v })
	}
	replace := func(old, new string) []byte {
		if !bytes.Contains(good, []byte(old)) {
			t.Fatalf("fixture has no %q", old)
		}
		return bytes.Replace(good, []byte(old), []byte(new), 1)
	}
	bad := map[string][]byte{
		// 1. no byte order mark
		"bom": append([]byte("\xEF\xBB\xBF"), good...),
		// 2. member names are exact and case-sensitive
		"Purpose":      replace(`"purpose"`, `"Purpose"`),
		"KEYS":         replace(`"keys"`, `"KEYS"`),
		"PQL_KEYSET":   replace(`"pql_keyset"`, `"PQL_KEYSET"`),
		"Kid":          replace(`"kid"`, `"Kid"`),
		"Secret":       replace(`"secret"`, `"Secret"`),
		"Kid null dup": replace(`"kid"`, `"Kid": null, "kid"`),
		"PURPOSE dup":  replace(`"purpose"`, `"PURPOSE": "seal", "purpose"`),
		// 3. pql_keyset is the integer literal 0
		"version 0.0":   replace(`"pql_keyset": 0`, `"pql_keyset": 0.0`),
		"version 0e0":   replace(`"pql_keyset": 0`, `"pql_keyset": 0e0`),
		"version -0":    replace(`"pql_keyset": 0`, `"pql_keyset": -0`),
		"version \"0\"": replace(`"pql_keyset": 0`, `"pql_keyset": "0"`),
		"version null":  replace(`"pql_keyset": 0`, `"pql_keyset": null`),
		// 4. created: YYYY-MM-DDTHH:MM:SS[.1-9 digits]Z and a real date
		"created lowercase t": created("2026-12-03t16:00:00Z"),
		"created lowercase z": created("2026-12-03T16:00:00z"),
		"created offset":      created("2026-12-03T16:00:00+00:00"),
		"created 10 digits":   created("2026-12-03T16:00:00.0123456789Z"),
		"created empty frac":  created("2026-12-03T16:00:00.Z"),
		"created no seconds":  created("2026-12-03T16:00Z"),
		"created month 13":    created("2026-13-03T16:00:00Z"),
		"created Feb 30":      created("2026-02-30T16:00:00Z"),
		"created Feb 29 2026": created("2026-02-29T16:00:00Z"),
		"created Feb 29 2100": created("2100-02-29T16:00:00Z"),
		"created hour 24":     created("2026-12-03T24:00:00Z"),
		"created minute 60":   created("2026-12-03T16:60:00Z"),
		"created second 60":   created("2026-12-03T16:00:60Z"),
		"created day 00":      created("2026-12-00T16:00:00Z"),
		"created space":       created("2026-12-03 16:00:00Z"),
		"created short year":  created("226-12-03T16:00:00Z"),
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(b); !errors.Is(err, pql.ErrKeyset) {
				t.Fatalf("want ErrKeyset, got %v", err)
			}
		})
	}
	// 5. mixed public and private keys
	mixed := mustCreate(t, Sign)
	if _, err := Add(mixed); err != nil {
		t.Fatal(err)
	}
	mb := edit(t, mustMarshal(t, mixed), func(m map[string]any) { delete(key0(m), "secret") })
	if _, err := Load(mb); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "mixed") {
		t.Fatalf("mixed: %v", err)
	}
	for _, ok := range []string{"2024-02-29T00:00:00Z", "2000-02-29T23:59:59Z", "2026-12-03T16:00:00.5Z", "2026-12-03T16:00:00.123456789Z"} {
		if _, err := Load(created(ok)); err != nil {
			t.Errorf("created %s: %v", ok, err)
		}
	}
}

// spec/keyset.md section 4.1, second round (the same in every SDK): duplicate member names at any
// depth, invalid UTF-8, null member values and year 0000 are all refused.
func TestLoadStrictRules2(t *testing.T) {
	ks := mustCreate(t, Sign)
	if _, err := Add(ks); err != nil {
		t.Fatal(err)
	}
	good := mustMarshal(t, ks) // private: has "secret"
	pubGood := mustMarshal(t, Public(ks))
	replace := func(b []byte, old, new string) []byte {
		if !bytes.Contains(b, []byte(old)) {
			t.Fatalf("fixture has no %q", old)
		}
		return bytes.Replace(b, []byte(old), []byte(new), 1)
	}
	kid0 := ks.Keys[0].KidHex()
	bad := map[string][]byte{
		"dup purpose, same value":   replace(good, `"purpose": "sign"`, `"purpose": "sign", "purpose": "sign"`),
		"dup purpose, other first":  replace(good, `"purpose": "sign"`, `"purpose": "seal", "purpose": "sign"`),
		"dup purpose, number first": replace(good, `"purpose": "sign"`, `"purpose": 1, "purpose": "sign"`),
		"dup pql_keyset":            replace(good, `"pql_keyset": 0`, `"pql_keyset": 0, "pql_keyset": 0`),
		"dup keys":                  replace(good, `"keys": [`, `"keys": [], "keys": [`),
		"dup kid in a key":          replace(good, `"kid": "`+kid0+`"`, `"kid": "`+kid0+`", "kid": "`+kid0+`"`),
		"dup secret in a key":       replace(good, `"secret": "`, `"secret": "x", "secret": "`),
		"dup with invalid utf-8":    replace(good, `"purpose": "sign"`, "\"purpose\": \"\xff\", \"purpose\": \"sign\""),
		"invalid utf-8 in a value":  replace(good, `"status": "primary"`, "\"status\": \"primary\xc3\""),
		"invalid utf-8 overlong":    replace(good, `"purpose": "sign"`, "\"purpose\": \"sign\xc0\xaf\""),
		"null secret":               replace(pubGood, `"public": "`, `"secret": null, "public": "`),
		"null purpose":              replace(good, `"purpose": "sign"`, `"purpose": null`),
		"null pql_keyset":           replace(good, `"pql_keyset": 0`, `"pql_keyset": null`),
		"null keys":                 replace(good, `"keys": [`, `"keys": null, "x": [`),
		"null created":              replace(good, `"status": "primary"`, `"status": "primary", "created": null`),
		"created year 0000":         edit(t, good, func(m map[string]any) { key0(m)["created"] = "0000-01-01T00:00:00Z" }),
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(b); !errors.Is(err, pql.ErrKeyset) {
				t.Fatalf("want ErrKeyset, got %v", err)
			}
		})
	}
	// "secret": null used to load as a public key in Go only.
	if _, err := Load(replace(pubGood, `"public": "`, `"secret": null, "public": "`)); err == nil || !strings.Contains(err.Error(), "null") {
		t.Fatalf("null secret: %v", err)
	}
	if _, err := Load(replace(good, `"purpose": "sign"`, `"purpose": 1, "purpose": "sign"`)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate purpose: %v", err)
	}
	// The same names in different objects are not duplicates; year 0001 and 9999 load.
	for _, y := range []string{"0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z"} {
		if _, err := Load(edit(t, good, func(m map[string]any) { key0(m)["created"] = y })); err != nil {
			t.Errorf("created %s: %v", y, err)
		}
	}
	if _, err := Load(good); err != nil {
		t.Fatal(err)
	}
}

// FIPS mode: seal keysets accept only PQL-CNSA on create and add; sign and token are unchanged.
func TestFIPSKeysets(t *testing.T) {
	fipstest.SkipUnlessFIPS(t)
	for _, s := range []Suite{SuiteDefault, SuiteHigh} {
		_, err := Create(Seal, WithSuite(s))
		if !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
			t.Errorf("create seal %s: %v", s, err)
		}
	}
	if _, err := Create(Seal); err == nil {
		t.Error("create seal with the default suite succeeded in FIPS mode")
	}
	ks, err := Create(Seal, WithSuite(SuiteCNSA))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []Suite{SuiteDefault, SuiteHigh} {
		if _, err := Add(ks, WithSuite(s)); !errors.Is(err, pql.ErrKeyset) || !strings.Contains(err.Error(), "FIPS mode") {
			t.Errorf("add seal %s: %v", s, err)
		}
	}
	if kid, err := Add(ks); err != nil || ks.FindHex(kid).Suite != SuiteCNSA {
		t.Fatalf("add to a CNSA seal keyset: %v", err)
	}
	for _, p := range []Purpose{Sign, Token} {
		if _, err := Create(p); err != nil {
			t.Errorf("create %s in FIPS mode: %v", p, err)
		}
	}
	for _, s := range []Suite{SuiteHigh, SuiteCNSA} {
		if _, err := Create(Sign, WithSuite(s)); err != nil {
			t.Errorf("create sign %s in FIPS mode: %v", s, err)
		}
	}
	if !fips.Enabled() {
		t.Fatal("unreachable")
	}
}
