package tokens

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
)

const iss, aud = "https://login.test", "api.test"

var now = time.Unix(1_800_000_000, 0)

func newKS(t *testing.T) *keyset.Keyset {
	t.Helper()
	ks, err := keyset.Create(keyset.Purpose("token"))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func base() Claims { return Claims{"iss": iss, "sub": "u1", "aud": aud} }

func opts() CheckOptions { return CheckOptions{Iss: iss, Aud: aud, Now: now} }

func TestIssueCheck(t *testing.T) {
	ks := newKS(t)
	c := base()
	c["role"] = "admin"
	tok, err := Issue(ks, c, &IssueOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Check(ks, tok, opts())
	if err != nil {
		t.Fatal(err)
	}
	if got["iat"] != json.Number("1800000000") || got["exp"] != json.Number("1800000900") || got["role"] != "admin" || got["jti"] == "" {
		t.Fatalf("claims %v", got)
	}
	hb, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	want := `{"alg":"ML-DSA-65","kid":"` + core.B64(ks.Primary().Kid[:]) + `","typ":"JWT"}`
	if string(hb) != want {
		t.Fatalf("header %s", hb)
	}
	// Go int iat works, exp derived from it
	tok2, err := Issue(ks, Claims{"iss": iss, "sub": "u", "aud": []string{"x", aud}, "iat": 1_800_000_000, "exp": 1_800_000_010}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []int64{-60, 0, 69} {
		if _, err := Check(ks, tok2, CheckOptions{Iss: iss, Aud: aud, Now: now.Add(time.Duration(d) * time.Second)}); err != nil {
			t.Fatalf("skew %d: %v", d, err)
		}
	}
	for _, d := range []int64{-61, 70} {
		if _, err := Check(ks, tok2, CheckOptions{Iss: iss, Aud: aud, Now: now.Add(time.Duration(d) * time.Second)}); !errors.Is(err, pql.ErrVerify) {
			t.Fatalf("skew %d accepted", d)
		}
	}
}

func TestIssueRejects(t *testing.T) {
	ks := newKS(t)
	for _, c := range []Claims{nil, {"sub": "u", "aud": aud}, {"iss": iss, "sub": "u", "aud": aud, "exp": 1.5}, {"iss": iss, "sub": "u", "aud": []string{}}} {
		if _, err := Issue(ks, c, nil); err == nil {
			t.Errorf("issued %v", c)
		}
	}
	if _, err := Issue(ks.Public(), base(), nil); !errors.Is(err, pql.ErrKeyset) {
		t.Errorf("public keyset: %v", err)
	}
	sealKS, _ := keyset.Create(keyset.Purpose("seal"))
	if _, err := Issue(sealKS, base(), nil); !errors.Is(err, pql.ErrKeyset) {
		t.Errorf("seal keyset: %v", err)
	}
}

func TestCheckRejects(t *testing.T) {
	ks := newKS(t)
	tok, _ := Issue(ks, base(), &IssueOptions{Now: now})
	p := strings.Split(tok, ".")
	var claims map[string]any
	b, _ := core.UnB64(p[1])
	json.Unmarshal(b, &claims)
	claims["sub"] = "admin"
	eb, _ := json.Marshal(claims)
	hb, _ := core.UnB64(p[0])
	var h map[string]any
	json.Unmarshal(hb, &h)
	h["crit"] = []string{"exp"}
	cb, _ := json.Marshal(h)
	h2 := map[string]any{"alg": "none", "kid": h["kid"]}
	nb, _ := json.Marshal(h2)
	cases := map[string]string{
		"edited":     p[0] + "." + core.B64(eb) + "." + p[2],
		"crit":       core.B64(cb) + "." + p[1] + "." + p[2],
		"alg none":   core.B64(nb) + "." + p[1] + ".",
		"padded":     tok + "=",
		"two parts":  p[0] + "." + p[1],
		"four parts": tok + ".x",
		"empty":      "",
		"truncated":  p[0] + "." + p[1] + "." + p[2][:100],
	}
	for name, tk := range cases {
		if _, err := Check(ks, tk, opts()); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("%s accepted", name)
		}
	}
	for name, o := range map[string]CheckOptions{"iss": {Iss: "evil", Aud: aud, Now: now}, "aud": {Iss: iss, Aud: "x", Now: now}} {
		if _, err := Check(ks, tok, o); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("wrong %s accepted", name)
		}
	}
	// Empty Iss or Aud in CheckOptions is refused whatever the token says.
	for name, o := range map[string]CheckOptions{"no iss": {Aud: aud, Now: now}, "no aud": {Iss: iss, Now: now}, "zero": {}} {
		if _, err := Check(ks, tok, o); !errors.Is(err, pql.ErrVerify) || !strings.Contains(err.Error(), "CheckOptions.Iss") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Check(newKS(t), tok, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("other keyset accepted")
	}
	if _, err := Check(nil, tok, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("nil keyset accepted")
	}
	// a public keyset verifies
	if _, err := Check(ks.Public(), tok, opts()); err != nil {
		t.Error(err)
	}
}

// spec/vectors/tokens.json: the shared cross-language token vectors.
func TestVectors(t *testing.T) {
	var keys struct {
		Keys []struct{ Label, Purpose, Seed string }
	}
	var vec struct {
		Keyset []string
		Valid  []struct {
			Name, Token, Iss, Aud string
			Now                   int64
			Claims                map[string]any
		}
		Negative []struct {
			Name, Token, Iss, Aud string
			Now                   int64
		}
	}
	for f, v := range map[string]any{"keys.json": &keys, "tokens.json": &vec} {
		b, err := os.ReadFile("../../../spec/vectors/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	ks := &core.Keyset{Purpose: core.PurposeToken}
	for i, l := range vec.Keyset {
		for _, k := range keys.Keys {
			if k.Label == l {
				seed, _ := hex.DecodeString(k.Seed)
				st := core.StatusActive
				if i == 0 {
					st = core.StatusPrimary
				}
				key, err := core.KeyFromSecret(core.PurposeToken, seed, st, time.Unix(0, 0))
				if err != nil {
					t.Fatal(err)
				}
				ks.Keys = append(ks.Keys, key)
			}
		}
	}
	if len(ks.Keys) != len(vec.Keyset) || len(vec.Valid) == 0 || len(vec.Negative) == 0 {
		t.Fatal("vector keyset not built")
	}
	for _, v := range vec.Valid {
		c, err := Check(ks, v.Token, CheckOptions{Iss: v.Iss, Aud: v.Aud, Now: time.Unix(v.Now, 0)})
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if c["sub"] != v.Claims["sub"] || c["jti"] != v.Claims["jti"] {
			t.Fatalf("%s: claims %v", v.Name, c)
		}
	}
	for _, v := range vec.Negative {
		if _, err := Check(ks, v.Token, CheckOptions{Iss: v.Iss, Aud: v.Aud, Now: time.Unix(v.Now, 0)}); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("negative %s accepted", v.Name)
		}
	}
}

func TestReference(t *testing.T) {
	ctx := context.Background()
	ks := newKS(t)
	clock := now
	st := NewMemoryStore(func() time.Time { return clock })
	ref, err := IssueReference(ctx, ks, st, base(), &IssueOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !refRE.MatchString(ref.Cookie) || ref.TTL != DefaultTTL {
		t.Fatalf("cookie %q ttl %v", ref.Cookie, ref.TTL)
	}
	id, _ := core.UnB64(ref.Cookie[5:])
	h := sha256.Sum256(id)
	key, ok := ReferenceKey(ref.Cookie)
	if len(id) != 32 || !ok || key != hex.EncodeToString(h[:]) {
		t.Fatal("reference key")
	}
	if tok, ok, _ := st.Get(ctx, key); !ok || tok != ref.Token {
		t.Fatal("store does not hold the token under SHA-256(id)")
	}
	c, err := CheckReference(ctx, ks, st, ref.Cookie, opts())
	if err != nil || c["sub"] != "u1" {
		t.Fatal(err)
	}
	hdr, err := SetCookieHeader("pql_session", ref)
	if err != nil || !strings.HasSuffix(hdr, "; HttpOnly; Secure; SameSite=Lax") || len(hdr) >= 4096 {
		t.Fatalf("header %q %v", hdr, err)
	}
	if _, err := SetCookieHeader("bad name", ref); err == nil {
		t.Error("bad cookie name accepted")
	}
	// junk cookies
	for _, j := range []string{"", "pqlr.", ref.Cookie + "A", ref.Cookie[:len(ref.Cookie)-1], "pqlx" + ref.Cookie[4:], ref.Token, "pqlr." + strings.Repeat("A", 42) + "B"} {
		if _, ok := ReferenceKey(j); ok {
			t.Errorf("ReferenceKey(%q) ok", j)
		}
		if _, err := CheckReference(ctx, ks, st, j, opts()); !errors.Is(err, pql.ErrVerify) {
			t.Errorf("junk %q accepted", j)
		}
	}
	// storage is never trusted on its own
	p := strings.Split(ref.Token, ".")
	st.Set(ctx, key, p[0]+"."+p[1]+"."+p[2][:len(p[2])-4]+"AAAA", time.Minute)
	if _, err := CheckReference(ctx, ks, st, ref.Cookie, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("tampered stored token accepted")
	}
	st.Set(ctx, key, ref.Token, time.Minute)
	if _, err := CheckReference(ctx, newKS(t), st, ref.Cookie, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("other keyset accepted")
	}
	RevokeReference(ctx, st, ref.Cookie)
	if _, err := CheckReference(ctx, ks, st, ref.Cookie, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("revoked cookie accepted")
	}
	// expiry with the token
	c5 := base()
	c5["exp"] = now.Unix() + 5
	r2, err := IssueReference(ctx, ks, st, c5, &IssueOptions{Now: now})
	if err != nil || r2.TTL != 5*time.Second {
		t.Fatal(err)
	}
	clock = clock.Add(5 * time.Second)
	if _, err := CheckReference(ctx, ks, st, r2.Cookie, opts()); !errors.Is(err, pql.ErrVerify) {
		t.Error("expired entry accepted")
	}
	c5["exp"] = now.Unix() - 1
	if _, err := IssueReference(ctx, ks, st, c5, &IssueOptions{Now: now}); err == nil {
		t.Error("already-expired reference issued")
	}
	// unique ids
	a, _ := IssueReference(ctx, ks, st, base(), nil)
	b, _ := IssueReference(ctx, ks, st, base(), nil)
	if a.Cookie == b.Cookie {
		t.Error("ids repeat")
	}
}

type brokenStore struct{ MemoryStore }

func (*brokenStore) Get(context.Context, string) (string, bool, error) {
	return "x", true, errors.New("down")
}

func TestReferenceBrokenStore(t *testing.T) {
	ks := newKS(t)
	ref, _ := IssueReference(context.Background(), ks, NewMemoryStore(nil), base(), nil)
	if _, err := CheckReference(context.Background(), ks, &brokenStore{}, ref.Cookie, CheckOptions{Iss: iss, Aud: aud}); !errors.Is(err, pql.ErrVerify) {
		t.Error("broken store accepted")
	}
}

// Issue never mints a token Check could not accept: iss must be a non-empty string, aud a
// non-empty string or a non-empty array of non-empty strings (the same messages in every SDK).
func TestIssueRejectsEmptyIssAud(t *testing.T) {
	ks := newKS(t)
	const issMsg = "pql: claim iss must be a non-empty string"
	const audMsg = "pql: claim aud must be a non-empty string or an array of non-empty strings"
	for name, c := range map[string]struct {
		claims Claims
		want   string
	}{
		"empty iss":         {Claims{"iss": "", "sub": "u", "aud": aud}, issMsg},
		"number iss":        {Claims{"iss": 1, "sub": "u", "aud": aud}, issMsg},
		"empty aud":         {Claims{"iss": iss, "sub": "u", "aud": ""}, audMsg},
		"empty aud array":   {Claims{"iss": iss, "sub": "u", "aud": []string{}}, audMsg},
		"empty aud element": {Claims{"iss": iss, "sub": "u", "aud": []string{aud, ""}}, audMsg},
		"number aud":        {Claims{"iss": iss, "sub": "u", "aud": []any{aud, 1}}, audMsg},
	} {
		_, err := Issue(ks, c.claims, &IssueOptions{Now: now})
		if err == nil || err.Error() != c.want || errors.Is(err, pql.ErrKeyset) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if _, err := Issue(ks, Claims{"iss": iss, "sub": "u", "aud": []string{aud, "x"}}, &IssueOptions{Now: now}); err != nil {
		t.Fatalf("valid array aud: %v", err)
	}
}
