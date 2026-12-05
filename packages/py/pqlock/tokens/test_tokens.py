"""pqlock.tokens unit tests (spec/tokens.md section 2)."""

import json
import unittest

from pqlock import _suite as S
from pqlock import keyset, seal, tokens
from pqlock.errors import KeysetError, PQLError, VerifyError

ISS, AUD, NOW = "https://login.example.test", "api.example.test", 1_800_000_000


def forge(ks, header: dict, claims: dict) -> str:
    """Sign arbitrary header/claims with the keyset's real key (to test post-signature checks)."""
    si = S.b64u(json.dumps(header).encode()) + "." + S.b64u(json.dumps(claims).encode())
    return si + "." + S.b64u(S.mldsa65_secret(ks.primary.secret).sign(si.encode()))


class Tokens(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("token")

    def claims(self, **kw):
        c = {"iss": ISS, "sub": "u1", "aud": AUD, "iat": NOW, "exp": NOW + 600, "jti": "j1"}
        c.update(kw)
        return c

    def header(self, **kw):
        h = {"alg": "ML-DSA-65", "kid": S.b64u(self.ks.primary.kid), "typ": "JWT"}
        h.update(kw)
        return h

    def test_issue_check(self) -> None:
        tok = tokens.issue({"iss": ISS, "sub": "u1", "aud": AUD}, self.ks, now=NOW)
        c = tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=NOW)
        self.assertEqual(c["iat"], NOW)
        self.assertEqual(c["exp"], NOW + tokens.DEFAULT_TTL)
        self.assertTrue(c["jti"])
        hdr = json.loads(S.from_b64u(tok.split(".")[0]))
        self.assertEqual(hdr, {"alg": "ML-DSA-65", "kid": S.b64u(self.ks.primary.kid), "typ": "JWT"})
        self.assertEqual(len(S.from_b64u(tok.split(".")[2])), 3309)
        # Public keyset checks.
        tokens.check(tok, keyset.public(self.ks), iss=ISS, aud=AUD, now=NOW)

    def test_issue_keeps_given_claims(self) -> None:
        tok = tokens.issue(self.claims(), self.ks)
        self.assertEqual(tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=NOW), self.claims())

    def test_jti_unique(self) -> None:
        a = tokens.check(tokens.issue({"iss": ISS, "sub": "u", "aud": AUD}, self.ks), self.ks, iss=ISS, aud=AUD)
        b = tokens.check(tokens.issue({"iss": ISS, "sub": "u", "aud": AUD}, self.ks), self.ks, iss=ISS, aud=AUD)
        self.assertNotEqual(a["jti"], b["jti"])

    def test_domain_separation(self) -> None:
        with self.assertRaises(KeysetError):
            tokens.issue(self.claims(), keyset.create("sign"))
        with self.assertRaises(KeysetError):
            seal.seal(b"x", self.ks)
        tok = tokens.issue(self.claims(), self.ks)
        with self.assertRaises(VerifyError):
            tokens.check(tok, keyset.create("seal"), iss=ISS, aud=AUD, now=NOW)
        with self.assertRaises(KeysetError):
            tokens.issue(self.claims(), keyset.public(self.ks))

    def test_clock_skew(self) -> None:
        tok = tokens.issue(self.claims(), self.ks)
        exp = NOW + 600
        tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=exp + 59)
        with self.assertRaises(VerifyError):
            tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=exp + 60)
        tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=NOW - 60)
        with self.assertRaises(VerifyError):
            tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=NOW - 61)

    def test_audience_list(self) -> None:
        tok = tokens.issue(self.claims(aud=["a", AUD]), self.ks)
        tokens.check(tok, self.ks, iss=ISS, aud=AUD, now=NOW)
        with self.assertRaises(VerifyError):
            tokens.check(tok, self.ks, iss=ISS, aud="b", now=NOW)

    def test_signed_but_invalid_headers_and_claims(self) -> None:
        cases = {
            "crit": (self.header(crit=["x"]), self.claims()),
            "alg-lower": (self.header(alg="ml-dsa-65"), self.claims()),
            "kid-missing": ({"alg": "ML-DSA-65", "typ": "JWT"}, self.claims()),
            "kid-padded": (self.header(kid=S.b64u(self.ks.primary.kid) + "="), self.claims()),
            "missing-jti": (self.header(), {k: v for k, v in self.claims().items() if k != "jti"}),
            "iat-bool": (self.header(), self.claims(iat=True)),
            "exp-string": (self.header(), self.claims(exp=str(NOW + 600))),
            "iss-list": (self.header(), self.claims(iss=[ISS])),
            "aud-object": (self.header(), self.claims(aud={"x": AUD})),
            # Signed claims that break spec/tokens.md section 1 fail check() in every SDK.
            "aud-empty-element": (self.header(), self.claims(aud=[AUD, ""])),
            "aud-non-string-element": (self.header(), self.claims(aud=[AUD, 5])),
            "jti-empty": (self.header(), self.claims(jti="")),
            "sub-int": (self.header(), self.claims(sub=5)),
            "exp-unsafe-int": (self.header(), self.claims(exp=2**53)),
        }
        for name, (h, c) in cases.items():
            with self.subTest(name), self.assertRaises(VerifyError):
                tokens.check(forge(self.ks, h, c), self.ks, iss=ISS, aud=AUD, now=NOW)
        # Control: the forge helper itself produces valid tokens.
        tokens.check(forge(self.ks, self.header(), self.claims()), self.ks, iss=ISS, aud=AUD, now=NOW)

    def test_shape_and_encoding(self) -> None:
        tok = tokens.issue(self.claims(), self.ks)
        h, c, s = tok.split(".")
        for bad in (h + "." + c, tok + ".x", h + "=." + c + "." + s, h + "." + c + "." + s + "=", "", None, 5,
                    S.b64u(b"[]") + "." + c + "." + s):
            with self.subTest(repr(bad)[:20]), self.assertRaises(VerifyError):
                tokens.check(bad, self.ks, iss=ISS, aud=AUD, now=NOW)


class IssueClaims(unittest.TestCase):
    """issue() refuses the claims check() would refuse (same rules as claimsProblem in TS and Go)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("token")

    def test_bad_claims_refused_before_signing(self) -> None:
        base = {"iss": ISS, "sub": "u1", "aud": AUD}
        bad = {
            "iss missing": ({"sub": "u1", "aud": AUD}, "iss"),
            "iss int": ({**base, "iss": 1}, "iss"),
            "sub missing": ({"iss": ISS, "aud": AUD}, "sub"),
            "sub None": ({**base, "sub": None}, "sub"),
            "aud missing": ({"iss": ISS, "sub": "u1"}, "aud"),
            "aud empty list": ({**base, "aud": []}, "aud"),
            "aud list of int": ({**base, "aud": ["a", 1]}, "aud"),
            "aud tuple": ({**base, "aud": ("a",)}, "aud"),
            "iat text": ({**base, "iat": "now"}, "iat"),
            "iat bool": ({**base, "iat": True}, "iat"),
            "iat float": ({**base, "iat": 1.5}, "iat"),
            "iat unsafe": ({**base, "iat": 2**53}, "iat"),
            "exp text": ({**base, "exp": "later"}, "exp"),
            "exp nan": ({**base, "exp": float("nan")}, "exp"),
            "exp None": ({**base, "exp": None}, "exp"),
            "jti empty": ({**base, "jti": ""}, "jti"),
            "jti int": ({**base, "jti": 7}, "jti"),
        }
        for name, (claims, field) in bad.items():
            with self.subTest(name), self.assertRaisesRegex(PQLError, f"claim {field} "):
                tokens.issue(claims, self.ks, now=NOW)

    def test_good_claims(self) -> None:
        for claims in (
            {"iss": ISS, "sub": "", "aud": "a"},
            {"iss": ISS, "sub": "u1", "aud": [AUD, "other"]},
            {"iss": ISS, "sub": "u1", "aud": AUD, "iat": NOW, "exp": NOW + 5, "jti": "j"},
            {"iss": ISS, "sub": "u1", "aud": AUD, "iat": float(NOW)},
        ):
            with self.subTest(claims):
                tok = tokens.issue(claims, self.ks, now=NOW)
                aud = claims["aud"] if isinstance(claims["aud"], str) else claims["aud"][0]
                self.assertEqual(tokens.check(tok, self.ks, iss=claims["iss"], aud=aud, now=NOW)["sub"], claims["sub"])


class StoreLogs(unittest.TestCase):
    def test_store_failure_logs_only_the_type(self) -> None:
        class Broken:
            def get(self, k):
                raise OSError("redis://admin:hunter2@cache")

        cookie = "pqlr." + S.b64u(bytes(32))
        with self.assertLogs("pqlock", "DEBUG") as logs, self.assertRaises(VerifyError):
            tokens.check_reference(cookie, keyset.create("token"), Broken(), iss=ISS, aud=AUD)  # type: ignore[arg-type]
        self.assertEqual(logs.output, ["DEBUG:pqlock:pql: reference store failed: OSError"])


class NonEmptyIssAud(unittest.TestCase):
    """iss and aud must be non-empty: issue refuses empty claims, check refuses empty expectations."""

    def test_rules(self) -> None:
        ks = keyset.create("token")
        for claims in (
            {"iss": "", "sub": "u", "aud": "api"},
            {"iss": "https://i", "sub": "u", "aud": ""},
            {"iss": "https://i", "sub": "u", "aud": []},
            {"iss": "https://i", "sub": "u", "aud": ["api", ""]},
        ):
            with self.subTest(claims), self.assertRaisesRegex(PQLError, "non-empty"):
                tokens.issue(claims, ks)
        t = tokens.issue({"iss": "https://i", "sub": "u", "aud": "api"}, ks)
        self.assertEqual(tokens.check(t, ks, iss="https://i", aud="api")["sub"], "u")
        for iss, aud in (("", "api"), ("https://i", "")):
            with self.subTest(iss=iss, aud=aud), self.assertRaises(VerifyError):
                tokens.check(t, ks, iss=iss, aud=aud)


if __name__ == "__main__":
    unittest.main()


class Reference(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("token")
        cls.base = {"iss": ISS, "sub": "u1", "aud": AUD}

    def store(self):
        self.clock = float(NOW)
        return tokens.MemoryStore(lambda: self.clock)

    def test_round_trip(self) -> None:
        import hashlib

        st = self.store()
        ref = tokens.issue_reference(self.base, self.ks, st, now=NOW)
        self.assertRegex(ref.cookie, r"^pqlr\.[A-Za-z0-9_-]{43}$")
        rid = S.from_b64u(ref.cookie[5:])
        self.assertEqual(len(rid), 32)
        self.assertEqual(tokens.reference_key(ref.cookie), hashlib.sha256(rid).hexdigest())
        self.assertEqual(st.get(hashlib.sha256(rid).hexdigest()), ref.token)
        self.assertEqual(ref.ttl, tokens.DEFAULT_TTL)
        self.assertEqual(tokens.check_reference(ref.cookie, self.ks, st, iss=ISS, aud=AUD, now=NOW)["sub"], "u1")
        hdr = tokens.set_cookie_header("pql_session", ref)
        self.assertTrue(hdr.endswith("; HttpOnly; Secure; SameSite=Lax"))
        self.assertLess(len(hdr), 4096)
        self.assertNotIn(ref.token, repr(ref))
        tokens.revoke_reference(ref.cookie, st)
        with self.assertRaises(VerifyError):
            tokens.check_reference(ref.cookie, self.ks, st, iss=ISS, aud=AUD, now=NOW)

    def test_fails_closed(self) -> None:
        st = self.store()
        ref = tokens.issue_reference(self.base, self.ks, st, now=NOW)
        key = tokens.reference_key(ref.cookie)
        for junk in ["", "pqlr.", ref.cookie + "A", ref.cookie[:-1], "pqlx" + ref.cookie[4:], ref.token, "pqlr." + "A" * 42 + "B", 42, None]:
            self.assertIsNone(tokens.reference_key(junk))
            with self.assertRaises(VerifyError):
                tokens.check_reference(junk, self.ks, st, iss=ISS, aud=AUD, now=NOW)
        with self.assertRaises(VerifyError):
            tokens.check_reference("pqlr." + S.b64u(bytes(32)), self.ks, st, iss=ISS, aud=AUD, now=NOW)
        h, p, s = ref.token.split(".")
        edited = S.b64u(json.dumps({**json.loads(S.from_b64u(p)), "sub": "admin"}).encode())
        st.set(key, f"{h}.{edited}.{s}", 100)
        with self.assertRaises(VerifyError):
            tokens.check_reference(ref.cookie, self.ks, st, iss=ISS, aud=AUD, now=NOW)
        st.set(key, ref.token, 100)
        with self.assertRaises(VerifyError):
            tokens.check_reference(ref.cookie, keyset.create("token"), st, iss=ISS, aud=AUD, now=NOW)

        class Broken:
            def get(self, k):
                raise OSError("down")

        with self.assertRaises(VerifyError):
            tokens.check_reference(ref.cookie, self.ks, Broken(), iss=ISS, aud=AUD, now=NOW)  # type: ignore[arg-type]
        r2 = tokens.issue_reference({**self.base, "exp": NOW + 5}, self.ks, st, now=NOW)
        self.assertEqual(r2.ttl, 5)
        self.clock += 5
        with self.assertRaises(VerifyError):
            tokens.check_reference(r2.cookie, self.ks, st, iss=ISS, aud=AUD, now=NOW)
        with self.assertRaises(ValueError):
            tokens.issue_reference({**self.base, "exp": NOW - 1}, self.ks, st, now=NOW)
        with self.assertRaises(ValueError):
            tokens.set_cookie_header("bad name", r2)

    def test_unique_ids(self) -> None:
        st = tokens.MemoryStore()
        a = tokens.issue_reference(self.base, self.ks, st)
        b = tokens.issue_reference(self.base, self.ks, st)
        self.assertNotEqual(a.cookie, b.cookie)
        self.assertEqual(len(st), 2)
