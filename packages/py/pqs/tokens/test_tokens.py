"""pqs.tokens unit tests (spec/tokens.md section 2)."""

import json
import unittest

from pqs import _suite as S
from pqs import keyset, seal, tokens
from pqs.errors import KeysetError, VerifyError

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


if __name__ == "__main__":
    unittest.main()
