"""pqlock.legacy unit tests: RS256 / ES256 read-only verification (spec/suites.md section 5)."""

import hashlib
import hmac
import json
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pqlock import _suite as S
from pqlock import keyset, legacy, policy, tokens
from pqlock.errors import PolicyError, PQLError, VerifyError

NOW = 1_800_000_000
ISS, AUD = "https://old-idp.test", "api.test"
# Legacy verification is off unless the policy turns it on; every verifying test passes this policy.
VERIFY_ONLY = policy.load("legacy: verify-only\n")


def b64(o) -> str:
    return S.b64u(json.dumps(o).encode())


def ec_jwk(pub, **kw) -> dict:
    n = pub.public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": S.b64u(n.x.to_bytes(32, "big")), "y": S.b64u(n.y.to_bytes(32, "big")), **kw}


def rsa_jwk(pub, **kw) -> dict:
    n = pub.public_numbers()
    return {"kty": "RSA", "n": S.b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": S.b64u(n.e.to_bytes(3, "big")), **kw}


def synthetic_rsa(k: int, e: int = 65537) -> dict:
    """A public RSA JWK whose modulus is k bytes of 0xc3 (top and low bit set: exactly 8k bits).
    Synthetic, so the tests never generate a weak key."""
    return {"kty": "RSA", "n": S.b64u(b"\xc3" * k), "e": S.b64u(e.to_bytes((e.bit_length() + 7) // 8, "big"))}


# The published P-384 generator point (SEC 2): a valid point on the wrong curve.
P384_G = {
    "kty": "EC",
    "crv": "P-384",
    "x": S.b64u(bytes.fromhex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")),
    "y": S.b64u(bytes.fromhex("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")),
}


def jwt(header: dict, claims: dict, key=None) -> str:
    si = b64(header) + "." + b64(claims)
    if key is None:
        return si + "."
    if isinstance(key, ec.EllipticCurvePrivateKey):
        r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
    return si + "." + S.b64u(sig)


class _AlwaysEqual(str):
    def __eq__(self, other: object) -> bool:
        return True

    __hash__ = str.__hash__


class Legacy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Test-only classical keys, generated per run; the test plays the old issuer.
        cls.ec = ec.generate_private_key(ec.SECP256R1())
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ecj = ec_jwk(cls.ec.public_key(), kid="old-ec", alg="ES256", use="sig")
        cls.rsaj = rsa_jwk(cls.rsa.public_key(), kid="old-rsa")
        cls.keys = legacy.load_jwks(json.dumps({"keys": [cls.ecj, cls.rsaj]}))
        cls.claims = {"iss": ISS, "sub": "u1", "aud": AUD, "iat": NOW, "exp": NOW + 600}

    def verify(self, t):
        return legacy.verify_jwt(t, self.keys, iss=ISS, aud=AUD, policy=VERIFY_ONLY, now=NOW)

    def test_es256_and_rs256_verify(self) -> None:
        self.assertEqual(self.verify(jwt({"alg": "ES256", "kid": "old-ec"}, self.claims, self.ec))["sub"], "u1")
        self.assertEqual(self.verify(jwt({"alg": "RS256", "kid": "old-rsa"}, self.claims, self.rsa))["sub"], "u1")
        self.assertEqual(self.verify(jwt({"alg": "ES256"}, {**self.claims, "aud": ["x", AUD]}, self.ec))["sub"], "u1")

    def test_cannot_issue(self) -> None:
        self.assertEqual([n for n in legacy.__all__ if any(w in n.lower() for w in ("sign", "issue", "mint"))], [])
        n = self.ec.private_numbers()
        with self.assertRaises(PQLError):
            legacy.load_jwks({"keys": [{**self.ecj, "d": S.b64u(n.private_value.to_bytes(32, "big"))}]})
        with self.assertRaises(PQLError):
            legacy.load_jwks({"keys": [{"kty": "oct", "k": "c2VjcmV0"}]})

    def test_load_rejects(self) -> None:
        bad = [
            {}, {"keys": []}, "not json", {"keys": [synthetic_rsa(128)]}, {"keys": [P384_G]},
            {"keys": [{**self.ecj, "alg": "RS256"}]}, {"keys": [{**self.rsaj, "alg": "PS256"}]},
            {"keys": [{**self.ecj, "use": "enc"}]}, {"keys": [{**self.ecj, "key_ops": ["sign"]}]},
            {"keys": [{**self.ecj, "x": "AA"}]}, {"keys": [self.ecj, dict(self.ecj)]},
            {"keys": [{**self.ecj, "y": self.ecj["x"]}]},  # not on the curve
            {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "AA"}]}, {"keys": [{**self.ecj, "kid": 5}]}, {"keys": [None]},
        ]
        for b in bad:
            with self.subTest(b=str(b)[:60]), self.assertRaises(PQLError):
                legacy.load_jwks(b)

    def test_rsa_size_and_exponent(self) -> None:
        # Modulus 2048..8192 bits (spec/limits.md); synthetic public JWKs, no key generation.
        for k in (128, 255, 1025):
            with self.subTest(bits=8 * k), self.assertRaisesRegex(PQLError, "bits"):
                legacy.load_jwks({"keys": [synthetic_rsa(k)]})
        for k in (256, 1024):
            with self.subTest(bits=8 * k):
                self.assertEqual(len(legacy.load_jwks({"keys": [synthetic_rsa(k)]})), 1)
        # Public exponent odd, 3 <= e <= 2^31 - 1 (as in Go).
        for e in (1, 2, 65536, 2**31 + 1, 2**32 + 1):
            with self.subTest(e=e), self.assertRaisesRegex(PQLError, "exponent"):
                legacy.load_jwks({"keys": [synthetic_rsa(256, e)]})
        for e in (3, 65537, 2**31 - 1):
            with self.subTest(e=e):
                self.assertEqual(len(legacy.load_jwks({"keys": [synthetic_rsa(256, e)]})), 1)
        self.assertEqual((legacy.MIN_RSA_BITS, legacy.MAX_RSA_BITS), (2048, 8192))

    def test_fails_closed(self) -> None:
        good = jwt({"alg": "ES256", "kid": "old-ec"}, self.claims, self.ec)
        h, p, s = good.split(".")
        other = ec.generate_private_key(ec.SECP256R1())
        hs_in = b64({"alg": "HS256", "kid": "old-ec"}) + "." + p
        hs = hs_in + "." + S.b64u(hmac.new(json.dumps(self.ecj).encode(), hs_in.encode(), hashlib.sha256).digest())
        sig = bytearray(S.from_b64u(s))
        sig[3] ^= 1
        cases = {
            "alg none": jwt({"alg": "none", "kid": "old-ec"}, self.claims),
            "HS256 confusion": hs,
            "ML-DSA-65": tokens.issue(self.claims, keyset.create("token"), now=NOW),
            "forged": jwt({"alg": "ES256", "kid": "old-ec"}, self.claims, other),
            "forged no kid": jwt({"alg": "ES256"}, self.claims, other),
            "alg swapped": b64({"alg": "RS256", "kid": "old-ec"}) + "." + p + "." + s,
            "unknown kid": jwt({"alg": "ES256", "kid": "nope"}, self.claims, self.ec),
            "edited": h + "." + b64({**self.claims, "sub": "admin"}) + "." + s,
            "bit flip": h + "." + p + "." + S.b64u(bytes(sig)),
            "truncated": h + "." + p + "." + s[:40],
            "crit": jwt({"alg": "ES256", "crit": ["b64"], "b64": False}, self.claims, self.ec),
            "expired": jwt({"alg": "ES256"}, {**self.claims, "exp": NOW - 60}, self.ec),
            "no exp": jwt({"alg": "ES256"}, {k: v for k, v in self.claims.items() if k != "exp"}, self.ec),
            "future iat": jwt({"alg": "ES256"}, {**self.claims, "iat": NOW + 61}, self.ec),
            "future nbf": jwt({"alg": "ES256"}, {**self.claims, "nbf": NOW + 61}, self.ec),
            "wrong iss": jwt({"alg": "ES256"}, {**self.claims, "iss": "evil"}, self.ec),
            "wrong aud": jwt({"alg": "ES256"}, {**self.claims, "aud": "other"}, self.ec),
            "padded": good + "=",
            "two parts": h + "." + p,
        }
        for name, t in cases.items():
            with self.subTest(name=name), self.assertRaises(VerifyError):
                self.verify(t)
        with self.assertRaises(VerifyError):
            legacy.verify_jwt(good, object(), iss=ISS, aud=AUD, policy=VERIFY_ONLY, now=NOW)  # type: ignore[arg-type]
        with self.assertRaises(VerifyError):
            legacy.verify_jwt(42, self.keys, iss=ISS, aud=AUD, policy=VERIFY_ONLY, now=NOW)  # type: ignore[arg-type]
        self.assertTrue(self.verify(jwt({"alg": "ES256"}, {**self.claims, "exp": NOW - 59}, self.ec)))

    def test_off_unless_policy_says_verify_only(self) -> None:
        good = jwt({"alg": "ES256", "kid": "old-ec"}, self.claims, self.ec)
        self.assertEqual(policy.DEFAULT.legacy, "deny")
        refused = {
            "no policy": {},
            "None": {"policy": None},
            "DEFAULT": {"policy": policy.DEFAULT},
            "empty policy file": {"policy": policy.load("")},
            "explicit deny": {"policy": policy.load("legacy: deny\n")},
            "not a Policy": {"policy": {"legacy": "verify-only"}},
            "wrong case": {"policy": policy.Policy(legacy="Verify-Only")},
            "str subclass": {"policy": policy.Policy(legacy=_AlwaysEqual("x"))},
        }
        for name, kw in refused.items():
            for tok in (good, "not a jwt", "A" * (legacy.MAX_JWT_BYTES + 1), 42):
                # Refused before the token is read: a malformed or oversized token gets the same error.
                with self.subTest(name=name, tok=str(tok)[:20]), self.assertRaisesRegex(PolicyError, "legacy token verification is off"):
                    legacy.verify_jwt(tok, self.keys, iss=ISS, aud=AUD, now=NOW, **kw)  # type: ignore[arg-type]
            # ... and before the keys are looked at.
            with self.subTest(name=name, keys="not keys"), self.assertRaisesRegex(PolicyError, "legacy token verification is off"):
                legacy.verify_jwt(good, object(), iss=ISS, aud=AUD, now=NOW, **kw)  # type: ignore[arg-type]
        self.assertFalse(issubclass(PolicyError, VerifyError))
        self.assertEqual(self.verify(good)["sub"], "u1")

    def test_tokens_check_never_accepts_classical(self) -> None:
        # Even with legacy verification on, tokens.check never reads a classical token.
        self.assertEqual(self.verify(jwt({"alg": "ES256"}, self.claims, self.ec))["sub"], "u1")
        ks = keyset.create("token")
        kid = S.b64u(ks.primary.kid)
        for t in (jwt({"alg": "ES256", "kid": kid}, self.claims, self.ec), jwt({"alg": "RS256", "kid": kid}, self.claims, self.rsa)):
            with self.assertRaises(VerifyError):
                tokens.check(t, ks, iss=ISS, aud=AUD, now=NOW)


if __name__ == "__main__":
    unittest.main()
