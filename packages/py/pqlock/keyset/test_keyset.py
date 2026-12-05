"""pqlock.keyset unit tests (spec/keyset.md)."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from pqlock import _suite as S
from pqlock import keyset
from pqlock.errors import KeysetError


class KeysetLifecycle(unittest.TestCase):
    def test_create_each_purpose(self) -> None:
        for purpose in ("seal", "sign", "token"):
            with self.subTest(purpose):
                ks = keyset.create(purpose)
                self.assertEqual(ks.purpose, purpose)
                self.assertEqual(len(ks.keys), 1)
                k = ks.primary
                self.assertEqual(k.status, "primary")
                self.assertEqual(len(k.secret), S.SECRET_LEN[purpose])
                self.assertEqual(len(k.public), S.PUBLIC_LEN[purpose])
                self.assertEqual(k.kid, S.kid(S.SUITE_DEFAULT, purpose, k.public))

    def test_create_high_and_cnsa(self) -> None:
        sizes = {  # spec/suites.md section 8: (secret, public)
            ("PQL-HIGH", "seal"): (112, 1665),
            ("PQL-HIGH", "sign"): (80, 2689),
            ("PQL-CNSA", "seal"): (64, 1568),
            ("PQL-CNSA", "sign"): (32, 2592),
        }
        for (suite, purpose), (sec, pub) in sizes.items():
            with self.subTest((suite, purpose)):
                ks = keyset.create(purpose, suite=suite)
                k = ks.primary
                self.assertEqual(k.suite, suite)
                self.assertEqual((len(k.secret), len(k.public)), (sec, pub))
                self.assertEqual(k.kid, S.kid(S.SUITE_NAMES[suite], purpose, k.public))
                self.assertEqual(keyset.load(keyset.dump(ks)), ks)
                self.assertEqual(keyset.load(keyset.dump(keyset.public(ks))), keyset.public(ks))

    def test_bad_purpose_or_suite(self) -> None:
        for purpose, suite in (
            ("nope", "PQL-DEFAULT"),
            ("seal", "PQL-LEGACY"),
            ("seal", "pql-high"),
            ("seal", None),
            ("token", "PQL-HIGH"),  # token keysets are PQL-DEFAULT only in v0.1
            ("token", "PQL-CNSA"),
        ):
            with self.subTest((purpose, suite)), self.assertRaises(KeysetError):
                keyset.create(purpose, suite)
        with self.assertRaises(KeysetError):
            keyset.add(keyset.create("token"), suite="PQL-HIGH")

    def test_mixed_suites(self) -> None:
        ks = keyset.add(keyset.add(keyset.create("seal"), suite="PQL-HIGH"), suite="PQL-CNSA")
        self.assertEqual([k.suite for k in ks.keys], ["PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"])
        self.assertEqual(keyset.load(keyset.dump(ks)), ks)

    def test_add_promote_retire(self) -> None:
        ks = keyset.create("seal")
        first = ks.primary.kid
        ks2 = keyset.add(ks)
        self.assertEqual(len(ks.keys), 1, "add must not mutate")
        new = ks2.keys[1]
        self.assertEqual(new.status, "active")
        ks3 = keyset.promote(ks2, new.kid.hex())
        self.assertEqual(ks3.primary.kid, new.kid)
        self.assertEqual(ks3.find(first).status, "active")
        ks4 = keyset.retire(ks3, first)
        self.assertEqual(ks4.find(first).status, "retired")
        with self.assertRaises(KeysetError):
            keyset.retire(ks4, new.kid)  # primary cannot be retired
        with self.assertRaises(KeysetError):
            keyset.promote(ks4, b"\x00" * 8)
        with self.assertRaises(KeysetError):
            keyset.retire(ks4, "zz")
        # A retired key can be promoted back.
        self.assertEqual(keyset.promote(ks4, first).primary.kid, first)

    def test_dump_load_roundtrip(self) -> None:
        for purpose in ("seal", "sign", "token"):
            with self.subTest(purpose):
                ks = keyset.add(keyset.create(purpose))
                again = keyset.load(keyset.dump(ks))
                self.assertEqual(again, ks)
                self.assertEqual(keyset.load(keyset.dump(ks).encode()), ks)

    def test_load_path(self) -> None:
        ks = keyset.create("sign")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "k.json"
            p.write_text(keyset.dump(ks))
            self.assertEqual(keyset.load(p), ks)

    def test_public_strips_secrets(self) -> None:
        ks = keyset.add(keyset.create("seal"))
        pub = keyset.public(ks)
        self.assertTrue(ks.is_private)
        self.assertFalse(pub.is_private)
        self.assertTrue(all(k.secret is None for k in pub.keys))
        text = keyset.dump(pub)
        self.assertNotIn("secret", text)
        self.assertEqual(keyset.load(text), pub)

    def test_repr_never_shows_secret(self) -> None:
        ks = keyset.create("seal")
        r = repr(ks)
        self.assertNotIn(S.b64u(ks.primary.secret), r)
        self.assertNotIn(ks.primary.secret.hex(), r)
        self.assertNotIn("secret=", r)


class KeysetLoadRejects(unittest.TestCase):
    def setUp(self) -> None:
        ks = keyset.add(keyset.create("seal"))
        self.good = json.loads(keyset.dump(ks))

    def bad(self, mutate) -> None:
        obj = copy.deepcopy(self.good)
        mutate(obj)
        with self.assertRaises(KeysetError):
            keyset.load(obj)
        with self.assertRaises(KeysetError):
            keyset.load(json.dumps(obj))

    def test_good_loads(self) -> None:
        keyset.load(self.good)

    def test_format_version(self) -> None:
        self.bad(lambda o: o.update(pql_keyset=1))
        self.bad(lambda o: o.update(pql_keyset=False))
        self.bad(lambda o: o.pop("pql_keyset"))

    def test_unknown_top_level_field(self) -> None:
        self.bad(lambda o: o.update(extra=1))

    def test_unknown_key_field(self) -> None:
        self.bad(lambda o: o["keys"][0].update(destroyed=True))

    def test_purpose(self) -> None:
        self.bad(lambda o: o.update(purpose="token"))  # public length and kid no longer match
        self.bad(lambda o: o.update(purpose="other"))

    def test_primaries(self) -> None:
        self.bad(lambda o: o["keys"][0].update(status="active"))  # zero primaries
        self.bad(lambda o: o["keys"][1].update(status="primary"))  # two primaries
        self.bad(lambda o: o["keys"][1].update(status="destroyed"))

    def test_duplicate_kid(self) -> None:
        self.bad(lambda o: o["keys"].append(dict(o["keys"][1])))

    def test_kid_mismatch(self) -> None:
        self.bad(lambda o: o["keys"][0].update(kid="00" * 8))
        self.bad(lambda o: o["keys"][0].update(kid=o["keys"][0]["kid"].upper()))

    def test_public_secret_mismatch(self) -> None:
        self.bad(lambda o: o["keys"][0].update(public=o["keys"][1]["public"]))
        self.bad(lambda o: o["keys"][0].update(secret=o["keys"][1]["secret"]))

    def test_bad_encodings(self) -> None:
        self.bad(lambda o: o["keys"][0].update(secret=o["keys"][0]["secret"] + "="))
        self.bad(lambda o: o["keys"][0].update(public="!!"))
        self.bad(lambda o: o["keys"][0].update(secret=S.b64u(b"\x01" * 31)))

    def test_suite(self) -> None:
        self.bad(lambda o: o["keys"][0].update(suite="PQL-LEGACY"))
        self.bad(lambda o: o["keys"][0].update(suite="PQL-HIGH"))  # PQL-DEFAULT-sized key
        self.bad(lambda o: o["keys"][0].update(suite="PQL-CNSA"))
        self.bad(lambda o: o["keys"][0].update(suite=2))

    def test_high_key_checks(self) -> None:
        ks = keyset.create("seal", suite="PQL-HIGH")
        o = json.loads(keyset.dump(ks))
        keyset.load(o)
        k = o["keys"][0]
        sec, pub = S.from_b64u(k["secret"]), S.from_b64u(k["public"])
        n = S.P384_N.to_bytes(48, "big")
        for scalar in (bytes(48), n, b"\xff" * 48):  # out of [1, n)
            bad = copy.deepcopy(o)
            bad["keys"][0]["secret"] = S.b64u(sec[:64] + scalar)
            with self.subTest(scalar.hex()[:8]), self.assertRaises(KeysetError):
                keyset.load(bad)
        # Public-only key: the P-384 point must be uncompressed (0x04) and on the curve.
        for prefix in (0x02, 0x03, 0x06, 0x07, 0x05):
            bad = copy.deepcopy(o)
            del bad["keys"][0]["secret"]
            p2 = pub[:1568] + bytes([prefix]) + pub[1569:]
            bad["keys"][0]["public"] = S.b64u(p2)
            bad["keys"][0]["kid"] = S.kid(S.SUITE_HIGH, "seal", p2).hex()
            with self.subTest(prefix), self.assertRaises(KeysetError):
                keyset.load(bad)
        bad = copy.deepcopy(o)
        del bad["keys"][0]["secret"]
        p2 = pub[:-1] + bytes([pub[-1] ^ 1])  # off the curve
        bad["keys"][0]["public"] = S.b64u(p2)
        bad["keys"][0]["kid"] = S.kid(S.SUITE_HIGH, "seal", p2).hex()
        with self.assertRaises(KeysetError):
            keyset.load(bad)

    def test_not_json(self) -> None:
        for junk in ("", "[]", "{", "NaN", '{"pql_keyset": NaN}', b"\xff"):
            with self.subTest(junk), self.assertRaises(KeysetError):
                keyset.load(junk)

    def test_non_string_purpose(self) -> None:
        # Regression (fuzz py keyset crasher): an unhashable purpose raised TypeError, not KeysetError.
        for purpose in ([], ["seal"], {}, {"seal": 1}, 1, None):
            with self.subTest(purpose=purpose), self.assertRaises(KeysetError):
                keyset.load({"pql_keyset": 0, "purpose": purpose, "keys": [{}]})


if __name__ == "__main__":
    unittest.main()
