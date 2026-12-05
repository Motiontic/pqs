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
                self.assertEqual(keyset.load(keyset.dump(ks, secret=True)), ks)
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
        self.assertEqual(keyset.load(keyset.dump(ks, secret=True)), ks)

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
                again = keyset.load(keyset.dump(ks, secret=True))
                self.assertEqual(again, ks)
                self.assertEqual(keyset.load(keyset.dump(ks, secret=True).encode()), ks)

    def test_load_path(self) -> None:
        ks = keyset.create("sign")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "k.json"
            p.write_text(keyset.dump(ks, secret=True))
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


class KeysetMisuse(unittest.TestCase):
    def test_dump_writes_public_unless_asked(self) -> None:
        ks = keyset.add(keyset.create("seal"))
        text = keyset.dump(ks)
        self.assertNotIn('"secret"', text)
        for k in ks.keys:
            self.assertNotIn(S.b64u(k.secret), text)
        self.assertEqual(keyset.load(text), keyset.public(ks))
        self.assertEqual(text, keyset.dump(keyset.public(ks)))
        full = keyset.dump(ks, secret=True)
        self.assertEqual(full.count('"secret"'), 2)
        self.assertEqual(keyset.load(full), ks)
        with self.assertRaises(KeysetError):  # asking for secrets a public keyset does not have
            keyset.dump(keyset.public(ks), secret=True)
        for bad in (1, "yes", None):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                keyset.dump(ks, secret=bad)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            keyset.dump(ks, True)  # type: ignore[misc]  # keyword only

    def test_mixed_public_private_rejected(self) -> None:
        o = json.loads(keyset.dump(keyset.add(keyset.create("sign")), secret=True))
        for i in (0, 1):
            mixed = copy.deepcopy(o)
            del mixed["keys"][i]["secret"]
            with self.subTest(i), self.assertRaisesRegex(KeysetError, "mixes"):
                keyset.load(mixed)
        with self.assertRaises(KeysetError):
            keyset.add(keyset.public(keyset.create("seal")))  # its new secret would mix the keyset

    def test_add_keeps_primary_suite(self) -> None:
        for suite in ("PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"):
            for purpose in ("seal", "sign"):
                with self.subTest((suite, purpose)):
                    ks = keyset.add(keyset.create(purpose, suite=suite))
                    self.assertEqual([k.suite for k in ks.keys], [suite, suite])
        ks = keyset.add(keyset.create("seal", suite="PQL-HIGH"), suite="PQL-CNSA")
        ks = keyset.promote(ks, ks.keys[1].kid)
        self.assertEqual(keyset.add(ks).keys[-1].suite, "PQL-CNSA")  # the primary's suite, not the first key's

    def test_created_exact_rule_inputs(self) -> None:
        # The inputs the cross-SDK rule names: 10+ fractional digits, lower-case t/z, a space,
        # 24:00:00, :60, "" and a bare date are all rejected.
        o = json.loads(keyset.dump(keyset.create("seal")))
        for created in (
            "2026-12-03T16:00:00.1234567890Z",
            "2026-12-03t16:00:00Z",
            "2026-12-03T16:00:00z",
            "2026-12-03 16:00:00Z",
            "2026-12-03T24:00:00Z",
            "2026-12-03T23:59:60Z",
            "",
            "2026-12-03",
            "\u0662\u0660\u0662\u0666-12-03T16:00:00Z",  # Unicode digits are not [0-9]
        ):
            o["keys"][0]["created"] = created
            with self.subTest(created), self.assertRaisesRegex(KeysetError, "created"):
                keyset.load(o)

    def test_created_validated(self) -> None:
        o = json.loads(keyset.dump(keyset.create("seal")))
        good = (
            "2026-12-03T16:00:00Z",
            "2026-12-03T16:00:00.5Z",
            "2026-12-03T16:00:00.123456789Z",
            "2024-02-29T23:59:59Z",
            "2000-02-29T00:00:00Z",
            "0001-01-01T00:00:00Z",
        )
        for created in good:
            o["keys"][0]["created"] = created
            with self.subTest(created):
                self.assertEqual(keyset.load(o).primary.created, created)
        bad = (
            "", "now", "2026-12-03", "2026-12-03 16:00:00Z", "2026-12-03t16:00:00z", "2026-12-03T16:00:00",
            "2026-13-03T16:00:00Z", "2026-02-30T16:00:00Z", "2025-02-29T00:00:00Z", "2026-12-03T24:00:00Z",
            "2026-12-03T16:60:00Z", "2026-12-03T16:00:61Z", "2026-12-03T16:00:00.Z", "2026-12-03T16:00:00.1234567890Z",
            "2026-12-03T16:00:00+05:30", "2026-12-03T16:00:00-08:00", "2026-12-03T16:00:00+00:00",
            "2026-00-03T16:00:00Z", "2026-12-00T16:00:00Z", "2026-04-31T00:00:00Z", "1900-02-29T00:00:00Z",
            "2026-12-03T16:00Z", "+2026-12-03T16:00:00Z", "2026-12-03T16:00:00ZZ",
            "\u0662026-12-03T16:00:00Z", "2026-12-03T16:00:00Z\n", 1764777600, None, ["2026-12-03T16:00:00Z"],
        )
        for created in bad:
            o["keys"][0]["created"] = created
            with self.subTest(created), self.assertRaisesRegex(KeysetError, "created"):
                keyset.load(o)


class KeysetStrictJSON(unittest.TestCase):
    """keyset.load follows one strict rule, identical in the TS, Python and Go SDKs."""

    def setUp(self) -> None:
        self.text = keyset.dump(keyset.create("seal"), secret=True)
        self.obj = json.loads(self.text)

    def test_bom_rejected(self) -> None:
        raw = self.text.encode("utf-8")
        self.assertEqual(len(keyset.load(raw).keys), 1)
        for bad in (b"\xef\xbb\xbf" + raw, bytearray(b"\xef\xbb\xbf" + raw), "\ufeff" + self.text):
            with self.subTest(type(bad).__name__), self.assertRaises(KeysetError):
                keyset.load(bad)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "ks.json")
            p.write_bytes(b"\xef\xbb\xbf" + raw)
            with self.assertRaises(KeysetError):
                keyset.load(p)

    def test_only_utf8(self) -> None:
        for enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-32"):
            with self.subTest(enc), self.assertRaises(KeysetError):
                keyset.load(self.text.encode(enc))
        with self.assertRaises(KeysetError):
            keyset.load(self.text.encode("utf-8") + b"\xff")

    def test_member_names_exact(self) -> None:
        def renamed(o, old, new):
            o = copy.deepcopy(o)
            o[new] = o.pop(old)
            return o

        def renamed_key(o, old, new):
            o = copy.deepcopy(o)
            o["keys"][0][new] = o["keys"][0].pop(old)
            return o

        cases = {
            "Purpose": renamed(self.obj, "purpose", "Purpose"),
            "PQL_KEYSET": renamed(self.obj, "pql_keyset", "PQL_KEYSET"),
            "Keys": renamed(self.obj, "keys", "Keys"),
            "unknown top": {**self.obj, "comment": "x"},
            "key Kid": renamed_key(self.obj, "kid", "Kid"),
            "key Secret": renamed_key(self.obj, "secret", "Secret"),
            "key CREATED": renamed_key(self.obj, "created", "CREATED"),
            "unknown key member": {**self.obj, "keys": [{**self.obj["keys"][0], "note": "x"}]},
        }
        for name, o in cases.items():
            with self.subTest(name), self.assertRaises(KeysetError):
                keyset.load(o)
            with self.subTest(name + " (text)"), self.assertRaises(KeysetError):
                keyset.load(json.dumps(o))

    def test_format_version_is_integer_zero(self) -> None:
        good = self.text.replace('"pql_keyset": 0', '"pql_keyset":0')
        self.assertEqual(len(keyset.load(good).keys), 1)
        for v in ("0.0", "0e0", "0E0", "-0.0", "false", "null", '"0"', "1", "[0]"):
            with self.subTest(v), self.assertRaises(KeysetError):
                keyset.load(self.text.replace('"pql_keyset": 0', f'"pql_keyset": {v}'))

    def test_duplicate_member_rejected(self) -> None:
        # spec/keyset.md 4.1: a member name appears once per object, at any depth.
        t = self.text
        for d in (
            t.replace('"pql_keyset": 0', '"pql_keyset": 1, "pql_keyset": 0'),
            t.replace('"pql_keyset": 0', '"pql_keyset": 0, "pql_keyset": 0'),
            t.replace('"pql_keyset": 0', '"pql_k\\u0065yset": 0, "pql_keyset": 0'),
            t.replace('"kid":', '"kid": 5, "kid":', 1),
        ):
            with self.subTest(d[:60]), self.assertRaises(KeysetError):
                keyset.load(d)

    def test_minus_zero_and_year_zero(self) -> None:
        with self.assertRaises(KeysetError):
            keyset.load(self.text.replace('"pql_keyset": 0', '"pql_keyset": -0'))
        o = json.loads(self.text)
        for c in ("0000-01-01T00:00:00Z", "0000-02-29T00:00:00Z"):
            o["keys"][0]["created"] = c
            with self.subTest(c), self.assertRaises(KeysetError):
                keyset.load(json.dumps(o))

    def test_null_member_value(self) -> None:
        o = json.loads(keyset.dump(keyset.create("sign"), secret=True))
        for m in ("secret", "status", "created", "public", "kid", "suite"):
            bad = json.loads(json.dumps(o))
            bad["keys"][0][m] = None
            with self.subTest(m), self.assertRaises(KeysetError):
                keyset.load(json.dumps(bad))

    def test_mixed_public_private(self) -> None:
        o = json.loads(keyset.dump(keyset.add(keyset.create("seal")), secret=True))
        del o["keys"][1]["secret"]
        with self.assertRaises(KeysetError):
            keyset.load(o)


class KeysetLoadRejects(unittest.TestCase):
    def setUp(self) -> None:
        ks = keyset.add(keyset.create("seal"))
        self.good = json.loads(keyset.dump(ks, secret=True))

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
        o = json.loads(keyset.dump(ks, secret=True))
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


class DumpSecretNeedsPrivate(unittest.TestCase):
    def test_refuses_public(self) -> None:
        ks = keyset.create("sign")
        self.assertIn('"secret"', keyset.dump(ks, secret=True))
        with self.assertRaisesRegex(KeysetError, "private keyset"):
            keyset.dump(keyset.public(ks), secret=True)


if __name__ == "__main__":
    unittest.main()
