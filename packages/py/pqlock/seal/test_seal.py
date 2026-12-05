"""pqlock.seal unit tests (spec/envelope.md sections 1-4)."""

import json
import unittest

from pqlock import keyset, seal
from pqlock.errors import KeysetError, OpenError


class SealSuites(unittest.TestCase):
    def test_roundtrip_each_suite(self) -> None:
        for suite, minimum in (("PQL-DEFAULT", 1195), ("PQL-HIGH", 1740), ("PQL-CNSA", 1643)):
            with self.subTest(suite):
                ks = keyset.create("seal", suite=suite)
                sid = ks.primary.suite_id
                self.assertEqual(seal.min_len(sid), minimum)
                for n in (0, 33):
                    env = seal.seal(bytes(n), keyset.public(ks))
                    self.assertEqual(len(env), minimum + n)
                    self.assertEqual(int.from_bytes(env[5:7], "big"), sid)
                    self.assertEqual(seal.open(env, ks), bytes(n))
                    self.assertEqual(seal.open(seal.to_text(env), ks), bytes(n))

    def test_rotation_default_to_high_opens_old_data(self) -> None:
        ks = keyset.create("seal")
        old = seal.seal(b"old", ks)
        ks = keyset.add(ks, suite="PQL-HIGH")
        ks = keyset.promote(ks, ks.keys[-1].kid)
        new = seal.seal(b"new", keyset.public(ks))
        self.assertEqual(int.from_bytes(new[5:7], "big"), 0x0002)
        self.assertEqual(seal.open(old, ks), b"old")
        self.assertEqual(seal.open(new, ks), b"new")
        ks = keyset.retire(ks, ks.keys[0].kid)  # retired keys still open
        self.assertEqual(seal.open(old, keyset.load(keyset.dump(ks, secret=True))), b"old")

    def test_suite_rewrite_fails(self) -> None:
        ks = keyset.add(keyset.add(keyset.create("seal", suite="PQL-HIGH"), suite="PQL-CNSA"), suite="PQL-DEFAULT")
        for k in ks.keys:
            env = seal.seal(b"m", keyset.promote(ks, k.kid))
            self.assertEqual(seal.open(env, ks), b"m")
            for other in (0x0001, 0x0002, 0x0003, 0x00FF, 0x0000, 0x0004):
                if other == k.suite_id:
                    continue
                bad = env[:5] + other.to_bytes(2, "big") + env[7:]
                with self.subTest((k.suite, other)), self.assertRaises(OpenError):
                    seal.open(bad, ks)


class SealOpen(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("seal")

    def test_roundtrip_sizes(self) -> None:
        for n in (0, 1, 15, 16, 17, 1024, 100_000):
            with self.subTest(n):
                pt = bytes(range(256)) * (n // 256) + bytes(n % 256)
                env = seal.seal(pt, self.ks)
                self.assertEqual(len(env), seal.MIN_LEN + n)
                self.assertEqual(env[:4], b"PQL1")
                self.assertEqual(env[7:15], self.ks.primary.kid)
                self.assertEqual(seal.open(env, self.ks), pt)
                self.assertEqual(seal.open(seal.to_text(env), self.ks), pt)

    def test_randomized(self) -> None:
        self.assertNotEqual(seal.seal(b"x", self.ks), seal.seal(b"x", self.ks))

    def test_bytes_like_inputs(self) -> None:
        env = seal.seal(bytearray(b"abc"), self.ks)
        self.assertEqual(seal.open(memoryview(env), self.ks), b"abc")
        with self.assertRaises(TypeError):
            seal.seal("text", self.ks)

    def test_public_keyset_seals_but_cannot_open(self) -> None:
        pub = keyset.public(self.ks)
        env = seal.seal(b"hi", pub)
        self.assertEqual(seal.open(env, self.ks), b"hi")
        with self.assertRaises(OpenError):
            seal.open(env, pub)

    def test_domain_separation(self) -> None:
        env = seal.seal(b"hi", self.ks)
        for purpose in ("sign", "token"):
            other = keyset.create(purpose)
            with self.subTest(purpose):
                with self.assertRaises(KeysetError):
                    seal.seal(b"hi", other)
                with self.assertRaises(OpenError):
                    seal.open(env, other)

    def test_rotation_keeps_old_data_readable(self) -> None:
        ks = keyset.create("seal")
        old = seal.seal(b"old", ks)
        ks = keyset.add(ks)
        ks = keyset.promote(ks, ks.keys[1].kid)
        new = seal.seal(b"new", ks)
        self.assertEqual(new[7:15], ks.keys[1].kid)
        ks = keyset.retire(ks, ks.keys[0].kid)
        self.assertEqual(seal.open(old, ks), b"old")
        self.assertEqual(seal.open(new, ks), b"new")
        # Removing the key from the keyset is the only way to stop it opening.
        obj = json.loads(keyset.dump(ks, secret=True))
        obj["keys"] = obj["keys"][1:]
        only_new = keyset.load(obj)
        with self.assertRaises(OpenError):
            seal.open(old, only_new)

    def test_wrong_keyset(self) -> None:
        env = seal.seal(b"hi", self.ks)
        with self.assertRaises(OpenError):
            seal.open(env, keyset.create("seal"))

    def test_every_single_bit_flip_in_header_and_trailer_fails(self) -> None:
        env = bytearray(seal.seal(b"payload", self.ks))
        positions = list(range(0, 16)) + [100, 1100, 1134, 1135, 1146, 1147, 1153, len(env) - 33, len(env) - 1]
        for i in positions:
            with self.subTest(i):
                bad = bytearray(env)
                bad[i] ^= 0x01
                with self.assertRaises(OpenError):
                    seal.open(bytes(bad), self.ks)

    def test_junk_inputs_raise_only_open_error(self) -> None:
        for junk in (b"", b"PQL1", None, 42, "", "pql1.", "pql1.===", "PQL1.AAAA", b"\x00" * 5000):
            with self.subTest(repr(junk)[:20]), self.assertRaises(OpenError):
                seal.open(junk, self.ks)

    def test_error_message_has_no_reason(self) -> None:
        env = bytearray(seal.seal(b"x", self.ks))
        env[-1] ^= 1
        with self.assertRaises(OpenError) as cm:
            seal.open(bytes(env), self.ks)
        self.assertEqual(str(cm.exception), "pql: open failed")
        self.assertIsNone(cm.exception.__cause__)
        self.assertTrue(cm.exception.__suppress_context__)

    def test_text_form_rules(self) -> None:
        env = seal.seal(b"t", self.ks)
        text = seal.to_text(env)
        self.assertTrue(text.startswith("pql1."))
        self.assertNotIn("=", text)
        self.assertEqual(seal.from_text(text), env)
        for bad in ("PQL1." + text[5:], text + "=", text + " ", text[:-1] + "*", "pqlg." + text[5:]):
            with self.subTest(bad[-3:]), self.assertRaises(OpenError):
                seal.open(bad, self.ks)

    def test_text_form_rejects_noncanonical_trailing_bits(self) -> None:
        # 1195 + 1 bytes = 1196 -> 1196 % 3 == 2: the last char carries 2 unused bits.
        env = seal.seal(b"x", self.ks)
        text = seal.to_text(env)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = alphabet.index(text[-1])
        tweaked = text[:-1] + alphabet[last | 1]
        self.assertNotEqual(tweaked, text)
        with self.assertRaises(ValueError):
            seal.from_text(tweaked)
        with self.assertRaises(OpenError):
            seal.open(tweaked, self.ks)


if __name__ == "__main__":
    unittest.main()
