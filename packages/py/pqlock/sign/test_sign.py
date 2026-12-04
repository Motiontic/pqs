"""pqlock.sign unit tests (spec/envelope.md section 5, spec/suites.md section 3)."""

import unittest

from pqlock import _suite as S
from pqlock import keyset, sign
from pqlock.errors import KeysetError, VerifyError


class SignSuites(unittest.TestCase):
    def test_roundtrip_each_suite(self) -> None:
        for suite, length in (("PQL-DEFAULT", 3388), ("PQL-HIGH", 4738), ("PQL-CNSA", 4642)):
            with self.subTest(suite):
                ks = keyset.create("sign", suite=suite)
                sid = ks.primary.suite_id
                self.assertEqual(sign.sig_len(sid), length)
                sig = sign.sign(b"msg", ks)
                self.assertEqual(len(sig), length)
                self.assertEqual(int.from_bytes(sig[5:7], "big"), sid)
                sign.verify(b"msg", sig, keyset.public(ks))
                sign.verify(b"msg", sign.to_text(sig), ks)
                with self.assertRaises(VerifyError):
                    sign.verify(b"msh", sig, ks)

    def test_rotation_default_to_high_verifies_old(self) -> None:
        ks = keyset.create("sign")
        old = sign.sign(b"m", ks)
        ks = keyset.add(ks, suite="PQL-HIGH")
        ks = keyset.promote(ks, ks.keys[-1].kid)
        new = sign.sign(b"m", ks)
        self.assertEqual(len(new), 4738)
        pub = keyset.public(ks)
        sign.verify(b"m", old, pub)
        sign.verify(b"m", new, pub)

    def test_suite_rewrite_fails(self) -> None:
        ks = keyset.add(keyset.add(keyset.create("sign", suite="PQL-HIGH"), suite="PQL-CNSA"), suite="PQL-DEFAULT")
        for k in ks.keys:
            sig = sign.sign(b"m", keyset.promote(ks, k.kid))
            sign.verify(b"m", sig, ks)
            for other in (0x0001, 0x0002, 0x0003, 0x00FF):
                if other != k.suite_id:
                    with self.subTest((k.suite, other)), self.assertRaises(VerifyError):
                        sign.verify(b"m", sig[:5] + other.to_bytes(2, "big") + sig[7:], ks)

    def test_high_ecdsa_half(self) -> None:
        ks = keyset.create("sign", suite="PQL-HIGH")
        sig = sign.sign(b"m", ks)
        n = S.P384_N.to_bytes(48, "big")
        r, s = sig[-96:-48], sig[-48:]
        for rr, ss in ((bytes(48), s), (r, bytes(48)), (n, s), (r, n), (b"\xff" * 48, s), (r, b"\xff" * 48)):
            with self.assertRaises(VerifyError):
                sign.verify(b"m", sig[:-96] + rr + ss, ks)
        # s and n - s both verify (ECDSA malleability, spec/suites.md section 6.3).
        s2 = (S.P384_N - int.from_bytes(s, "big")).to_bytes(48, "big")
        sign.verify(b"m", sig[:-48] + s2, ks)


class SignVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("sign")

    def test_roundtrip(self) -> None:
        for msg in (b"", b"release v0.1.0", bytes(70_000)):
            with self.subTest(len(msg)):
                sig = sign.sign(msg, self.ks)
                self.assertEqual(len(sig), sign.SIG_LEN)
                self.assertEqual(sig[:4], b"PQLG")
                self.assertEqual(sig[7:15], self.ks.primary.kid)
                self.assertIsNone(sign.verify(msg, sig, self.ks))
                sign.verify(msg, sign.to_text(sig), self.ks)

    def test_public_keyset_verifies_but_cannot_sign(self) -> None:
        pub = keyset.public(self.ks)
        sig = sign.sign(b"m", self.ks)
        sign.verify(b"m", sig, pub)
        with self.assertRaises(KeysetError):
            sign.sign(b"m", pub)

    def test_domain_separation(self) -> None:
        sig = sign.sign(b"m", self.ks)
        for purpose in ("seal", "token"):
            other = keyset.create(purpose)
            with self.subTest(purpose):
                with self.assertRaises(KeysetError):
                    sign.sign(b"m", other)
                with self.assertRaises(VerifyError):
                    sign.verify(b"m", sig, other)

    def test_tampering_fails(self) -> None:
        sig = sign.sign(b"m", self.ks)
        with self.assertRaises(VerifyError):
            sign.verify(b"M", sig, self.ks)
        for i in (0, 4, 6, 7, 14, 15, 2000, 3323, 3324, 3387):
            bad = bytearray(sig)
            bad[i] ^= 0x80
            with self.subTest(i), self.assertRaises(VerifyError):
                sign.verify(b"m", bytes(bad), self.ks)

    def test_each_half_is_required(self) -> None:
        sig = sign.sign(b"m", self.ks)
        header, d, e = sig[:15], sig[15:3324], sig[3324:]
        other = sign.sign(b"other", self.ks)
        # Right length, one half replaced by a valid half over a different message.
        for mixed in (header + other[15:3324] + e, header + d + other[3324:]):
            with self.assertRaises(VerifyError):
                sign.verify(b"m", mixed, self.ks)
        for stripped in (header + d, header + e):
            with self.assertRaises(VerifyError):
                sign.verify(b"m", stripped, self.ks)

    def test_composite_verify_checks_both_halves(self) -> None:
        sig = sign.sign(b"m", self.ks)
        pk = self.ks.primary.public
        self.assertTrue(S.composite_verify(pk, sig[:15], b"m", sig[15:]))
        broken_e = sig[15:3324] + bytes(64)
        broken_d = bytes(3309) + sig[3324:]
        self.assertFalse(S.composite_verify(pk, sig[:15], b"m", broken_e))
        self.assertFalse(S.composite_verify(pk, sig[:15], b"m", broken_d))

    def test_rotation_retired_key_still_verifies(self) -> None:
        ks = keyset.create("sign")
        old = sign.sign(b"m", ks)
        ks = keyset.add(ks)
        ks = keyset.promote(ks, ks.keys[1].kid)
        ks = keyset.retire(ks, ks.keys[0].kid)
        sign.verify(b"m", old, ks)
        self.assertEqual(sign.sign(b"m", ks)[7:15], ks.keys[1].kid)

    def test_wrong_key(self) -> None:
        with self.assertRaises(VerifyError):
            sign.verify(b"m", sign.sign(b"m", self.ks), keyset.create("sign"))

    def test_junk(self) -> None:
        for junk in (b"", None, 3, "pqlg.", "PQLG." + "A" * 4518, b"\x00" * 3388):
            with self.subTest(repr(junk)[:15]), self.assertRaises(VerifyError):
                sign.verify(b"m", junk, self.ks)
        with self.assertRaises(TypeError):
            sign.verify("m", sign.sign(b"m", self.ks), self.ks)


if __name__ == "__main__":
    unittest.main()
