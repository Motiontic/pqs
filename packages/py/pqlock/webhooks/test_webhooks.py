"""pqlock.webhooks: ML-DSA-44 webhook signatures, 5-minute window and replay cache."""

import threading
import unittest

from pqlock import webhooks as W
from pqlock import _suite as S
from pqlock.errors import KeysetError, VerifyError

T0 = 1_800_000_000


class WebhooksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = T0
        self.key = W.generate_key()
        self.v = W.Verifier([self.key.public], cache=W.ReplayCache(), clock=lambda: self.now)

    def reject(self, reason: str, header: str, body: bytes) -> None:
        with self.assertRaises(W.WebhookError) as cm:
            self.v.verify(header, body)
        self.assertEqual(cm.exception.reason, reason)
        self.assertIsInstance(cm.exception, VerifyError)

    def test_sign_verify(self) -> None:
        body = b'{"type":"invoice.paid"}'
        h = W.sign(self.key, body, T0)
        self.assertTrue(h.startswith(f"t={T0},kid={self.key.kid},sig="))
        self.assertEqual(self.v.verify(h, body), self.key.kid)

    def test_key(self) -> None:
        k2 = W.SigningKey.from_seed(self.key.seed)
        self.assertEqual((k2.kid, k2.public), (self.key.kid, self.key.public))
        self.assertEqual(len(self.key.public), 1312)
        self.assertRegex(self.key.kid, r"^[0-9a-f]{16}$")
        self.assertNotIn(self.key.seed.hex(), repr(self.key))
        with self.assertRaises(KeysetError):
            W.SigningKey.from_seed(b"x" * 31)
        with self.assertRaises(KeysetError):
            W.Verifier([], cache=W.ReplayCache())
        with self.assertRaises(KeysetError):
            W.Verifier([b"x" * 10], cache=W.ReplayCache())

    def test_replay(self) -> None:
        body = b"hello"
        h = W.sign(self.key, body, T0)
        self.v.verify(h, body)
        self.reject(W.REPLAY, h, body)
        self.reject(W.REPLAY, W.sign(self.key, body, T0), body)  # same delivery, fresh signature
        self.v.verify(W.sign(self.key, body, T0 + 1), body)

    def test_edited_body(self) -> None:
        h = W.sign(self.key, b'{"amount":10}', T0)
        self.reject(W.BAD_SIGNATURE, h, b'{"amount":99}')
        self.v.verify(h, b'{"amount":10}')  # the forgery was not recorded

    def test_tampered_fields(self) -> None:
        h = W.sign(self.key, b"x", T0)
        self.reject(W.BAD_SIGNATURE, h.replace(f"t={T0}", f"t={T0 + 1}"), b"x")
        sig = bytearray(S.from_b64u(h.split(",sig=")[1]))
        sig[100] ^= 1
        self.reject(W.BAD_SIGNATURE, f"t={T0},kid={self.key.kid},sig={S.b64u(bytes(sig))}", b"x")

    def test_unknown_key(self) -> None:
        rogue = W.generate_key()
        self.reject(W.UNKNOWN_KEY, W.sign(rogue, b"x", T0), b"x")
        claimed = W.sign(rogue, b"x", T0).replace(rogue.kid, self.key.kid)
        self.reject(W.BAD_SIGNATURE, claimed, b"x")

    def test_window(self) -> None:
        for d in (-300, 300, -240, 0):
            b = str(d).encode()
            self.v.verify(W.sign(self.key, b, T0 + d), b)
        for d in (-301, 301, -3600, 86400):
            b = str(d).encode()
            self.reject(W.EXPIRED, W.sign(self.key, b, T0 + d), b)

    def test_malformed(self) -> None:
        good = W.sign(self.key, b"", T0)
        sig = good.split(",sig=")[1]
        kid = self.key.kid
        for h in [
            "",
            None,
            "garbage",
            good + ",",
            " " + good,
            good.replace("t=", "T=", 1),
            f"kid={kid},t={T0},sig={sig}",
            f"t=0{T0},kid={kid},sig={sig}",
            f"t=-1,kid={kid},sig={sig}",
            f"t={T0},kid={kid.upper()},sig={sig}",
            f"t={T0},kid={kid[:15]},sig={sig}",
            f"t={T0},kid={kid},sig={sig}=",
            f"t={T0},kid={kid},sig={sig[:-4]}",
            f"t=1800000000000,kid={kid},sig={sig}",
            good + "\n",
        ]:
            self.reject(W.MALFORMED, h, b"")  # type: ignore[arg-type]
        self.v.verify(good, b"")

    def test_cache_full_fails_closed_then_expires(self) -> None:
        v = W.Verifier([self.key.public], cache=W.ReplayCache(2), clock=lambda: self.now)
        for i in range(2):
            v.verify(W.sign(self.key, bytes([i]), self.now), bytes([i]))
        with self.assertRaises(W.WebhookError) as cm:
            v.verify(W.sign(self.key, b"\x09", self.now), b"\x09")
        self.assertEqual(cm.exception.reason, W.CACHE_FULL)
        self.now += 301
        v.verify(W.sign(self.key, b"\x09", self.now), b"\x09")

    def test_concurrent_replay_accepted_once(self) -> None:
        h = W.sign(self.key, b"once", T0)
        ok = []

        def go() -> None:
            try:
                self.v.verify(h, b"once")
                ok.append(1)
            except W.WebhookError:
                pass

        ts = [threading.Thread(target=go) for _ in range(16)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(ok), 1)

    def test_one_shot_needs_cache(self) -> None:
        cache = W.ReplayCache()
        h = W.sign(self.key, b"x")
        self.assertEqual(W.verify([self.key.public], h, b"x", cache=cache), self.key.kid)
        with self.assertRaises(W.WebhookError):
            W.verify([self.key.public], h, b"x", cache=cache)
        with self.assertRaises(TypeError):
            W.verify([self.key.public], h, b"x", cache=None)  # type: ignore[arg-type]

    def test_verifier_needs_cache(self) -> None:
        # No private default cache: a Verifier rebuilt per request would accept every replay.
        with self.assertRaises(TypeError):
            W.Verifier([self.key.public])  # type: ignore[call-arg]
        for bad in (None, {}, object()):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                W.Verifier([self.key.public], cache=bad)  # type: ignore[arg-type]
        cache = W.ReplayCache()
        h = W.sign(self.key, b"x", T0)
        W.Verifier([self.key.public], cache=cache, clock=lambda: T0).verify(h, b"x")
        with self.assertRaises(W.WebhookError) as cm:  # a second Verifier sharing the cache sees the replay
            W.Verifier([self.key.public], cache=cache, clock=lambda: T0).verify(h, b"x")
        self.assertEqual(cm.exception.reason, W.REPLAY)

    def test_bad_args(self) -> None:
        with self.assertRaises(ValueError):
            W.Verifier([self.key.public], cache=W.ReplayCache(), tolerance=0)
        with self.assertRaises(ValueError):
            W.sign(self.key, b"x", -1)
        with self.assertRaises(TypeError):
            W.sign(self.key, "text")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
