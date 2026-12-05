"""pqlock.fips: FIPS mode (SPEC items 12-14). CI engines have no FIPS provider, so the engine's FIPS
state is simulated through the test-only hook pqlock.fips._testing."""

import inspect
import io
import json
import os
import re
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import pqlock
from pqlock import _suite as S
from pqlock import audit, fips, keyset, legacy, policy, rotate, seal, seal_batch, sign, stream, tokens, webhooks
from pqlock.errors import KeysetError, OpenError, PolicyError, PQLError, VerifyError
from pqlock.fips import _testing
from pqlock.seal import _testing as seal_testing

NOW = 1_800_000_000
ROW = ("customers", "email", "42")


class Hooked(unittest.TestCase):
    """Every test starts with FIPS mode off and the engine simulated as not FIPS, and resets after."""

    def setUp(self) -> None:
        env = mock.patch.dict(os.environ, {"PQL_TEST_HOOKS": "1"})
        env.start()
        self.addCleanup(env.stop)
        _testing.reset()
        self.addCleanup(_testing.reset)
        _testing.set_engine_fips(False)

    def fips_on(self) -> None:
        _testing.set_engine_fips(True)
        fips.enable()
        self.assertTrue(fips.enabled())


class Switch(Hooked):
    def test_enable_needs_the_engine(self) -> None:
        self.assertFalse(fips.enabled())
        with self.assertRaisesRegex(PQLError, "FIPS"):
            fips.enable()
        self.assertFalse(fips.enabled())

    def test_enable_and_one_way(self) -> None:
        self.fips_on()
        fips.enable()  # again: no-op
        _testing.set_engine_fips(False)  # even if the engine stopped reporting it
        self.assertTrue(fips.enabled())
        self.assertFalse(any(re.search("disable|off|reset", n) for n in dir(fips)), "no way to turn it off")

    def test_auto_on_when_engine_in_fips_mode(self) -> None:
        self.assertFalse(fips.enabled())
        _testing.set_engine_fips(True)
        self.assertTrue(fips.enabled())  # never called enable()
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            keyset.create("seal")

    def test_policy_fips_true_enables(self) -> None:
        with self.assertRaisesRegex(PolicyError, "FIPS mode"):
            policy.load("fips: true")
        self.assertFalse(fips.enabled())
        _testing.set_engine_fips(True)
        self.assertTrue(policy.load("fips: true").fips)
        self.assertTrue(fips.enabled())

    def test_surface(self) -> None:
        self.assertIn("fips", pqlock.__all__)
        self.assertEqual(sorted(fips.__all__), ["enable", "enabled"])
        self.assertNotIn("_testing", fips.__all__)
        # Production code never imports the hook module.
        pat = re.compile(r"^\s*(from\s+\S*_testing|import\s+\S*_testing|from\s+\.\s+import\s+_testing)", re.M)
        for mod in (fips, S, keyset, seal, rotate, seal_batch, stream, policy):
            self.assertIsNone(pat.search(inspect.getsource(mod)), mod.__name__)

    def test_hook_needs_env(self) -> None:
        with mock.patch.dict(os.environ, {"PQL_TEST_HOOKS": "0"}):
            with self.assertRaises(RuntimeError):
                _testing.set_engine_fips(True)
            with self.assertRaises(RuntimeError):
                _testing.reset()

    def test_real_engine(self) -> None:
        # With no override, FIPS mode follows pyca/cryptography's is_fips_enabled().
        from cryptography.hazmat.bindings._rust import openssl as rust_openssl

        _testing.set_engine_fips(None)
        self.assertEqual(fips.enabled(), bool(rust_openssl.is_fips_enabled()))


class Refused(Hooked):
    """Sealing with anything but PQL-CNSA is refused at every entry point and at the choke point."""

    def setUp(self) -> None:
        super().setUp()
        # Material made before FIPS mode turns on.
        self.default = keyset.create("seal")
        self.high = keyset.create("seal", suite="PQL-HIGH")
        self.cnsa = keyset.create("seal", suite="PQL-CNSA")
        self.env_default = seal.seal(b"d", self.default)
        self.env_high = seal.seal(b"h", self.high)
        self.env_cnsa = seal.seal(b"c", self.cnsa)
        self.record, self.fields = seal_batch.seal_batch([(ROW, b"a@x.test")], self.default)
        self.stream = b"".join(stream.seal_iter([b"x" * 100], self.default))
        self.fips_on()

    def test_keyset_create_and_add(self) -> None:
        for suite in ("PQL-DEFAULT", "PQL-HIGH"):
            with self.subTest(suite), self.assertRaisesRegex(KeysetError, "FIPS mode"):
                keyset.create("seal", suite=suite)
            with self.subTest(suite), self.assertRaisesRegex(KeysetError, "FIPS mode"):
                keyset.add(self.cnsa, suite=suite)
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            keyset.create("seal")  # the default suite is PQL-DEFAULT
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            keyset.add(self.default)  # add keeps the primary's suite
        self.assertEqual(keyset.add(self.cnsa).keys[-1].suite, "PQL-CNSA")
        self.assertEqual(keyset.create("seal", suite="PQL-CNSA").primary.suite, "PQL-CNSA")

    def test_seal(self) -> None:
        for ks in (self.default, self.high, keyset.public(self.default)):
            with self.subTest(ks.primary.suite), self.assertRaisesRegex(KeysetError, "FIPS mode"):
                seal.seal(b"m", ks)

    def test_open(self) -> None:
        for env, ks in ((self.env_default, self.default), (self.env_high, self.high)):
            for e in (env, seal.to_text(env)):
                with self.subTest(ks.primary.suite), self.assertRaises(OpenError) as cm:
                    seal.open(e, ks)
                self.assertIs(type(cm.exception), OpenError)
                self.assertIn("FIPS mode", str(cm.exception))
        # Other failures keep the plain message.
        with self.assertRaises(OpenError) as cm:
            seal.open(self.env_default, self.high)  # unknown kid: fails before any KEM work
        self.assertNotIn("FIPS", str(cm.exception))

    def test_seal_batch(self) -> None:
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            seal_batch.seal_batch([(ROW, b"v")], self.default)
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            seal_batch.Sealer(self.cnsa)  # data-key records v0 are PQL-DEFAULT envelopes
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            seal_batch.open_batch(self.record, [ROW], self.fields, self.default)
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            seal_batch.Opener(self.record, self.default)

    def test_stream(self) -> None:
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            stream.seal_stream(io.BytesIO(b"x"), io.BytesIO(), self.default)
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            list(stream.seal_iter([b"x"], self.cnsa))
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            list(stream.open_iter([self.stream], self.default))
        out = io.BytesIO()
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            stream.open_stream(io.BytesIO(self.stream), out, self.default)
        self.assertEqual(out.getvalue(), b"")

    def test_rotate(self) -> None:
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            rotate.new_data_key(self.default, rotate.KIND_BATCH)
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            rotate.rewrap(self.record, self.default)
        stored = []
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            rotate.rewrap_all([self.record], self.default, lambda old, new: stored.append(new))
        self.assertEqual(stored, [])
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            rotate.open_data_key(self.record, self.default, rotate.KIND_BATCH)

    def test_choke_point(self) -> None:
        # The suite dispatch itself refuses, so no caller can bypass the entry-point checks.
        for sid, ks in ((S.SUITE_DEFAULT, self.default), (S.SUITE_HIGH, self.high)):
            with self.subTest(sid):
                with self.assertRaisesRegex(KeysetError, "FIPS mode"):
                    S.kem_encaps(sid, ks.primary.public)
                with self.assertRaisesRegex(KeysetError, "FIPS mode"):
                    S.kem_decaps(sid, ks.primary.secret, b"\0" * S.kem_ct_len(sid))
                with self.assertRaisesRegex(KeysetError, "FIPS mode"):
                    S.seal_hkdf(sid, b"\0" * 32, b"", b"", 32)
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            S.fips_seal_check(0x0004)  # unknown ids are refused too
        with self.assertRaisesRegex(KeysetError, "FIPS mode"):
            seal_testing.seal_with_hooks(
                b"m", self.default, kem_ciphertext=b"\0" * S.XWING_CT_LEN, shared_secret=b"\0" * 32, nonce=b"\0" * 12
            )

    def test_cnsa_seal_open_allowed(self) -> None:
        self.assertEqual(seal.open(self.env_cnsa, self.cnsa), b"c")
        env = seal.seal(b"new", keyset.public(self.cnsa))
        self.assertEqual(seal.open(env, self.cnsa), b"new")
        mixed = keyset.add(self.default, suite="PQL-CNSA")  # a CNSA key in an old keyset
        mixed = keyset.promote(mixed, mixed.keys[-1].kid)
        self.assertEqual(seal.open(seal.seal(b"m", mixed), mixed), b"m")
        with self.assertRaisesRegex(OpenError, "FIPS mode"):
            seal.open(self.env_default, mixed)


class Allowed(Hooked):
    """Signatures (every suite), tokens, webhooks, audit and legacy verify run in FIPS mode."""

    def setUp(self) -> None:
        super().setUp()
        self.fips_on()

    def test_sign_every_suite(self) -> None:
        for suite in ("PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"):
            with self.subTest(suite):
                ks = keyset.add(keyset.create("sign", suite=suite))
                sig = sign.sign(b"release", ks)
                sign.verify(b"release", sig, keyset.public(ks))
                with self.assertRaises(VerifyError):
                    sign.verify(b"other", sig, ks)

    def test_tokens(self) -> None:
        ks = keyset.add(keyset.create("token"))
        tok = tokens.issue({"iss": "i", "sub": "s", "aud": "a"}, ks, now=NOW)
        self.assertEqual(tokens.check(tok, keyset.public(ks), iss="i", aud="a", now=NOW)["sub"], "s")

    def test_webhooks(self) -> None:
        key = webhooks.generate_key()
        v = webhooks.Verifier([key.public], cache=webhooks.ReplayCache(), clock=lambda: NOW)
        self.assertEqual(v.verify(webhooks.sign(key, b"body", NOW), b"body"), key.kid)

    def test_audit(self) -> None:
        ks = keyset.create("sign")
        call = audit.sign_call(ks, "agent-1", "add", {"a": 1}, now_ms=NOW * 1000)
        audit.verify_call(call, lambda a: keyset.public(ks), now_ms=NOW * 1000, replay=audit.ReplayCache())
        log = audit.AuditLog(ks)
        log.append("event")
        self.assertTrue(audit.verify(log.text(), keyset.public(ks), length=1, head=log.head).ok)

    def test_legacy_verify(self) -> None:
        k = ec.generate_private_key(ec.SECP256R1())  # test-only classical key, generated per run
        n = k.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "kid": "old", "x": S.b64u(n.x.to_bytes(32, "big")), "y": S.b64u(n.y.to_bytes(32, "big"))}
        keys = legacy.load_jwks({"keys": [jwk]})
        claims = {"iss": "i", "sub": "s", "aud": "a", "iat": NOW, "exp": NOW + 60}
        si = S.b64u(json.dumps({"alg": "ES256", "kid": "old"}).encode()) + "." + S.b64u(json.dumps(claims).encode())
        r, s = decode_dss_signature(k.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        tok = si + "." + S.b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        self.assertEqual(legacy.verify_jwt(tok, keys, iss="i", aud="a", policy=policy.load("legacy: verify-only\n"), now=NOW)["sub"], "s")

    def test_load_and_dump_keysets(self) -> None:
        # Loading old seal keysets is allowed (open of old data is what FIPS mode refuses).
        _testing.reset()
        _testing.set_engine_fips(False)
        text = keyset.dump(keyset.create("seal"), secret=True)
        self.fips_on()
        self.assertEqual(keyset.load(text).primary.suite, "PQL-DEFAULT")


class EngineLeavesFIPS(Hooked):
    def test_seal_refused_once_the_engine_leaves_fips(self) -> None:
        from pqlock import keyset, seal
        from pqlock.errors import KeysetError, OpenError

        self.fips_on()
        ks = keyset.create("seal", suite="PQL-CNSA")
        env = seal.seal(b"x", ks)
        _testing.set_engine_fips(False)  # the engine left FIPS mode; PQL's FIPS mode stays on
        self.assertTrue(fips.enabled())
        with self.assertRaisesRegex(KeysetError, "no longer active"):
            seal.seal(b"x", ks)
        with self.assertRaisesRegex(OpenError, "no longer active"):
            seal.open(env, ks)


if __name__ == "__main__":
    unittest.main()
