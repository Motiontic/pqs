"""Input limits (spec/limits.md): every row at limit + 1 (rejected with the module's error, before
any decode or parse) and at the limit where that input is cheap to build. Inputs are length-only;
the envelope, `pql1.` text and seal_batch field limits are exercised with the module constant
patched small, so the only MAX_PLAINTEXT-sized allocation is the one seal-side check."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pqlock
from pqlock import _limits, _suite as S
from pqlock import audit, keyset, legacy, policy, seal, seal_batch, sign, tokens
from pqlock import webhooks as W
from pqlock.errors import KeysetError, OpenError, PolicyError, PQLError, VerifyError

DEEP = "[" * 100_000  # nested too deeply for the JSON parser (RecursionError inside json)
NOW = 1_800_000_000


def b64_spy():
    """Patch the shared base64url decoder with a spy, to show a check ran before decoding."""
    return mock.patch.object(S, "from_b64u", wraps=S.from_b64u)


class Constants(unittest.TestCase):
    def test_values(self) -> None:
        L = _limits
        self.assertEqual(pqlock.MAX_PLAINTEXT, 67_108_864)
        self.assertIn("MAX_PLAINTEXT", pqlock.__all__)
        self.assertEqual(L.MAX_SEAL_TEXT, 89_480_811)
        self.assertEqual(L.MAX_SIG_TEXT, 6_323)
        self.assertEqual(L.MAX_SIG_TEXT, 5 + -(-4 * max(sign.sig_len(s) for s in S.SUITE_IDS) // 3))
        self.assertEqual(L.MAX_SEAL_TEXT, 5 + -(-4 * (max(seal.min_len(s) for s in S.SUITE_IDS) + L.MAX_PLAINTEXT) // 3))
        self.assertEqual((L.MAX_KEYSET_BYTES, L.MAX_JWKS_BYTES, L.MAX_AUDIT_LINE_BYTES), (1 << 20,) * 3)
        self.assertEqual((L.MAX_TOKEN_BYTES, L.MAX_JWT_BYTES, L.MAX_POLICY_BYTES), (1 << 16,) * 3)
        self.assertEqual((L.MAX_WEBHOOK_HEADER_BYTES, L.MAX_AUDIT_CALL_BYTES), (8192, 512 * 1024))
        self.assertEqual((L.MIN_RSA_BITS, L.MAX_RSA_BITS), (2048, 8192))

    def test_too_long_counts_utf8_bytes(self) -> None:
        self.assertFalse(_limits.too_long("a" * 4, 4))
        self.assertTrue(_limits.too_long("a" * 5, 4))
        self.assertTrue(_limits.too_long("é" * 3, 4))  # 3 characters, 6 bytes
        self.assertFalse(_limits.too_long("é" * 2, 4))
        self.assertTrue(_limits.too_long(b"x" * 5, 4))
        self.assertTrue(_limits.too_long(memoryview(b"x" * 5), 4))

    def test_read_file_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "f")
            p.write_bytes(b"x" * 100)
            self.assertEqual(len(_limits.read_file(p, 10)), 11)
            self.assertEqual(len(_limits.read_file(p, 100)), 100)


class Seal(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = {s: keyset.create("seal", suite=s) for s in S.SUITE_NAMES}

    def test_plaintext_over_max_is_refused(self) -> None:
        # The one MAX_PLAINTEXT-sized allocation in the Python unit tests.
        with self.assertRaises(PQLError):
            seal.seal(bytes(pqlock.MAX_PLAINTEXT + 1), self.ks["PQL-DEFAULT"])

    def test_envelope_max_per_suite(self) -> None:
        with mock.patch.object(seal, "MAX_PLAINTEXT", 100):
            for name, ks in self.ks.items():
                with self.subTest(suite=name):
                    with self.assertRaises(PQLError):
                        seal.seal(b"x" * 101, ks)
                    env = seal.seal(b"x" * 100, ks)  # at the limit: accepted
                    self.assertEqual(len(env), seal.min_len(ks.primary.suite_id) + 100)
                    self.assertEqual(seal.open(env, ks), b"x" * 100)
                    self.assertEqual(seal.open(seal.to_text(env), ks), b"x" * 100)
                    with self.assertLogs("pqlock", "DEBUG") as logs, self.assertRaises(OpenError):
                        seal.open(env + b"\0", ks)
                    self.assertIn("too long", logs.output[0])

    def test_text_max_checked_before_decoding(self) -> None:
        ks = self.ks["PQL-DEFAULT"]
        with mock.patch.object(seal, "MAX_SEAL_TEXT", 105), b64_spy() as spy:
            with self.assertRaises(ValueError):
                seal.from_text("pql1." + "A" * 101)
            with self.assertRaises(OpenError):
                seal.open("pql1." + "A" * 101, ks)
            spy.assert_not_called()
            self.assertEqual(len(seal.from_text("pql1." + "A" * 100)), 75)  # at the limit: decoded
            spy.assert_called_once()


class Sign(unittest.TestCase):
    def test_text_max(self) -> None:
        ks = keyset.create("sign")
        at = "pqlg." + "A" * (_limits.MAX_SIG_TEXT - 5)
        self.assertEqual(len(sign.from_text(at)), 4738)  # the largest suite's exact length
        with b64_spy() as spy:
            with self.assertRaises(ValueError):
                sign.from_text(at + "A")
            with self.assertRaises(VerifyError):
                sign.verify(b"m", at + "A", ks)
            spy.assert_not_called()


class KeysetLimits(unittest.TestCase):
    MAX = _limits.MAX_KEYSET_BYTES

    def test_json_max(self) -> None:
        for over in (" " * (self.MAX - 1) + "{}", (" " * (self.MAX - 1) + "{}").encode(), " " + "é" * (self.MAX // 2)):
            with self.subTest(kind=type(over).__name__), self.assertRaisesRegex(KeysetError, "1 MiB"):
                keyset.load(over)
        at = " " * (self.MAX - 2) + "{}"  # at the limit: parsed, then refused for its content
        with self.assertRaises(KeysetError) as cm:
            keyset.load(at)
        self.assertNotIn("1 MiB", str(cm.exception))
        text = keyset.dump(keyset.create("seal"))
        self.assertEqual(len(keyset.load(" " * (self.MAX - len(text)) + text).keys), 1)

    def test_file_max(self) -> None:
        text = keyset.dump(keyset.create("seal")).encode()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "ks.json")
            p.write_bytes(b" " * (self.MAX - len(text)) + text)
            self.assertEqual(len(keyset.load(p).keys), 1)
            p.write_bytes(b" " * (self.MAX + 1 - len(text)) + text)
            with self.assertRaisesRegex(KeysetError, "1 MiB"):
                keyset.load(p)
            with self.assertRaises(FileNotFoundError):  # OSError stays OSError
                keyset.load(Path(d, "missing.json"))

    def test_deep_nesting(self) -> None:
        for src in (DEEP, DEEP.encode()):
            with self.assertRaises(KeysetError):
                keyset.load(src)


class Tokens(unittest.TestCase):
    MAX = _limits.MAX_TOKEN_BYTES

    def test_token_max(self) -> None:
        ks = keyset.create("token")
        with b64_spy() as spy:
            with self.assertRaises(VerifyError):
                tokens.check("A." * 2 + "A" * (self.MAX - 3), ks, iss="i", aud="a", now=NOW)
            spy.assert_not_called()
            with self.assertRaises(VerifyError):  # at the limit: parsed, then refused
                tokens.check("A." * 2 + "A" * (self.MAX - 4), ks, iss="i", aud="a", now=NOW)
            spy.assert_called()

    def test_reference_key_max(self) -> None:
        self.assertIsNone(tokens.reference_key("pqlr." + "A" * self.MAX))
        self.assertIsNotNone(tokens.reference_key("pqlr." + "A" * 43))

    def test_deep_nesting(self) -> None:
        ks = keyset.create("token")
        part = S.b64u(b"[" * 40_000)  # deep, yet under the token limit
        with self.assertRaises(VerifyError):
            tokens.check(part + "." + part + ".AA", ks, iss="i", aud="a", now=NOW)


class Webhooks(unittest.TestCase):
    MAX = _limits.MAX_WEBHOOK_HEADER_BYTES

    def test_header_max_before_regex(self) -> None:
        key = W.generate_key()
        v = W.Verifier([key.public], cache=W.ReplayCache(), clock=lambda: NOW)
        prefix = f"t={NOW},kid={key.kid},sig="
        spy = mock.Mock(wraps=W._HEADER_RE)
        with mock.patch.object(W, "_HEADER_RE", spy):
            for over in (prefix + "A" * (self.MAX + 1 - len(prefix)), prefix + "é" * (self.MAX // 2)):
                with self.assertRaises(W.WebhookError) as cm:
                    v.verify(over, b"{}")
                self.assertEqual(cm.exception.reason, W.MALFORMED)
            spy.fullmatch.assert_not_called()
            with self.assertRaises(W.WebhookError):  # at the limit: parsed (wrong signature length)
                v.verify(prefix + "A" * (self.MAX - len(prefix)), b"{}")
            spy.fullmatch.assert_called_once()
        self.assertEqual(v.verify(W.sign(key, b"{}", NOW), b"{}"), key.kid)


class SealBatch(unittest.TestCase):
    def test_plaintext_and_field_max(self) -> None:
        ks = keyset.create("seal")
        ctx = ("t", "c", "1")
        with mock.patch.object(seal_batch, "MAX_PLAINTEXT", 100):
            s = seal_batch.Sealer(ks)
            with self.assertRaises(PQLError):
                s.seal(ctx, b"x" * 101)
            field = s.seal(ctx, b"x" * 100)  # at the limit
            o = seal_batch.Opener(s.record, ks)
            self.assertEqual(o.open(ctx, field), b"x" * 100)
            with self.assertLogs("pqlock", "DEBUG") as logs, self.assertRaises(OpenError):
                o.open(ctx, field + b"\0")
            self.assertIn("framing", logs.output[0])
            with self.assertRaises(OpenError):
                o.open(ctx, 10**9)  # not bytes: never bytes(int)-allocated


class Legacy(unittest.TestCase):
    def test_jwks_max(self) -> None:
        j = json.dumps({"keys": [{"kty": "RSA", "n": S.b64u(b"\xc3" * 256), "e": "AQAB"}]})
        self.assertEqual(len(legacy.load_jwks(" " * (_limits.MAX_JWKS_BYTES - len(j)) + j)), 1)
        for over in (" " * (_limits.MAX_JWKS_BYTES + 1 - len(j)) + j, (" " * (_limits.MAX_JWKS_BYTES + 1 - len(j)) + j).encode()):
            with self.assertRaisesRegex(PQLError, "1 MiB"):
                legacy.load_jwks(over)
        for src in (DEEP, DEEP.encode()):
            with self.assertRaises(PQLError):
                legacy.load_jwks(src)

    def test_jwt_max(self) -> None:
        keys = legacy.load_jwks({"keys": [{"kty": "RSA", "n": S.b64u(b"\xc3" * 256), "e": "AQAB"}]})
        on = policy.load("legacy: verify-only\n")
        with b64_spy() as spy:
            with self.assertRaises(VerifyError):
                legacy.verify_jwt("A." * 2 + "A" * (_limits.MAX_JWT_BYTES - 3), keys, iss="i", aud="a", policy=on, now=NOW)
            spy.assert_not_called()
            with self.assertRaises(VerifyError):  # at the limit: parsed, then refused
                legacy.verify_jwt("A." * 2 + "A" * (_limits.MAX_JWT_BYTES - 4), keys, iss="i", aud="a", policy=on, now=NOW)
            spy.assert_called()
        part = S.b64u(b"[" * 40_000)
        with self.assertRaises(VerifyError):
            legacy.verify_jwt(part + "." + part + ".AA", keys, iss="i", aud="a", policy=on, now=NOW)


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("sign")

    def test_call_max(self) -> None:
        MAX = _limits.MAX_AUDIT_CALL_BYTES
        text = json.dumps(audit.sign_call(self.ks, "agent-1", "add", {"a": 1}, now_ms=NOW * 1000))
        at = " " * (MAX - len(text)) + text
        self.assertEqual(audit.parse_call(at)["tool"], "add")
        self.assertEqual(audit.parse_call(at.encode())["tool"], "add")
        for bad in (" " + at, (" " + at).encode(), DEEP):
            with self.assertRaises(audit.CallError) as cm:
                audit.parse_call(bad)
            self.assertEqual(cm.exception.reason, "malformed")

    def test_line_max(self) -> None:
        MAX = _limits.MAX_AUDIT_LINE_BYTES
        log = audit.AuditLog(self.ks)
        log.append({"decision": "accepted"}, now_ms=NOW * 1000)
        line = log.text().rstrip("\n")
        pub = keyset.public(self.ks)
        self.assertTrue(audit.verify(" " * (MAX - len(line)) + line + "\n", pub, length=1, head=log.head).ok)
        r = audit.verify(" " * (MAX + 1 - len(line)) + line + "\n", pub, unanchored=True)
        self.assertEqual((r.ok, r.first_bad, r.reason), (False, 0, "malformed"))
        r = audit.verify(DEEP + "\n", pub, unanchored=True)
        self.assertEqual((r.ok, r.reason), (False, "malformed"))


class Policy(unittest.TestCase):
    MAX = _limits.MAX_POLICY_BYTES

    def test_text_max_counts_utf8_bytes(self) -> None:
        at = "# " + "x" * (self.MAX - 2)
        self.assertEqual(policy.load(at), policy.DEFAULT)
        self.assertEqual(policy.load(at.encode()), policy.DEFAULT)
        # 32 769 characters but 65 538 UTF-8 bytes: over the limit.
        for over in (at + "x", (at + "x").encode(), "# " + "é" * (self.MAX // 2)):
            with self.assertRaisesRegex(PolicyError, "too large"):
                policy.load(over)

    def test_file_max(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "pql.policy.yaml")
            p.write_bytes(b"#" * self.MAX)
            self.assertEqual(policy.load(p), policy.DEFAULT)
            p.write_bytes(b"#" * (self.MAX + 1))
            with self.assertRaisesRegex(PolicyError, "too large"):
                policy.load(p)
            with self.assertRaises(FileNotFoundError):
                policy.load(Path(d, "missing.yaml"))


class TokenIssueLimit(unittest.TestCase):
    def test_issue_refuses_token_check_would_reject(self):
        ks = keyset.create("token")
        with self.assertRaises(PQLError):
            tokens.issue({"iss": "i", "aud": "a", "sub": "s", "pad": "x" * 70000}, ks)
        tok = tokens.issue({"iss": "i", "aud": "a", "sub": "s", "pad": "x" * 1000}, ks)
        self.assertEqual(tokens.check(tok, ks, iss="i", aud="a")["sub"], "s")


MAX_LINE = _limits.MAX_AUDIT_LINE_BYTES


class AuditWriterLimit(unittest.TestCase):
    def test_writer_never_produces_a_line_verify_rejects(self):
        ks = keyset.create("sign")
        log = audit.AuditLog(ks)
        with self.assertRaises(PQLError):
            log.append("x" * (MAX_LINE + 1))
        with self.assertRaises(PQLError):  # event fits, but the signed line would not
            log.append("x" * (MAX_LINE - 100))
        with self.assertRaises(PQLError):
            audit.append("", "x" * (MAX_LINE - 100), ks)
        log.append("ok")
        self.assertTrue(audit.verify(log.text(), keyset.public(ks), length=len(log), head=log.head).ok)


if __name__ == "__main__":
    unittest.main()
