"""spec/vectors conformance for the Python SDK (run by conformance/run.sh and `make unit`).

Every positive vector must reproduce through the public API (seal via the test-only hook), every
negative vector must fail with the single public error type: OpenError for open, VerifyError for
verify and tokens.check.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from pqlock import _suite as S
from pqlock import keyset, seal, sign, tokens
from pqlock.errors import KeysetError, OpenError, VerifyError
from pqlock.seal import _testing

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "vectors"


def _load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text())


H = bytes.fromhex
KEYS = {k["label"]: k for k in _load("keys.json")["keys"]}
SUITES = _load("suites.json")
SUITE_KEYS = {k["label"]: k for k in SUITES["keys"]}
assert not set(KEYS) & set(SUITE_KEYS), "vector key labels must be unique across files"


def make_keyset(labels: list[str], table: dict | None = None) -> keyset.Keyset:
    """Build a keyset from vector keys through the real loader (which re-derives public and kid)."""
    table = KEYS if table is None else table
    keys = []
    for i, label in enumerate(labels):
        k = table[label]
        keys.append(
            {
                "kid": k["kid"],
                "suite": k["suite"],
                "status": "primary" if i == 0 else "active",
                "created": "2026-12-03T16:00:00Z",
                "public": S.b64u(H(k["public"])),
                "secret": S.b64u(H(k["seed"])),
            }
        )
    return keyset.load({"pql_keyset": 0, "purpose": table[labels[0]]["purpose"], "keys": keys})


def suite_keyset(labels: list[str]) -> keyset.Keyset:
    return make_keyset(labels, SUITE_KEYS)


class VectorFiles(unittest.TestCase):
    def test_format_and_note(self) -> None:
        for f in ("keys.json", "seal.json", "seal-negative.json", "sign.json", "sign-negative.json", "tokens.json", "suites.json"):
            j = _load(f)
            self.assertEqual(j["format"], "pql-vectors/v0", f)
            self.assertIn("TEST ONLY", j["note"], f)


class VectorsKeys(unittest.TestCase):
    def test_public_and_kid_derive_from_seed(self) -> None:
        for label, k in KEYS.items():
            with self.subTest(label):
                pub = S.public_from_secret(k["purpose"], H(k["seed"]))
                self.assertEqual(pub, H(k["public"]))
                self.assertEqual(S.kid(S.SUITE_DEFAULT, k["purpose"], pub).hex(), k["kid"])
                ks = make_keyset([label])
                self.assertEqual(ks.primary.kid.hex(), k["kid"])

    def test_xwing_intermediates(self) -> None:
        for label, k in KEYS.items():
            if k["purpose"] != "seal":
                continue
            with self.subTest(label):
                i = k["intermediates"]
                expanded = S.shake256(H(k["seed"]), 96)
                self.assertEqual(expanded[:64].hex(), i["mlkem_seed"])
                self.assertEqual(expanded[64:].hex(), i["x25519_sk"])
                x = S.XWingSecret(H(k["seed"]))
                self.assertEqual(x.public[: S.MLKEM_PK_LEN].hex(), i["mlkem_pk"])
                self.assertEqual(x.pk_x.hex(), i["x25519_pk"])


class VectorsSeal(unittest.TestCase):
    def setUp(self) -> None:
        self._env = os.environ.get("PQL_TEST_HOOKS")
        os.environ["PQL_TEST_HOOKS"] = "1"

    def tearDown(self) -> None:
        if self._env is None:
            os.environ.pop("PQL_TEST_HOOKS", None)
        else:
            os.environ["PQL_TEST_HOOKS"] = self._env

    def test_positive(self) -> None:
        j = _load("seal.json")
        ks = make_keyset(j["keyset"])
        for v in j["vectors"]:
            with self.subTest(v["name"]):
                env = H(v["envelope"])
                pt = H(v["plaintext"])
                self.assertEqual(seal.from_text(v["text"]), env)
                self.assertEqual(seal.to_text(env), v["text"])
                # X-Wing decapsulation reproduces the recorded shared secret.
                x = S.XWingSecret(H(KEYS[v["key"]]["seed"]))
                self.assertEqual(S.xwing_decaps(x, H(v["hooks"]["kem_ciphertext"])), H(v["hooks"]["shared_secret"]))
                # seal with the hook reproduces the envelope byte for byte.
                key_ks = make_keyset([v["key"]])
                out = _testing.seal_with_hooks(
                    pt,
                    key_ks,
                    kem_ciphertext=H(v["hooks"]["kem_ciphertext"]),
                    shared_secret=H(v["hooks"]["shared_secret"]),
                    nonce=H(v["hooks"]["nonce"]),
                )
                self.assertEqual(out, env)
                self.assertEqual(out[-32:], H(v["commitment"]))
                self.assertEqual(len(env), seal.MIN_LEN + len(pt))
                # open, from bytes and from text, with the two-key keyset.
                self.assertEqual(seal.open(env, ks), pt)
                self.assertEqual(seal.open(v["text"], ks), pt)

    def test_negative(self) -> None:
        for v in _load("seal-negative.json")["vectors"]:
            with self.subTest(v["name"]):
                ks = make_keyset(v["keyset"])
                data = v["text"] if "text" in v else H(v["envelope"])
                with self.assertRaises(OpenError):
                    seal.open(data, ks)

    def test_hook_is_guarded(self) -> None:
        os.environ.pop("PQL_TEST_HOOKS", None)
        with self.assertRaises(RuntimeError):
            _testing.seal_with_hooks(b"", make_keyset(["seal-a"]), kem_ciphertext=b"", shared_secret=b"", nonce=b"")
        self.assertNotIn("_testing", seal.__all__)


class VectorsSign(unittest.TestCase):
    def test_positive(self) -> None:
        j = _load("sign.json")
        ks = make_keyset(j["keyset"])
        for v in j["vectors"]:
            with self.subTest(v["name"]):
                sig, msg = H(v["signature"]), H(v["message"])
                self.assertEqual(sign.from_text(v["text"]), sig)
                self.assertEqual(sign.to_text(sig), v["text"])
                self.assertEqual(S.composite_message(sig[:15], msg), H(v["intermediates"]["composite_message"]))
                sign.verify(msg, sig, ks)
                sign.verify(msg, v["text"], ks)
                fresh = sign.sign(msg, make_keyset([v["key"]]))
                self.assertEqual(fresh[:15], sig[:15])
                sign.verify(msg, fresh, ks)

    def test_negative(self) -> None:
        for v in _load("sign-negative.json")["vectors"]:
            with self.subTest(v["name"]):
                with self.assertRaises(VerifyError):
                    sign.verify(H(v["message"]), H(v["signature"]), make_keyset(v["keyset"]))


class VectorsTokens(unittest.TestCase):
    def test_valid(self) -> None:
        j = _load("tokens.json")
        ks = make_keyset(j["keyset"])
        for v in j["valid"]:
            with self.subTest(v["name"]):
                claims = tokens.check(v["token"], ks, iss=v["iss"], aud=v["aud"], now=v["now"])
                self.assertEqual(claims, v["claims"])

    def test_negative(self) -> None:
        j = _load("tokens.json")
        ks = make_keyset(j["keyset"])
        for v in j["negative"]:
            with self.subTest(v["name"]):
                with self.assertRaises(VerifyError):
                    tokens.check(v["token"], ks, iss=v["iss"], aud=v["aud"], now=v["now"])


class _Hooks(unittest.TestCase):
    def setUp(self) -> None:
        self._env = os.environ.get("PQL_TEST_HOOKS")
        os.environ["PQL_TEST_HOOKS"] = "1"

    def tearDown(self) -> None:
        if self._env is None:
            os.environ.pop("PQL_TEST_HOOKS", None)
        else:
            os.environ["PQL_TEST_HOOKS"] = self._env


class SuitesKeys(unittest.TestCase):
    """suites.json keys: PQL-HIGH and PQL-CNSA (spec/suites.md sections 6-8)."""

    def test_public_and_kid_derive_from_seed(self) -> None:
        sizes = {"PQL-HIGH": {"seal": (112, 1665), "sign": (80, 2689)}, "PQL-CNSA": {"seal": (64, 1568), "sign": (32, 2592)}}
        for label, k in SUITE_KEYS.items():
            with self.subTest(label):
                sid = S.SUITE_NAMES[k["suite"]]
                seed, pub = H(k["seed"]), H(k["public"])
                self.assertEqual((len(seed), len(pub)), sizes[k["suite"]][k["purpose"]])
                self.assertEqual(S.public_from_secret(k["purpose"], seed, sid), pub)
                self.assertEqual(S.kid(sid, k["purpose"], pub).hex(), k["kid"])
                ks = suite_keyset([label])
                self.assertEqual(ks.primary.kid.hex(), k["kid"])
                self.assertEqual(ks.primary.suite, k["suite"])

    def test_load_from_keyset_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            for label in SUITE_KEYS:
                with self.subTest(label):
                    src = suite_keyset([label])
                    f = Path(d) / f"{label}.json"
                    f.write_text(keyset.dump(src, secret=True))
                    again = keyset.load(f)
                    self.assertEqual(again, src)
                    self.assertEqual(keyset.load(keyset.dump(keyset.public(again))).primary.public, src.primary.public)

    def test_keyset_negative(self) -> None:
        for v in SUITES["keyset_negative"]:
            with self.subTest(v["name"]):
                with self.assertRaises(KeysetError):
                    keyset.load(v["keyset"])
                with self.assertRaises(KeysetError):
                    keyset.load(json.dumps(v["keyset"]))


class SuitesSeal(_Hooks):
    def test_positive(self) -> None:
        ks = suite_keyset(SUITES["seal_keyset"])
        for v in SUITES["seal"]:
            with self.subTest(v["name"]):
                sid = S.SUITE_NAMES[v["suite"]]
                env, pt = H(v["envelope"]), H(v["plaintext"])
                self.assertEqual(int.from_bytes(env[5:7], "big"), sid)
                self.assertEqual(seal.from_text(v["text"]), env)
                self.assertEqual(seal.to_text(env), v["text"])
                self.assertEqual(len(env), seal.min_len(sid) + len(pt))
                hooks = v["hooks"]
                # Decapsulation reproduces the recorded shared secret (and its intermediates).
                seed = H(SUITE_KEYS[v["key"]]["seed"])
                self.assertEqual(S.kem_decaps(sid, seed, H(hooks["kem_ciphertext"])), H(hooks["shared_secret"]))
                inter = v["intermediates"]
                if sid == S.SUITE_HIGH:
                    hk = S.HighKemSecret(seed)
                    ct = H(hooks["kem_ciphertext"])
                    self.assertEqual(hk.sk_m.decapsulate(ct[: S.MLKEM1024_CT_LEN]), H(inter["mlkem_shared_secret"]))
                    ss_e = hk.sk_e.exchange(S.ec.ECDH(), S.p384_public(ct[S.MLKEM1024_CT_LEN :]))
                    self.assertEqual(ss_e, H(inter["p384_shared_secret"]))
                hlen = seal.header_len(sid)
                self.assertEqual(S.sha384(env[:hlen]), H(inter["header_sha384"]))
                # seal with the hook reproduces the envelope byte for byte.
                out = _testing.seal_with_hooks(
                    pt,
                    suite_keyset([v["key"]]),
                    kem_ciphertext=H(hooks["kem_ciphertext"]),
                    shared_secret=H(hooks["shared_secret"]),
                    nonce=H(hooks["nonce"]),
                )
                self.assertEqual(out, env)
                self.assertEqual(out[-32:], H(v["commitment"]))
                self.assertEqual(seal.open(env, ks), pt)
                self.assertEqual(seal.open(v["text"], ks), pt)
                # Own seal round-trips, from the public keyset, and carries the suite.
                own = seal.seal(pt, keyset.public(suite_keyset([v["key"]])))
                self.assertEqual(own[5:15], env[5:15])
                self.assertEqual(len(own), len(env))
                self.assertEqual(seal.open(own, ks), pt)

    def test_negative(self) -> None:
        for v in SUITES["seal_negative"]:
            with self.subTest(v["name"]):
                ks = suite_keyset(v["keyset"])
                data = v["text"] if "text" in v else H(v["envelope"])
                with self.assertRaises(OpenError):
                    seal.open(data, ks)


class SuitesSign(unittest.TestCase):
    def test_positive(self) -> None:
        ks = suite_keyset(SUITES["sign_keyset"])
        for v in SUITES["sign"]:
            with self.subTest(v["name"]):
                sid = S.SUITE_NAMES[v["suite"]]
                sig, msg = H(v["signature"]), H(v["message"])
                self.assertEqual(len(sig), sign.sig_len(sid))
                self.assertEqual(sign.from_text(v["text"]), sig)
                self.assertEqual(sign.to_text(sig), v["text"])
                if "intermediates" in v:
                    self.assertEqual(S.composite87_message(sig[:15], msg), H(v["intermediates"]["composite_message"]))
                sign.verify(msg, sig, ks)
                sign.verify(msg, v["text"], ks)
                key_ks = suite_keyset([v["key"]])
                fresh = sign.sign(msg, key_ks)
                self.assertEqual(fresh[:15], sig[:15])
                self.assertEqual(len(fresh), len(sig))
                sign.verify(msg, fresh, ks)
                sign.verify(msg, fresh, keyset.public(key_ks))

    def test_negative(self) -> None:
        for v in SUITES["sign_negative"]:
            with self.subTest(v["name"]):
                with self.assertRaises(VerifyError):
                    sign.verify(H(v["message"]), H(v["signature"]), suite_keyset(v["keyset"]))


if __name__ == "__main__":
    unittest.main()
