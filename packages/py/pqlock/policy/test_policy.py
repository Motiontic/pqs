"""pqlock.policy unit tests (pql.policy.yaml, PRD section 8)."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pqlock import fips, policy
from pqlock.fips import _testing as fips_testing
from pqlock.errors import PolicyError

PRD_EXAMPLE = """\
# pql.policy.yaml: one file controls the whole app
suite: PQL-DEFAULT       # hybrid: X25519+ML-KEM-768, Ed25519+ML-DSA-65, AES-256-GCM
fips: false              # true = only the FIPS-validated engine may run
legacy: verify-only      # old RSA/ECC data can be read, never created
rotate_every: 90d
cbom: ./cbom.json        # every key and algorithm in use, CycloneDX 1.7
"""


class Policy(unittest.TestCase):
    def test_prd_example(self) -> None:
        p = policy.load(PRD_EXAMPLE)
        self.assertEqual(p, policy.Policy("PQL-DEFAULT", False, "verify-only", 90 * 86400, "./cbom.json"))

    def test_defaults(self) -> None:
        # Same defaults as TS policy.DEFAULTS and Go policy.Default(): legacy verification is off.
        self.assertEqual(policy.DEFAULT, policy.Policy("PQL-DEFAULT", False, "deny", None, None))
        self.assertEqual(policy.load("suite: PQL-HIGH\n").legacy, "deny")
        self.assertEqual(policy.load(""), policy.DEFAULT)
        self.assertEqual(policy.load("# only a comment\n\n"), policy.DEFAULT)

    def test_path_and_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "pql.policy.yaml"
            f.write_text(PRD_EXAMPLE)
            self.assertEqual(policy.load(f).rotate_every, 90 * 86400)
        self.assertEqual(policy.load(PRD_EXAMPLE.encode()).cbom, "./cbom.json")

    def test_quotes_and_comments(self) -> None:
        p = policy.load("cbom: \"out/#cbom.json\"  # where\nlegacy: 'deny'\n")
        self.assertEqual(p.cbom, "out/#cbom.json")
        self.assertEqual(p.legacy, "deny")
        self.assertEqual(policy.load("cbom: a#b\n").cbom, "a#b")

    def test_suites(self) -> None:
        for name in ("PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"):
            with self.subTest(name):
                self.assertEqual(policy.load(f"suite: {name}\n").suite, name)

    def test_durations(self) -> None:
        for text, secs in (("45s", 45), ("30m", 1800), ("12h", 43200), ("1d", 86400)):
            self.assertEqual(policy.load(f"rotate_every: {text}").rotate_every, secs)

    def test_rejects(self) -> None:
        bad = [
            "suite: PQL-LEGACY",
            "suite: pql-high",
            "suite: PQL-HIGHER",
            "suite: pql-default",
            "fips: yes",
            "legacy: allow",
            "rotate_every: 90",
            "rotate_every: 0d",
            "rotate_every: 1w",
            "unknown: 1",
            "suite: PQL-DEFAULT\nsuite: PQL-DEFAULT",
            "  suite: PQL-DEFAULT",
            "suite:\n  nested: 1",
            "suite:",
            "suite: [PQL-DEFAULT]",
            "cbom: \"a\\nb\"",
            "cbom: 'unterminated",
            "---\nsuite: PQL-DEFAULT",
            "just text",
            "pql.policy.yaml",
            "x" * (64 * 1024 + 1),
            b"\xff",
        ]
        for text in bad:
            with self.subTest(text[:30]), self.assertRaises(PolicyError):
                policy.load(text)

    def test_fips_requires_fips_engine(self) -> None:
        # fips: true calls pqlock.fips.enable() (more in pqlock/fips/test_fips.py).
        with mock.patch.dict(os.environ, {"PQL_TEST_HOOKS": "1"}):
            try:
                fips_testing.set_engine_fips(False)
                with self.assertRaisesRegex(PolicyError, "FIPS mode"):
                    policy.load("fips: true")
                self.assertFalse(fips.enabled())
                self.assertFalse(policy.load("fips: false").fips)
                fips_testing.set_engine_fips(True)
                self.assertTrue(policy.load("fips: true").fips)
                self.assertTrue(fips.enabled())
            finally:
                fips_testing.reset()

    def test_type(self) -> None:
        with self.assertRaises(TypeError):
            policy.load(42)


if __name__ == "__main__":
    unittest.main()
