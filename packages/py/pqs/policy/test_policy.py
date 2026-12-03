"""pqs.policy unit tests (pqs.policy.yaml, PRD section 8)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pqs import policy
from pqs.errors import PolicyError

PRD_EXAMPLE = """\
# pqs.policy.yaml: one file controls the whole app
suite: PQS-DEFAULT       # hybrid: X25519+ML-KEM-768, Ed25519+ML-DSA-65, AES-256-GCM
fips: false              # true = only the FIPS-validated engine may run
legacy: verify-only      # old RSA/ECC data can be read, never created
rotate_every: 90d
cbom: ./cbom.json        # every key and algorithm in use, CycloneDX 1.7
"""


class Policy(unittest.TestCase):
    def test_prd_example(self) -> None:
        p = policy.load(PRD_EXAMPLE)
        self.assertEqual(p, policy.Policy("PQS-DEFAULT", False, "verify-only", 90 * 86400, "./cbom.json"))

    def test_defaults(self) -> None:
        self.assertEqual(policy.load(""), policy.DEFAULT)
        self.assertEqual(policy.load("# only a comment\n\n"), policy.DEFAULT)

    def test_path_and_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "pqs.policy.yaml"
            f.write_text(PRD_EXAMPLE)
            self.assertEqual(policy.load(f).rotate_every, 90 * 86400)
        self.assertEqual(policy.load(PRD_EXAMPLE.encode()).cbom, "./cbom.json")

    def test_quotes_and_comments(self) -> None:
        p = policy.load("cbom: \"out/#cbom.json\"  # where\nlegacy: 'deny'\n")
        self.assertEqual(p.cbom, "out/#cbom.json")
        self.assertEqual(p.legacy, "deny")
        self.assertEqual(policy.load("cbom: a#b\n").cbom, "a#b")

    def test_suites(self) -> None:
        for name in ("PQS-DEFAULT", "PQS-HIGH", "PQS-CNSA"):
            with self.subTest(name):
                self.assertEqual(policy.load(f"suite: {name}\n").suite, name)

    def test_durations(self) -> None:
        for text, secs in (("45s", 45), ("30m", 1800), ("12h", 43200), ("1d", 86400)):
            self.assertEqual(policy.load(f"rotate_every: {text}").rotate_every, secs)

    def test_rejects(self) -> None:
        bad = [
            "suite: PQS-LEGACY",
            "suite: pqs-high",
            "suite: PQS-HIGHER",
            "suite: pqs-default",
            "fips: yes",
            "legacy: allow",
            "rotate_every: 90",
            "rotate_every: 0d",
            "rotate_every: 1w",
            "unknown: 1",
            "suite: PQS-DEFAULT\nsuite: PQS-DEFAULT",
            "  suite: PQS-DEFAULT",
            "suite:\n  nested: 1",
            "suite:",
            "suite: [PQS-DEFAULT]",
            "cbom: \"a\\nb\"",
            "cbom: 'unterminated",
            "---\nsuite: PQS-DEFAULT",
            "just text",
            "pqs.policy.yaml",
            "x" * (64 * 1024 + 1),
            b"\xff",
        ]
        for text in bad:
            with self.subTest(text[:30]), self.assertRaises(PolicyError):
                policy.load(text)

    def test_fips_requires_fips_engine(self) -> None:
        with mock.patch.object(policy, "_engine_fips", return_value=False):
            with self.assertRaises(PolicyError):
                policy.load("fips: true")
        with mock.patch.object(policy, "_engine_fips", return_value=True):
            self.assertTrue(policy.load("fips: true").fips)

    def test_type(self) -> None:
        with self.assertRaises(TypeError):
            policy.load(42)


if __name__ == "__main__":
    unittest.main()
