"""Export surface: every module is importable from the package. Behaviour is tested per module."""

import unittest

import pqs

MODULES = ["seal", "sign", "keyset", "policy", "tokens", "tls", "audit", "legacy", "stream", "rotate", "webhooks", "seal_batch"]


class SurfaceTests(unittest.TestCase):
    def test_every_module_exported(self) -> None:
        for mod in MODULES:
            self.assertIn(mod, pqs.__all__)
            self.assertTrue(hasattr(pqs, mod), mod)

    def test_error_hierarchy(self) -> None:
        e = pqs.NotImplementedYet("x.y")
        self.assertIsInstance(e, pqs.PQSError)
        self.assertIsInstance(e, NotImplementedError)
        self.assertTrue(issubclass(pqs.OpenError, pqs.PQSError))
        self.assertTrue(issubclass(pqs.VerifyError, pqs.PQSError))

    def test_core_api(self) -> None:
        expected = {
            pqs.keyset: ["Key", "Keyset", "create", "load", "dump", "public", "add", "promote", "retire"],
            pqs.seal: ["seal", "open", "to_text", "from_text"],
            pqs.sign: ["sign", "verify", "to_text", "from_text"],
            pqs.tokens: ["issue", "check"],
            pqs.policy: ["Policy", "load"],
        }
        for mod, names in expected.items():
            for name in names:
                self.assertIn(name, mod.__all__, f"{mod.__name__}.{name}")
                self.assertTrue(callable(getattr(mod, name)), f"{mod.__name__}.{name}")
        self.assertTrue(issubclass(pqs.KeysetError, pqs.PQSError))
        self.assertTrue(issubclass(pqs.PolicyError, pqs.PQSError))

    def test_test_hook_not_public(self) -> None:
        # spec/envelope.md section 6: the deterministic seal hook is only reachable from tests.
        self.assertNotIn("_testing", pqs.seal.__all__)
        for name in dir(pqs.seal):
            self.assertNotIn("hook", name.lower())
        import inspect
        import re

        import pqs.seal as s

        # Production seal never imports the hook module.
        self.assertIsNone(re.search(r"^\s*(from\s+\S*_testing|import\s+\S*_testing|from\s+\.\s+import\s+_testing)", inspect.getsource(s), re.M))


if __name__ == "__main__":
    unittest.main()
