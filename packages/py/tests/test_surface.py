"""Export surface: every module is importable from the package. Behaviour is tested per module."""

import unittest

import pqlock

MODULES = ["seal", "sign", "keyset", "policy", "tokens", "tls", "audit", "legacy", "stream", "rotate", "webhooks", "seal_batch"]


class SurfaceTests(unittest.TestCase):
    def test_every_module_exported(self) -> None:
        for mod in MODULES:
            self.assertIn(mod, pqlock.__all__)
            self.assertTrue(hasattr(pqlock, mod), mod)

    def test_error_hierarchy(self) -> None:
        e = pqlock.NotImplementedYet("x.y")
        self.assertIsInstance(e, pqlock.PQLError)
        self.assertIsInstance(e, NotImplementedError)
        self.assertTrue(issubclass(pqlock.OpenError, pqlock.PQLError))
        self.assertTrue(issubclass(pqlock.VerifyError, pqlock.PQLError))

    def test_core_api(self) -> None:
        expected = {
            pqlock.keyset: ["Key", "Keyset", "create", "load", "dump", "public", "add", "promote", "retire"],
            pqlock.seal: ["seal", "open", "to_text", "from_text"],
            pqlock.sign: ["sign", "verify", "to_text", "from_text"],
            pqlock.tokens: ["issue", "check"],
            pqlock.policy: ["Policy", "load"],
        }
        for mod, names in expected.items():
            for name in names:
                self.assertIn(name, mod.__all__, f"{mod.__name__}.{name}")
                self.assertTrue(callable(getattr(mod, name)), f"{mod.__name__}.{name}")
        self.assertTrue(issubclass(pqlock.KeysetError, pqlock.PQLError))
        self.assertTrue(issubclass(pqlock.PolicyError, pqlock.PQLError))

    def test_test_hook_not_public(self) -> None:
        # spec/envelope.md section 6: the deterministic seal hook is only reachable from tests.
        self.assertNotIn("_testing", pqlock.seal.__all__)
        for name in dir(pqlock.seal):
            self.assertNotIn("hook", name.lower())
        import inspect
        import re

        import pqlock.seal as s

        # Production seal never imports the hook module.
        self.assertIsNone(re.search(r"^\s*(from\s+\S*_testing|import\s+\S*_testing|from\s+\.\s+import\s+_testing)", inspect.getsource(s), re.M))


if __name__ == "__main__":
    unittest.main()
