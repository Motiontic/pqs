"""Export surface: every module is importable from the package. Behaviour is tested per module."""

import unittest

import pql

MODULES = ["seal", "sign", "keyset", "policy", "tokens", "tls", "audit", "legacy", "stream", "rotate", "webhooks", "seal_batch"]


class SurfaceTests(unittest.TestCase):
    def test_every_module_exported(self) -> None:
        for mod in MODULES:
            self.assertIn(mod, pql.__all__)
            self.assertTrue(hasattr(pql, mod), mod)

    def test_error_hierarchy(self) -> None:
        e = pql.NotImplementedYet("x.y")
        self.assertIsInstance(e, pql.PQLError)
        self.assertIsInstance(e, NotImplementedError)
        self.assertTrue(issubclass(pql.OpenError, pql.PQLError))
        self.assertTrue(issubclass(pql.VerifyError, pql.PQLError))

    def test_core_api(self) -> None:
        expected = {
            pql.keyset: ["Key", "Keyset", "create", "load", "dump", "public", "add", "promote", "retire"],
            pql.seal: ["seal", "open", "to_text", "from_text"],
            pql.sign: ["sign", "verify", "to_text", "from_text"],
            pql.tokens: ["issue", "check"],
            pql.policy: ["Policy", "load"],
        }
        for mod, names in expected.items():
            for name in names:
                self.assertIn(name, mod.__all__, f"{mod.__name__}.{name}")
                self.assertTrue(callable(getattr(mod, name)), f"{mod.__name__}.{name}")
        self.assertTrue(issubclass(pql.KeysetError, pql.PQLError))
        self.assertTrue(issubclass(pql.PolicyError, pql.PQLError))

    def test_test_hook_not_public(self) -> None:
        # spec/envelope.md section 6: the deterministic seal hook is only reachable from tests.
        self.assertNotIn("_testing", pql.seal.__all__)
        for name in dir(pql.seal):
            self.assertNotIn("hook", name.lower())
        import inspect
        import re

        import pql.seal as s

        # Production seal never imports the hook module.
        self.assertIsNone(re.search(r"^\s*(from\s+\S*_testing|import\s+\S*_testing|from\s+\.\s+import\s+_testing)", inspect.getsource(s), re.M))


if __name__ == "__main__":
    unittest.main()
