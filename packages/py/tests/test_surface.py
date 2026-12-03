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


if __name__ == "__main__":
    unittest.main()
