"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import audit
from pqs.errors import NotImplementedYet


class AuditStubTest(unittest.TestCase):
    def test_append_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            audit.append()

    def test_verify_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            audit.verify()
