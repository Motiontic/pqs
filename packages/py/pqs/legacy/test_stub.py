"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import legacy
from pqs.errors import NotImplementedYet


class LegacyStubTest(unittest.TestCase):
    def test_verify_jwt_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            legacy.verify_jwt()
