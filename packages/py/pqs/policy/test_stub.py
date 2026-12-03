"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import policy
from pqs.errors import NotImplementedYet


class PolicyStubTest(unittest.TestCase):
    def test_load_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            policy.load()
