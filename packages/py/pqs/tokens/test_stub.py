"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import tokens
from pqs.errors import NotImplementedYet


class TokensStubTest(unittest.TestCase):
    def test_issue_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            tokens.issue()

    def test_check_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            tokens.check()
