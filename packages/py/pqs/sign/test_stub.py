"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import sign
from pqs.errors import NotImplementedYet


class SignStubTest(unittest.TestCase):
    def test_sign_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            sign.sign()

    def test_verify_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            sign.verify()
