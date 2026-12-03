"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import seal
from pqs.errors import NotImplementedYet


class SealStubTest(unittest.TestCase):
    def test_seal_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            seal.seal()

    def test_open_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            seal.open()
