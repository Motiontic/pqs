"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import keyset
from pqs.errors import NotImplementedYet


class KeysetStubTest(unittest.TestCase):
    def test_create_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            keyset.create()

    def test_load_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            keyset.load()

    def test_add_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            keyset.add()

    def test_promote_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            keyset.promote()

    def test_retire_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            keyset.retire()
