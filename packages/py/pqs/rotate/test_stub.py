"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import rotate
from pqs.errors import NotImplementedYet


class RotateStubTest(unittest.TestCase):
    def test_rewrap_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            rotate.rewrap()
