"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import stream
from pqs.errors import NotImplementedYet


class StreamStubTest(unittest.TestCase):
    def test_seal_stream_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            stream.seal_stream()

    def test_open_stream_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            stream.open_stream()
