"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import seal_batch
from pqs.errors import NotImplementedYet


class SealBatchStubTest(unittest.TestCase):
    def test_seal_batch_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            seal_batch.seal_batch()

    def test_open_batch_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            seal_batch.open_batch()
