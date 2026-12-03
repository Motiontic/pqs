"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqs import webhooks
from pqs.errors import NotImplementedYet


class WebhooksStubTest(unittest.TestCase):
    def test_sign_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            webhooks.sign()

    def test_verify_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            webhooks.verify()
