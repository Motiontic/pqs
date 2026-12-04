"""Stub test. The loop that implements this module replaces this file."""

import unittest

from pqlock import tls
from pqlock.errors import NotImplementedYet


class TlsStubTest(unittest.TestCase):
    def test_server_options_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            tls.server_options()

    def test_client_config_is_stub(self) -> None:
        with self.assertRaises(NotImplementedYet):
            tls.client_config()
