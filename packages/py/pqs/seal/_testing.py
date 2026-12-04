"""TEST ONLY: deterministic seal for spec/vectors (spec/envelope.md section 6).

Not exported from ``pqs`` or ``pqs.seal``; production ``seal()`` never imports or reads this module.
It refuses to run unless the environment sets ``PQS_TEST_HOOKS=1``.
"""

from __future__ import annotations

import os

from . import _as_bytes, _seal_key, _seal_with


def seal_with_hooks(plaintext: bytes, keyset, *, kem_ciphertext: bytes, shared_secret: bytes, nonce: bytes) -> bytes:
    """seal() with a fixed KEM encapsulation ``(kem_ciphertext, shared_secret)`` for the primary
    key's suite, and a fixed nonce."""
    if os.environ.get("PQS_TEST_HOOKS") != "1":
        raise RuntimeError("pqs: test hooks are disabled (set PQS_TEST_HOOKS=1 in tests only)")
    key = _seal_key(keyset)
    return _seal_with(key.suite_id, key.kid, _as_bytes(plaintext, "plaintext"), kem_ciphertext, shared_secret, nonce)
