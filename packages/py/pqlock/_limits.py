"""Input limits (spec/limits.md). One place for every number; each module checks its input against
these before any decode, parse, sized allocation or crypto. ``MAX_PLAINTEXT`` is re-exported from
the package; the rest are reachable through the module that enforces them."""

from __future__ import annotations

import os

_KiB = 1024
_MiB = 1024 * _KiB

#: seal / seal_batch plaintext, bytes. Larger data uses pqlock.stream.
MAX_PLAINTEXT = 64 * _MiB
#: ``pql1.`` text, characters: 5 + ceil(4 * (1740 + MAX_PLAINTEXT) / 3) = 89 480 811.
MAX_SEAL_TEXT = 5 + -(-4 * (1740 + MAX_PLAINTEXT) // 3)
#: ``pqlg.`` text, characters: 5 + ceil(4 * 4738 / 3) = 6 323 (the largest suite).
MAX_SIG_TEXT = 5 + -(-4 * 4738 // 3)
#: keyset JSON, UTF-8 bytes.
MAX_KEYSET_BYTES = 1 * _MiB
#: token (compact JWS), UTF-8 bytes.
MAX_TOKEN_BYTES = 64 * _KiB
#: webhook signature header, UTF-8 bytes.
MAX_WEBHOOK_HEADER_BYTES = 8 * _KiB
#: legacy JWKS JSON, UTF-8 bytes.
MAX_JWKS_BYTES = 1 * _MiB
#: legacy JWT, UTF-8 bytes.
MAX_JWT_BYTES = 64 * _KiB
#: legacy RSA modulus, bits.
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
#: audit call JSON, UTF-8 bytes.
MAX_AUDIT_CALL_BYTES = 512 * _KiB
#: one audit log line, UTF-8 bytes.
MAX_AUDIT_LINE_BYTES = 1 * _MiB
#: policy YAML, UTF-8 bytes.
MAX_POLICY_BYTES = 64 * _KiB


def too_long(data: str | bytes | bytearray | memoryview, limit: int) -> bool:
    """True when ``data`` is longer than ``limit`` bytes (UTF-8 bytes for ``str``). The code-point
    count is checked first (it is never more than the UTF-8 length), so an oversized string is
    never encoded."""
    if isinstance(data, str):
        return len(data) > limit or (not data.isascii() and len(data.encode("utf-8", "surrogatepass")) > limit)
    if isinstance(data, memoryview):
        return data.nbytes > limit
    return len(data) > limit


def read_file(path: os.PathLike, limit: int) -> bytes:
    """Read at most ``limit`` + 1 bytes of a file (never the whole file first); the caller rejects
    a result longer than ``limit``. OSError (missing file, no permission) propagates."""
    with open(path, "rb") as f:
        return f.read(limit + 1)
