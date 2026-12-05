"""pqlock.fips: restrict PQL to FIPS-approved algorithms inside the engine's FIPS 140-3 module.

    from pqlock import fips
    fips.enable()      # raises PQLError unless OpenSSL's FIPS provider is active in pyca/cryptography
    fips.enabled()     # True once on

FIPS mode is process-wide and one-way: once on it cannot be turned off. It turns on by itself when
the engine already runs in FIPS mode (checked at import and on every use until it is on), and a
policy file with ``fips: true`` calls ``enable()``.

In FIPS mode:

- sealing (``keyset.create``/``add`` for purpose ``seal``, ``seal``/``open``, ``seal_batch``,
  ``stream``, ``rotate``) refuses every key whose suite is not PQL-CNSA (ML-KEM-1024, AES-256-GCM,
  HKDF-SHA384). PQL-DEFAULT uses X25519 and PQL-HIGH a non-standard KEM combiner. Data-key records
  v0 (``seal_batch``, ``stream``, ``rotate``) are always wrapped with PQL-DEFAULT, so those modules
  refuse to run at all;
- signatures (every suite), tokens, webhooks, audit and legacy verify are allowed: every algorithm
  they use is FIPS-approved.

PQL itself is not a validated module. FIPS 140-3 validation belongs to the engine vendor (OpenSSL's
FIPS provider); PQL only restricts itself to approved algorithms and refuses to run outside it.
"""

from __future__ import annotations

import threading

from ..errors import KeysetError, PQLError

__all__ = ["enable", "enabled"]

_lock = threading.Lock()
_on = False
# Engine state seen by FIPS mode. None = ask the engine. Set only by pqlock.fips._testing.
_engine_override: bool | None = None


class _Refused(KeysetError):
    """Internal: an operation FIPS mode does not allow. Public callers see the module's normal
    error type (KeysetError, or OpenError from open)."""


def _engine_fips() -> bool:
    if _engine_override is not None:
        return _engine_override
    try:
        from cryptography.hazmat.bindings._rust import openssl as rust_openssl

        return bool(rust_openssl.is_fips_enabled())
    except Exception:
        return False


def enable() -> None:
    """Turn FIPS mode on for this process. Raises PQLError unless the engine's FIPS module is active
    (pyca/cryptography ``is_fips_enabled()``). Calling it again is a no-op."""
    global _on
    with _lock:
        if _on:
            return
        if not _engine_fips():
            raise PQLError("pql: cannot enable FIPS mode: the engine's FIPS module (OpenSSL FIPS provider) is not active")
        _on = True


def enabled() -> bool:
    """True when FIPS mode is on. Turns it on when the engine reports FIPS mode."""
    global _on
    if _on:
        return True
    if _engine_fips():
        with _lock:
            _on = True
        return True
    return False


_SEAL_SUITE = "PQL-CNSA"


def _check_seal_suite(suite_name: str) -> None:
    """Raise _Refused when FIPS mode is on and ``suite_name`` is not PQL-CNSA, or when FIPS mode is
    on but the engine has left its FIPS module since (PQL refuses to run outside it)."""
    if not enabled():
        return
    if not _engine_fips():
        raise _Refused("pql: FIPS mode is on but the engine's FIPS module is no longer active")
    if suite_name != _SEAL_SUITE:
        raise _Refused(f"pql: FIPS mode allows only {_SEAL_SUITE} seal keys, not {suite_name}")


def _refuse_data_key_records(what: str) -> None:
    """Raise _Refused when FIPS mode is on: data-key records v0 are wrapped with PQL-DEFAULT."""
    if enabled():
        raise _Refused(f"pql: FIPS mode refuses {what}: data-key records v0 are wrapped with PQL-DEFAULT (X25519)")


enabled()  # auto-on at import when the engine is already in FIPS mode
