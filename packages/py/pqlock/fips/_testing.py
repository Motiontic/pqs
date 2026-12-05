"""TEST ONLY: simulate the engine's FIPS state, since CI engines have no FIPS provider.

Not exported from ``pqlock`` or ``pqlock.fips``, and left out of the wheel (setup.py); production
code never imports it. It refuses to run unless the environment sets ``PQL_TEST_HOOKS=1``.
"""

from __future__ import annotations

import os

from .. import fips as _fips


def _require_hooks() -> None:
    if os.environ.get("PQL_TEST_HOOKS") != "1":
        raise RuntimeError("pql: test hooks are disabled (set PQL_TEST_HOOKS=1 in tests only)")


def set_engine_fips(on: bool | None) -> None:
    """Make FIPS mode see the engine as in FIPS mode (True), not (False), or ask the engine (None)."""
    _require_hooks()
    _fips._engine_override = on


def reset() -> None:
    """Turn FIPS mode off and ask the real engine again. Production code has no way to do this."""
    _require_hooks()
    with _fips._lock:
        _fips._on = False
        _fips._engine_override = None
