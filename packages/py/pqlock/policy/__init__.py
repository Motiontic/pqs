"""pqlock.policy: load ``pql.policy.yaml``.

The file format is not in ``spec/`` yet; this follows the example in the PRD (section 8):

    suite: PQL-DEFAULT       # PQL-DEFAULT | PQL-HIGH | PQL-CNSA (spec/suites.md)
    fips: false              # true = turn on FIPS mode (pqlock.fips.enable()); fails unless the engine is in FIPS mode
    legacy: deny             # deny (default) | verify-only: may legacy.verify_jwt read old tokens?
    rotate_every: 90d        # <n>s | <n>m | <n>h | <n>d
    cbom: ./cbom.json        # where a CBOM is written

Only a flat ``key: value`` subset of YAML is accepted (comments, blank lines, optional quotes).
Unknown keys, duplicates, nesting and anything ambiguous are errors (PolicyError): a policy
file fails closed. Every key is optional; missing keys take the defaults above (no rotation, no CBOM).
``legacy`` defaults to ``deny``: pqlock.legacy.verify_jwt refuses (PolicyError) unless it is given a
policy that says ``legacy: verify-only``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Union

from .. import _suite as S
from .. import fips as _fips
from .._limits import MAX_POLICY_BYTES, read_file, too_long
from ..errors import PolicyError, PQLError

__all__ = ["Policy", "load", "DEFAULT", "MAX_POLICY_BYTES"]

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_LEGACY = ("verify-only", "deny")
_KEYS = ("suite", "fips", "legacy", "rotate_every", "cbom")
_LINE = re.compile(r"([a-z_]+):(?:[ \t]+(.*))?")
_DURATION = re.compile(r"([1-9][0-9]{0,5})([smhd])")


@dataclass(frozen=True)
class Policy:
    suite: str = "PQL-DEFAULT"
    fips: bool = False
    legacy: str = "deny"
    rotate_every: int | None = None  # seconds
    cbom: str | None = None


DEFAULT = Policy()

Source = Union[str, bytes, os.PathLike]


def load(source: Source) -> Policy:
    """Load a policy: ``str``/``bytes`` are the YAML text, an ``os.PathLike`` (``pathlib.Path``)
    is a file to read. More than MAX_POLICY_BYTES (64 KiB, UTF-8) is a PolicyError.

    A path must come from the application, never from a request. Only MAX_POLICY_BYTES + 1 bytes
    are read; OSError (missing file, no permission) propagates unchanged."""
    if isinstance(source, os.PathLike):
        source = read_file(source, MAX_POLICY_BYTES)
    if isinstance(source, (str, bytes, bytearray)) and too_long(source, MAX_POLICY_BYTES):
        raise PolicyError("pql: policy file too large")
    if isinstance(source, (bytes, bytearray)):
        try:
            source = bytes(source).decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError("pql: policy is not UTF-8") from None
    if not isinstance(source, str):
        raise TypeError("policy source must be text, bytes or a path")
    values = _parse(source)
    policy = Policy(**{k: _convert(k, v) for k, v in values.items()})
    if policy.fips:
        try:
            _fips.enable()  # process-wide and one-way
        except PQLError:
            raise PolicyError("pql: policy requires FIPS mode but the engine is not in FIPS mode") from None
    return policy


def _parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        if line != line.lstrip() or line.strip() == "---":
            raise PolicyError(f"pql: policy line {n}: nesting and documents are not supported")
        m = _LINE.fullmatch(line)
        if not m:
            raise PolicyError(f"pql: policy line {n}: expected 'key: value'")
        key, value = m.group(1), _unquote((m.group(2) or "").strip(), n)
        if key not in _KEYS:
            raise PolicyError(f"pql: policy line {n}: unknown key {key!r}")
        if key in out:
            raise PolicyError(f"pql: policy line {n}: duplicate key {key!r}")
        if value == "":
            raise PolicyError(f"pql: policy line {n}: {key} needs a value")
        out[key] = value
    return out


def _strip_comment(line: str) -> str:
    # A comment starts at '#' at line start or after whitespace, outside quotes.
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _unquote(v: str, n: int) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        inner = v[1:-1]
        if v[0] in inner or "\\" in inner:
            raise PolicyError(f"pql: policy line {n}: escapes are not supported")
        return inner
    if v[:1] in ("'", '"', "[", "{", "&", "*", "!", "|", ">"):
        raise PolicyError(f"pql: policy line {n}: unsupported YAML value")
    return v


def _convert(key: str, v: str) -> object:
    if key == "suite":
        if v not in S.SUITE_NAMES:
            raise PolicyError(f"pql: unknown policy suite {v!r}")
        return v
    if key == "fips":
        if v not in ("true", "false"):
            raise PolicyError("pql: policy fips must be true or false")
        return v == "true"
    if key == "legacy":
        if v not in _LEGACY:
            raise PolicyError("pql: policy legacy must be verify-only or deny")
        return v
    if key == "rotate_every":
        m = _DURATION.fullmatch(v)
        if not m:
            raise PolicyError("pql: policy rotate_every must look like 90d, 12h, 30m or 45s")
        return int(m.group(1)) * _UNITS[m.group(2)]
    return v  # cbom: a path, kept as written

