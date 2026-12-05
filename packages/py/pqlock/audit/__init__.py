"""pqlock.audit: signed agent tool calls (pql-call/v0) and the hash-chained, signed audit log
(pql-audit/v0). Format: packages/go/audit/FORMAT.md.

    call = audit.sign_call(agent_sign_keyset, "agent-1", "add", {"a": 1, "b": 2})   # dict, send as JSON
    audit.verify_call(call, keys_for=lambda agent: pub_keyset, replay=audit.ReplayCache())

    log = audit.AuditLog(log_sign_keyset)
    log.append({"decision": "accepted"})
    anchor = (len(log), log.head)                                # keep it somewhere the log is not
    result = audit.verify(log.text(), log_public_keyset, length=anchor[0], head=anchor[1])
    # result.ok / result.first_bad; audit.verify(text, ks, unanchored=True) skips truncation checks

Signatures are PQLG composite ML-DSA-65 + Ed25519 (pqlock.sign); hashes are SHA-256 (hashlib).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import sign as _sign
from .._limits import MAX_AUDIT_CALL_BYTES, MAX_AUDIT_LINE_BYTES, too_long
from ..errors import KeysetError, PQLError, VerifyError
from ..keyset import Keyset

__all__ = [
    "CALL_VERSION",
    "LOG_VERSION",
    "ZERO_HASH",
    "CallError",
    "ReplayCache",
    "sign_call",
    "verify_call",
    "parse_call",
    "call_message",
    "entry_message",
    "AuditLog",
    "VerifyResult",
    "append",
    "verify",
    "MAX_AUDIT_CALL_BYTES",
    "MAX_AUDIT_LINE_BYTES",
]

CALL_VERSION = "pql-call/v0"
LOG_VERSION = "pql-audit/v0"
MAX_ARGS_BYTES = 65536
DEFAULT_MAX_SKEW_MS = 120_000
ZERO_HASH = "0" * 64
_MAX_SAFE_INT = 2**53 - 1

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_CALL_KEYS = ("v", "agent", "tool", "args", "args_sha256", "nonce", "ts", "sig")
_ENTRY_KEYS = ("v", "seq", "ts", "prev", "event", "hash", "sig")


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _is_id(x: object) -> bool:
    return isinstance(x, str) and _ID_RE.fullmatch(x) is not None


def _is_safe_int(x: object) -> bool:
    return type(x) is int and 0 <= x <= _MAX_SAFE_INT


def _utf8(s: str) -> bytes | None:
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates
        return None


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _require_sign(keyset: object) -> Keyset:
    if not isinstance(keyset, Keyset):
        raise TypeError("keyset must be a pqlock.keyset.Keyset")
    if keyset.purpose != "sign":
        raise KeysetError("pql: audit needs a keyset with purpose 'sign'")
    return keyset


class _BadJSON(ValueError):
    pass


def _strict_int(s: str) -> int:
    # Plain non-negative decimal integers only ("-0" is rejected, as in the Go and TS SDKs).
    if s.startswith("-"):
        raise _BadJSON("negative")
    return int(s)


def _reject_constant(name: str) -> None:
    raise _BadJSON(name)


def _strict_object(text: str | bytes, keys: tuple[str, ...]) -> dict[str, Any] | None:
    try:
        o = json.loads(text, parse_int=_strict_int, parse_constant=_reject_constant)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(o, dict) or len(o) != len(keys) or any(k not in o for k in keys):
        return None
    return o


# ---------------------------------------------------------------------------------------------
# Signed tool calls


def call_message(agent: str, tool: str, args_sha256: str, nonce: str, ts: int) -> bytes:
    """The bytes a call signature covers (FORMAT.md section 1)."""
    return f"PQL-CALL v0\n{agent}\n{tool}\n{args_sha256}\n{nonce}\n{ts}\n".encode()


class CallError(VerifyError):
    """A call was refused; ``reason`` is malformed, args, agent, signature, stale or replay."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"pql: call refused: {reason}")
        self.reason = reason


def sign_call(keyset: Keyset, agent: str, tool: str, args: object, now_ms: int | None = None) -> dict[str, Any]:
    """Sign a tool call. ``args`` is JSON text (str) or a JSON value (serialized compactly).
    Returns the call as a dict, ready for json.dumps."""
    _require_sign(keyset)
    if not _is_id(agent) or not _is_id(tool):
        raise PQLError("pql: audit: bad agent or tool id")
    args_text = args if isinstance(args, str) else json.dumps(args, separators=(",", ":"), ensure_ascii=False)
    raw = _utf8(args_text)
    if raw is None or len(raw) > MAX_ARGS_BYTES:
        raise PQLError("pql: audit: args must be valid text of at most 65536 UTF-8 bytes")
    ts = _now_ms() if now_ms is None else now_ms
    if not _is_safe_int(ts):
        raise PQLError("pql: audit: bad timestamp")
    args_sha256 = _sha256_hex(raw)
    nonce = secrets.token_hex(16)
    sig = _sign.to_text(_sign.sign(call_message(agent, tool, args_sha256, nonce, ts), keyset))
    return {"v": CALL_VERSION, "agent": agent, "tool": tool, "args": args_text, "args_sha256": args_sha256, "nonce": nonce, "ts": ts, "sig": sig}


class ReplayCache:
    """Remembers accepted (agent, nonce) pairs for the freshness window. Thread-safe."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def add(self, agent: str, nonce: str, expiry: int, now: int) -> bool:
        with self._lock:
            for k in [k for k, exp in self._seen.items() if exp < now]:
                del self._seen[k]
            if (agent, nonce) in self._seen:
                return False
            self._seen[(agent, nonce)] = expiry
            return True

    def __len__(self) -> int:
        return len(self._seen)


def parse_call(text: str | bytes) -> dict[str, Any]:
    """Strictly parse a call from JSON text (at most MAX_AUDIT_CALL_BYTES); raises
    CallError('malformed')."""
    if not isinstance(text, (str, bytes, bytearray)) or too_long(text, MAX_AUDIT_CALL_BYTES):
        raise CallError("malformed")
    o = _strict_object(text, _CALL_KEYS)
    if o is None:
        raise CallError("malformed")
    return o


def verify_call(
    call: dict[str, Any] | str | bytes,
    keys_for: Callable[[str], Keyset | None],
    *,
    now_ms: int | None = None,
    max_skew_ms: int = DEFAULT_MAX_SKEW_MS,
    replay: ReplayCache,
) -> dict[str, Any]:
    """Verify a call (dict or JSON text). Returns it when accepted; raises CallError naming the
    first failed check otherwise. ``replay`` is required: one ReplayCache shared across calls; the
    nonce is recorded only for accepted calls."""
    if not isinstance(replay, ReplayCache):
        raise TypeError("replay must be a pqlock.audit.ReplayCache shared across calls")
    c = parse_call(call) if isinstance(call, (str, bytes)) else call
    if not isinstance(c, dict) or len(c) != len(_CALL_KEYS) or any(k not in c for k in _CALL_KEYS):
        raise CallError("malformed")
    args = c["args"]
    raw = _utf8(args) if isinstance(args, str) else None
    if (
        c["v"] != CALL_VERSION
        or not _is_id(c["agent"])
        or not _is_id(c["tool"])
        or raw is None
        or len(raw) > MAX_ARGS_BYTES
        or not isinstance(c["args_sha256"], str)
        or _HEX64_RE.fullmatch(c["args_sha256"]) is None
        or not isinstance(c["nonce"], str)
        or _NONCE_RE.fullmatch(c["nonce"]) is None
        or not _is_safe_int(c["ts"])
        or not isinstance(c["sig"], str)
        or not c["sig"].startswith(_sign.TEXT_PREFIX)
    ):
        raise CallError("malformed")
    if _sha256_hex(raw) != c["args_sha256"]:
        raise CallError("args")
    ks = keys_for(c["agent"])
    if ks is None:
        raise CallError("agent")
    try:
        _sign.verify(call_message(c["agent"], c["tool"], c["args_sha256"], c["nonce"], c["ts"]), c["sig"], ks)
    except (VerifyError, TypeError):
        raise CallError("signature") from None
    now = _now_ms() if now_ms is None else now_ms
    skew = max_skew_ms if max_skew_ms > 0 else DEFAULT_MAX_SKEW_MS
    if abs(now - c["ts"]) > skew:
        raise CallError("stale")
    if not replay.add(c["agent"], c["nonce"], c["ts"] + skew, now):
        raise CallError("replay")
    return {k: c[k] for k in _CALL_KEYS}


# ---------------------------------------------------------------------------------------------
# Audit log


def entry_message(seq: int, ts: int, prev: str, event: str) -> bytes:
    """The bytes an entry's hash and signature cover (FORMAT.md section 2)."""
    return f"PQL-AUDIT v0\n{seq}\n{ts}\n{prev}\n{_sha256_hex(event.encode())}\n".encode()


def _event_text(event: object) -> str:
    ev = event if isinstance(event, str) else json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    if _utf8(ev) is None:
        raise PQLError("pql: audit: event must be valid text")
    return ev


def _entry_line(keyset: Keyset, seq: int, ts: int, prev: str, event: str) -> tuple[str, str]:
    if not _is_safe_int(ts):
        raise PQLError("pql: audit: bad timestamp")
    # The writer never produces a line that verify would reject (spec/limits.md): the event is
    # checked before signing, and the finished line (without its newline) before it is returned.
    if too_long(event, MAX_AUDIT_LINE_BYTES):
        raise PQLError("pql: audit: event too large for one log line")
    msg = entry_message(seq, ts, prev, event)
    h = _sha256_hex(msg)
    e = {"v": LOG_VERSION, "seq": seq, "ts": ts, "prev": prev, "event": event, "hash": h, "sig": _sign.to_text(_sign.sign(msg, keyset))}
    line = json.dumps(e, separators=(",", ":"), ensure_ascii=False)
    if too_long(line, MAX_AUDIT_LINE_BYTES):
        raise PQLError("pql: audit: event too large for one log line")
    return line + "\n", h


class AuditLog:
    """Append-only audit log writer held in memory. Thread-safe."""

    def __init__(self, keyset: Keyset) -> None:
        self._keyset = _require_sign(keyset)
        self._lines: list[str] = []
        self._head = ZERO_HASH
        self._last_ts = 0
        self._lock = threading.Lock()

    def append(self, event: object, now_ms: int | None = None) -> str:
        """Sign and chain ``event`` (str, or a JSON value). Returns the new entry's hash."""
        ev = _event_text(event)
        with self._lock:
            ts = max(_now_ms() if now_ms is None else now_ms, self._last_ts)
            line, h = _entry_line(self._keyset, len(self._lines), ts, self._head, ev)
            self._lines.append(line)
            self._head, self._last_ts = h, ts
            return h

    def text(self) -> str:
        with self._lock:
            return "".join(self._lines)

    @property
    def head(self) -> str:
        return self._head

    def __len__(self) -> int:
        return len(self._lines)


def _split_lines(text: str) -> list[str]:
    if not text:
        return []
    return (text[:-1] if text.endswith("\n") else text).split("\n")


def append(log_text: str, event: object, keyset: Keyset, now_ms: int | None = None) -> str:
    """Append one event to ``log_text`` (JSON Lines in this format) and return the new text."""
    _require_sign(keyset)
    lines = _split_lines(log_text)
    prev, last_ts = ZERO_HASH, 0
    if lines:
        last = None if too_long(lines[-1], MAX_AUDIT_LINE_BYTES) else _strict_object(lines[-1], _ENTRY_KEYS)
        if last is None or last["seq"] != len(lines) - 1 or not isinstance(last["hash"], str) or _HEX64_RE.fullmatch(last["hash"]) is None or not _is_safe_int(last["ts"]):
            raise PQLError("pql: audit: the last entry is malformed")
        prev, last_ts = last["hash"], last["ts"]
    ts = max(_now_ms() if now_ms is None else now_ms, last_ts)
    line, _ = _entry_line(keyset, len(lines), ts, prev, _event_text(event))
    base = log_text + "\n" if log_text and not log_text.endswith("\n") else log_text
    return base + line


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str
    first_bad: int  # -1 when ok
    reason: str | None = None


def verify(
    log_text: str | bytes,
    keyset: Keyset,
    *,
    length: int | None = None,
    head: str | None = None,
    unanchored: bool = False,
) -> VerifyResult:
    """Verify an audit log with the writer's public sign keyset; report the first bad entry.

    ``length`` (entry count) and ``head`` (hash of the last entry, ZERO_HASH for an empty log) are an
    anchor kept somewhere the log is not; without one a log cut short still verifies. Both are
    required unless the caller passes ``unanchored=True`` explicitly (and then neither)."""
    _require_sign(keyset)
    if not isinstance(unanchored, bool):
        raise TypeError("unanchored must be True or False")
    if unanchored:
        if length is not None or head is not None:
            raise PQLError("pql: audit: verify takes an anchor (length and head) or unanchored=True, not both")
    elif not (_is_safe_int(length) and isinstance(head, str) and _HEX64_RE.fullmatch(head) is not None):
        raise PQLError("pql: audit: verify needs an anchor (length and head of the log) or unanchored=True")
    if isinstance(log_text, (bytes, bytearray)):
        try:
            log_text = bytes(log_text).decode("utf-8")
        except UnicodeDecodeError:
            return VerifyResult(False, 0, ZERO_HASH, 0, "malformed")
    lines = _split_lines(log_text)
    prev, last_ts = ZERO_HASH, 0

    def bad(i: int, reason: str) -> VerifyResult:
        return VerifyResult(False, len(lines), prev, i, reason)

    for i, line in enumerate(lines):
        e = None if too_long(line, MAX_AUDIT_LINE_BYTES) else _strict_object(line, _ENTRY_KEYS)
        if (
            e is None
            or e["v"] != LOG_VERSION
            or not _is_safe_int(e["seq"])
            or not _is_safe_int(e["ts"])
            or not isinstance(e["prev"], str)
            or _HEX64_RE.fullmatch(e["prev"]) is None
            or not isinstance(e["event"], str)
            or _utf8(e["event"]) is None
            or not isinstance(e["hash"], str)
            or _HEX64_RE.fullmatch(e["hash"]) is None
            or not isinstance(e["sig"], str)
        ):
            return bad(i, "malformed")
        if e["seq"] != i:
            return bad(i, "seq")
        if e["prev"] != prev:
            return bad(i, "chain")
        if e["ts"] < last_ts:
            return bad(i, "ts")
        msg = entry_message(e["seq"], e["ts"], e["prev"], e["event"])
        if _sha256_hex(msg) != e["hash"]:
            return bad(i, "hash")
        try:
            _sign.verify(msg, e["sig"], keyset)
        except VerifyError:
            return bad(i, "signature")
        prev, last_ts = e["hash"], e["ts"]
    n = len(lines)
    if unanchored:
        return VerifyResult(True, n, prev, -1)
    if n != length:
        return bad(min(n, length), "length")
    if prev != head:
        return bad(max(n - 1, 0), "head")
    return VerifyResult(True, n, prev, -1)
