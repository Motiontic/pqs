"""pqlock.keyset: keysets for one purpose with exactly one primary key (spec/keyset.md).

Keysets are immutable: ``add``, ``promote`` and ``retire`` return a new keyset.

    ks = keyset.create("seal")
    ks = keyset.add(ks)                       # new key of the primary's suite, status "active"
    ks = keyset.promote(ks, ks.keys[1].kid)   # it becomes primary, the old primary "active"
    text = keyset.dump(ks)                    # JSON of the PUBLIC keyset (no secrets)
    secret_text = keyset.dump(ks, secret=True)  # JSON with secrets: never commit it
    ks2 = keyset.load(secret_text)            # str/bytes JSON, a dict, or a pathlib.Path
    pub = keyset.public(ks)                   # no secrets: can seal / verify only

A keyset is either private (every key has its secret) or public (no key has one); mixing the two
is a KeysetError. In FIPS mode (pqlock.fips) seal keys must be PQL-CNSA.

Each key carries its own suite (PQL-DEFAULT, PQL-HIGH or PQL-CNSA); one keyset may mix suites,
which is how an application migrates (spec/keyset.md section 4):

    ks = keyset.add(ks, suite="PQL-HIGH")      # seal/sign use the primary key's suite
    ks = keyset.promote(ks, ks.keys[-1].kid)   # old PQL-DEFAULT data still opens with the old key
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Union

from .. import _suite as S
from .. import fips as _fips
from .._limits import MAX_KEYSET_BYTES, read_file, too_long
from ..errors import KeysetError

__all__ = ["Key", "Keyset", "create", "load", "dump", "public", "add", "promote", "retire", "MAX_KEYSET_BYTES"]

FORMAT_VERSION = 0
STATUSES = ("primary", "active", "retired")
_TOP_FIELDS = {"pql_keyset", "purpose", "keys"}
_KEY_FIELDS = {"kid", "suite", "status", "created", "public", "secret"}
# created: RFC 3339 UTC date-time, the one rule every SDK applies (ASCII digits, upper-case T and Z).
_CREATED = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?Z")


@dataclass(frozen=True)
class Key:
    kid: bytes
    suite: str
    status: str
    created: str
    public: bytes = field(repr=False)
    secret: bytes | None = field(default=None, repr=False)

    @property
    def kid_hex(self) -> str:
        return self.kid.hex()

    @property
    def suite_id(self) -> int:
        return S.SUITE_NAMES[self.suite]


@dataclass(frozen=True)
class Keyset:
    purpose: str
    keys: tuple[Key, ...]

    @property
    def primary(self) -> Key:
        return next(k for k in self.keys if k.status == "primary")

    @property
    def is_private(self) -> bool:
        return all(k.secret is not None for k in self.keys)

    def find(self, kid: bytes) -> Key | None:
        """The key with this kid, or None. Kids are not secret, so a plain compare is fine."""
        for k in self.keys:
            if k.kid == kid:
                return k
        return None

    def __repr__(self) -> str:
        return f"Keyset(purpose={self.purpose!r}, keys={list(self.keys)!r})"


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_key(purpose: str, suite: str, status: str) -> Key:
    sid = S.SUITE_NAMES[suite]
    while True:
        secret = os.urandom(S.secret_len(sid, purpose))
        try:
            pub = S.public_from_secret(purpose, secret, sid)
        except ValueError:  # P-384 scalar out of [1, n): probability ~2^-190; draw again
            continue
        return Key(S.kid(sid, purpose, pub), suite, status, _now(), pub, secret)


def _check_purpose_suite(purpose: object, suite: object) -> None:
    if not isinstance(purpose, str) or purpose not in S.PURPOSES:
        raise KeysetError(f"pql: unknown keyset purpose {purpose!r}")
    if not isinstance(suite, str) or suite not in S.SUITE_NAMES:
        raise KeysetError(f"pql: unsupported suite {suite!r}")
    if purpose == "token" and S.SUITE_NAMES[suite] not in S.TOKEN_SUITES:
        raise KeysetError("pql: token keys are PQL-DEFAULT only in v0.1")


def _check_fips(purpose: str, suite: str) -> None:
    if purpose == "seal":
        _fips._check_seal_suite(suite)


def _valid_created(created: object) -> bool:
    """YYYY-MM-DDTHH:MM:SS[.1-9 digits]Z with a real calendar date and time: year 0001-9999, month
    01-12, a day that exists (leap years included), hour 00-23, minute 00-59, second 00-59."""
    if not isinstance(created, str):
        return False
    m = _CREATED.fullmatch(created)
    if m is None:
        return False
    try:
        _dt.datetime(*(int(m.group(i)) for i in range(1, 7)))  # rejects year 0000, 24:00:00 and :60
    except ValueError:
        return False
    return True


def _validate(ks: Keyset) -> Keyset:
    primaries = sum(1 for k in ks.keys if k.status == "primary")
    if primaries != 1:
        raise KeysetError("pql: a keyset needs exactly one primary key")
    if len({k.kid for k in ks.keys}) != len(ks.keys):
        raise KeysetError("pql: duplicate kid in keyset")
    if len({k.secret is None for k in ks.keys}) != 1:
        raise KeysetError("pql: keyset mixes public and private keys")
    return ks


def _kid_bytes(kid: bytes | str) -> bytes:
    if isinstance(kid, (bytes, bytearray)):
        return bytes(kid)
    if isinstance(kid, str):
        try:
            return bytes.fromhex(kid)
        except ValueError:
            raise KeysetError("pql: kid must be bytes or hex") from None
    raise TypeError("kid must be bytes or a hex string")


def _require(ks: object) -> Keyset:
    if not isinstance(ks, Keyset):
        raise TypeError("expected a pqlock.keyset.Keyset")
    return ks


def create(purpose: str, suite: str = "PQL-DEFAULT") -> Keyset:
    """A new private keyset with one fresh primary key of ``suite`` (PQL-DEFAULT, PQL-HIGH or
    PQL-CNSA; ``token`` keysets are PQL-DEFAULT only). In FIPS mode seal keysets must be PQL-CNSA."""
    _check_purpose_suite(purpose, suite)
    _check_fips(purpose, suite)
    return Keyset(purpose, (_new_key(purpose, suite, "primary"),))


def add(ks: Keyset, suite: str | None = None) -> Keyset:
    """A copy of ``ks`` with one new key of ``suite``, status ``active``. Without a suite the new
    key takes the primary key's suite. Suites may be mixed. A public keyset cannot take a new key
    (its secret would make the keyset mixed)."""
    _require(ks)
    if suite is None:
        suite = ks.primary.suite
    _check_purpose_suite(ks.purpose, suite)
    _check_fips(ks.purpose, suite)
    if not ks.is_private:
        raise KeysetError("pql: cannot add a key to a public keyset")
    key = _new_key(ks.purpose, suite, "active")
    if ks.find(key.kid) is not None:
        raise KeysetError("pql: kid collision")
    return _validate(Keyset(ks.purpose, ks.keys + (key,)))


def promote(ks: Keyset, kid: bytes | str) -> Keyset:
    """``kid`` becomes primary; the old primary becomes ``active``. The new primary needs its secret
    for seal/sign keysets that are private; a public keyset may promote too (seal needs no secret)."""
    _require(ks)
    k = _kid_bytes(kid)
    if ks.find(k) is None:
        raise KeysetError("pql: kid not in keyset")
    keys = tuple(
        replace(x, status="primary") if x.kid == k else replace(x, status="active") if x.status == "primary" else x
        for x in ks.keys
    )
    return _validate(Keyset(ks.purpose, keys))


def retire(ks: Keyset, kid: bytes | str) -> Keyset:
    """``kid`` becomes ``retired`` (still opens / verifies). The primary cannot be retired."""
    _require(ks)
    k = _kid_bytes(kid)
    key = ks.find(k)
    if key is None:
        raise KeysetError("pql: kid not in keyset")
    if key.status == "primary":
        raise KeysetError("pql: cannot retire the primary key; promote another key first")
    keys = tuple(replace(x, status="retired") if x.kid == k else x for x in ks.keys)
    return _validate(Keyset(ks.purpose, keys))


def public(ks: Keyset) -> Keyset:
    """The same keyset without secrets (for encrypt-only or verify-only services)."""
    _require(ks)
    return Keyset(ks.purpose, tuple(replace(k, secret=None) for k in ks.keys))


def dump(ks: Keyset, *, secret: bool = False) -> str:
    """Keyset JSON (keyset.md section 4). Writes the public form (no secrets) unless the caller asks
    for the secrets with ``secret=True``; that JSON is a secret: never log or commit it."""
    _require(ks)
    if not isinstance(secret, bool):
        raise TypeError("secret must be True or False")
    if secret and not ks.is_private:  # asking for secrets from a public keyset is a mistake: fail loudly
        raise KeysetError("pql: dump(secret=True) needs a private keyset")
    keys = []
    for k in ks.keys:
        d = {"kid": k.kid.hex(), "suite": k.suite, "status": k.status, "created": k.created, "public": S.b64u(k.public)}
        if secret and k.secret is not None:
            d["secret"] = S.b64u(k.secret)
        keys.append(d)
    return json.dumps({"pql_keyset": FORMAT_VERSION, "purpose": ks.purpose, "keys": keys}, indent=2) + "\n"


Source = Union[str, bytes, bytearray, Mapping, os.PathLike]


def load(source: Source) -> Keyset:
    """Load and fully re-check a keyset: ``str``/``bytes`` are JSON text, a ``Mapping`` is parsed JSON,
    an ``os.PathLike`` (e.g. ``pathlib.Path``) is a file to read. Raises KeysetError on any problem;
    JSON text over MAX_KEYSET_BYTES (1 MiB) is refused before parsing.

    One strict rule, the same in every SDK: strict UTF-8 with no BOM; member names exact and
    case-sensitive, unknown members rejected (top level and per key); ``pql_keyset`` the JSON integer
    0 (not ``0.0``, ``0e0`` or ``false``); ``created`` as ``YYYY-MM-DDTHH:MM:SS[.fraction]Z`` with a
    real date and time; every key private or every key public; a member name repeated in any
    object is rejected; ``null`` is never a value (spec/keyset.md section 4.1).

    A path must come from the application (its configuration), never from a request: PQL reads
    whatever file it is given. Only MAX_KEYSET_BYTES + 1 bytes are read; OSError (missing file, no
    permission) propagates unchanged."""
    if isinstance(source, os.PathLike):
        source = read_file(source, MAX_KEYSET_BYTES)
    if isinstance(source, (str, bytes, bytearray)):
        if too_long(source, MAX_KEYSET_BYTES):
            raise KeysetError("pql: keyset is larger than 1 MiB")
        if isinstance(source, (bytes, bytearray)):
            # Strict UTF-8, decoded here: json.loads(bytes) would accept a BOM and UTF-16/32. A
            # leading BOM stays U+FEFF, which json.loads(str) rejects, as the TS and Go SDKs do.
            try:
                source = bytes(source).decode("utf-8")
            except UnicodeDecodeError:
                raise KeysetError("pql: keyset is not valid UTF-8") from None
        try:
            source = json.loads(
                source, parse_constant=_reject_constant, parse_int=_parse_int, object_pairs_hook=_no_duplicates
            )
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise KeysetError("pql: keyset is not valid JSON") from None
    if not isinstance(source, Mapping):
        raise KeysetError("pql: keyset must be a JSON object")
    return _from_obj(source)


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name}")


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # spec/keyset.md 4.1: a member name appears once per object (json would keep the last silently).
    obj: dict[str, object] = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("duplicate member name")
        obj[name] = value
    return obj


def _parse_int(text: str) -> int:
    # json gives int("-0") == 0; spec/keyset.md 4.1 wants the literal 0, as TS and Go check.
    if text == "-0":
        raise ValueError("-0 is not the integer literal 0")
    return int(text)


def _from_obj(obj: Mapping) -> Keyset:
    if set(obj) - _TOP_FIELDS:
        raise KeysetError("pql: unknown top-level field in keyset")
    v = obj.get("pql_keyset")
    if type(v) is not int or v != FORMAT_VERSION:
        raise KeysetError("pql: unsupported keyset format version")
    purpose = obj.get("purpose")
    # isinstance first: PURPOSES is a dict, and a JSON list or object is unhashable (TypeError).
    if not isinstance(purpose, str) or purpose not in S.PURPOSES:
        raise KeysetError("pql: unknown keyset purpose")
    raw = obj.get("keys")
    if not isinstance(raw, list) or not raw:
        raise KeysetError("pql: keyset has no keys")
    keys = tuple(_key_from_obj(purpose, d) for d in raw)
    return _validate(Keyset(purpose, keys))


def _key_from_obj(purpose: str, d: object) -> Key:
    if not isinstance(d, Mapping):
        raise KeysetError("pql: key entry must be an object")
    if set(d) - _KEY_FIELDS or not {"kid", "suite", "status", "created", "public"} <= set(d):
        raise KeysetError("pql: key entry has unknown or missing fields")
    suite, status, created = d["suite"], d["status"], d["created"]
    _check_purpose_suite(purpose, suite)
    if status not in STATUSES:
        raise KeysetError("pql: unknown key status")
    if not _valid_created(created):
        raise KeysetError("pql: bad key created timestamp")
    try:
        kid_text = d["kid"]
        if not isinstance(kid_text, str) or kid_text != kid_text.lower() or len(kid_text) != 2 * S.KID_LEN:
            raise ValueError
        kid = bytes.fromhex(kid_text)
        pub = S.from_b64u(d["public"])
        secret = S.from_b64u(d["secret"]) if "secret" in d else None
    except (ValueError, TypeError):
        raise KeysetError("pql: bad kid, public or secret encoding") from None
    sid = S.SUITE_NAMES[suite]
    if len(pub) != S.public_len(sid, purpose):
        raise KeysetError("pql: public key has the wrong length")
    try:
        S.check_public(sid, purpose, pub)
    except (ValueError, TypeError):
        raise KeysetError("pql: public key is not a valid key") from None
    if secret is not None:
        if len(secret) != S.secret_len(sid, purpose):
            raise KeysetError("pql: secret has the wrong length")
        try:
            derived = S.public_from_secret(purpose, secret, sid)
        except (ValueError, TypeError):
            raise KeysetError("pql: secret is not a valid key") from None
        if derived != pub:
            raise KeysetError("pql: public key does not match secret")
    if S.kid(sid, purpose, pub) != kid:
        raise KeysetError("pql: kid does not match public key")
    return Key(kid, suite, status, created, pub, secret)
