"""Time-boxed mutation fuzzing of the Python SDK's parsers and openers.

    PYTHONPATH=packages/py python3 fuzz/py/fuzz.py [--seconds N] [--seed HEX] [--only a,b]
    (env: PQL_FUZZ_SECONDS, PQL_FUZZ_SEED, PQL_FUZZ_ONLY, PQL_FUZZ_CRASH_DIR)

Same targets, seeds and contracts as fuzz/ts/fuzz.mjs (see its header for the table): each call
raises only its module's documented error (OpenError, VerifyError, PQLError, PolicyError,
WebhookError, CallError, ValueError for the text decoders) and nothing else, and
succeeds only for an unmodified known-valid input (or, where the format has equivalent encodings
such as JSON whitespace, only with the known content). Keys are the labelled test keys in
spec/vectors plus keys generated in memory at start; no private key is committed. The "grow past
the limit" mutation pads a valid input to limit+1..limit+16 (pqlock._limits constants) and asserts
the module error; 64 MiB-class limits are grown once per run. Only JSON/YAML padding keeps an input
otherwise valid; for signed or authenticated inputs this shows that a huge input is refused cleanly,
and the SDK unit tests pin each limit's exact boundary. Anything else is a crash: the input
is written to the crash directory and the exit code is 1.
"""

import argparse
import base64
import hashlib
import json
import os
import random
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pqlock import _limits as L
from pqlock import _suite
from pqlock import audit, keyset, legacy, policy, rotate, seal, seal_batch, sign, stream, tokens, webhooks
from pqlock.errors import OpenError, PolicyError, PQLError, VerifyError

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ap = argparse.ArgumentParser()
ap.add_argument("--seconds", type=float, default=float(os.environ.get("PQL_FUZZ_SECONDS", "6")))
ap.add_argument("--seed", default=os.environ.get("PQL_FUZZ_SEED") or os.urandom(8).hex())
ap.add_argument("--only", default=os.environ.get("PQL_FUZZ_ONLY", ""))
args = ap.parse_args()
ONLY = [x for x in args.only.split(",") if x]
# Each target gets its own stream, seed XOR SHA-256(name), so `--seed S --only X` replays target X
#exactly however long the earlier targets ran. That replays a crash exactly for targets whose seeds
# come only from committed vectors and the corpus (envelope, envelope-text, signature, token,
# keyset, policy, base64url). The others start from keys generated fresh each run (webhook, legacy,
# audit, batch, rotate, stream: the engines take no seed for RSA/EC key generation), so for them the
# printed input and message are the record of the failure.
R = random.Random(int(args.seed, 16))


def reseed(name):
    R.seed(int(args.seed, 16) ^ int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big"))

CRASH_DIR = os.environ.get("PQL_FUZZ_CRASH_DIR") or os.path.join(tempfile.gettempdir(), "pql-fuzz-crashers")


def vec(name):
    with open(os.path.join(ROOT, "spec", "vectors", name), encoding="utf-8") as f:
        return json.load(f)


H = bytes.fromhex


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


ALL_KEYS = vec("keys.json")["keys"] + vec("suites.json")["keys"]


def keyset_of(purpose, primary=None):
    """A private keyset of the vector keys of one purpose; ``primary`` (a label, default the first
    key of the purpose) becomes the primary."""
    ks = [k for k in ALL_KEYS if k["purpose"] == purpose]
    p = primary or ks[0]["label"]
    ks.sort(key=lambda k: k["label"] != p)
    return keyset.load(json.dumps({
        "pql_keyset": 0, "purpose": purpose,
        "keys": [{"kid": k["kid"], "suite": k["suite"], "status": "primary" if i == 0 else "active",
                  "created": "2026-12-03T16:00:00Z", "public": b64u(H(k["public"])), "secret": b64u(H(k["seed"]))}
                 for i, k in enumerate(ks)],
    }))


def corpus(target):
    d = os.path.join(ROOT, "fuzz", "corpus", target)
    if not os.path.isdir(d):
        return []
    out = []
    for f in sorted(os.listdir(d)):
        with open(os.path.join(d, f), "rb") as fh:
            out.append(fh.read())
    return out


SEAL_KS, SIGN_KS, TOKEN_KS = keyset_of("seal"), keyset_of("sign"), keyset_of("token")
REWRAP_KS = keyset_of("seal", "seal-b")  # rewrap re-seals records wrapped to seal-a
S = vec("suites.json")
VALID_ENV = {v["envelope"]: v["plaintext"] for v in vec("seal.json")["vectors"] + S["seal"]}
SIG_PAIRS = [(H(v["message"]), H(v["signature"])) for v in vec("sign.json")["vectors"] + S["sign"]]
VALID_SIGS = {(m, s) for m, s in SIG_PAIRS}
TOK = vec("tokens.json")["valid"][0]

# ---- inputs generated in memory (fresh keys and randomness each run) ----
T0 = 1_800_000_000  # seconds; the fixed clock of every generated input

WH_KEY = webhooks.generate_key()
WH_BODY = b'{"event":"invoice.paid","id":42}'
WH_HEADER = webhooks.sign(WH_KEY, WH_BODY, T0)


def wh_input(h, b):
    return h.encode("utf-8") + b"\n" + b


def wh_verifier():
    return webhooks.Verifier([WH_KEY.public], cache=webhooks.ReplayCache(), clock=lambda: T0)


LG = {"iss": "https://legacy.example", "aud": "pql-fuzz", "now": T0, "policy": policy.load("legacy: verify-only\n")}
_ec = ec.generate_private_key(ec.SECP256R1())
_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_ecn, _rsn = _ec.public_key().public_numbers(), _rsa.public_key().public_numbers()
EC_JWK = {"kty": "EC", "crv": "P-256", "x": b64u(_ecn.x.to_bytes(32, "big")), "y": b64u(_ecn.y.to_bytes(32, "big")), "kid": "ec-1", "alg": "ES256", "use": "sig"}
RSA_JWK = {"kty": "RSA", "n": b64u(_rsn.n.to_bytes(256, "big")), "e": b64u(_rsn.e.to_bytes(3, "big")), "kid": "rsa-1", "alg": "RS256"}
JWKS = [json.dumps({"keys": k}) for k in ([EC_JWK, RSA_JWK], [EC_JWK], [RSA_JWK])]
LG_KEYS = legacy.load_jwks(JWKS[0])


def _b64json(o):
    return b64u(json.dumps(o, separators=(",", ":")).encode())


_claims = _b64json({"iss": LG["iss"], "aud": ["other", LG["aud"]], "exp": T0 + 3600, "iat": T0, "sub": "user-7"})
JWTS = []
for _alg in ("ES256", "RS256"):
    _head = _b64json({"alg": _alg, "kid": "ec-1" if _alg == "ES256" else "rsa-1", "typ": "JWT"})
    _data = f"{_head}.{_claims}".encode()
    if _alg == "ES256":  # pyca signs; P1363 encoding is r || s, 32 bytes each
        _r, _s = decode_dss_signature(_ec.sign(_data, ec.ECDSA(hashes.SHA256())))
        _sig = _r.to_bytes(32, "big") + _s.to_bytes(32, "big")
    else:
        _sig = _rsa.sign(_data, padding.PKCS1v15(), hashes.SHA256())
    JWTS.append(f"{_head}.{_claims}.{b64u(_sig)}")
del _ec, _rsa  # the private keys are not needed any more

CALL = audit.sign_call(SIGN_KS, "agent-1", "db.query", '{"sql":"select 1","limit":10}', now_ms=T0 * 1000)
CALL_JSON = json.dumps(CALL, separators=(",", ":"))


def keys_for(agent):
    return SIGN_KS if agent == "agent-1" else None


_log = audit.AuditLog(SIGN_KS)
HEADS = [audit.ZERO_HASH]
for _i, _ev in enumerate(['{"op":"login","user":"u1"}', '{"op":"read","rows":[1,2,3]}', "plain text évent"]):
    HEADS.append(_log.append(_ev, now_ms=T0 * 1000 + _i * 1000))
LOG = _log.text().encode("utf-8")
AUDIT_REASONS = {"malformed", "seq", "chain", "ts", "hash", "signature", "length", "head"}

POLICY_SEEDS = [
    "", "suite: PQL-HIGH\nfips: false\nlegacy: verify-only\nrotate_every: 90d\ncbom: out/cbom.json\n",
    "# comment\nsuite: \"PQL-CNSA\" # trailing\r\nlegacy: 'deny'\n", "rotate_every: 12h\n", "suite: PQL-DEFAULT\nsuite: PQL-HIGH\n",
    "  suite: PQL-HIGH\n", "unknown: 1\n",
]

BATCH_CTX = [("users", "email", "42"), ("users", "ssn", "42"), ("orders", "note", "7")]
BATCH_PTS = [b"alice@example.com", b"", b"0123456789" * 100]
_sealer = seal_batch.Sealer(SEAL_KS)
BATCH_FIELDS = [_sealer.seal(c, BATCH_PTS[i]) for i, c in enumerate(BATCH_CTX)]
OPENER = seal_batch.Opener(_sealer.record, SEAL_KS)

RECORDS = {}  # record -> (kind, data key)
for _kind in (rotate.KIND_BATCH, rotate.KIND_STREAM):
    _rec, _dk, _ = rotate.new_data_key(SEAL_KS, _kind)
    _re, _changed = rotate.rewrap(_rec, REWRAP_KS)
    assert _changed, "setup: rewrap did not change the record"
    RECORDS[_rec] = RECORDS[_re] = (_kind, _dk)
REWRAP_PRIMARY = REWRAP_KS.primary.kid.hex()

STREAMS = {}  # stream bytes -> plaintext
for _n in (0, 100, stream.CHUNK_SIZE, stream.CHUNK_SIZE + 7):
    _pt = bytes((i * 7) & 0xFF for i in range(_n))
    STREAMS[b"".join(stream.seal_iter([_pt], SEAL_KS))] = _pt

# Keep the contracts honest: every known-valid input really is accepted.
assert wh_verifier().verify(WH_HEADER, WH_BODY) == WH_KEY.kid
for _t in JWTS:
    assert legacy.verify_jwt(_t, LG_KEYS, **LG)["sub"] == "user-7"
assert audit.verify_call(CALL_JSON, keys_for, now_ms=T0 * 1000, replay=audit.ReplayCache())["nonce"] == CALL["nonce"]
assert audit.verify(LOG, SIGN_KS, length=len(HEADS) - 1, head=HEADS[-1]).ok
for _i, _f in enumerate(BATCH_FIELDS):
    assert OPENER.open(BATCH_CTX[_i], _f) == BATCH_PTS[_i]
for _rec, (_kind, _dk) in RECORDS.items():
    assert rotate.open_data_key(_rec, SEAL_KS, _kind)[0] == _dk
for _s, _pt in STREAMS.items():
    assert b"".join(stream.open_iter([_s], SEAL_KS)) == _pt
for _p in POLICY_SEEDS[:4]:
    policy.load(_p)
# A stale committed corpus (regenerate with node fuzz/make-corpus.mjs) fails here, not silently.
for _c in corpus("keyset"):
    keyset.load(_c.decode())
tokens.check(TOK["token"], TOKEN_KS, iss=TOK["iss"], aud=TOK["aud"], now=TOK["now"])


# ---- mutators ----


def rbytes(n):
    return bytes(R.randrange(256) for _ in range(n))


def mutate(b, pool):
    b = bytearray(b)
    for _ in range(1 + R.randrange(4)):
        op = R.randrange(9)
        if op == 0 and b:
            b[R.randrange(len(b))] ^= 1 << R.randrange(8)
        elif op == 1 and b:
            b[R.randrange(len(b))] = R.randrange(256)
        elif op == 2:
            del b[R.randrange(len(b) + 1):]
        elif op == 3:
            b += rbytes(1 + R.randrange(16))
        elif op == 4:
            i = R.randrange(len(b) + 1)
            b[i:i] = rbytes(1 + R.randrange(8))
        elif op == 5 and b:
            i = R.randrange(len(b))
            del b[i:i + 1 + R.randrange(8)]
        elif op == 6 and len(b) >= 7:
            b[5:7] = R.choice([0, 1, 2, 3, 0xFF, R.randrange(65536)]).to_bytes(2, "big")
        elif op == 7:
            o = R.choice(pool)
            i = R.randrange(len(b) + 1)
            b[i:] = o[R.randrange(len(o) + 1):]
        elif len(b) > 1:
            i = R.randrange(len(b) - 1)
            b[i], b[i + 1] = b[i + 1], b[i]
    return bytes(b)


def mutate_text(s, pool):
    b = mutate(s.encode("utf-8"), [p.encode("utf-8") for p in pool])
    return b.decode("utf-8", errors="replace") if R.randrange(2) else b.decode("latin-1")


def at_length(b, n):
    """Keep a fixed-length format (rotate records) at its length half the time."""
    if len(b) == n or R.randrange(2):
        return b
    return b[:n] if len(b) > n else b + rbytes(n - len(b))


B64_ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
B64_FOREIGN = ["=", "==", "+", "/", " ", "\n", "\r\n", "\t", ".", "é", "\x00", "Ａ", "%3D"]


def mutate_b64(_s, _pool):
    """base64url-specific edits of the encoding of fresh random bytes: padding, whitespace, foreign
    alphabets, length % 4 == 1, non-canonical trailing bits."""
    t = b64u(rbytes(R.randrange(48)))
    for _ in range(1 + R.randrange(2)):
        i = R.randrange(len(t) + 1)
        op = R.randrange(6)
        if op == 0:
            t += B64_FOREIGN[R.randrange(2)]
        elif op == 1:
            t = t[:i] + R.choice(B64_FOREIGN) + t[i:]
        elif op == 2 and t:
            t = t[:-1] + R.choice(B64_ALPH)
        elif op == 3:
            t += R.choice(B64_ALPH)
        elif op == 4:
            t = t[:i] + t[i + 1:]
        else:
            t = t[:i] + R.choice(B64_ALPH) + t[i + 1:]
    return t


def ref_b64(s):
    """Independent reference decoder for canonical unpadded base64url (RFC 4648 section 5)."""
    if len(s) % 4 == 1:
        return None
    out, acc, bits = bytearray(), 0, 0
    for ch in s:
        v = B64_ALPH.find(ch)
        if v < 0:
            return None
        acc, bits = (acc << 6) | v, bits + 6
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    return bytes(out) if acc == 0 else None


# ---- contract helpers ----


class Crash(Exception):
    pass


def expect_only(fn, err):
    try:
        return True, fn()
    except err:
        return False, None
    except Exception as e:  # anything but the documented error is a crash
        raise Crash(f"unexpected {type(e).__name__}: {e}") from e


def must_reject(fn, err):
    """A grown (over-the-limit) input must be rejected with the module error."""
    if expect_only(fn, err)[0]:
        raise Crash("an input over its limit was accepted")


def pad_json(s, n):
    """Pad JSON text to n UTF-8 bytes with spaces before its final '}' (still valid JSON)."""
    t = s.rstrip()
    return t[:-1] + " " * (n - len(t.encode("utf-8"))) + "}"


def pad_with(s, n, ch):
    return s + ch * max(0, n - len(s.encode("utf-8")))


# ---- targets ----


def t_envelope(inp):
    ok, pt = expect_only(lambda: seal.open(inp, SEAL_KS), OpenError)
    if ok and VALID_ENV.get(inp.hex()) != pt.hex():
        raise Crash("modified envelope opened")


def t_envelope_text(inp):
    ok, pt = expect_only(lambda: seal.open(inp, SEAL_KS), OpenError)
    if ok and VALID_ENV.get(seal.from_text(inp).hex()) != pt.hex():
        raise Crash("modified text envelope opened")


def t_signature(inp):
    m0, _ = R.choice(SIG_PAIRS)
    msg = m0 if R.randrange(2) else mutate(m0, [m0])
    ok, _ = expect_only(lambda: sign.verify(msg, inp, SIGN_KS), VerifyError)
    if ok and (msg, inp) not in VALID_SIGS:
        raise Crash("forged signature verified")


def check_token(t):
    return tokens.check(t, TOKEN_KS, iss=TOK["iss"], aud=TOK["aud"], now=TOK["now"])


def t_token(inp):
    ok, _ = expect_only(lambda: check_token(inp), VerifyError)
    if ok and inp != TOK["token"]:
        raise Crash("modified token checked")


def t_keyset(inp):
    ok, ks = expect_only(lambda: keyset.load(inp), PQLError)
    if ok:
        once = keyset.dump(ks, secret=ks.is_private)
        if keyset.dump(keyset.load(once), secret=ks.is_private) != once:
            raise Crash("keyset round trip unstable")


def t_webhook(inp):
    i = inp.find(b"\n")
    raw, body = (inp, b"") if i < 0 else (inp[:i], inp[i + 1:])
    header = raw.decode("utf-8", errors="replace") if R.randrange(2) else raw.decode("latin-1")
    ok, kid = expect_only(lambda: wh_verifier().verify(header, body), webhooks.WebhookError)
    if ok and (header != WH_HEADER or body != WH_BODY or kid != WH_KEY.kid):
        raise Crash("modified delivery verified")


def t_legacy_jwks(inp):
    ok, keys = expect_only(lambda: legacy.load_jwks(inp), PQLError)
    if ok and not isinstance(keys, legacy.LegacyKeys):
        raise Crash("load_jwks returned something else")


def t_legacy_jwt(inp):
    ok, _ = expect_only(lambda: legacy.verify_jwt(inp, LG_KEYS, **LG), VerifyError)
    if ok and inp not in JWTS:
        raise Crash("modified legacy token verified")


def t_audit_call(inp):
    ok, c = expect_only(lambda: audit.verify_call(inp, keys_for, now_ms=T0 * 1000, replay=audit.ReplayCache()), audit.CallError)
    # JSON spacing, escapes and member order may differ; the content may not.
    if ok and c != CALL:
        raise Crash("modified call verified")


def t_audit_log(inp):
    anchored = R.randrange(2) == 1
    n = len(HEADS) - 1
    try:
        r = audit.verify(inp, SIGN_KS, length=n, head=HEADS[n]) if anchored else audit.verify(inp, SIGN_KS, unanchored=True)
    except Exception as e:
        raise Crash(f"verify raised {type(e).__name__}: {e}") from e
    # Accepted: the known chain (anchored) or a prefix of it (only an anchor detects truncation).
    if r.ok and (r.entries > n or r.head != HEADS[r.entries] or (anchored and r.entries != n)):
        raise Crash("modified log verified")
    if not r.ok and r.reason not in AUDIT_REASONS:
        raise Crash(f"unknown reason {r.reason}")


def grow_audit_line(n):
    lines = LOG.decode("utf-8").split("\n")
    lines[0] = pad_json(lines[0], n)
    return "\n".join(lines)


def check_audit_grown(t):
    r = audit.verify(t, SIGN_KS, unanchored=True)
    if r.ok or r.first_bad != 0 or r.reason != "malformed":
        raise Crash("a log line over its limit was not malformed")


def t_policy(inp):
    ok, p = expect_only(lambda: policy.load(inp), PolicyError)
    if ok and (p.suite not in ("PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA") or p.legacy not in ("deny", "verify-only")):
        raise Crash(f"policy loaded unknown values {p}")


def t_batch_field(inp):
    i = R.randrange(len(BATCH_CTX))
    ctx = BATCH_CTX[i] if R.randrange(8) else (BATCH_CTX[i][0], BATCH_CTX[i][1], BATCH_CTX[i][2] + "x")
    ok, pt = expect_only(lambda: OPENER.open(ctx, inp), OpenError)
    if ok and (ctx != BATCH_CTX[i] or inp != BATCH_FIELDS[i] or pt != BATCH_PTS[i]):
        raise Crash("modified field opened")


def t_rotate_record(inp):
    known = RECORDS.get(inp)
    kind = R.choice((rotate.KIND_BATCH, rotate.KIND_STREAM))
    ok, v = expect_only(lambda: rotate.open_data_key(inp, SEAL_KS, kind), OpenError)
    if ok and (known is None or known[0] != kind or v[0] != known[1] or v[1] != inp[6:rotate.PREFIX_LEN]):
        raise Crash("modified record opened")
    ok, _ = expect_only(lambda: seal_batch.Opener(inp, SEAL_KS), OpenError)
    if ok and (known is None or known[0] != rotate.KIND_BATCH):
        raise Crash("modified batch record opened")
    if R.randrange(4):
        return
    ok, w = expect_only(lambda: rotate.rewrap(inp, REWRAP_KS), OpenError)
    if not ok:
        return
    if known is None:
        raise Crash("modified record rewrapped")
    out, changed = w
    if changed == (rotate.record_kid(inp) == REWRAP_PRIMARY) or len(out) != rotate.RECORD_LEN or (not changed and out != inp):
        raise Crash("rewrap changed flag wrong")
    if rotate.open_data_key(out, REWRAP_KS, known[0])[0] != known[1]:
        raise Crash("rewrapped record lost its data key")


def t_stream(inp):
    pieces, i = [], 0
    while i < len(inp):
        n = 1 + R.randrange(70000 if R.randrange(2) else 64)
        pieces.append(inp[i:i + n])
        i += n
    ok, out = expect_only(lambda: b"".join(stream.open_iter(pieces, SEAL_KS)), OpenError)
    if ok and STREAMS.get(inp) != out:
        raise Crash("modified stream opened")


def t_base64url(inp):
    raw = rbytes(R.randrange(64))  # round trip of random bytes
    if _suite.from_b64u(_suite.b64u(raw)) != raw:
        raise Crash(f"round trip of {raw.hex()} failed")
    # Arbitrary text: accepted exactly when the reference accepts it, with the same bytes.
    want = ref_b64(inp)
    ok, got = expect_only(lambda: _suite.from_b64u(inp), ValueError)
    if ok != (want is not None) or (ok and got != want):
        raise Crash(f"decoder disagrees with the reference on {inp!r}")
    ok, got = expect_only(lambda: seal.from_text("pql1." + inp), ValueError)
    if ok != (want is not None) or (ok and got != want):
        raise Crash(f"seal.from_text disagrees on {inp!r}")
    if want is None:
        expect_only(lambda: seal.open("pql1." + inp, SEAL_KS), OpenError)  # never opens; only the error type matters
    if len(inp) + 5 <= L.MAX_SIG_TEXT:
        ok, got = expect_only(lambda: sign.from_text("pqlg." + inp), ValueError)
        if ok != (want is not None) or (ok and got != want):
            raise Crash(f"sign.from_text disagrees on {inp!r}")


class Target:
    def __init__(self, name, text, seeds, run, grow=None, mutator=None, fixed_length=None):
        self.name, self.text, self.seeds, self.run = name, text, seeds, run
        self.grow, self.mutator, self.fixed_length = grow, mutator, fixed_length


class Grow:
    """limit: the spec/limits.md limit; make(n): a valid input padded to n bytes; check(input):
    asserts the module error; once: grow only once per run (64 MiB-class limits)."""

    def __init__(self, limit, make, check, once=False):
        self.limit, self.make, self.check, self.once = limit, make, check, once


_env_hex, _pt_hex = next(iter(VALID_ENV.items()))
ENV_LIMIT = len(_env_hex) // 2 - len(_pt_hex) // 2 + L.MAX_PLAINTEXT  # suite minimum + MAX_PLAINTEXT
TARGETS = [
    Target("envelope", False, corpus("envelope") + [H(h) for h in VALID_ENV], t_envelope,
           Grow(ENV_LIMIT, lambda n: H(_env_hex) + bytes(n - len(_env_hex) // 2), lambda b: must_reject(lambda: seal.open(b, SEAL_KS), OpenError), once=True)),
    Target("envelope-text", True, [c.decode() for c in corpus("envelope-text")] + [seal.to_text(H(h)) for h in list(VALID_ENV)[:3]], t_envelope_text,
           Grow(L.MAX_SEAL_TEXT, lambda n: "pql1." + "A" * (n - 5), lambda t: must_reject(lambda: seal.open(t, SEAL_KS), OpenError), once=True)),
    Target("signature", False, corpus("signature") + [s for _, s in SIG_PAIRS], t_signature),
    Target("token", True, [c.decode() for c in corpus("token")] + [TOK["token"]], t_token,
           Grow(L.MAX_TOKEN_BYTES, lambda n: pad_with(TOK["token"], n, "A"), lambda t: must_reject(lambda: check_token(t), VerifyError))),
    Target("keyset", True, [c.decode() for c in corpus("keyset")], t_keyset,
           Grow(L.MAX_KEYSET_BYTES, lambda n: pad_json(corpus("keyset")[0].decode(), n), lambda t: must_reject(lambda: keyset.load(t), PQLError))),
    Target("webhook", False, [wh_input(WH_HEADER, WH_BODY), wh_input(WH_HEADER, WH_BODY + b" "), wh_input("t=1,kid=0000000000000000,sig=AAAA", b"")], t_webhook,
           Grow(L.MAX_WEBHOOK_HEADER_BYTES, lambda n: pad_with(WH_HEADER, n, "A"), lambda h: must_reject(lambda: wh_verifier().verify(h, WH_BODY), webhooks.WebhookError))),
    Target("legacy-jwks", True, JWKS + ['{"keys":[{"kty":"EC","crv":"P-256","x":"","y":"","d":"AA"}]}'], t_legacy_jwks,
           Grow(L.MAX_JWKS_BYTES, lambda n: pad_json(JWKS[0], n), lambda t: must_reject(lambda: legacy.load_jwks(t), PQLError))),
    Target("legacy-jwt", True, JWTS + ["eyJhbGciOiJub25lIn0.e30."], t_legacy_jwt,
           Grow(L.MAX_JWT_BYTES, lambda n: pad_with(JWTS[0], n, "A"), lambda t: must_reject(lambda: legacy.verify_jwt(t, LG_KEYS, **LG), VerifyError))),
    Target("audit-call", True, [CALL_JSON, CALL_JSON.replace('","', '", "'), '{"v":"pql-call/v0"}'], t_audit_call,
           Grow(L.MAX_AUDIT_CALL_BYTES, lambda n: pad_json(CALL_JSON, n), lambda t: must_reject(lambda: audit.parse_call(t), audit.CallError))),
    Target("audit-log", False, [LOG, LOG[:-1], LOG.replace(b'","', b'" , "')], t_audit_log,
           Grow(L.MAX_AUDIT_LINE_BYTES, grow_audit_line, check_audit_grown)),
    Target("policy", True, POLICY_SEEDS, t_policy,
           Grow(L.MAX_POLICY_BYTES, lambda n: pad_with(POLICY_SEEDS[1], n, "\n"), lambda t: must_reject(lambda: policy.load(t), PolicyError))),
    Target("batch-field", False, BATCH_FIELDS, t_batch_field,
           Grow(seal_batch.FIELD_OVERHEAD + L.MAX_PLAINTEXT, lambda n: BATCH_FIELDS[0] + bytes(n - len(BATCH_FIELDS[0])),
                lambda b: must_reject(lambda: OPENER.open(BATCH_CTX[0], b), OpenError), once=True)),
    Target("rotate-record", False, list(RECORDS), t_rotate_record, fixed_length=rotate.RECORD_LEN),
    Target("stream", False, list(STREAMS), t_stream),
    Target("base64url", True, ["", "aGVsbG8", "aGVsbG9", "aGVsbG8=", "aGVs bG8", "aGVs\nbG8", "a+/b", "A", "AA", "AB", "AAA", "AAB", "_-_-"], t_base64url,
           mutator=mutate_b64),
]


def write_crash(name, inp, e):
    os.makedirs(CRASH_DIR, exist_ok=True)
    raw = inp.encode("utf-8", errors="surrogatepass") if isinstance(inp, str) else inp
    path = os.path.join(CRASH_DIR, f"py-{name}-{hashlib.sha256(raw).hexdigest()[:16]}")
    with open(path, "wb") as f:
        f.write(raw)
    # The log must be enough to reproduce: the seed, the target and the input itself (base64).
    more = "…" if len(raw) > 4096 else ""
    print(f"CRASH {name}: {e}\n  replay: python3 fuzz/py/fuzz.py --seed {args.seed} --seconds {args.seconds} --only {name.removesuffix('-grow')}\n"
          f"  input ({len(raw)} bytes, saved to {path}): {base64.b64encode(raw[:4096]).decode()}{more}")


print(f"fuzz py: seed={args.seed} seconds/target={args.seconds}")
failed = 0
for t in TARGETS:
    if ONLY and t.name not in ONLY:
        continue
    reseed(t.name)
    pool = t.seeds
    deadline = time.monotonic() + args.seconds
    # Grow cadence: once per run for the 64 MiB-class limits, else every ~limit/1024 executions.
    every = max(16, t.grow.limit >> 10) if t.grow and not t.grow.once else None
    n = grown = 0
    queue = list(pool)
    while time.monotonic() < deadline:
        if queue:
            inp = queue.pop(0)
        else:
            base = R.choice(pool)
            if t.mutator:
                inp = t.mutator(base, pool)
            else:
                inp = mutate_text(base, pool) if t.text else mutate(base, pool)
                if t.fixed_length:
                    inp = at_length(inp, t.fixed_length)
        n += 1
        try:
            t.run(inp)
        except Crash as e:
            write_crash(t.name, inp, e)
            failed += 1
            break
        if t.grow and n > len(pool) and ((t.grow.once and grown == 0) or (every and n % every == 0)):
            g = t.grow.make(t.grow.limit + 1 + R.randrange(16))
            grown += 1
            try:
                t.grow.check(g)
            except Crash as e:
                write_crash(t.name + "-grow", g, e)
                failed += 1
                break
    extra = f"  {grown} grown past {t.grow.limit}" if t.grow else ""
    print(f"  {t.name:<14} {n:>8} execs{extra}")
print(f"fuzz py: {failed} target(s) crashed" if failed else "fuzz py: 0 crashes")
sys.exit(1 if failed else 0)
