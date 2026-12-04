"""Time-boxed mutation fuzzing of the Python SDK's parsers (envelope, keyset, token, signature).

    PYTHONPATH=packages/py python3 fuzz/py/fuzz.py [--seconds N] [--seed HEX]
    (env: PQL_FUZZ_SECONDS, PQL_FUZZ_SEED, PQL_FUZZ_CRASH_DIR)

Same targets and contract as fuzz/ts/fuzz.mjs: seal.open returns plaintext only for an unmodified
known envelope and otherwise raises OpenError and nothing else; sign.verify likewise with
VerifyError; tokens.check returns claims only for the unmodified valid token; keyset.load raises
only PQLError and a loaded keyset re-serializes stably. Anything else is a crash: the input is
written to the crash directory and the exit code is 1. Keys are the labelled public test keys.
"""

import argparse
import hashlib
import json
import os
import random
import sys
import tempfile
import time

from pqlock import keyset, seal, sign, tokens
from pqlock.errors import OpenError, PQLError, VerifyError

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ap = argparse.ArgumentParser()
ap.add_argument("--seconds", type=float, default=float(os.environ.get("PQL_FUZZ_SECONDS", "6")))
ap.add_argument("--seed", default=os.environ.get("PQL_FUZZ_SEED") or os.urandom(8).hex())
args = ap.parse_args()
R = random.Random(int(args.seed, 16))
CRASH_DIR = os.environ.get("PQL_FUZZ_CRASH_DIR") or os.path.join(tempfile.gettempdir(), "pql-fuzz-crashers")


def vec(name):
    with open(os.path.join(ROOT, "spec", "vectors", name), encoding="utf-8") as f:
        return json.load(f)


H = bytes.fromhex
ALL_KEYS = vec("keys.json")["keys"] + vec("suites.json")["keys"]


def keyset_of(purpose):
    ks = [k for k in ALL_KEYS if k["purpose"] == purpose]
    return keyset.load(json.dumps({
        "pql_keyset": 0, "purpose": purpose,
        "keys": [{"kid": k["kid"], "suite": k["suite"], "status": "primary" if i == 0 else "active",
                  "created": "2026-12-03T16:00:00Z", "public": seal_b64u(H(k["public"])), "secret": seal_b64u(H(k["seed"]))}
                 for i, k in enumerate(ks)],
    }))


def seal_b64u(b):
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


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
S = vec("suites.json")
VALID_ENV = {v["envelope"]: v["plaintext"] for v in vec("seal.json")["vectors"] + S["seal"]}
SIG_PAIRS = [(H(v["message"]), H(v["signature"])) for v in vec("sign.json")["vectors"] + S["sign"]]
VALID_SIGS = {(m, s) for m, s in SIG_PAIRS}
TOK = vec("tokens.json")["valid"][0]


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


class Crash(Exception):
    pass


def expect_only(fn, err):
    try:
        return True, fn()
    except err:
        return False, None
    except Exception as e:  # anything but the documented error is a crash
        raise Crash(f"unexpected {type(e).__name__}: {e}") from e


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


def t_token(inp):
    ok, _ = expect_only(lambda: tokens.check(inp, TOKEN_KS, iss=TOK["iss"], aud=TOK["aud"], now=TOK["now"]), VerifyError)
    if ok and inp != TOK["token"]:
        raise Crash("modified token checked")


def t_keyset(inp):
    ok, ks = expect_only(lambda: keyset.load(inp), PQLError)
    if ok:
        once = keyset.dump(ks)
        if keyset.dump(keyset.load(once)) != once:
            raise Crash("keyset round trip unstable")


TARGETS = [
    ("envelope", False, corpus("envelope") + [H(h) for h in VALID_ENV], t_envelope),
    ("envelope-text", True, [c.decode() for c in corpus("envelope-text")] + [seal.to_text(H(h)) for h in list(VALID_ENV)[:3]], t_envelope_text),
    ("signature", False, corpus("signature") + [s for _, s in SIG_PAIRS], t_signature),
    ("token", True, [c.decode() for c in corpus("token")] + [TOK["token"]], t_token),
    ("keyset", True, [c.decode() for c in corpus("keyset")], t_keyset),
]

print(f"fuzz py: seed={args.seed} seconds/target={args.seconds}")
failed = 0
for name, text, pool, run in TARGETS:
    deadline = time.monotonic() + args.seconds
    n = 0
    queue = list(pool)
    while time.monotonic() < deadline:
        if queue:
            inp = queue.pop(0)
        else:
            base = R.choice(pool)
            inp = mutate_text(base, pool) if text else mutate(base, pool)
        n += 1
        try:
            run(inp)
        except Crash as e:
            os.makedirs(CRASH_DIR, exist_ok=True)
            raw = inp.encode("utf-8", errors="surrogatepass") if isinstance(inp, str) else inp
            path = os.path.join(CRASH_DIR, f"py-{name}-{hashlib.sha256(raw).hexdigest()[:16]}")
            with open(path, "wb") as f:
                f.write(raw)
            print(f"CRASH {name}: {e} (input: {path})")
            failed += 1
            break
    print(f"  {name:<14} {n:>8} execs")
print(f"fuzz py: {failed} target(s) crashed" if failed else "fuzz py: 0 crashes")
sys.exit(1 if failed else 0)
