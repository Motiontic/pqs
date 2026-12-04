"""Timing tests on PQL's own compare and parse paths (Python SDK on pyca/cryptography).

    PYTHONPATH=packages/py python3 -m unittest discover -s timing/py -p 'test_*.py'

Same tests as timing/ts/timing.test.mjs: a dudect-style Welch t-test on two input classes measured
in random interleaved order, slow outliers cropped. A positive control (an early-exit compare) must
be flagged, or the harness is too noisy to mean anything. |t| > 10 is a leak; each constant-time
claim gets 3 attempts to tolerate scheduler noise.
"""

import hmac
import math
import os
import time
import unittest

from pqlock import keyset, seal
from pqlock.errors import OpenError

THRESHOLD = 10.0


def _welch(a, b):
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va = sum((x - ma) ** 2 for x in a) / (len(a) - 1)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b))


def measure(op_a, op_b, samples=2000, batch=1, crop=0.8):
    for _ in range(30):
        op_a()
        op_b()
    a, b = [], []
    coin = os.urandom(samples)
    clock = time.perf_counter_ns
    for i in range(samples):
        use_a = coin[i] & 1
        op = op_a if use_a else op_b
        t0 = clock()
        for _ in range(batch):
            op()
        (a if use_a else b).append(clock() - t0)
    cut = sorted(a + b)[int((len(a) + len(b)) * crop)]
    ca, cb = [x for x in a if x <= cut], [x for x in b if x <= cut]
    return _welch(ca, cb), len(ca) + len(cb)


def looks_constant(op_a, op_b, attempts=3, **kw):
    runs = []
    for _ in range(attempts):
        t, n = measure(op_a, op_b, **kw)
        runs.append((round(t, 2), n))
        if abs(t) < THRESHOLD:
            return True, runs
    return False, runs


def _flip(b, i):
    c = bytearray(b)
    c[i] ^= 1
    return bytes(c)


def _try_open(env, ks):
    try:
        seal.open(env, ks)
    except OpenError:
        pass


class Timing(unittest.TestCase):
    def test_positive_control_leaky_compare_is_detected(self):
        x = os.urandom(512)
        early, late = _flip(x, 0), _flip(x, 511)

        def leaky(p, q):
            for i in range(len(p)):
                if p[i] != q[i]:
                    return False
            return True

        t, n = measure(lambda: leaky(x, early), lambda: leaky(x, late), samples=1000)
        print(f"# timing control-leaky: t={t:.2f} n={n}")
        self.assertGreater(abs(t), THRESHOLD)

    def test_commitment_compare(self):
        x = os.urandom(32)
        early, late = _flip(x, 0), _flip(x, 31)
        ok, runs = looks_constant(lambda: hmac.compare_digest(x, early), lambda: hmac.compare_digest(x, late), samples=4000, batch=100)
        print(f"# timing commit-compare: {runs}")
        self.assertTrue(ok, runs)

    def _open_case(self, suite, which):
        ks = keyset.create("seal", suite=suite)
        env = seal.seal(os.urandom(64), ks)
        b = _flip(env, len(env) - 1)
        a = _flip(env, len(env) - 32) if which == "commitment" else _flip(env, 15 + 200)
        ok, runs = looks_constant(lambda: _try_open(a, ks), lambda: _try_open(b, ks), samples=1500)
        print(f"# timing {suite}-open-{which}: {runs}")
        self.assertTrue(ok, runs)

    def test_open_paths(self):
        for suite in ("PQL-DEFAULT", "PQL-HIGH", "PQL-CNSA"):
            with self.subTest(suite=suite):
                self._open_case(suite, "commitment")  # first vs last commitment byte wrong
                self._open_case(suite, "kem")  # ML-KEM implicit rejection vs wrong commitment

    def test_parse_text(self):
        rnd = seal.to_text(os.urandom(1300))
        low = seal.to_text(b"A" * 1300)
        ok, runs = looks_constant(lambda: seal.from_text(rnd), lambda: seal.from_text(low), samples=3000, batch=10)
        print(f"# timing parse-text: {runs}")
        self.assertTrue(ok, runs)


if __name__ == "__main__":
    unittest.main()
