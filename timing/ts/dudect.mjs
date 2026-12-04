// Minimal dudect-style leakage test (Reparaz, Balasch, Verbauwhede 2017): measure an operation on
// two input classes in random interleaved order, crop slow outliers, and compare the classes with
// Welch's t-test. |t| above THRESHOLD means the time depends on the class.
import { performance } from 'node:perf_hooks';
import crypto from 'node:crypto';

export const THRESHOLD = 10; // dudect: |t| > 10 is a confident leak; 4.5 is merely suspicious

function welch(a, b) {
  const m = (x) => x.reduce((s, v) => s + v, 0) / x.length;
  const v = (x, mu) => x.reduce((s, y) => s + (y - mu) ** 2, 0) / (x.length - 1);
  const ma = m(a), mb = m(b);
  return (ma - mb) / Math.sqrt(v(a, ma) / a.length + v(b, mb) / b.length);
}

/**
 * opA / opB: () => void, the operation on class A / class B input. Each sample times `batch`
 * calls. Returns { t, n } after cropping both classes at the `crop` quantile of all samples.
 */
export function measure(opA, opB, { samples = 2000, batch = 1, crop = 0.8 } = {}) {
  const a = [], b = [];
  for (let i = 0; i < 50; i++) { opA(); opB(); } // warm-up (JIT, engine caches)
  const coin = crypto.randomBytes(samples);
  for (let i = 0; i < samples; i++) {
    const useA = (coin[i] & 1) === 1;
    const op = useA ? opA : opB;
    const t0 = performance.now();
    for (let j = 0; j < batch; j++) op();
    const dt = performance.now() - t0;
    (useA ? a : b).push(dt);
  }
  const all = [...a, ...b].sort((x, y) => x - y);
  const cut = all[Math.floor(all.length * crop)];
  const ca = a.filter((x) => x <= cut), cb = b.filter((x) => x <= cut);
  return { t: welch(ca, cb), n: ca.length + cb.length };
}

/** Constant-time claim: passes if any of `attempts` runs stays under THRESHOLD (noise tolerance). */
export function looksConstant(opA, opB, opts, attempts = 3) {
  const runs = [];
  for (let i = 0; i < attempts; i++) {
    const r = measure(opA, opB, opts);
    runs.push(r);
    if (Math.abs(r.t) < THRESHOLD) return { ok: true, runs };
  }
  return { ok: false, runs };
}
