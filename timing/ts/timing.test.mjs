// Timing tests on PQL's own compare and parse paths (TypeScript SDK on node:crypto).
//
//   node --test timing/ts/timing.test.mjs
//
// 1. Positive control: an early-exit compare MUST be flagged, or the harness is too noisy to mean
//    anything and the run fails.
// 2. The commitment compare PQL uses (crypto.timingSafeEqual on 32 bytes): first vs last byte differs.
// 3. seal.open fails at the commitment check whether the commitment differs in its first or its last
//    byte (no early-exit leak in the open path).
// 4. seal.open with a corrupted ML-KEM ciphertext (implicit rejection) vs a corrupted commitment:
//    both must fail in the same time, or an attacker learns whether decapsulation "worked".
// 5. Parse path: seal.fromText on random vs low-entropy envelopes of the same length.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { keyset, seal } from '../../packages/ts/index.ts';
import { THRESHOLD, looksConstant, measure } from './dudect.mjs';

const report = (name, r) => console.log(`# timing ${name}: ${r.runs ? r.runs.map((x) => `t=${x.t.toFixed(2)} n=${x.n}`).join(', ') : `t=${r.t.toFixed(2)} n=${r.n}`}`);
const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 1; return c; };
const tryOpen = (ks, env) => { try { seal.open(ks, env); } catch { /* expected */ } };

test('positive control: an early-exit compare is detected', () => {
  const n = 4096;
  const x = crypto.randomBytes(n);
  const early = flip(x, 0), late = flip(x, n - 1);
  const leaky = (p, q) => { for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return false; return true; };
  const r = measure(() => leaky(x, early), () => leaky(x, late), { samples: 2000, batch: 20 });
  report('control-leaky', r);
  assert.ok(Math.abs(r.t) > THRESHOLD, `harness failed to detect a leaky compare (t=${r.t})`);
});

test('commitment compare (timingSafeEqual, 32 bytes): first vs last byte differs', () => {
  const x = crypto.randomBytes(32);
  const early = flip(x, 0), late = flip(x, 31);
  const r = looksConstant(() => crypto.timingSafeEqual(x, early), () => crypto.timingSafeEqual(x, late), { samples: 4000, batch: 200 });
  report('commit-compare', r);
  assert.ok(r.ok);
});

for (const suite of ['PQL-DEFAULT', 'PQL-HIGH', 'PQL-CNSA']) {
  test(`${suite} open: commitment wrong in first vs last byte`, () => {
    const ks = keyset.create('seal', { suite });
    const env = seal.seal(ks, crypto.randomBytes(64));
    const a = flip(env, env.length - 32), b = flip(env, env.length - 1);
    const r = looksConstant(() => tryOpen(ks, a), () => tryOpen(ks, b), { samples: 1500 });
    report(`${suite}-open-commitment`, r);
    assert.ok(r.ok);
  });

  test(`${suite} open: corrupted ML-KEM ciphertext (implicit rejection) vs corrupted commitment`, () => {
    const ks = keyset.create('seal', { suite });
    const env = seal.seal(ks, crypto.randomBytes(64));
    const a = flip(env, 15 + 200), b = flip(env, env.length - 1);
    const r = looksConstant(() => tryOpen(ks, a), () => tryOpen(ks, b), { samples: 1500 });
    report(`${suite}-open-kem-vs-commitment`, r);
    assert.ok(r.ok);
  });
}

test('parse: seal.fromText on random vs low-entropy envelopes of equal length', () => {
  const rnd = seal.toText(crypto.randomBytes(1300));
  const low = seal.toText(Buffer.alloc(1300, 0x41));
  const r = looksConstant(() => seal.fromText(rnd), () => seal.fromText(low), { samples: 3000, batch: 20 });
  report('parse-text', r);
  assert.ok(r.ok);
});
