// MAX_PLAINTEXT (spec/limits.md) on the seal side and the matching open-side bounds, for seal and
// sealBatch. This file holds the package's only MAX_PLAINTEXT-sized allocation: one zero buffer,
// viewed through subarrays for every case. The other limits are tested in each module's tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLOpenError } from '../errors.ts';
import * as pql from '../index.ts';
import * as keyset from '../keyset/index.ts';
import * as seal from '../seal/index.ts';
import * as sb from '../seal_batch/index.ts';

const MAX = pql.MAX_PLAINTEXT;
// Largest suite minimum (PQL-HIGH, 1740) + MAX_PLAINTEXT + 1 covers every case below.
const big = Buffer.alloc(1740 + MAX + 1);

test('MAX_PLAINTEXT is exported from the entry point and is 64 MiB', () => {
  assert.equal(MAX, 67_108_864);
  assert.equal(seal.MAX_PLAINTEXT, MAX);
  assert.equal(sb.MAX_PLAINTEXT, MAX);
  assert.equal(sb.MAX_FIELD_LEN, sb.FIELD_OVERHEAD + MAX);
});

test('seal and sealBatch refuse plaintext over MAX_PLAINTEXT', () => {
  const pt = big.subarray(0, MAX + 1);
  const ks = keyset.create('seal');
  assert.throws(() => seal.seal(ks, pt), (e: unknown) => e instanceof PQLError && !(e instanceof PQLOpenError) && /stream/.test((e as Error).message));
  assert.throws(() => new sb.Sealer(ks).seal({ table: 't', column: 'c', row: '1' }, pt), PQLError);
  assert.throws(() => sb.sealBatch(ks, [{ context: { table: 't', column: 'c', row: '1' }, plaintext: pt }]), PQLError);
});

test('open refuses an envelope longer than its suite minimum + MAX_PLAINTEXT', () => {
  for (const [suite, min] of [['PQL-DEFAULT', 1195], ['PQL-HIGH', 1740], ['PQL-CNSA', 1643]] as const) {
    const ks = keyset.create('seal', { suite });
    // A real envelope's header (right magic, suite and kid), so only the length is wrong.
    const real = seal.seal(ks, Buffer.from('x'));
    assert.equal(real.length, min + 1);
    real.copy(big, 0, 0, min);
    assert.throws(() => seal.open(ks, big.subarray(0, min + MAX + 1)), PQLOpenError, suite);
  }
  big.fill(0, 0, 1740);
});

test('Opener.open refuses a field longer than FIELD_OVERHEAD + MAX_PLAINTEXT', () => {
  const ks = keyset.create('seal');
  const s = new sb.Sealer(ks);
  const o = new sb.Opener(ks, s.record);
  const ctx = { table: 't', column: 'c', row: '1' };
  assert.equal(o.open(ctx, s.seal(ctx, Buffer.from('ok'))).toString(), 'ok');
  big[0] = 0x00; // field version
  assert.throws(() => o.open(ctx, big.subarray(0, sb.MAX_FIELD_LEN + 1)), PQLOpenError);
});
