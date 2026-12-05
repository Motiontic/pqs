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

// The size checks run before any work. Node has no allocation counter, so each test watches the
// first step after the check: the kid lookup in the keyset (open), or reading the caller's context
// (Opener.open). A same-shaped input at the limit reaches that step; one byte over must not.
// Removing a size check makes the over-limit case reach it, so these fail.
test('open checks the envelope size before the kid lookup', () => {
  const ks = keyset.create('seal');
  const real = seal.seal(ks, Buffer.from('x'));
  const min = real.length - 1;
  real.copy(big, 0, 0, min);
  const lookups = (env: Buffer): number => {
    const find = Array.prototype.find; // keyset.keys is frozen: count find() calls on it instead
    let n = 0;
    Array.prototype.find = function (this: unknown[], ...a: Parameters<typeof find>) { if (this === ks.keys) n++; return find.apply(this, a); } as typeof find;
    try {
      assert.throws(() => seal.open(ks, env), PQLOpenError);
    } finally {
      Array.prototype.find = find;
    }
    return n;
  };
  try {
    assert.equal(lookups(big.subarray(0, min + MAX)), 1, 'control: an envelope at the limit reaches the kid lookup');
    assert.equal(lookups(big.subarray(0, min + MAX + 1)), 0, 'an envelope over the limit reached the kid lookup');
  } finally {
    big.fill(0, 0, 1740);
  }
});

test('Opener.open checks the field size before reading the context', () => {
  const ks = keyset.create('seal');
  const s = new sb.Sealer(ks);
  const o = new sb.Opener(ks, s.record);
  const reads = (field: Buffer): number => {
    let n = 0;
    const ctx = { get table() { n++; return 't'; }, column: 'c', row: '1' };
    assert.throws(() => o.open(ctx, field), PQLOpenError);
    return n;
  };
  big[0] = 0x00; // field version
  assert.ok(reads(big.subarray(0, sb.MAX_FIELD_LEN)) > 0, 'control: a field at the limit reaches the context');
  assert.equal(reads(big.subarray(0, sb.MAX_FIELD_LEN + 1)), 0, 'a field over the limit reached the context');
});
