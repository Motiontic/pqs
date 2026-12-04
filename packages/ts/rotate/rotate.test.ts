import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLOpenError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as rotate from './index.ts';

export function drop(ks: keyset.Keyset, kid: string): keyset.Keyset {
  const j = keyset.toJSON(ks, { secret: true });
  return keyset.load({ ...j, keys: j.keys.filter((k) => k.kid !== kid) });
}

test('record round-trips and fails closed', () => {
  const ks = keyset.create('seal');
  const { record, dataKey, id } = rotate.newDataKey(keyset.toPublic(ks), rotate.KIND_BATCH);
  assert.equal(record.length, rotate.RECORD_LEN);
  const got = rotate.openDataKey(ks, record, rotate.KIND_BATCH);
  assert.deepEqual(got.dataKey, dataKey);
  assert.deepEqual(got.id, id);
  assert.deepEqual(rotate.recordId(record), id);
  assert.equal(rotate.recordKid(record), ks.primary.kid);
  assert.throws(() => rotate.openDataKey(ks, record, rotate.KIND_STREAM), PQLOpenError);
  assert.throws(() => rotate.openDataKey(keyset.toPublic(ks), record, rotate.KIND_BATCH), PQLOpenError);
  assert.throws(() => rotate.openDataKey(ks, record.subarray(0, record.length - 1), rotate.KIND_BATCH), PQLOpenError);
  for (const i of [0, 4, 5, 6, 21, 22, 40, 1200, record.length - 1]) {
    const bad = Buffer.from(record);
    bad[i] ^= 1;
    assert.throws(() => rotate.openDataKey(ks, bad, bad[5] as rotate.Kind), PQLOpenError, `flip ${i}`);
  }
  assert.throws(() => rotate.newDataKey(ks, 9 as never), PQLError);
});

test('rewrap moves a record to the new primary; the old key can then be dropped', async () => {
  let ks = keyset.create('seal');
  const old = ks.primary.kid;
  const { record, dataKey, id } = rotate.newDataKey(ks, rotate.KIND_STREAM);
  assert.equal(rotate.rewrap(ks, record).changed, false);
  ks = keyset.add(ks);
  ks = keyset.promote(ks, ks.keys[1].kid);
  const r = rotate.rewrap(ks, record);
  assert.equal(r.changed, true);
  assert.equal(rotate.recordKid(r.record), ks.primary.kid);
  assert.deepEqual(r.record.subarray(0, rotate.PREFIX_LEN), record.subarray(0, rotate.PREFIX_LEN));
  const dropped = drop(ks, old);
  const got = rotate.openDataKey(dropped, r.record, rotate.KIND_STREAM);
  assert.deepEqual([got.dataKey, got.id], [dataKey, id]);
  assert.throws(() => rotate.openDataKey(dropped, record, rotate.KIND_STREAM), PQLOpenError);
  assert.throws(() => rotate.rewrap(dropped, record), PQLOpenError);
  const other = rotate.newDataKey(ks, rotate.KIND_STREAM).record;
  const splice = Buffer.concat([record.subarray(0, rotate.PREFIX_LEN), other.subarray(rotate.PREFIX_LEN)]);
  assert.throws(() => rotate.openDataKey(ks, splice, rotate.KIND_STREAM), PQLOpenError);
});

test('rewrapAll counts and stores', async () => {
  let ks = keyset.create('seal');
  const recs: Uint8Array[] = [0, 1, 2, 3].map(() => rotate.newDataKey(ks, rotate.KIND_BATCH).record);
  recs.push(Buffer.from('junk'));
  ks = keyset.add(ks);
  ks = keyset.promote(ks, ks.keys[1].kid);
  const stored: Buffer[] = [];
  const st = await rotate.rewrapAll(ks, recs, (_o, n) => { stored.push(n); });
  assert.deepEqual(st, { seen: 5, rewrapped: 4, failed: 1 });
  for (const r of stored) assert.equal(rotate.recordKid(r), ks.primary.kid);
});

test('v0 data-key records need a PQL-DEFAULT primary; old records still open from a mixed keyset', () => {
  let ks = keyset.create('seal');
  const { record, dataKey } = rotate.newDataKey(ks, rotate.KIND_BATCH);
  ks = keyset.add(ks, { suite: 'PQL-HIGH' });
  ks = keyset.promote(ks, ks.keys[1].kid);
  assert.throws(() => rotate.newDataKey(ks, rotate.KIND_BATCH), PQLError);
  assert.throws(() => rotate.rewrap(ks, record), /PQL-DEFAULT primary/);
  assert.ok(rotate.openDataKey(ks, record, rotate.KIND_BATCH).dataKey.equals(dataKey));
});
