import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQSError, PQSOpenError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as rotate from '../rotate/index.ts';
import * as sb from './index.ts';

const ks = keyset.create('seal');

test('batch round-trip with one record and 29 bytes per field', () => {
  const items: sb.Item[] = [];
  for (let i = 0; i < 40; i++) items.push({ context: { table: 'customers', column: 'email', row: String(i) }, plaintext: Buffer.from(`user${i}@example.test`) });
  items.push({ context: { table: 't', column: 'c', row: 'empty' }, plaintext: Buffer.alloc(0) });
  const { record, fields } = sb.sealBatch(keyset.toPublic(ks), items);
  assert.equal(record.length, rotate.RECORD_LEN);
  items.forEach((it, i) => assert.equal(fields[i].length, it.plaintext.length + sb.FIELD_OVERHEAD));
  const out = sb.openBatch(ks, record, items.map((i) => i.context), fields);
  assert.deepEqual(out, items.map((i) => Buffer.from(i.plaintext)));
});

test('context binding: another row, column or table fails', () => {
  const s = new sb.Sealer(ks);
  const ctx = { table: 'customers', column: 'email', row: '1' };
  const f = s.seal(ctx, Buffer.from('alice@example.test'));
  const o = new sb.Opener(ks, s.record);
  assert.equal(o.open(ctx, f).toString(), 'alice@example.test');
  for (const c of [
    { table: 'customers', column: 'email', row: '2' },
    { table: 'customers', column: 'name', row: '1' },
    { table: 'accounts', column: 'email', row: '1' },
    { table: 'customers', column: 'emai', row: 'l1' },
  ]) assert.throws(() => o.open(c, f), PQSOpenError);
  for (let i = 0; i < f.length; i++) {
    const bad = Buffer.from(f);
    bad[i] ^= 0x80;
    assert.throws(() => o.open(ctx, bad), PQSOpenError);
  }
  for (const n of [0, 1, 13, 28, f.length - 1]) assert.throws(() => o.open(ctx, f.subarray(0, n)), PQSOpenError);
  const o2 = new sb.Opener(ks, new sb.Sealer(ks).record);
  assert.throws(() => o2.open(ctx, f), PQSOpenError);
  assert.throws(() => new sb.Opener(ks, rotate.newDataKey(ks, rotate.KIND_STREAM).record), PQSOpenError);
  assert.throws(() => s.seal({ table: 't', column: 'c', row: 'x'.repeat(70000) }, Buffer.alloc(0)), PQSError);
});

test('openBatch is all or nothing; rotation keeps fields readable', () => {
  const a = { table: 't', column: 'c', row: '1' };
  const b = { table: 't', column: 'c', row: '2' };
  const { record, fields } = sb.sealBatch(ks, [{ context: a, plaintext: Buffer.from('one') }, { context: b, plaintext: Buffer.from('two') }]);
  assert.throws(() => sb.openBatch(ks, record, [a, a], fields), PQSOpenError);
  assert.throws(() => sb.openBatch(ks, record, [a], fields), PQSOpenError);
  let ks2 = keyset.add(ks);
  ks2 = keyset.promote(ks2, ks2.keys[1].kid);
  const r = rotate.rewrap(ks2, record);
  assert.equal(r.changed, true);
  assert.deepEqual(sb.openBatch(ks2, r.record, [a, b], fields).map(String), ['one', 'two']);
});
