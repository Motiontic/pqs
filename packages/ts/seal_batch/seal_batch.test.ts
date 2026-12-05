import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLOpenError } from '../errors.ts';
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
  ]) assert.throws(() => o.open(c, f), PQLOpenError);
  for (let i = 0; i < f.length; i++) {
    const bad = Buffer.from(f);
    bad[i] ^= 0x80;
    assert.throws(() => o.open(ctx, bad), PQLOpenError);
  }
  for (const n of [0, 1, 13, 28, f.length - 1]) assert.throws(() => o.open(ctx, f.subarray(0, n)), PQLOpenError);
  const o2 = new sb.Opener(ks, new sb.Sealer(ks).record);
  assert.throws(() => o2.open(ctx, f), PQLOpenError);
  assert.throws(() => new sb.Opener(ks, rotate.newDataKey(ks, rotate.KIND_STREAM).record), PQLOpenError);
  assert.throws(() => s.seal({ table: 't', column: 'c', row: 'x'.repeat(70000) }, Buffer.alloc(0)), PQLError);
});

test('openBatch is all or nothing; rotation keeps fields readable', () => {
  const a = { table: 't', column: 'c', row: '1' };
  const b = { table: 't', column: 'c', row: '2' };
  const { record, fields } = sb.sealBatch(ks, [{ context: a, plaintext: Buffer.from('one') }, { context: b, plaintext: Buffer.from('two') }]);
  assert.throws(() => sb.openBatch(ks, record, [a, a], fields), PQLOpenError);
  assert.throws(() => sb.openBatch(ks, record, [a], fields), PQLOpenError);
  let ks2 = keyset.add(ks);
  ks2 = keyset.promote(ks2, ks2.keys[1].kid);
  const r = rotate.rewrap(ks2, record);
  assert.equal(r.changed, true);
  assert.deepEqual(sb.openBatch(ks2, r.record, [a, b], fields).map(String), ['one', 'two']);
});

test('an empty context part (table, column or row) is refused, sealing and opening', () => {
  const s = new sb.Sealer(ks);
  const empties = [
    { table: '', column: '', row: '' },
    { table: '', column: 'c', row: '7' },
    { table: 't', column: '', row: '7' },
    { table: 't', column: 'c', row: '' },
  ];
  for (const c of empties) {
    assert.throws(() => s.seal(c, Buffer.from('x')), /empty context/);
    assert.throws(() => sb.sealBatch(ks, [{ context: c, plaintext: Buffer.from('x') }]), /empty context/);
    assert.throws(() => sb.aad(s.id, c), /empty context/);
  }
  const ok = { table: 't', column: 'c', row: '7' };
  const f = s.seal(ok, Buffer.from('x'));
  const o = new sb.Opener(ks, s.record);
  assert.equal(o.open(ok, f).toString(), 'x');
  for (const c of empties) assert.throws(() => o.open(c, f), PQLOpenError);
});
