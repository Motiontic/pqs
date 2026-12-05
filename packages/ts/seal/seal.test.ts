import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLOpenError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as seal from './index.ts';

const ks = keyset.add(keyset.create('seal'));

test('seal/open round-trips sizes 0..70000 with exact envelope length', () => {
  for (const n of [0, 1, 15, 16, 17, 1024, 70000]) {
    const pt = Buffer.alloc(n, 0xab);
    const env = seal.seal(ks, pt);
    assert.equal(env.length, 1195 + n);
    assert.equal(env.subarray(0, 4).toString(), 'PQL1');
    assert.equal(env.subarray(7, 15).toString('hex'), ks.primary.kid);
    assert.deepEqual(seal.open(ks, env), pt);
    assert.deepEqual(seal.open(ks, seal.toText(env)), pt);
  }
});

test('seal is randomized (fresh encapsulation and nonce every time)', () => {
  const a = seal.seal(ks, Buffer.from('x'));
  const b = seal.seal(ks, Buffer.from('x'));
  assert.notDeepEqual(a.subarray(15, 1147), b.subarray(15, 1147));
});

test('accepts any Uint8Array; rejects non-bytes', () => {
  assert.deepEqual(seal.open(ks, seal.seal(ks, new Uint8Array([1, 2, 3]))), Buffer.from([1, 2, 3]));
  assert.throws(() => seal.seal(ks, 'text' as never), PQLError);
  assert.throws(() => seal.open(ks, 42 as never), PQLOpenError);
});

test('active and retired keys still open; only the primary seals', () => {
  const env = seal.seal(ks, Buffer.from('old'));
  const oldKid = ks.primary.kid;
  const rotated = keyset.retire(keyset.promote(ks, ks.keys[1].kid), oldKid);
  assert.equal(seal.open(rotated, env).toString(), 'old');
  assert.equal(seal.seal(rotated, Buffer.from('new')).subarray(7, 15).toString('hex'), ks.keys[1].kid);
  // a key removed from the file stops opening
  const removed = keyset.load({ ...keyset.toJSON(rotated, { secret: true }), keys: keyset.toJSON(rotated, { secret: true }).keys.filter((k) => k.kid !== oldKid) });
  assert.throws(() => seal.open(removed, env), PQLOpenError);
});

test('public seal keyset seals but cannot open', () => {
  const pub = keyset.toPublic(ks);
  const env = seal.seal(pub, Buffer.from('to the holder'));
  assert.throws(() => seal.open(pub, env), PQLOpenError);
  assert.equal(seal.open(ks, env).toString(), 'to the holder');
});

test('every single-bit flip in every byte region fails closed with PQLOpenError', () => {
  const env = seal.seal(ks, Buffer.from('attack at dawn'));
  for (const i of [0, 4, 5, 6, 7, 14, 15, 1102, 1134, 1135, 1146, 1147, 1160, env.length - 33, env.length - 1]) {
    const t = Buffer.from(env);
    t[i] ^= 0x01;
    assert.throws(() => seal.open(ks, t), PQLOpenError, `byte ${i}`);
  }
  assert.throws(() => seal.open(ks, env.subarray(0, env.length - 1)), PQLOpenError);
  assert.throws(() => seal.open(ks, Buffer.concat([env, Buffer.from([0])])), PQLOpenError);
});

test('a different keyset of the same purpose cannot open', () => {
  assert.throws(() => seal.open(keyset.create('seal'), seal.seal(ks, Buffer.from('x'))), PQLOpenError);
});

test('open error message never names the failing step', () => {
  const env = seal.seal(ks, Buffer.from('x'));
  const msgs = new Set<string>();
  for (const bad of [Buffer.alloc(0), Buffer.from(env).fill(0, 0, 4), Buffer.concat([env, Buffer.from([1])])]) {
    try { seal.open(ks, bad); } catch (e) { msgs.add((e as Error).message); }
  }
  try { seal.open(keyset.create('token'), env); } catch (e) { msgs.add((e as Error).message); }
  assert.equal(msgs.size, 1);
});

test('text form is strict', () => {
  const t = seal.toText(seal.seal(ks, Buffer.from('hi')));
  for (const bad of ['PQL1' + t.slice(4), 'pqlg' + t.slice(4), t + '=', t.slice(0, 10) + ' ' + t.slice(10), t.slice(0, 10) + '+' + t.slice(11), t + '\n']) {
    assert.throws(() => seal.open(ks, bad), PQLOpenError);
    assert.throws(() => seal.fromText(bad), PQLOpenError);
  }
});

test('pql1. text over MAX_SEAL_TEXT is rejected before decoding', () => {
  assert.equal(seal.MAX_PLAINTEXT, 64 * 1024 * 1024);
  assert.equal(seal.MAX_SEAL_TEXT, 5 + Math.ceil((4 * (1740 + seal.MAX_PLAINTEXT)) / 3));
  // Length-only input: canonical base64url that would decode fine if it were not over the limit.
  const over = 'pql1.' + 'A'.repeat(seal.MAX_SEAL_TEXT - 5 + 1);
  assert.equal(over.length, seal.MAX_SEAL_TEXT + 1);
  assert.throws(() => seal.fromText(over), PQLOpenError);
  assert.throws(() => seal.open(ks, over), PQLOpenError);
});
