import { test } from 'node:test';
import assert from 'node:assert/strict';
import util from 'node:util';
import { PQLError } from '../errors.ts';
import * as keyset from './index.ts';

const PURPOSES = ['seal', 'sign', 'token'] as const;
const PUB_LEN = { seal: 1216, sign: 1984, token: 1952 };

test('create: one primary key per purpose with correct sizes and kid', () => {
  for (const p of PURPOSES) {
    const ks = keyset.create(p);
    assert.equal(ks.purpose, p);
    assert.equal(ks.keys.length, 1);
    assert.equal(ks.primary.status, 'primary');
    assert.equal(ks.primary.publicKey.length, PUB_LEN[p]);
    assert.match(ks.primary.kid, /^[0-9a-f]{16}$/);
    assert.equal(ks.primary.kid, keyset.computeKid(p, ks.primary.publicKey).toString('hex'));
    assert.match(ks.primary.created, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    assert.ok(ks.isPrivate);
  }
});

test('create: rejects bad purpose, legacy/unknown suites, and HIGH/CNSA token keysets', () => {
  assert.throws(() => keyset.create('encrypt' as never), PQLError);
  assert.throws(() => keyset.create('token', { suite: 'PQL-HIGH' }), /PQL-DEFAULT only/);
  assert.throws(() => keyset.create('token', { suite: 'PQL-CNSA' }), /PQL-DEFAULT only/);
  assert.throws(() => keyset.create('seal', { suite: 'PQL-LEGACY' as never }), /LEGACY/);
  assert.throws(() => keyset.create('seal', { suite: 'X' as never }), /unknown suite/);
});

test('add / promote / retire lifecycle; keysets are immutable', () => {
  const k0 = keyset.create('sign');
  const k1 = keyset.add(k0);
  assert.equal(k0.keys.length, 1, 'original untouched');
  assert.equal(k1.keys.length, 2);
  const [a, b] = k1.keys;
  assert.equal(a.status, 'primary');
  assert.equal(b.status, 'active');
  assert.notEqual(a.kid, b.kid);

  const k2 = keyset.promote(k1, b.kid);
  assert.equal(k2.primary.kid, b.kid);
  assert.equal(k2.keys.find((k) => k.kid === a.kid)?.status, 'active');
  assert.equal(k1.primary.kid, a.kid, 'k1 untouched');

  const k3 = keyset.retire(k2, a.kid);
  assert.equal(k3.keys.find((k) => k.kid === a.kid)?.status, 'retired');
  assert.throws(() => keyset.retire(k3, b.kid), /primary key cannot be retired/);
  assert.throws(() => keyset.retire(k3, '0000000000000000'), /no key/);
  assert.throws(() => keyset.promote(k3, 'nothex'), PQLError);
  // promote by bytes kid, and a retired key can come back
  const k4 = keyset.promote(k3, Buffer.from(a.kid, 'hex'));
  assert.equal(k4.primary.kid, a.kid);
  assert.equal(k4.keys.filter((k) => k.status === 'primary').length, 1);
  assert.ok(Object.isFrozen(k4) && Object.isFrozen(k4.keys) && Object.isFrozen(k4.keys[0]));
});

test('serialize / load round-trip, private and public', () => {
  let ks = keyset.create('seal');
  ks = keyset.add(ks);
  ks = keyset.add(ks);
  ks = keyset.promote(ks, ks.keys[1].kid);
  ks = keyset.retire(ks, ks.keys[0].kid);
  const priv = keyset.load(keyset.serialize(ks, { secret: true }));
  assert.deepEqual(keyset.toJSON(priv, { secret: true }), keyset.toJSON(ks, { secret: true }));
  assert.ok(priv.isPrivate);
  const pubText = keyset.serialize(ks);
  assert.ok(!pubText.includes('"secret"'), 'default serialize omits secrets');
  const pub = keyset.load(pubText);
  assert.ok(!pub.isPrivate);
  assert.deepEqual(pub.keys.map((k) => k.kid), ks.keys.map((k) => k.kid));
  assert.deepEqual(keyset.toJSON(keyset.toPublic(ks)), keyset.toJSON(pub));
  // Buffer input works too
  assert.equal(keyset.load(Buffer.from(pubText)).keys.length, 3);
});

test('secrets never leak through inspect, JSON.stringify or default toJSON', () => {
  const ks = keyset.create('token');
  const secret = keyset.toJSON(ks, { secret: true }).keys[0].secret as string;
  assert.ok(secret.length > 0);
  assert.ok(!JSON.stringify(ks).includes(secret));
  assert.ok(!util.inspect(ks, { depth: 10, showHidden: true }).includes(secret));
  assert.ok(!util.inspect(ks.keys[0], { depth: 10, showHidden: true }).includes(Buffer.from(secret, 'base64url').toString('hex')));
});

function file(p: 'seal' | 'sign' | 'token' = 'seal') {
  return JSON.parse(keyset.serialize(keyset.add(keyset.create(p)), { secret: true }));
}

test('load rejects malformed keyset files', () => {
  const bad: Array<[string, (f: ReturnType<typeof file>) => unknown]> = [
    ['not json', () => '{'],
    ['array', () => []],
    ['unknown top field', (f) => ({ ...f, extra: 1 })],
    ['missing version', (f) => ({ purpose: f.purpose, keys: f.keys })],
    ['version 1', (f) => ({ ...f, pql_keyset: 1 })],
    ['version "0"', (f) => ({ ...f, pql_keyset: '0' })],
    ['bad purpose', (f) => ({ ...f, purpose: 'encrypt' })],
    ['no keys', (f) => ({ ...f, keys: [] })],
    ['unknown key field', (f) => ({ ...f, keys: [{ ...f.keys[0], label: 'x' }, f.keys[1]] })],
    ['legacy suite', (f) => ({ ...f, keys: [{ ...f.keys[0], suite: 'PQL-LEGACY' }, f.keys[1]] })],
    ['DEFAULT key labelled PQL-HIGH', (f) => ({ ...f, keys: [{ ...f.keys[0], suite: 'PQL-HIGH' }, f.keys[1]] })],
    ['bad status', (f) => ({ ...f, keys: [{ ...f.keys[0], status: 'destroyed' }, f.keys[1]] })],
    ['zero primaries', (f) => ({ ...f, keys: [{ ...f.keys[0], status: 'active' }, f.keys[1]] })],
    ['two primaries', (f) => ({ ...f, keys: [f.keys[0], { ...f.keys[1], status: 'primary' }] })],
    ['duplicate kid', (f) => ({ ...f, keys: [f.keys[0], { ...f.keys[0], status: 'active' }] })],
    ['kid mismatch', (f) => ({ ...f, keys: [{ ...f.keys[0], kid: f.keys[1].kid }, f.keys[1]] })],
    ['kid uppercase', (f) => ({ ...f, keys: [{ ...f.keys[0], kid: f.keys[0].kid.toUpperCase() }, f.keys[1]] })],
    ['public/secret mismatch', (f) => ({ ...f, keys: [{ ...f.keys[0], public: f.keys[1].public }, f.keys[1]] })],
    ['secret from other key', (f) => ({ ...f, keys: [{ ...f.keys[0], secret: f.keys[1].secret }, f.keys[1]] })],
    ['padded base64', (f) => ({ ...f, keys: [{ ...f.keys[0], secret: f.keys[0].secret + '=' }, f.keys[1]] })],
    ['short secret', (f) => ({ ...f, keys: [{ ...f.keys[0], secret: f.keys[0].secret.slice(0, 20) }, f.keys[1]] })],
    ['short public', (f) => ({ ...f, keys: [{ ...f.keys[0], public: f.keys[0].public.slice(0, 40), secret: undefined }, f.keys[1]] })],
    ['bad created', (f) => ({ ...f, keys: [{ ...f.keys[0], created: 'yesterday' }, f.keys[1]] })],
    ['wrong purpose for key material', (f) => ({ ...f, purpose: 'token' })],
  ];
  for (const [name, mut] of bad) {
    const v = mut(file());
    const input = typeof v === 'string' ? v : JSON.stringify(v);
    assert.throws(() => keyset.load(input), PQLError, name);
  }
});

test('same public bytes under two purposes never share a kid', () => {
  const pk = keyset.create('token').primary.publicKey;
  const kids = new Set(['seal', 'sign', 'token'].map((p) => keyset.computeKid(p as 'seal', pk).toString('hex')));
  assert.equal(kids.size, 3);
});

test('fromSecrets derives public keys and kids; keyset objects cannot be forged', () => {
  const f = file('sign');
  const ks = keyset.fromSecrets('sign', f.keys.map((k: { secret: string }) => ({ secret: Buffer.from(k.secret, 'base64url') })));
  assert.deepEqual(ks.keys.map((k) => k.kid), f.keys.map((k: { kid: string }) => k.kid));
  assert.throws(() => new keyset.Keyset('seal', [], Symbol('x')), PQLError);
  assert.equal(keyset.isKeyset({ purpose: 'seal', keys: [] }), false);
  assert.throws(() => keyset.add({ purpose: 'seal', keys: [] } as never), PQLError);
});

test('keyset JSON: MAX_KEYSET_BYTES accepted, one byte more rejected before parsing', () => {
  const text = keyset.serialize(keyset.toPublic(keyset.create('seal')));
  const at = text + ' '.repeat(keyset.MAX_KEYSET_BYTES - text.length);
  assert.equal(keyset.load(at).purpose, 'seal');
  assert.equal(keyset.load(Buffer.from(at)).purpose, 'seal');
  const tooLarge = { name: 'PQLError', message: /larger than/ };
  assert.throws(() => keyset.load(at + ' '), tooLarge);
  assert.throws(() => keyset.load(Buffer.from(at + ' ')), tooLarge);
  // UTF-8 bytes, not UTF-16 units
  assert.throws(() => keyset.load(text + 'é'.repeat(keyset.MAX_KEYSET_BYTES - text.length)), tooLarge);
});
