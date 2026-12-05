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

test('serialize writes the public form unless { secret: true }', () => {
  const ks = keyset.add(keyset.create('sign'));
  for (const text of [keyset.serialize(ks), keyset.serialize(ks, {}), keyset.serialize(ks, { secret: false }), JSON.stringify(ks)]) {
    for (const k of JSON.parse(text).keys) assert.equal('secret' in k, false);
  }
  for (const k of JSON.parse(keyset.serialize(ks, { secret: true })).keys) assert.equal(typeof k.secret, 'string');
});

test('load rejects a keyset that mixes public and private keys', () => {
  for (const p of PURPOSES) {
    const f = JSON.parse(keyset.serialize(keyset.add(keyset.create(p)), { secret: true }));
    for (const i of [0, 1]) {
      const g = structuredClone(f);
      delete g.keys[i].secret;
      assert.throws(() => keyset.load(g), /all public or all private/, `${p} key ${i}`);
    }
  }
});

test('add keeps the primary key suite unless a suite is given; it needs a private keyset', () => {
  for (const [p, suite] of [['seal', 'PQL-HIGH'], ['seal', 'PQL-CNSA'], ['sign', 'PQL-HIGH'], ['sign', 'PQL-CNSA']] as const) {
    const ks = keyset.add(keyset.create(p, { suite }));
    assert.deepEqual(ks.keys.map((k) => k.suite), [suite, suite]);
    assert.equal(keyset.add(ks, { suite: 'PQL-DEFAULT' }).keys[2].suite, 'PQL-DEFAULT');
  }
  // After a promote the new primary's suite is what add follows.
  let ks = keyset.add(keyset.create('seal'), { suite: 'PQL-CNSA' });
  ks = keyset.promote(ks, ks.keys[1].kid);
  assert.equal(keyset.add(ks).keys[2].suite, 'PQL-CNSA');
  assert.throws(() => keyset.add(keyset.toPublic(ks)), /private keyset/);
});

// spec/keyset.md §4.1: one strict rule in every SDK.
test('strict parsing: no byte-order mark, valid UTF-8', () => {
  const text = keyset.serialize(keyset.create('sign'));
  assert.equal(keyset.load(text).keys.length, 1);
  assert.throws(() => keyset.load('﻿' + text), /byte-order mark/);
  assert.throws(() => keyset.load(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text)])), /byte-order mark/);
  assert.throws(() => keyset.load(Buffer.concat([Buffer.from(text), Buffer.from([0xff])])), /UTF-8/);
});

test('strict parsing: member names are exact and case-sensitive, top level and per key', () => {
  const f = JSON.parse(keyset.serialize(keyset.create('sign')));
  const rename = (o: Record<string, unknown>, from: string, to: string) => {
    const { [from]: v, ...rest } = o;
    return { ...rest, [to]: v };
  };
  const cases = [
    rename(f, 'keys', 'KEYS'),
    rename(f, 'purpose', 'Purpose'),
    rename(f, 'pql_keyset', 'PQL_KEYSET'),
    { ...f, keys: [rename(f.keys[0], 'kid', 'Kid')] },
    { ...f, keys: [rename(f.keys[0], 'public', 'Public')] },
    { ...f, keys: [{ ...f.keys[0], extra: 1 }] },
  ];
  for (const c of cases) {
    assert.throws(() => keyset.load(c), PQLError, JSON.stringify(Object.keys(c)));
    assert.throws(() => keyset.load(JSON.stringify(c)), PQLError);
  }
});

test('strict parsing: a member name appears once per object, at any depth', () => {
  const text = keyset.serialize(keyset.create('sign'));
  assert.equal(keyset.load(text).purpose, 'sign');
  const dupes = [
    text.replace('"purpose": "sign"', '"purpose": "seal", "purpose": "sign"'),
    text.replace('"purpose": "sign"', '"purpose": 1, "purpose": "sign"'),
    text.replace('"purpose": "sign"', '"purpose": "\\u0073ign", "purpose": "sign"'), // escaped spelling of the same name
    text.replace('"purpose": "sign"', '"purp\\u006fse": "sign", "purpose": "sign"'),
    text.replace('"kid":', '"kid": 5, "kid":'), // inside a key object
    text.replace('"keys": [', '"keys": {}, "keys": ['),
  ];
  for (const d of dupes) assert.throws(() => keyset.load(d), /repeats a member name|not valid JSON/, d.slice(0, 80));
  // A repeated name inside a string value is not a member name.
  const f = JSON.parse(text);
  assert.throws(() => keyset.load(JSON.stringify({ ...f, keys: [{ ...f.keys[0], status: '"status":' }] })), /status/);
});

test('strict parsing: null is never a member value', () => {
  const f = JSON.parse(keyset.serialize(keyset.create('sign'), { secret: true }));
  for (const m of ['secret', 'status', 'created', 'public', 'kid', 'suite']) {
    assert.throws(() => keyset.load(JSON.stringify({ ...f, keys: [{ ...f.keys[0], [m]: null }] })), PQLError, m);
  }
});

test('strict parsing: pql_keyset is written exactly 0', () => {
  const text = keyset.serialize(keyset.create('sign'));
  assert.match(text, /"pql_keyset": 0,/);
  for (const v of ['0.0', '0e0', '0E+0', '-0', '0.00', '1', '"0"', 'null']) {
    assert.throws(() => keyset.load(text.replace('"pql_keyset": 0,', `"pql_keyset": ${v},`)), PQLError, v);
  }
  assert.throws(() => keyset.load({ ...JSON.parse(text), pql_keyset: -0 }), PQLError);
});

test('strict parsing: created is YYYY-MM-DDTHH:MM:SS[.F]Z and a real calendar time', () => {
  const f = JSON.parse(keyset.serialize(keyset.create('sign')));
  const withCreated = (c: string) => ({ ...f, keys: [{ ...f.keys[0], created: c }] });
  for (const ok of ['2026-12-03T16:00:00Z', '2024-02-29T00:00:00Z', '2000-02-29T23:59:59Z', '2026-01-31T00:00:00.1Z', '2026-01-31T00:00:00.123456789Z']) {
    assert.equal(keyset.load(withCreated(ok)).keys[0].created, ok);
  }
  for (const bad of [
    '0000-01-01T00:00:00Z', '0000-02-29T00:00:00Z', '2026-02-30T00:00:00Z', '2026-02-29T00:00:00Z', '1900-02-29T00:00:00Z', '2026-04-31T00:00:00Z', '2026-13-01T00:00:00Z',
    '2026-00-01T00:00:00Z', '2026-01-00T00:00:00Z', '2026-01-01T24:00:00Z', '2026-01-01T00:60:00Z', '2026-01-01T00:00:60Z',
    '2026-01-01T00:00:00.1234567890Z', '2026-01-01T00:00:00.Z', '2026-01-01t00:00:00Z', '2026-01-01T00:00:00z',
    '2026-01-01 00:00:00Z', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00', '2026-1-01T00:00:00Z', ' 2026-01-01T00:00:00Z',
  ]) {
    assert.throws(() => keyset.load(withCreated(bad)), /created/, bad);
  }
});

test('serialize with { secret: true } refuses a public keyset (as Go MarshalSecret does)', () => {
  const ks = keyset.create('sign');
  assert.match(keyset.serialize(ks, { secret: true }), /"secret"/);
  assert.throws(() => keyset.serialize(keyset.toPublic(ks), { secret: true }), /private keyset/);
});
