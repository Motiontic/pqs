import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as tokens from './index.ts';

const ks = keyset.create('token');
const opts = { iss: 'https://login.test', aud: 'api.test', now: 1_800_000_000 };
const base = { iss: opts.iss, sub: 'u1', aud: opts.aud };

test('issue fills iat/exp/jti and check returns the claims', () => {
  const t = tokens.issue(ks, { ...base, role: 'admin' }, { now: opts.now });
  const c = tokens.check(ks, t, opts);
  assert.equal(c.iat, opts.now);
  assert.equal(c.exp, opts.now + tokens.DEFAULT_TTL);
  assert.equal(typeof c.jti, 'string');
  assert.equal(c.role, 'admin');
  const [h] = t.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(h, 'base64url').toString()), { alg: 'ML-DSA-65', kid: Buffer.from(ks.primary.kid, 'hex').toString('base64url'), typ: 'JWT' });
});

test('aud array, clock skew boundaries', () => {
  const t = tokens.issue(ks, { ...base, aud: ['x', opts.aud], iat: opts.now, exp: opts.now + 10 });
  assert.ok(tokens.check(ks, t, opts));
  assert.ok(tokens.check(ks, t, { ...opts, now: opts.now + 69 }));
  assert.throws(() => tokens.check(ks, t, { ...opts, now: opts.now + 70 }), PQLVerifyError);
  assert.ok(tokens.check(ks, t, { ...opts, now: opts.now - 60 }));
  assert.throws(() => tokens.check(ks, t, { ...opts, now: opts.now - 61 }), PQLVerifyError);
});

test('check rejects wrong iss/aud, edits, crit, other keysets and junk', () => {
  const t = tokens.issue(ks, base, { now: opts.now });
  assert.throws(() => tokens.check(ks, t, { ...opts, iss: 'evil' }), PQLVerifyError);
  assert.throws(() => tokens.check(ks, t, { ...opts, aud: 'other' }), PQLVerifyError);
  assert.throws(() => tokens.check(keyset.create('token'), t, opts), PQLVerifyError);
  const [h, p, s] = t.split('.');
  const edited = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), sub: 'admin' })).toString('base64url');
  assert.throws(() => tokens.check(ks, `${h}.${edited}.${s}`, opts), PQLVerifyError);
  const crit = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h, 'base64url').toString()), crit: ['exp'] })).toString('base64url');
  assert.throws(() => tokens.check(ks, `${crit}.${p}.${s}`, opts), PQLVerifyError);
  for (const junk of ['', 'a.b', 'a.b.c.d', `${h}.${p}.${s}=`, `${h}.${p}`, 42 as never]) {
    assert.throws(() => tokens.check(ks, junk, opts), PQLVerifyError);
  }
  assert.throws(() => tokens.check(ks, t, undefined as never), PQLVerifyError);
});

test('issue validates required claims and refuses a public keyset', () => {
  assert.throws(() => tokens.issue(ks, { sub: 'u', aud: 'a' }), PQLError);
  assert.throws(() => tokens.issue(ks, { ...base, exp: 1.5 }), PQLError);
  assert.throws(() => tokens.issue(keyset.toPublic(ks), base), PQLError);
});

test('reference mode: cookie is pqlr.<32 random bytes>, store holds the token under SHA-256(id)', async () => {
  const store = new tokens.MemoryStore(() => opts.now * 1000);
  const ref = await tokens.issueReference(ks, store, base, { now: opts.now });
  assert.match(ref.cookie, /^pqlr\.[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(ref.cookie.slice(5), 'base64url').length, 32);
  assert.ok(ref.cookie.length < 64);
  assert.equal(ref.ttl, tokens.DEFAULT_TTL);
  const id = Buffer.from(ref.cookie.slice(5), 'base64url');
  const key = (await import('node:crypto')).createHash('sha256').update(id).digest('hex');
  assert.equal(tokens.referenceKey(ref.cookie), key);
  assert.equal(store.get(key), ref.token);
  const c = await tokens.checkReference(ks, store, ref.cookie, opts);
  assert.equal(c.sub, 'u1');
  const header = tokens.setCookieHeader('pql_session', ref);
  assert.match(header, /; HttpOnly; Secure; SameSite=Lax$/);
  assert.ok(header.length < 4096);
  await tokens.revokeReference(store, ref.cookie);
  await assert.rejects(tokens.checkReference(ks, store, ref.cookie, opts), PQLVerifyError);
});

test('reference mode: two logins never share an id', async () => {
  const store = new tokens.MemoryStore();
  const a = await tokens.issueReference(ks, store, base);
  const b = await tokens.issueReference(ks, store, base);
  assert.notEqual(a.cookie, b.cookie);
  assert.equal(store.size, 2);
});

test('reference mode fails closed: bad shapes, unknown ids, tampered store, other keyset, expiry', async () => {
  const store = new tokens.MemoryStore(() => opts.now * 1000);
  const ref = await tokens.issueReference(ks, store, base, { now: opts.now });
  const key = tokens.referenceKey(ref.cookie) as string;
  for (const junk of ['', 'pqlr.', ref.cookie + 'A', ref.cookie.slice(0, -1), 'pqlx' + ref.cookie.slice(4), ref.token, 'pqlr.' + 'A'.repeat(42) + 'B', 42, null]) {
    assert.equal(tokens.referenceKey(junk), null, String(junk));
    await assert.rejects(tokens.checkReference(ks, store, junk, opts), PQLVerifyError);
  }
  await assert.rejects(tokens.checkReference(ks, store, 'pqlr.' + Buffer.alloc(32, 7).toString('base64url'), opts), PQLVerifyError);
  // storage is never trusted on its own: an edited stored token fails the full check
  const [h, p, s] = ref.token.split('.');
  const edited = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), sub: 'admin' })).toString('base64url');
  store.set(key, `${h}.${edited}.${s}`, 100);
  await assert.rejects(tokens.checkReference(ks, store, ref.cookie, opts), PQLVerifyError);
  store.set(key, ref.token, 100);
  await assert.rejects(tokens.checkReference(keyset.create('token'), store, ref.cookie, opts), PQLVerifyError);
  await assert.rejects(tokens.checkReference(ks, store, ref.cookie, { ...opts, aud: 'other' }), PQLVerifyError);
  // a store that throws is a check failure, not a pass
  const broken = { get() { throw new Error('down'); }, set() {}, delete() {} };
  await assert.rejects(tokens.checkReference(ks, broken, ref.cookie, opts), PQLVerifyError);
  // entries expire with the token
  let clock = opts.now * 1000;
  const s2 = new tokens.MemoryStore(() => clock);
  const r2 = await tokens.issueReference(ks, s2, { ...base, exp: opts.now + 5 }, { now: opts.now });
  assert.equal(r2.ttl, 5);
  clock += 5000;
  await assert.rejects(tokens.checkReference(ks, s2, r2.cookie, opts), PQLVerifyError);
  await assert.rejects(tokens.issueReference(ks, s2, { ...base, exp: opts.now - 1 }, { now: opts.now }), PQLError);
  assert.throws(() => tokens.setCookieHeader('bad name', r2), PQLError);
  assert.throws(() => tokens.setCookieHeader('s', { cookie: 'x', ttl: 5 }), PQLError);
});
