import crypto from 'node:crypto';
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

test('token: MAX_TOKEN_BYTES accepted, one byte more rejected before decoding', () => {
  const make = (k: number) => tokens.issue(ks, { ...base, pad: 'x'.repeat(k) }, { now: opts.now });
  const fits = (k: number) => { try { return make(k).length <= tokens.MAX_TOKEN_BYTES; } catch { return false; } };
  let lo = 0;
  let hi = tokens.MAX_TOKEN_BYTES;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid - 1;
  }
  // base64url lengths skip values 1 mod 4, so the longest token may be one short of the limit.
  const at = make(lo);
  assert.throws(() => make(lo + 1), PQLError); // issue never mints an oversized token
  assert.ok(at.length <= tokens.MAX_TOKEN_BYTES && at.length >= tokens.MAX_TOKEN_BYTES - 1, String(at.length));
  assert.equal(tokens.check(ks, at, opts).sub, 'u1');
  // A correctly signed token 1..3 bytes over (base64url skips lengths 1 mod 4): sign as issue does,
  // without its size guard, so only the size check can refuse it.
  const [h, p] = at.split('.');
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
  const sk = keyset.privateEngineKey('token', ks.primary) as crypto.KeyObject;
  const mint = (pad: string) => {
    const input = `${h}.${Buffer.from(JSON.stringify({ ...claims, pad })).toString('base64url')}`;
    return `${input}.${crypto.sign(null, Buffer.from(input, 'ascii'), sk).toString('base64url')}`;
  };
  assert.equal(tokens.check(ks, mint('x'), opts).sub, 'u1'); // mint makes tokens check accepts
  let over = '';
  for (let k = 1; k <= 8 && !over; k++) {
    const t = mint(claims.pad + 'x'.repeat(k));
    if (t.length > tokens.MAX_TOKEN_BYTES && t.length <= tokens.MAX_TOKEN_BYTES + 3) over = t;
  }
  assert.ok(over, 'no signed token of MAX_TOKEN_BYTES+1..+3');
  assert.throws(() => tokens.check(ks, over, opts), PQLVerifyError);
  assert.throws(() => tokens.check(ks, 'a'.repeat(tokens.MAX_TOKEN_BYTES + 1), opts), PQLVerifyError);
  assert.throws(() => tokens.check(ks, 'é'.repeat(tokens.MAX_TOKEN_BYTES / 2 + 1), opts), PQLVerifyError);
  // A valid cookie has a fixed length far below the limit, so this only shows an oversized one is malformed.
  assert.equal(tokens.referenceKey('pqlr.' + 'A'.repeat(tokens.MAX_TOKEN_BYTES)), null);
});

test('issue refuses a token that check would reject for size', () => {
  const ks = keyset.create('token');
  assert.throws(() => tokens.issue(ks, { iss: 'i', aud: 'a', sub: 's', pad: 'x'.repeat(70000) }), PQLError);
  const tok = tokens.issue(ks, { iss: 'i', aud: 'a', sub: 's', pad: 'x'.repeat(1000) });
  assert.equal(tokens.check(ks, tok, { iss: 'i', aud: 'a' }).sub, 's');
});

test('iss and aud must be non-empty: issue refuses empty claims, check refuses empty expectations', () => {
  for (const claims of [
    { iss: '', sub: 'u', aud: 'api' },
    { iss: 'https://i', sub: 'u', aud: '' },
    { iss: 'https://i', sub: 'u', aud: [] },
    { iss: 'https://i', sub: 'u', aud: ['api', ''] },
  ]) {
    assert.throws(() => tokens.issue(ks, claims as never), /non-empty/, JSON.stringify(claims));
  }
  const t = tokens.issue(ks, { iss: 'https://i', sub: 'u', aud: 'api' });
  assert.equal(tokens.check(ks, t, { iss: 'https://i', aud: 'api' }).sub, 'u');
  assert.throws(() => tokens.check(ks, t, { iss: '', aud: 'api' }), PQLVerifyError);
  assert.throws(() => tokens.check(ks, t, { iss: 'https://i', aud: '' }), PQLVerifyError);
});
