import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQSError, PQSVerifyError } from '../errors.ts';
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
  assert.throws(() => tokens.check(ks, t, { ...opts, now: opts.now + 70 }), PQSVerifyError);
  assert.ok(tokens.check(ks, t, { ...opts, now: opts.now - 60 }));
  assert.throws(() => tokens.check(ks, t, { ...opts, now: opts.now - 61 }), PQSVerifyError);
});

test('check rejects wrong iss/aud, edits, crit, other keysets and junk', () => {
  const t = tokens.issue(ks, base, { now: opts.now });
  assert.throws(() => tokens.check(ks, t, { ...opts, iss: 'evil' }), PQSVerifyError);
  assert.throws(() => tokens.check(ks, t, { ...opts, aud: 'other' }), PQSVerifyError);
  assert.throws(() => tokens.check(keyset.create('token'), t, opts), PQSVerifyError);
  const [h, p, s] = t.split('.');
  const edited = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), sub: 'admin' })).toString('base64url');
  assert.throws(() => tokens.check(ks, `${h}.${edited}.${s}`, opts), PQSVerifyError);
  const crit = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h, 'base64url').toString()), crit: ['exp'] })).toString('base64url');
  assert.throws(() => tokens.check(ks, `${crit}.${p}.${s}`, opts), PQSVerifyError);
  for (const junk of ['', 'a.b', 'a.b.c.d', `${h}.${p}.${s}=`, `${h}.${p}`, 42 as never]) {
    assert.throws(() => tokens.check(ks, junk, opts), PQSVerifyError);
  }
  assert.throws(() => tokens.check(ks, t, undefined as never), PQSVerifyError);
});

test('issue validates required claims and refuses a public keyset', () => {
  assert.throws(() => tokens.issue(ks, { sub: 'u', aud: 'a' }), PQSError);
  assert.throws(() => tokens.issue(ks, { ...base, exp: 1.5 }), PQSError);
  assert.throws(() => tokens.issue(keyset.toPublic(ks), base), PQSError);
});
