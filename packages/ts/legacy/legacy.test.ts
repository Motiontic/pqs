import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as tokens from '../tokens/index.ts';
import * as legacy from './index.ts';

// Test-only classical keys, generated per run. The test plays the old issuer with node:crypto.
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecJwk = { ...ec.publicKey.export({ format: 'jwk' }), kid: 'old-ec', alg: 'ES256', use: 'sig' };
const rsaJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'old-rsa' };
const keys = legacy.loadJwks({ keys: [ecJwk, rsaJwk] });
const now = 1_800_000_000;
const opts = { iss: 'https://old-idp.test', aud: 'api.test', now };
const claims = { iss: opts.iss, sub: 'u1', aud: opts.aud, iat: now, exp: now + 600 };

const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function jwt(header: Record<string, unknown>, body: Record<string, unknown>, key: crypto.KeyObject | null): string {
  const input = enc(header) + '.' + enc(body);
  if (!key) return input + '.';
  const alg = header.alg;
  const sig = alg === 'ES256'
    ? crypto.sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' })
    : crypto.sign('sha256', Buffer.from(input), key);
  return input + '.' + sig.toString('base64url');
}

test('ES256 and RS256 tokens from the old issuer verify (with and without kid)', () => {
  assert.equal(legacy.verifyJwt(jwt({ alg: 'ES256', kid: 'old-ec' }, claims, ec.privateKey), keys, opts).sub, 'u1');
  assert.equal(legacy.verifyJwt(jwt({ alg: 'RS256', kid: 'old-rsa', typ: 'JWT' }, claims, rsa.privateKey), keys, opts).sub, 'u1');
  assert.equal(legacy.verifyJwt(jwt({ alg: 'ES256' }, { ...claims, aud: ['x', opts.aud] }, ec.privateKey), keys, opts).sub, 'u1');
});

test('the module has no way to issue: no sign/issue export, private JWKs refused', () => {
  assert.deepEqual(Object.keys(legacy).filter((k) => /sign|issue|mint/i.test(k)), []);
  assert.throws(() => legacy.loadJwks({ keys: [ec.privateKey.export({ format: 'jwk' })] }), PQLError);
  assert.throws(() => legacy.loadJwks({ keys: [rsa.privateKey.export({ format: 'jwk' })] }), PQLError);
  assert.throws(() => legacy.loadJwks({ keys: [{ kty: 'oct', k: 'c2VjcmV0' }] }), PQLError);
});

test('loadJwks rejects weak, wrong-curve, mismatched and malformed keys', () => {
  const small = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'jwk' });
  for (const bad of [
    {}, { keys: [] }, { keys: 'x' }, 'not json', { keys: [small] }, { keys: [p384] },
    { keys: [{ ...ecJwk, alg: 'RS256' }] }, { keys: [{ ...rsaJwk, alg: 'PS256' }] }, { keys: [{ ...ecJwk, use: 'enc' }] },
    { keys: [{ ...ecJwk, key_ops: ['sign'] }] }, { keys: [{ ...ecJwk, x: 'AA' }] }, { keys: [ecJwk, { ...ecJwk }] },
    { keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'AA' }] }, { keys: [{ ...ecJwk, kid: 5 }] }, { keys: [null] },
  ]) {
    assert.throws(() => legacy.loadJwks(bad as never), PQLError, JSON.stringify(bad));
  }
});

test('verifyJwt fails closed with one error type', () => {
  const good = jwt({ alg: 'ES256', kid: 'old-ec' }, claims, ec.privateKey);
  const [h, p, s] = good.split('.');
  const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const hmac = enc({ alg: 'HS256', kid: 'old-ec' }) + '.' + p;
  const hsToken = hmac + '.' + crypto.createHmac('sha256', JSON.stringify(ecJwk)).update(hmac).digest('base64url');
  const pqKs = keyset.create('token');
  const cases: Record<string, string> = {
    'alg none': jwt({ alg: 'none', kid: 'old-ec' }, claims, null),
    'alg HS256 (key confusion)': hsToken,
    'alg ML-DSA-65': tokens.issue(pqKs, claims, { now }),
    'alg ES384': jwt({ alg: 'ES384', kid: 'old-ec' }, claims, null) + 'AAAA',
    'forged by another key': jwt({ alg: 'ES256', kid: 'old-ec' }, claims, other.privateKey),
    'forged, no kid': jwt({ alg: 'ES256' }, claims, other.privateKey),
    'alg swapped to RS256 on EC kid': enc({ alg: 'RS256', kid: 'old-ec' }) + '.' + p + '.' + s,
    'unknown kid': jwt({ alg: 'ES256', kid: 'nope' }, claims, ec.privateKey),
    'edited payload': h + '.' + enc({ ...claims, sub: 'admin' }) + '.' + s,
    'bit flip': h + '.' + p + '.' + Buffer.from(Buffer.from(s, 'base64url').map((b, i) => (i === 3 ? b ^ 1 : b))).toString('base64url'),
    'truncated sig': h + '.' + p + '.' + s.slice(0, 40),
    crit: jwt({ alg: 'ES256', kid: 'old-ec', crit: ['b64'], b64: false }, claims, ec.privateKey),
    expired: jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, exp: now - 60 }, ec.privateKey),
    'no exp': jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, exp: undefined }, ec.privateKey),
    'future iat': jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, iat: now + 61 }, ec.privateKey),
    'future nbf': jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, nbf: now + 61 }, ec.privateKey),
    'wrong iss': jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, iss: 'evil' }, ec.privateKey),
    'wrong aud': jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, aud: 'other' }, ec.privateKey),
    'padded sig': good + '=',
    'two parts': h + '.' + p,
  };
  for (const [name, t] of Object.entries(cases)) {
    assert.throws(() => legacy.verifyJwt(t, keys, opts), PQLVerifyError, name);
  }
  assert.throws(() => legacy.verifyJwt(good, {} as never, opts), PQLVerifyError);
  assert.throws(() => legacy.verifyJwt(good, keys, undefined as never), PQLVerifyError);
  assert.throws(() => legacy.verifyJwt(42 as never, keys, opts), PQLVerifyError);
  // skew boundary
  assert.ok(legacy.verifyJwt(jwt({ alg: 'ES256' }, { ...claims, exp: now - 59 }, ec.privateKey), keys, opts));
});

test('tokens.check never accepts a classical token, even one legacy accepts', () => {
  const ks = keyset.create('token');
  const kid = Buffer.from(ks.primary.kid, 'hex').toString('base64url');
  const t = jwt({ alg: 'ES256', kid }, claims, ec.privateKey);
  assert.throws(() => tokens.check(ks, t, opts), PQLVerifyError);
});
