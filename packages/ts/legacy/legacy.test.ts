import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as policy from '../policy/index.ts';
import * as tokens from '../tokens/index.ts';
import * as legacy from './index.ts';

// Test-only classical keys, generated per run. The test plays the old issuer with node:crypto.
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecJwk = { ...ec.publicKey.export({ format: 'jwk' }), kid: 'old-ec', alg: 'ES256', use: 'sig' };
const rsaJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'old-rsa' };
const keys = legacy.loadJwks({ keys: [ecJwk, rsaJwk] });
const now = 1_800_000_000;
// Legacy verification is off unless the policy turns it on; every verifying test passes this policy.
const verifyOnly = policy.parse('legacy: verify-only\n');
const opts = { iss: 'https://old-idp.test', aud: 'api.test', now, policy: verifyOnly };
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

// Synthetic public JWKs for the size and curve rules: no key generation, no private parts. A modulus
// of k bytes of 0xc3 (top and low bit set) has exactly 8k bits.
const rsaN = (k: number) => Buffer.alloc(k, 0xc3).toString('base64url');
const hexB64u = (h: string) => Buffer.from(h, 'hex').toString('base64url');
const small = { kty: 'RSA', n: rsaN(128), e: 'AQAB' }; // 1024 bits
// The published P-384 generator point (SEC 2 / FIPS 186), on the wrong curve for ES256.
const p384 = {
  kty: 'EC', crv: 'P-384',
  x: hexB64u('aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'),
  y: hexB64u('3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'),
};

test('loadJwks: RSA modulus 2048 to 8192 bits, exponent odd and 3 <= e <= 2^31 - 1', () => {
  const rsaKey = (k: number, e = 'AQAB') => ({ keys: [{ kty: 'RSA', n: rsaN(k), e }] });
  assert.equal(legacy.MIN_RSA_BITS, 2048);
  assert.equal(legacy.MAX_RSA_BITS, 8192);
  assert.equal(legacy.loadJwks(rsaKey(256)).size, 1); // 2048 bits, the minimum
  assert.equal(legacy.loadJwks(rsaKey(1024)).size, 1); // 8192 bits, the maximum
  assert.throws(() => legacy.loadJwks(rsaKey(255)), /2048 to 8192 bits/); // 2040 bits
  assert.throws(() => legacy.loadJwks(rsaKey(128)), /2048 to 8192 bits/); // 1024 bits
  assert.throws(() => legacy.loadJwks(rsaKey(1025)), /2048 to 8192 bits/); // 8200 bits
  const be = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b.toString('base64url'); };
  for (const e of ['Aw', 'AQAB', be(0x7fffffff), 'AAAAAQAB']) assert.equal(legacy.loadJwks(rsaKey(256, e)).size, 1, e);
  for (const e of ['AQ', 'Ag', 'BA', be(0x80000001), be(0xffffffff), 'AQAAAAE']) {
    assert.throws(() => legacy.loadJwks(rsaKey(256, e)), /bad RSA exponent/, e);
  }
});

test('loadJwks rejects weak, wrong-curve, mismatched and malformed keys', () => {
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
  assert.throws(() => legacy.verifyJwt(42 as never, keys, opts), PQLVerifyError);
  // skew boundary
  assert.ok(legacy.verifyJwt(jwt({ alg: 'ES256' }, { ...claims, exp: now - 59 }, ec.privateKey), keys, opts));
});

test('JWKS text: MAX_JWKS_BYTES accepted, one byte more rejected before parsing', () => {
  const text = JSON.stringify({ keys: [rsaJwk, ecJwk] });
  const at = text + ' '.repeat(legacy.MAX_JWKS_BYTES - text.length);
  assert.equal(legacy.loadJwks(at).size, 2);
  assert.throws(() => legacy.loadJwks(at + ' '), { name: 'PQLError', message: /larger than/ });
  // UTF-8 bytes, not UTF-16 units
  assert.throws(() => legacy.loadJwks(text + 'é'.repeat(legacy.MAX_JWKS_BYTES - text.length)), { name: 'PQLError', message: /larger than/ });
});

test('JWT: MAX_JWT_BYTES accepted, one byte more rejected', () => {
  const make = (k: number) => jwt({ alg: 'ES256', kid: 'old-ec' }, { ...claims, pad: 'x'.repeat(k) }, ec.privateKey);
  let lo = 0;
  let hi = legacy.MAX_JWT_BYTES;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (make(mid).length <= legacy.MAX_JWT_BYTES) lo = mid;
    else hi = mid - 1;
  }
  const at = make(lo);
  const over = make(lo + 1);
  assert.ok(at.length <= legacy.MAX_JWT_BYTES && at.length >= legacy.MAX_JWT_BYTES - 1, String(at.length));
  assert.equal(legacy.verifyJwt(at, keys, opts).sub, 'u1');
  assert.ok(over.length > legacy.MAX_JWT_BYTES);
  assert.throws(() => legacy.verifyJwt(over, keys, opts), PQLVerifyError);
  assert.throws(() => legacy.verifyJwt('a'.repeat(legacy.MAX_JWT_BYTES + 1), keys, opts), PQLVerifyError);
});

test('tokens.check never accepts a classical token, even one legacy accepts', () => {
  const ks = keyset.create('token');
  const kid = Buffer.from(ks.primary.kid, 'hex').toString('base64url');
  for (const t of [jwt({ alg: 'ES256', kid }, claims, ec.privateKey), jwt({ alg: 'RS256', kid }, claims, rsa.privateKey)]) {
    assert.throws(() => tokens.check(ks, t, opts), PQLVerifyError);
  }
});

test('verifyJwt is off unless the policy says legacy: verify-only', () => {
  const good = jwt({ alg: 'ES256', kid: 'old-ec' }, claims, ec.privateKey);
  const off = { name: 'PQLError', message: /legacy token verification is off/ };
  const refused: [string, unknown][] = [
    ['default policy (DEFAULTS)', policy.DEFAULTS],
    ['empty policy file', policy.parse('')],
    ['explicit legacy: deny', policy.parse('legacy: deny\n')],
    ['no policy option', undefined],
    ['null policy', null],
    ['policy without legacy', {}],
    ['wrong case', { legacy: 'Verify-Only' }],
    ['hand-built object', { legacy: 'verify-only' }],
    ['hand-built copy of a parsed policy', { ...verifyOnly }],
  ];
  assert.equal(policy.DEFAULTS.legacy, 'deny');
  for (const [name, p] of refused) {
    const o = { iss: opts.iss, aud: opts.aud, now, policy: p } as legacy.VerifyOptions;
    assert.throws(() => legacy.verifyJwt(good, keys, o), off, name);
    // Refused before the token is read: a malformed or oversized token gets the same policy error.
    assert.throws(() => legacy.verifyJwt('not a jwt', keys, o), off, name);
    assert.throws(() => legacy.verifyJwt('a'.repeat(legacy.MAX_JWT_BYTES + 1), keys, o), off, name);
    // ... and before the keys are looked at.
    assert.throws(() => legacy.verifyJwt(good, {} as never, o), off, name);
    assert.throws(() => legacy.verifyJwt(good, keys, o), (e: unknown) => !(e instanceof PQLVerifyError), name);
  }
  assert.throws(() => legacy.verifyJwt(good, keys, undefined as never), off);
  assert.throws(() => legacy.verifyJwt(good, keys, { iss: opts.iss, aud: opts.aud, now }), off);
  // A throwing getter on the options counts as deny, never as a crash or a verify.
  const trap = { iss: opts.iss, aud: opts.aud, now, get policy(): never { throw new Error('boom'); } };
  assert.throws(() => legacy.verifyJwt(good, keys, trap), off);
  assert.equal(legacy.verifyJwt(good, keys, opts).sub, 'u1');
});

test('a polluted Object.prototype cannot turn legacy verification on', () => {
  const good = jwt({ alg: 'ES256', kid: 'old-ec' }, claims, ec.privateKey);
  const off = { name: 'PQLError', message: /legacy token verification is off/ };
  const proto = Object.prototype as Record<string, unknown>;
  try {
    proto.policy = verifyOnly; // even a real verify-only policy, inherited rather than passed
    assert.throws(() => legacy.verifyJwt(good, keys, { iss: opts.iss, aud: opts.aud, now }), off);
    delete proto.policy;
    proto.legacy = 'verify-only';
    assert.throws(() => legacy.verifyJwt(good, keys, { iss: opts.iss, aud: opts.aud, now, policy: {} as never }), off);
    assert.throws(() => legacy.verifyJwt(good, keys, { iss: opts.iss, aud: opts.aud, now, policy: policy.parse('') }), off);
  } finally {
    delete proto.policy;
    delete proto.legacy;
  }
  assert.equal(legacy.verifyJwt(good, keys, opts).sub, 'u1');
});
