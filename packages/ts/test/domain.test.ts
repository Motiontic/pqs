// Domain separation (spec/keyset.md §1): a keyset of one purpose is refused by every operation of
// another purpose, before key material is touched.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQSError, PQSOpenError, PQSVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as seal from '../seal/index.ts';
import * as sign from '../sign/index.ts';
import * as tokens from '../tokens/index.ts';

const KS = { seal: keyset.create('seal'), sign: keyset.create('sign'), token: keyset.create('token') };
const env = seal.seal(KS.seal, Buffer.from('x'));
const sig = sign.sign(KS.sign, Buffer.from('x'));
const tok = tokens.issue(KS.token, { iss: 'i', sub: 's', aud: 'a' });

test('a token keyset cannot seal or open, and a seal keyset cannot issue or check tokens', () => {
  assert.throws(() => seal.seal(KS.token, Buffer.from('x')), /token keyset cannot be used for seal/);
  assert.throws(() => seal.open(KS.token, env), PQSOpenError);
  assert.throws(() => tokens.issue(KS.seal, { iss: 'i', sub: 's', aud: 'a' }), /seal keyset cannot be used for token/);
  assert.throws(() => tokens.check(KS.seal, tok, { iss: 'i', aud: 'a' }), PQSVerifyError);
});

test('every cross-purpose pair is refused', () => {
  for (const p of ['sign', 'token'] as const) {
    assert.throws(() => seal.seal(KS[p], Buffer.from('x')), PQSError);
    assert.throws(() => seal.open(KS[p], env), PQSOpenError);
  }
  for (const p of ['seal', 'token'] as const) {
    assert.throws(() => sign.sign(KS[p], Buffer.from('x')), PQSError);
    assert.throws(() => sign.verify(KS[p], Buffer.from('x'), sig), PQSVerifyError);
  }
  for (const p of ['seal', 'sign'] as const) {
    assert.throws(() => tokens.issue(KS[p], { iss: 'i', sub: 's', aud: 'a' }), PQSError);
    assert.throws(() => tokens.check(KS[p], tok, { iss: 'i', aud: 'a' }), PQSVerifyError);
  }
});

test('a token key and a sign key with related ML-DSA material still get different kids', () => {
  // token seed == first half of a sign seed: same ML-DSA-65 key, different purpose -> different kid
  const signSecret = Buffer.from(keyset.toJSON(KS.sign, { secret: true }).keys[0].secret as string, 'base64url');
  const tk = keyset.fromSecrets('token', [{ secret: signSecret.subarray(0, 32) }]);
  assert.notEqual(tk.primary.kid, KS.sign.primary.kid);
  assert.throws(() => sign.verify(tk, Buffer.from('x'), sig), PQSVerifyError);
});
