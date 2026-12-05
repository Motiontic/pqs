import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as sign from './index.ts';

const ks = keyset.add(keyset.create('sign'));
const msg = Buffer.from('release v0.1.0 sha256=…');

test('sign produces a 3388-byte PQLG signature that verifies (bytes and text)', () => {
  const sig = sign.sign(ks, msg);
  assert.equal(sig.length, 3388);
  assert.equal(sig.subarray(0, 4).toString(), 'PQLG');
  assert.equal(sig.subarray(7, 15).toString('hex'), ks.primary.kid);
  assert.equal(sign.verify(ks, msg, sig), true);
  assert.equal(sign.verify(ks, msg, sign.toText(sig)), true);
  assert.equal(sign.verify(keyset.toPublic(ks), msg, sig), true, 'public keyset verifies');
});

test('verify fails closed with PQLVerifyError on edits, flips, truncation and foreign keys', () => {
  const sig = sign.sign(ks, msg);
  assert.throws(() => sign.verify(ks, Buffer.from('other'), sig), PQLVerifyError);
  for (const i of [0, 4, 5, 6, 7, 14, 15, 2000, 3323, 3324, 3387]) {
    const t = Buffer.from(sig);
    t[i] ^= 0x80;
    assert.throws(() => sign.verify(ks, msg, t), PQLVerifyError, `byte ${i}`);
  }
  assert.throws(() => sign.verify(ks, msg, sig.subarray(0, 3324)), PQLVerifyError, 'classic half stripped');
  assert.throws(() => sign.verify(ks, msg, Buffer.concat([sig.subarray(0, 15), sig.subarray(3324)])), PQLVerifyError, 'pq half stripped');
  assert.throws(() => sign.verify(keyset.create('sign'), msg, sig), PQLVerifyError, 'unknown kid');
  assert.throws(() => sign.verify(ks, msg, 'pqlg.' + 'A'.repeat(10)), PQLVerifyError);
  assert.throws(() => sign.verify(ks, msg, 'not a signature'), PQLVerifyError);
  assert.throws(() => sign.verify(ks, 'string msg' as never, sig), PQLVerifyError);
});

test('both halves are required: mixing halves from two keys fails', () => {
  const other = keyset.create('sign');
  const both = keyset.load({ ...keyset.toJSON(ks), keys: [...keyset.toJSON(ks).keys, { ...keyset.toJSON(other).keys[0], status: 'active' }] });
  const a = sign.sign(ks, msg);
  const b = sign.sign(other, msg);
  const mixed = Buffer.concat([a.subarray(0, 3324), b.subarray(3324)]);
  assert.throws(() => sign.verify(both, msg, mixed), PQLVerifyError);
});

test('rotation: retired keys still verify; only the primary signs', () => {
  const old = sign.sign(ks, msg);
  const rotated = keyset.retire(keyset.promote(ks, ks.keys[1].kid), ks.primary.kid);
  assert.equal(sign.verify(rotated, msg, old), true);
  assert.equal(sign.sign(rotated, msg).subarray(7, 15).toString('hex'), ks.keys[1].kid);
});

test('a public sign keyset cannot sign', () => {
  assert.throws(() => sign.sign(keyset.toPublic(ks), msg), PQLError);
});

test('pqlg. text: MAX_SIG_TEXT accepted, one character more rejected before decoding', () => {
  // Length-only inputs: canonical base64url; at the limit it decodes to 4738 bytes (PQL-HIGH).
  const at = 'pqlg.' + 'A'.repeat(sign.MAX_SIG_TEXT - 5);
  assert.equal(sign.fromText(at).length, 4738);
  const over = at + 'A';
  assert.throws(() => sign.fromText(over), PQLVerifyError);
  assert.throws(() => sign.verify(ks, msg, over), PQLVerifyError);
  // A real PQL-HIGH signature is exactly MAX_SIG_TEXT characters and verifies.
  const hi = keyset.create('sign', { suite: 'PQL-HIGH' });
  const t = sign.toText(sign.sign(hi, msg));
  assert.equal(t.length, sign.MAX_SIG_TEXT);
  assert.equal(sign.verify(hi, msg, t), true);
});
