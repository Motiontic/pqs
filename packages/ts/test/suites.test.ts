// PQL-HIGH and PQL-CNSA (spec/suites.md §6-§8): every vector in spec/vectors/suites.json, plus
// round trips through the public API and suite-mixing rules.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { keyset, seal, sign, PQLOpenError, PQLVerifyError } from '../index.ts';
import { sealWith } from '../seal/core.ts';
import { sealHeaderLen, sealMinLen, sigLen } from '../internal/suite.ts';
import type { SuiteName } from '../internal/suite.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const V = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec/vectors/suites.json'), 'utf8'));
const H = (s: string) => Buffer.from(s, 'hex');
type VKey = { label: string; purpose: 'seal' | 'sign'; suite: SuiteName; status: string; kid: string; seed: string; public: string };
const KEYS: Record<string, VKey> = Object.fromEntries(V.keys.map((k: VKey) => [k.label, k]));
const ks = (labels: string[]) => {
  const ks0 = labels.map((l) => KEYS[l]);
  return keyset.load({
    pql_keyset: 0,
    purpose: ks0[0].purpose,
    keys: ks0.map((k, i) => ({ kid: k.kid, suite: k.suite, status: i === 0 ? 'primary' : 'active', created: '2026-12-03T16:00:00Z', public: H(k.public).toString('base64url'), secret: H(k.seed).toString('base64url') })),
  });
};

test('suites.json: every key loads and derives public + kid', () => {
  for (const k of V.keys as VKey[]) {
    const loaded = keyset.fromSecrets(k.purpose, [{ secret: H(k.seed), suite: k.suite }]);
    assert.equal(loaded.primary.kid, k.kid, k.label);
    assert.ok(loaded.primary.publicKey.equals(H(k.public)), k.label);
    assert.equal(loaded.primary.suite, k.suite);
  }
});

test('suites.json: seal vectors open, and seal through the test hook reproduces the envelope', () => {
  const sealKs = ks(V.seal_keyset);
  for (const v of V.seal) {
    assert.ok(seal.open(sealKs, H(v.envelope)).equals(H(v.plaintext)), v.name);
    assert.ok(seal.open(sealKs, v.text).equals(H(v.plaintext)), v.name + ' text');
    const out = sealWith(H(v.kid), H(v.plaintext), { ciphertext: H(v.hooks.kem_ciphertext), sharedSecret: H(v.hooks.shared_secret) }, H(v.hooks.nonce), v.suite);
    assert.equal(out.toString('hex'), v.envelope, v.name);
    assert.equal(seal.toText(out), v.text);
    assert.equal(out.length, sealMinLen(v.suite) + H(v.plaintext).length);
  }
});

test('suites.json: seal negatives fail with the single open error', () => {
  // wrong-purpose vectors load a sign keyset; open must still fail with the open error.
  for (const v of V.seal_negative) assert.throws(() => seal.open(ks(v.keyset), H(v.envelope)), PQLOpenError, v.name);
});

test('suites.json: sign vectors verify; negatives fail with the single verify error', () => {
  const signKs = ks(V.sign_keyset);
  for (const v of V.sign) {
    assert.equal(sign.verify(signKs, H(v.message), H(v.signature)), true, v.name);
    assert.equal(sign.verify(signKs, H(v.message), v.text), true, v.name);
  }
  for (const v of V.sign_negative) assert.throws(() => sign.verify(ks(v.keyset), H(v.message), H(v.signature)), PQLVerifyError, v.name);
});

test('suites.json: every keyset_negative file is rejected by keyset.load', () => {
  for (const v of V.keyset_negative) assert.throws(() => keyset.load(v.keyset), /pql:/, v.name);
});

for (const suite of ['PQL-HIGH', 'PQL-CNSA'] as const) {
  test(`${suite}: create -> seal/open and sign/verify round trips, sizes per spec`, () => {
    const s = keyset.create('seal', { suite });
    const pub = keyset.load(keyset.serialize(keyset.toPublic(s)));
    const env = seal.seal(pub, Buffer.from('hi'));
    assert.equal(env.readUInt16BE(5), suite === 'PQL-HIGH' ? 2 : 3);
    assert.equal(env.length, sealMinLen(suite) + 2);
    assert.equal(sealHeaderLen(suite), suite === 'PQL-HIGH' ? 1692 : 1595);
    const reloaded = keyset.load(keyset.serialize(s, { secret: true }));
    assert.equal(seal.open(reloaded, env).toString(), 'hi');
    const g = keyset.create('sign', { suite });
    const sig = sign.sign(g, Buffer.from('m'));
    assert.equal(sig.length, sigLen(suite));
    assert.equal(sig.length, suite === 'PQL-HIGH' ? 4738 : 4642);
    assert.equal(sign.verify(keyset.toPublic(g), Buffer.from('m'), sig), true);
    assert.throws(() => sign.verify(g, Buffer.from('n'), sig), PQLVerifyError);
  });
}

test('mixed keyset: rotate PQL-DEFAULT -> PQL-HIGH, old data still opens, suite bytes cannot be rewritten', () => {
  let s = keyset.create('seal');
  const oldEnv = seal.seal(s, Buffer.from('old'));
  s = keyset.add(s, { suite: 'PQL-HIGH' });
  const highKid = s.keys[1].kid;
  s = keyset.promote(s, highKid);
  const newEnv = seal.seal(s, Buffer.from('new'));
  assert.equal(newEnv.readUInt16BE(5), 2);
  assert.equal(seal.open(s, oldEnv).toString(), 'old');
  assert.equal(seal.open(s, newEnv).toString(), 'new');
  for (const other of [1, 3]) {
    const b = Buffer.from(newEnv);
    b.writeUInt16BE(other, 5);
    assert.throws(() => seal.open(s, b), PQLOpenError);
  }
  const d = Buffer.from(oldEnv);
  d.writeUInt16BE(2, 5);
  assert.throws(() => seal.open(s, d), PQLOpenError);
});
