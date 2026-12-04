// Conformance runner: the TS SDK against every file in spec/vectors (conformance/run.sh runs this).
// Positive vectors must reproduce byte for byte; every negative vector must fail with the single
// error type of its operation (PQLOpenError for open, PQLVerifyError for verify/check).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PQLOpenError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';
import * as seal from '../seal/index.ts';
import { sealWith } from '../seal/core.ts';
import * as sign from '../sign/index.ts';
import * as tokens from '../tokens/index.ts';
import { compositeMessage } from '../internal/composite.ts';
import { xwingDecaps, xwingFromSeed } from '../internal/xwing.ts';
import { b64u } from '../internal/bytes.ts';

const DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../spec/vectors');
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const load = (n: string): any => JSON.parse(fs.readFileSync(path.join(DIR, n), 'utf8'));
const H = (s: string) => Buffer.from(s, 'hex');

interface VKey { label: string; purpose: 'seal' | 'sign' | 'token'; suite: string; status: string; kid: string; seed: string; public: string }
const KEYS: Record<string, VKey> = Object.fromEntries((load('keys.json').keys as VKey[]).map((k) => [k.label, k]));

/** Keyset file built from vector labels; the first label is primary, the rest active. */
function keysetFrom(labels: string[]): Keyset {
  const purpose = KEYS[labels[0]].purpose;
  return keyset.load({
    pql_keyset: 0,
    purpose,
    keys: labels.map((l, i) => ({
      kid: KEYS[l].kid,
      suite: KEYS[l].suite,
      status: i === 0 ? 'primary' : 'active',
      created: '2026-12-03T16:00:00Z',
      public: b64u(H(KEYS[l].public)),
      secret: b64u(H(KEYS[l].seed)),
    })),
  });
}

test('vector files are tagged TEST ONLY with format pql-vectors/v0', () => {
  for (const f of ['keys.json', 'seal.json', 'seal-negative.json', 'sign.json', 'sign-negative.json', 'tokens.json']) {
    const j = load(f);
    assert.equal(j.format, 'pql-vectors/v0', f);
    assert.match(j.note, /TEST ONLY/, f);
  }
});

test('keys: public key and kid derive from the seed', () => {
  for (const k of Object.values(KEYS)) {
    const ks = keyset.fromSecrets(k.purpose, [{ secret: H(k.seed) }]);
    assert.equal(ks.keys[0].publicKey.toString('hex'), k.public, `${k.label} public`);
    assert.equal(ks.keys[0].kid, k.kid, `${k.label} kid`);
    // the keyset-file path recomputes and accepts the same values
    assert.equal(keysetFrom([k.label]).keys[0].kid, k.kid);
  }
});

const sealV = load('seal.json');
for (const v of sealV.vectors) {
  test(`seal/${v.name}`, () => {
    const ks = keysetFrom(sealV.keyset);
    const env = H(v.envelope);
    assert.deepEqual(seal.fromText(v.text), env, 'text form parses');
    assert.equal(seal.toText(env), v.text, 'text form encodes');
    const sk = xwingFromSeed(H(KEYS[v.key].seed));
    assert.equal(xwingDecaps(sk, H(v.hooks.kem_ciphertext)).toString('hex'), v.hooks.shared_secret, 'x-wing shared secret');
    const out = sealWith(H(v.kid), H(v.plaintext), { ciphertext: H(v.hooks.kem_ciphertext), sharedSecret: H(v.hooks.shared_secret) }, H(v.hooks.nonce));
    assert.equal(out.toString('hex'), v.envelope, 'seal with the test hook reproduces the envelope');
    assert.equal(seal.open(ks, env).toString('hex'), v.plaintext, 'open (bytes)');
    assert.equal(seal.open(ks, v.text).toString('hex'), v.plaintext, 'open (text)');
    // fresh seal under the vector key opens again
    const fresh = seal.seal(keysetFrom([v.key]), H(v.plaintext));
    assert.equal(seal.open(ks, fresh).toString('hex'), v.plaintext, 'fresh seal round-trips');
  });
}

for (const v of load('seal-negative.json').vectors) {
  test(`seal-negative/${v.name}`, () => {
    const ks = keysetFrom(v.keyset);
    assert.throws(() => seal.open(ks, v.text !== undefined ? v.text : H(v.envelope)), PQLOpenError);
  });
}

const signV = load('sign.json');
for (const v of signV.vectors) {
  test(`sign/${v.name}`, () => {
    const ks = keysetFrom(signV.keyset);
    const sig = H(v.signature);
    assert.deepEqual(sign.fromText(v.text), sig, 'text form parses');
    assert.equal(sign.toText(sig), v.text, 'text form encodes');
    assert.equal(compositeMessage(sig.subarray(0, 15), H(v.message)).toString('hex'), v.intermediates.composite_message, "M'");
    assert.equal(sign.verify(ks, H(v.message), sig), true);
    assert.equal(sign.verify(ks, H(v.message), v.text), true);
    const fresh = sign.sign(keysetFrom([v.key]), H(v.message));
    assert.equal(fresh.length, 3388);
    assert.equal(fresh.subarray(0, 15).toString('hex'), v.signature.slice(0, 30), 'fresh header matches');
    assert.equal(sign.verify(ks, H(v.message), fresh), true, 'fresh signature verifies');
  });
}

for (const v of load('sign-negative.json').vectors) {
  test(`sign-negative/${v.name}`, () => {
    assert.throws(() => sign.verify(keysetFrom(v.keyset), H(v.message), H(v.signature)), PQLVerifyError);
  });
}

const tokV = load('tokens.json');
for (const v of tokV.valid) {
  test(`tokens/${v.name}`, () => {
    const claims = tokens.check(keysetFrom(tokV.keyset), v.token, { iss: v.iss, aud: v.aud, now: v.now });
    assert.deepEqual(claims, v.claims);
  });
}
for (const v of tokV.negative) {
  test(`tokens-negative/${v.name}`, () => {
    assert.throws(() => tokens.check(keysetFrom(tokV.keyset), v.token, { iss: v.iss, aud: v.aud, now: v.now }), PQLVerifyError);
  });
}
