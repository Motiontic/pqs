// Re-verify the committed spec/vectors/*.json with the reference composition. Run by `make vectors`.
// Exit 0 only if every positive vector reproduces and every negative vector fails.
import fs from 'node:fs';
import path from 'node:path';
import * as R from './pqs-ref.mjs';

const DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const load = (n) => JSON.parse(fs.readFileSync(path.join(DIR, n), 'utf8'));
const H = (s) => Buffer.from(s, 'hex');
let pass = 0;
const fails = [];
function check(name, fn) {
  try { fn(); pass++; } catch (e) { fails.push(`${name}: ${e.message}`); }
}
function eq(a, b, what) { if (!Buffer.from(a).equals(Buffer.from(b))) throw new Error(what + ' mismatch'); }
function mustFail(fn) { let threw = false; try { fn(); } catch (e) { if (!(e instanceof R.PQSError) && !(e instanceof TypeError)) throw e; threw = true; } if (!threw) throw new Error('negative vector was accepted'); }

for (const f of ['keys.json', 'seal.json', 'seal-negative.json', 'sign.json', 'sign-negative.json', 'tokens.json', 'suites.json']) {
  const j = load(f);
  if (j.format !== 'pqs-vectors/v0') fails.push(`${f}: bad format tag`);
  if (!/TEST ONLY/.test(j.note ?? '')) fails.push(`${f}: missing TEST ONLY note`);
}

// keys: public and kid derive from seed
const keys = {};
for (const k of load('keys.json').keys) {
  check(`keys/${k.label}`, () => {
    const seed = H(k.seed);
    const pub = k.purpose === 'seal' ? R.xwingExpand(seed).publicKey : k.purpose === 'sign' ? R.compositeExpand(seed).publicKey : R.tokenExpand(seed).publicKey;
    eq(pub, H(k.public), 'public key');
    eq(R.kid(R.SUITE_DEFAULT, R.PURPOSE[k.purpose], pub), H(k.kid), 'kid');
  });
  keys[k.label] = { ...k, seed: H(k.seed), publicKey: H(k.public), kid: H(k.kid) };
}
const ks = (labels) => labels.map((l) => keys[l]);

// seal / open
const seal = load('seal.json');
for (const v of seal.vectors) {
  check(`seal/${v.name}`, () => {
    const env = H(v.envelope);
    const key = keys[v.key];
    eq(R.parseSealText(v.text), env, 'text form');
    const d = R.xwingDecaps(key.seed, H(v.hooks.kem_ciphertext));
    eq(d.sharedSecret, H(v.hooks.shared_secret), 'x-wing shared secret');
    eq(d.ssM, H(v.intermediates.mlkem_shared_secret), 'ml-kem shared secret');
    eq(d.ssX, H(v.intermediates.x25519_shared_secret), 'x25519 shared secret');
    const out = R.seal(key, H(v.plaintext), { encapsulation: { ciphertext: H(v.hooks.kem_ciphertext), sharedSecret: H(v.hooks.shared_secret) }, nonce: H(v.hooks.nonce) });
    eq(out.envelope, env, 'seal(hooks) envelope');
    eq(out.dek, H(v.intermediates.dek), 'dek');
    eq(out.commitment, H(v.commitment), 'commitment');
    eq(R.open(ks(seal.keyset), env), H(v.plaintext), 'open plaintext');
    if (env.length !== R.SEAL_MIN_LEN + H(v.plaintext).length) throw new Error('envelope length');
  });
}
for (const v of load('seal-negative.json').vectors) {
  check(`seal-negative/${v.name}`, () => mustFail(() => {
    const env = v.text !== undefined ? R.parseSealText(v.text) : H(v.envelope);
    R.open(ks(v.keyset), env);
  }));
}

// sign / verify
const sign = load('sign.json');
for (const v of sign.vectors) {
  check(`sign/${v.name}`, () => {
    const sig = H(v.signature);
    eq(R.parseSigText(v.text), sig, 'text form');
    eq(R.compositeMessage(sig.subarray(0, R.SIG_HEADER_LEN), H(v.message)), H(v.intermediates.composite_message), 'composite message');
    R.verify(ks(sign.keyset), H(v.message), sig);
    R.verify(ks(sign.keyset), H(v.message), R.sign(keys[v.key], H(v.message))); // fresh sign verifies
  });
}
for (const v of load('sign-negative.json').vectors) {
  check(`sign-negative/${v.name}`, () => mustFail(() => R.verify(ks(v.keyset), H(v.message), H(v.signature))));
}

// tokens
const tok = load('tokens.json');
for (const v of tok.valid) {
  check(`tokens/${v.name}`, () => {
    const c = R.tokenCheck(ks(tok.keyset), v.token, v);
    if (JSON.stringify(c) !== JSON.stringify(v.claims)) throw new Error('claims mismatch');
  });
}
for (const v of tok.negative) check(`tokens-negative/${v.name}`, () => mustFail(() => R.tokenCheck(ks(tok.keyset), v.token, v)));

// PQS-HIGH / PQS-CNSA (suites.json, spec/suites.md §6-§8)
const SUITE_ID = { 'PQS-DEFAULT': R.SUITE_DEFAULT, 'PQS-HIGH': R.SUITE_HIGH, 'PQS-CNSA': R.SUITE_CNSA };
const S = load('suites.json');
const skeys = {};
for (const k of S.keys) {
  check(`suites/keys/${k.label}`, () => {
    const suite = SUITE_ID[k.suite];
    const pub = k.purpose === 'seal' ? R.sealPublicOf(suite, H(k.seed)) : R.signPublicOf(suite, H(k.seed));
    eq(pub, H(k.public), 'public key');
    eq(R.kid(suite, R.PURPOSE[k.purpose], pub), H(k.kid), 'kid');
  });
  skeys[k.label] = { ...k, suite: SUITE_ID[k.suite], seed: H(k.seed), publicKey: H(k.public), kid: H(k.kid) };
}
const sks = (labels) => labels.map((l) => skeys[l]);
for (const v of S.seal) {
  check(`suites/seal/${v.name}`, () => {
    const e = H(v.envelope);
    const key = skeys[v.key];
    eq(R.parseSealText(v.text), e, 'text form');
    const out = R.sealSuite(key, H(v.plaintext), { encapsulation: { ciphertext: H(v.hooks.kem_ciphertext), sharedSecret: H(v.hooks.shared_secret) }, nonce: H(v.hooks.nonce) });
    eq(out.envelope, e, 'seal(hooks) envelope');
    eq(out.dek, H(v.intermediates.dek), 'dek');
    eq(out.commitment, H(v.commitment), 'commitment');
    const d = key.suite === R.SUITE_HIGH ? R.highKemDecaps(key.seed, H(v.hooks.kem_ciphertext)) : R.cnsaKemDecaps(key.seed, H(v.hooks.kem_ciphertext));
    eq(d.sharedSecret, H(v.hooks.shared_secret), 'kem shared secret');
    if (key.suite === R.SUITE_HIGH) { eq(d.ssM, H(v.intermediates.mlkem_shared_secret), 'ml-kem ss'); eq(d.ssE, H(v.intermediates.p384_shared_secret), 'p-384 ss'); }
    eq(R.openSuite(sks(S.seal_keyset), e), H(v.plaintext), 'open plaintext');
    eq(R.openSuite(sks(S.seal_keyset), R.sealSuite(key, H(v.plaintext)).envelope), H(v.plaintext), 'fresh seal opens');
    if (e.length !== R.sealMinLen(key.suite) + H(v.plaintext).length) throw new Error('envelope length');
  });
}
for (const v of S.seal_negative) check(`suites/seal-negative/${v.name}`, () => mustFail(() => R.openSuite(sks(v.keyset), H(v.envelope))));
for (const v of S.sign) {
  check(`suites/sign/${v.name}`, () => {
    const sig = H(v.signature);
    eq(R.parseSigText(v.text), sig, 'text form');
    if (v.intermediates) eq(R.composite87Message(sig.subarray(0, R.SIG_HEADER_LEN), H(v.message)), H(v.intermediates.composite_message), 'composite message');
    R.verifySuite(sks(S.sign_keyset), H(v.message), sig);
    R.verifySuite(sks(S.sign_keyset), H(v.message), R.signSuite(skeys[v.key], H(v.message)));
  });
}
for (const v of S.sign_negative) check(`suites/sign-negative/${v.name}`, () => mustFail(() => R.verifySuite(sks(v.keyset), H(v.message), H(v.signature))));
// Reference loader for one key of a keyset file: suite known, token only PQS-DEFAULT, sizes, P-384 point form, secret -> public, public -> kid.
function refLoad(file) {
  for (const k of file.keys) {
    const suite = SUITE_ID[k.suite];
    if (suite === undefined) throw new R.PQSError('unknown suite');
    if (file.purpose === 'token' && suite !== R.SUITE_DEFAULT) throw new R.PQSError('token keysets are PQS-DEFAULT only');
    const pub = R.fromB64u(k.public);
    const want = file.purpose === 'seal' ? R.SIZES[suite].sealPublic : R.SIZES[suite].signPublic;
    if (pub.length !== want) throw new R.PQSError('bad public length');
    if (suite === R.SUITE_HIGH) R.p384Public(pub.subarray(pub.length - R.P384_PK_LEN));
    if (k.secret !== undefined) {
      const sec = R.fromB64u(k.secret);
      const derived = file.purpose === 'seal' ? R.sealPublicOf(suite, sec) : R.signPublicOf(suite, sec);
      if (!derived.equals(pub)) throw new R.PQSError('public does not match secret');
    }
    if (!R.kid(suite, R.PURPOSE[file.purpose], pub).equals(H(k.kid))) throw new R.PQSError('kid mismatch');
  }
}
for (const k of S.keys) check(`suites/keyset-positive/${k.label}`, () => refLoad({ purpose: k.purpose, keys: [{ kid: k.kid, suite: k.suite, public: R.b64u(H(k.public)), secret: R.b64u(H(k.seed)) }] }));
for (const v of S.keyset_negative) check(`suites/keyset-negative/${v.name}`, () => mustFail(() => refLoad(v.keyset)));

console.log(`vectors: ${pass} passed, ${fails.length} failed`);
for (const f of fails) console.log('  FAIL ' + f);
process.exit(fails.length ? 1 : 0);
