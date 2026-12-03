// Generate spec/vectors/suites.json (PQS-HIGH and PQS-CNSA, spec/suites.md §6-§8) — TEST ONLY.
//
//   node spec/vectors/ref/generate-suites.mjs --write
//
// The PQS-DEFAULT files (keys.json, seal*.json, sign*.json, tokens.json) are untouched; they keep
// the bytes committed in v0. Same rules as generate.mjs: seeds come from public labels, ML-KEM
// encapsulation and ML-DSA / ECDSA signing take engine randomness, so the committed file is the
// vector and check.mjs re-verifies it. Regenerating is a wire-format change and needs a human.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as R from './pqs-ref.mjs';

if (!process.argv.includes('--write')) {
  console.error('refusing to overwrite committed vectors without --write');
  process.exit(2);
}
const OUT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const hex = (b) => Buffer.from(b).toString('hex');
const label = (l, alg) => crypto.createHash(alg).update('PQS1 test vector seed ' + l).digest();
const NOTE = 'TEST ONLY. Public, deterministic test keys derived from fixed labels. Never use outside tests.';
const { SUITE_HIGH: HIGH, SUITE_CNSA: CNSA } = R;

function p384Scalar(l) {
  const d = label(l + '/p384', 'sha384');
  R.p384CheckScalar(d); // 1 <= d < n; a label that fails would be replaced, none does
  return d;
}
function mkKey(l, purpose, suite, status) {
  let seed;
  if (purpose === 'seal') seed = suite === HIGH ? Buffer.concat([label(l, 'sha512'), p384Scalar(l)]) : label(l, 'sha512');
  else seed = suite === HIGH ? Buffer.concat([label(l, 'sha256'), p384Scalar(l)]) : label(l, 'sha256');
  const publicKey = purpose === 'seal' ? R.sealPublicOf(suite, seed) : R.signPublicOf(suite, seed);
  return { label: l, purpose, suite, status, seed, publicKey, kid: R.kid(suite, R.PURPOSE[purpose], publicKey) };
}
const sealHA = mkKey('seal-high-a', 'seal', HIGH, 'primary');
const sealHB = mkKey('seal-high-b', 'seal', HIGH, 'active');
const sealCA = mkKey('seal-cnsa-a', 'seal', CNSA, 'active');
const signHA = mkKey('sign-high-a', 'sign', HIGH, 'primary');
const signHB = mkKey('sign-high-b', 'sign', HIGH, 'active');
const signCA = mkKey('sign-cnsa-a', 'sign', CNSA, 'active');
const ALL = [sealHA, sealHB, sealCA, signHA, signHB, signCA];
const byLabel = Object.fromEntries(ALL.map((k) => [k.label, k]));
const pick = (labels) => labels.map((l) => byLabel[l]);
const keyJson = (k) => ({ label: k.label, purpose: k.purpose, suite: R.SUITE_NAMES[k.suite], status: k.status, kid: hex(k.kid), seed: hex(k.seed), public: hex(k.publicKey) });

// ---------- seal ----------
const SEAL_KS = ['seal-high-a', 'seal-high-b', 'seal-cnsa-a'];
const sealCases = [
  ['high-empty', sealHA, Buffer.alloc(0)],
  ['high-hello', sealHA, Buffer.from('hello, category five', 'utf8')],
  ['high-kib', sealHB, Buffer.concat(Array.from({ length: 32 }, (_, i) => label('pt-high-kib-' + i, 'sha256')))],
  ['cnsa-empty', sealCA, Buffer.alloc(0)],
  ['cnsa-hello', sealCA, Buffer.from('hello, cnsa 2.0', 'utf8')],
];
const sealVectors = sealCases.map(([name, key, pt]) => {
  let enc;
  if (key.suite === HIGH) {
    const eph = crypto.createPrivateKey({ key: p384Scalar('eph-' + name), format: 'raw-private', asymmetricKeyType: 'ec', namedCurve: 'P-384' });
    enc = R.highKemEncaps(key.publicKey, eph);
  } else enc = R.cnsaKemEncaps(key.publicKey);
  const nonce = label('nonce-' + name, 'sha256').subarray(0, 12);
  const { envelope, dek, commitment, header } = R.sealSuite(key, pt, { encapsulation: enc, nonce });
  if (!R.openSuite(pick(SEAL_KS), envelope).equals(pt)) throw new Error('self-check failed ' + name);
  if (envelope.length !== R.sealMinLen(key.suite) + pt.length) throw new Error('length ' + name);
  const inter = { header_sha384: hex(crypto.createHash('sha384').update(header).digest()), dek: hex(dek) };
  if (key.suite === HIGH) Object.assign(inter, { mlkem_shared_secret: hex(enc.ssM), p384_shared_secret: hex(enc.ssE) });
  return {
    name, suite: R.SUITE_NAMES[key.suite], key: key.label, kid: hex(key.kid), plaintext: hex(pt),
    hooks: { kem_ciphertext: hex(enc.ciphertext), shared_secret: hex(enc.sharedSecret), nonce: hex(nonce) },
    intermediates: inter, commitment: hex(commitment), envelope: hex(envelope), text: R.sealText(envelope),
  };
});

const flip = (buf, at, bit = 0x01) => { const b = Buffer.from(buf); b[at] ^= bit; return b; };
const setSuite = (buf, s) => { const b = Buffer.from(buf); b.writeUInt16BE(s, 5); return b; };
const env = (name) => Buffer.from(sealVectors.find((v) => v.name === name).envelope, 'hex');
const sealNeg = [];
for (const [tag, suite, base] of [['high', HIGH, env('high-hello')], ['cnsa', CNSA, env('cnsa-hello')]]) {
  const Hd = R.sealHeaderLen(suite);
  const ctE = 15 + R.MLKEM1024_CT_LEN; // P-384 point offset (PQS-HIGH)
  const cases = [
    ['flip-suite-to-other', setSuite(base, suite === HIGH ? CNSA : HIGH), 'suite rewritten to the other v0.1 suite'],
    ['suite-to-default', setSuite(base, R.SUITE_DEFAULT), 'suite rewritten to PQS-DEFAULT; kid belongs to another suite'],
    ['suite-legacy', setSuite(base, R.SUITE_LEGACY), 'PQS-LEGACY is never valid for open'],
    ['flip-kid', flip(base, 7), 'unknown key'],
    ['flip-kem-mlkem', flip(base, 15 + 100), 'ML-KEM-1024 ciphertext'],
    ['flip-nonce', flip(base, Hd - 1), 'nonce'],
    ['flip-ciphertext', flip(base, Hd), 'aead ciphertext'],
    ['flip-tag', flip(base, base.length - R.COMMIT_LEN - 1), 'aead tag'],
    ['flip-commitment', flip(base, base.length - 1), 'commitment'],
    ['truncated-below-minimum', base.subarray(0, R.sealMinLen(suite) - 1), 'one byte below the suite minimum'],
    ['truncated-one-byte', base.subarray(0, base.length - 1), 'last byte missing'],
    ['extended-one-byte', Buffer.concat([base, Buffer.from([0])]), 'trailing byte appended'],
  ];
  if (suite === HIGH) {
    cases.push(['flip-kem-p384', flip(base, ctE + 20), 'P-384 ephemeral point (off the curve)']);
    cases.push(['p384-hybrid-prefix', (() => { const b = Buffer.from(base); b[ctE] = 0x06 | (b[ctE + 96] & 1); return b; })(), 'valid point in SEC1 hybrid form; only 0x04 is accepted']);
    cases.push(['p384-zero-point', (() => { const b = Buffer.from(base); b.fill(0, ctE, ctE + 97); b[ctE] = 0x04; return b; })(), 'all-zero coordinates']);
    cases.push(['kid-swapped', (() => { const b = R.sealSuite(sealHB, Buffer.from('x'), { nonce: Buffer.alloc(12, 7) }).envelope; sealHA.kid.copy(b, 7); return b; })(), 'sealed to seal-high-b, kid rewritten to seal-high-a']);
  }
  for (const [n, e, reason] of cases) sealNeg.push({ name: `${tag}-${n}`, reason, keyset: SEAL_KS, envelope: hex(e) });
}
sealNeg.push({ name: 'high-wrong-key', reason: 'sealed to seal-high-b; keyset only has seal-high-a', keyset: ['seal-high-a'], envelope: hex(env('high-kib')) });
sealNeg.push({ name: 'high-wrong-purpose', reason: 'keyset holds only sign keys', keyset: ['sign-high-a'], envelope: hex(env('high-hello')) });
for (const v of sealNeg) {
  let threw = false;
  try { R.openSuite(pick(v.keyset), Buffer.from(v.envelope, 'hex')); } catch { threw = true; }
  if (!threw) throw new Error('negative vector opened: ' + v.name);
}

// ---------- sign ----------
const SIGN_KS = ['sign-high-a', 'sign-high-b', 'sign-cnsa-a'];
const signCases = [
  ['high-empty', signHA, Buffer.alloc(0)],
  ['high-hello', signHA, Buffer.from('release v0.1.0 (PQS-HIGH)', 'utf8')],
  ['high-kib', signHB, Buffer.concat(Array.from({ length: 32 }, (_, i) => label('msg-high-kib-' + i, 'sha256')))],
  ['cnsa-empty', signCA, Buffer.alloc(0)],
  ['cnsa-hello', signCA, Buffer.from('release v0.1.0 (PQS-CNSA)', 'utf8')],
];
const signVectors = signCases.map(([name, key, msg]) => {
  const sig = R.signSuite(key, msg);
  R.verifySuite(pick(SIGN_KS), msg, sig);
  if (sig.length !== R.sigLen(key.suite)) throw new Error('sig length ' + name);
  const v = { name, suite: R.SUITE_NAMES[key.suite], key: key.label, kid: hex(key.kid), message: hex(msg), signature: hex(sig), text: R.sigText(sig) };
  if (key.suite === HIGH) v.intermediates = { composite_message: hex(R.composite87Message(sig.subarray(0, R.SIG_HEADER_LEN), msg)) };
  return v;
});
const sv = (name) => signVectors.find((v) => v.name === name);
const signNeg = [];
for (const [tag, suite, v] of [['high', HIGH, sv('high-hello')], ['cnsa', CNSA, sv('cnsa-hello')]]) {
  const s = Buffer.from(v.signature, 'hex');
  const m = Buffer.from(v.message, 'hex');
  const SH = R.SIG_HEADER_LEN;
  const cases = [
    ['flip-message', flip(m, 0), s, 'message edited'],
    ['flip-suite-to-other', m, setSuite(s, suite === HIGH ? CNSA : HIGH), 'suite rewritten'],
    ['suite-to-default', m, setSuite(s, R.SUITE_DEFAULT), 'suite rewritten to PQS-DEFAULT'],
    ['flip-kid', m, flip(s, 7), 'unknown key'],
    ['flip-mldsa', m, flip(s, SH + 10), 'ML-DSA-87 part'],
    ['truncated-one-byte', m, s.subarray(0, s.length - 1), 'last byte missing'],
    ['extended-one-byte', m, Buffer.concat([s, Buffer.from([0])]), 'trailing byte'],
  ];
  if (suite === HIGH) {
    cases.push(['flip-ecdsa', m, flip(s, s.length - 10), 'ECDSA s']);
    cases.push(['ecdsa-zero', m, Buffer.concat([s.subarray(0, s.length - 96), Buffer.alloc(96)]), 'r = s = 0']);
    cases.push(['stripped-classic', m, s.subarray(0, s.length - 96), 'ECDSA half removed']);
    cases.push(['halves-swapped-keys', m, (() => { const o = R.signSuite(signHB, m); return Buffer.concat([s.subarray(0, s.length - 96), o.subarray(o.length - 96)]); })(), 'ECDSA half from another key']);
    cases.push(['kid-swapped', m, (() => { const o = Buffer.from(R.signSuite(signHB, m)); signHA.kid.copy(o, 7); return o; })(), 'signed by sign-high-b, kid rewritten']);
  }
  for (const [n, mm, ss, reason] of cases) signNeg.push({ name: `${tag}-${n}`, reason, keyset: SIGN_KS, message: hex(mm), signature: hex(ss) });
}
signNeg.push({ name: 'high-wrong-key', reason: 'signed by sign-high-b; keyset only has sign-high-a', keyset: ['sign-high-a'], message: sv('high-kib').message, signature: sv('high-kib').signature });
for (const v of signNeg) {
  let threw = false;
  try { R.verifySuite(pick(v.keyset), Buffer.from(v.message, 'hex'), Buffer.from(v.signature, 'hex')); } catch { threw = true; }
  if (!threw) throw new Error('negative sign vector verified: ' + v.name);
}

// ---------- keyset files that every loader must reject ----------
const b64 = R.b64u;
const keyFile = (purpose, key) => ({ pqs_keyset: 0, purpose, keys: [{ kid: key.kid, suite: key.suite, status: 'primary', created: '2026-12-03T16:00:00Z', public: key.public, ...(key.secret ? { secret: key.secret } : {}) }] });
const withSecret = (k, secret) => {
  const s = Buffer.from(secret);
  return { kid: hex(k.kid), suite: R.SUITE_NAMES[k.suite], public: b64(k.publicKey), secret: b64(s) };
};
const hybridPub = (() => { const p = Buffer.from(sealHA.publicKey); const o = R.MLKEM1024_PK_LEN; p[o] = 0x06 | (p[o + 96] & 1); return p; })();
const scalarN = Buffer.concat([sealHA.seed.subarray(0, 64), R.P384_N]);
const scalar0 = Buffer.concat([sealHA.seed.subarray(0, 64), Buffer.alloc(48)]);
const tokHigh = (() => { const seed = label('token-high', 'sha256'); const pk = crypto.createPublicKey(crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' })).export({ format: 'raw-public' }); return { kid: hex(R.kid(HIGH, R.PURPOSE.token, pk)), suite: 'PQS-HIGH', public: b64(pk), secret: b64(seed) }; })();
const keysetNeg = [
  ['high-scalar-equals-n', 'P-384 scalar = n (out of range; some engines would reduce it)', keyFile('seal', withSecret(sealHA, scalarN))],
  ['high-scalar-zero', 'P-384 scalar = 0', keyFile('seal', withSecret(sealHA, scalar0))],
  ['high-public-hybrid-point', 'public P-384 point in SEC1 hybrid form', keyFile('seal', { kid: hex(R.kid(HIGH, R.PURPOSE.seal, hybridPub)), suite: 'PQS-HIGH', public: b64(hybridPub) })],
  ['high-public-wrong-length', 'PQS-HIGH seal public key one byte short', keyFile('seal', { kid: hex(R.kid(HIGH, R.PURPOSE.seal, sealHA.publicKey.subarray(1))), suite: 'PQS-HIGH', public: b64(sealHA.publicKey.subarray(1)) })],
  ['high-suite-on-default-key', 'PQS-DEFAULT-sized key labelled PQS-HIGH', keyFile('seal', { kid: hex(R.kid(HIGH, R.PURPOSE.seal, R.xwingExpand(label('seal-a', 'sha256')).publicKey)), suite: 'PQS-HIGH', public: b64(R.xwingExpand(label('seal-a', 'sha256')).publicKey) })],
  ['cnsa-kid-of-high', 'PQS-CNSA key whose kid was computed with the PQS-HIGH suite id', keyFile('sign', { kid: hex(R.kid(HIGH, R.PURPOSE.sign, signCA.publicKey)), suite: 'PQS-CNSA', public: b64(signCA.publicKey) })],
  ['token-high', 'token keysets are PQS-DEFAULT only in v0.1', keyFile('token', tokHigh)],
].map(([name, reason, keyset]) => ({ name, reason, keyset }));

const out = {
  format: 'pqs-vectors/v0', note: NOTE,
  description: 'PQS-HIGH (0x0002) and PQS-CNSA (0x0003), spec/suites.md §6-§8. keys: seed is the secret (suites.md §8 sizes), public and kid derive from it. seal: open(keyset=seal_keyset) == plaintext, and seal with the test-only hook (hooks.kem_ciphertext, hooks.shared_secret, hooks.nonce) == envelope byte for byte. sign: verify(keyset=sign_keyset) succeeds; signing is randomized, so own output is checked by verifying it. seal_negative / sign_negative must fail with the single open / verify error. keyset_negative: every loader must reject the file.',
  keys: ALL.map(keyJson),
  seal_keyset: SEAL_KS, seal: sealVectors, seal_negative: sealNeg,
  sign_keyset: SIGN_KS, sign: signVectors, sign_negative: signNeg,
  keyset_negative: keysetNeg,
};
fs.writeFileSync(path.join(OUT, 'suites.json'), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote suites.json: ${ALL.length} keys, ${sealVectors.length}+${sealNeg.length} seal, ${signVectors.length}+${signNeg.length} sign, ${keysetNeg.length} keyset negatives`);
