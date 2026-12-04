// Generate spec/vectors/*.json — TEST ONLY.
//
//   node spec/vectors/ref/generate.mjs --write
//
// Key seeds are fixed (derived from public labels), so keys and key ids are reproducible.
// ML-KEM encapsulation and ML-DSA signing use engine randomness (no engine exposes a
// derandomized API), so a regeneration changes ciphertexts and signatures: the committed
// files are the vectors, and `check.mjs` (run by `make vectors`) re-verifies them.
// Do not regenerate casually: any change to committed vectors is a wire-format change.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as R from './pql-ref.mjs';

if (!process.argv.includes('--write')) {
  console.error('refusing to overwrite committed vectors without --write');
  process.exit(2);
}

const OUT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const hex = (b) => Buffer.from(b).toString('hex');
const fixed = (label, n) => crypto.createHash(n === 64 ? 'sha512' : 'sha256').update('PQL1 test vector seed ' + label).digest();
const NOTE = 'TEST ONLY. Public, deterministic test keys derived from fixed labels. Never use outside tests.';

// ---------- keys ----------
function sealKey(label, status) {
  const seed = fixed(label, 32);
  const { publicKey, pkM, pkX } = R.xwingExpand(seed);
  return { label, purpose: 'seal', suite: 'PQL-DEFAULT', status, seed, publicKey, pkM, pkX, kid: R.kid(R.SUITE_DEFAULT, R.PURPOSE.seal, publicKey) };
}
function signKey(label, status) {
  const seed = fixed(label, 64);
  const { publicKey } = R.compositeExpand(seed);
  return { label, purpose: 'sign', suite: 'PQL-DEFAULT', status, seed, publicKey, kid: R.kid(R.SUITE_DEFAULT, R.PURPOSE.sign, publicKey) };
}
function tokenKey(label, status) {
  const seed = fixed(label, 32);
  const { publicKey } = R.tokenExpand(seed);
  return { label, purpose: 'token', suite: 'PQL-DEFAULT', status, seed, publicKey, kid: R.kid(R.SUITE_DEFAULT, R.PURPOSE.token, publicKey) };
}
const sealA = sealKey('seal-a', 'primary');
const sealB = sealKey('seal-b', 'active');
const signA = signKey('sign-a', 'primary');
const signB = signKey('sign-b', 'active');
const tokA = tokenKey('token-a', 'primary');
const keyJson = (k) => ({
  label: k.label, purpose: k.purpose, suite: k.suite, status: k.status,
  kid: hex(k.kid), seed: hex(k.seed), public: hex(k.publicKey),
  ...(k.pkX ? { intermediates: { mlkem_seed: hex(crypto.createHash('shake256', { outputLength: 96 }).update(k.seed).digest().subarray(0, 64)), mlkem_pk: hex(k.pkM), x25519_sk: hex(crypto.createHash('shake256', { outputLength: 96 }).update(k.seed).digest().subarray(64)), x25519_pk: hex(k.pkX) } } : {}),
});
const write = (name, obj) => fs.writeFileSync(path.join(OUT, name), JSON.stringify(obj, null, 2) + '\n');

write('keys.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'Test keys. seed is the secret key seed (spec/keyset.md); public and kid are derived from it.',
  keys: [sealA, sealB, signA, signB, tokA].map(keyJson),
});

// ---------- seal / open ----------
const plaintexts = [
  ['empty', Buffer.alloc(0)],
  ['one-byte', Buffer.from([0x2a])],
  ['hello', Buffer.from('hello, post-quantum world', 'utf8')],
  ['block-boundary-32', Buffer.from(fixed('pt-32', 32))],
  ['kib', Buffer.concat(Array.from({ length: 32 }, (_, i) => fixed('pt-kib-' + i, 32)))],
];
const sealVectors = [];
for (const [i, [name, pt]] of plaintexts.entries()) {
  const key = i === plaintexts.length - 1 ? sealB : sealA;
  const enc = R.xwingEncaps(key.publicKey, fixed('ekx-' + name, 32));
  const nonce = fixed('nonce-' + name, 32).subarray(0, 12);
  const { envelope, dek, commitment, header } = R.seal(key, pt, { encapsulation: enc, nonce });
  if (!R.open([sealA, sealB], envelope).equals(pt)) throw new Error('self-check failed');
  sealVectors.push({
    name, key: key.label, kid: hex(key.kid), plaintext: hex(pt),
    hooks: { kem_ciphertext: hex(enc.ciphertext), shared_secret: hex(enc.sharedSecret), nonce: hex(nonce) },
    intermediates: { mlkem_shared_secret: hex(enc.ssM), x25519_shared_secret: hex(enc.ssX), header_sha256: hex(crypto.createHash('sha256').update(header).digest()), dek: hex(dek) },
    commitment: hex(commitment), envelope: hex(envelope), text: R.sealText(envelope),
  });
}
write('seal.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'Positive seal/open vectors. open(keyset=[seal-a, seal-b], envelope) == plaintext. seal(key, plaintext) with the test-only hook set to hooks.{kem_ciphertext, shared_secret, nonce} == envelope byte for byte.',
  keyset: ['seal-a', 'seal-b'], vectors: sealVectors,
});

// ---------- seal negatives ----------
const base = Buffer.from(sealVectors[2].envelope, 'hex'); // "hello" under seal-a
const H = R.SEAL_HEADER_LEN;
const flip = (buf, at, bit = 0x01) => { const b = Buffer.from(buf); b[at] ^= bit; return b; };
const setSuite = (buf, s) => { const b = Buffer.from(buf); b.writeUInt16BE(s, 5); return b; };
const sealNeg = [
  ['flip-magic', flip(base, 0), 'magic'],
  ['flip-version', flip(base, 4), 'version'],
  ['flip-suite', flip(base, 6, 0x02), 'suite'],
  ['flip-kid', flip(base, 7), 'unknown key'],
  ['flip-kem-mlkem', flip(base, 7 + 8 + 100), 'kem ciphertext (ML-KEM half)'],
  ['flip-kem-x25519', flip(base, 7 + 8 + R.MLKEM_CT_LEN + 5), 'kem ciphertext (X25519 half)'],
  ['flip-nonce', flip(base, H - 1), 'nonce (header is AAD and feeds the KDF)'],
  ['flip-ciphertext', flip(base, H), 'aead ciphertext'],
  ['flip-tag', flip(base, base.length - R.COMMIT_LEN - 1), 'aead tag'],
  ['flip-commitment', flip(base, base.length - 1), 'commitment'],
  ['wrong-suite-legacy', setSuite(base, R.SUITE_LEGACY), 'PQL-LEGACY is never valid for open'],
  ['wrong-suite-unknown', setSuite(base, 0x0002), 'unassigned suite id'],
  ['wrong-version', (() => { const b = Buffer.from(base); b[4] = 0x01; return b; })(), 'unknown version'],
  ['truncated-empty', Buffer.alloc(0), 'empty'],
  ['truncated-magic', base.subarray(0, 4), 'magic only'],
  ['truncated-header', base.subarray(0, H - 1), 'inside header'],
  ['truncated-no-commitment', base.subarray(0, base.length - R.COMMIT_LEN), 'commitment missing'],
  ['truncated-one-byte', base.subarray(0, base.length - 1), 'last byte missing'],
  ['truncated-below-minimum', base.subarray(0, R.SEAL_MIN_LEN - 1), 'one byte below minimum length'],
  ['extended-one-byte', Buffer.concat([base, Buffer.from([0])]), 'trailing byte appended'],
  ['kid-swapped', (() => { const b = R.seal(sealB, Buffer.from('x'), { nonce: Buffer.alloc(12, 7) }).envelope; sealA.kid.copy(b, 7); return b; })(), 'sealed to seal-b, kid rewritten to seal-a'],
];
// Wrong key: sealed to seal-b, opened with a keyset holding only seal-a.
const wrongKey = Buffer.from(sealVectors[sealVectors.length - 1].envelope, 'hex');
const sealNegVectors = sealNeg.map(([name, env, reason]) => ({ name, reason, keyset: ['seal-a', 'seal-b'], envelope: hex(env) }));
sealNegVectors.push({ name: 'wrong-key', reason: 'sealed to seal-b; keyset only has seal-a', keyset: ['seal-a'], envelope: hex(wrongKey) });
sealNegVectors.push({ name: 'wrong-purpose', reason: 'keyset holds only a sign key (sign-a); open must refuse keys whose purpose is not seal', keyset: ['sign-a'], envelope: hex(base) });
const textNeg = [
  ['text-bad-prefix', 'pql2.' + R.b64u(base), 'prefix'],
  ['text-uppercase-prefix', 'PQL1.' + R.b64u(base), 'prefix is case sensitive'],
  ['text-padded', 'pql1.' + base.toString('base64'), 'standard base64 with padding'],
  ['text-bad-char', 'pql1.' + R.b64u(base).slice(0, -1) + '!', 'character outside base64url'],
  ['text-whitespace', 'pql1. ' + R.b64u(base), 'whitespace'],
];
for (const [name, text, reason] of textNeg) sealNegVectors.push({ name, reason, keyset: ['seal-a', 'seal-b'], text });
for (const v of sealNegVectors) {
  let threw = false;
  try {
    const env = v.text !== undefined ? R.parseSealText(v.text) : Buffer.from(v.envelope, 'hex');
    const ks = [sealA, sealB, signA].filter((k) => v.keyset.includes(k.label));
    R.open(ks, env);
  } catch { threw = true; }
  if (!threw) throw new Error('negative vector opened: ' + v.name);
}
write('seal-negative.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'Every vector must fail open with the single open error and release no plaintext. text vectors go through the text-form parser first.',
  vectors: sealNegVectors,
});

// ---------- sign / verify ----------
const messages = [
  ['empty', Buffer.alloc(0)],
  ['hello', Buffer.from('release v0.1.0 sha256=…', 'utf8')],
  ['kib', Buffer.concat(Array.from({ length: 32 }, (_, i) => fixed('msg-kib-' + i, 32)))],
];
const signVectors = messages.map(([name, msg], i) => {
  const key = i === 2 ? signB : signA;
  const sig = R.sign(key, msg);
  R.verify([signA, signB], msg, sig);
  const header = sig.subarray(0, R.SIG_HEADER_LEN);
  return {
    name, key: key.label, kid: hex(key.kid), message: hex(msg),
    intermediates: { composite_message: hex(R.compositeMessage(header, msg)) },
    signature: hex(sig), text: R.sigText(sig),
  };
});
write('sign.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'Positive sign/verify vectors. verify(keyset=[sign-a, sign-b], message, signature) succeeds. ML-DSA signing is hedged, so sign(key, message) is checked by verifying its output, not by byte equality; intermediates.composite_message must match exactly.',
  keyset: ['sign-a', 'sign-b'], vectors: signVectors,
});

const sbase = Buffer.from(signVectors[1].signature, 'hex');
const smsg = Buffer.from(signVectors[1].message, 'hex');
const SH = R.SIG_HEADER_LEN;
const signNeg = [
  ['flip-message', smsg.length ? flip(smsg, 0) : smsg, sbase, 'message edited'],
  ['flip-magic', smsg, flip(sbase, 0), 'magic'],
  ['flip-version', smsg, flip(sbase, 4), 'version'],
  ['flip-kid', smsg, flip(sbase, 7), 'unknown key'],
  ['flip-mldsa', smsg, flip(sbase, SH + 10), 'ML-DSA-65 half'],
  ['flip-ed25519', smsg, flip(sbase, sbase.length - 10), 'Ed25519 half'],
  ['wrong-suite-legacy', smsg, setSuite(sbase, R.SUITE_LEGACY), 'PQL-LEGACY never verifies here'],
  ['wrong-suite-unknown', smsg, setSuite(sbase, 0x0002), 'unassigned suite id'],
  ['stripped-classic', smsg, sbase.subarray(0, sbase.length - R.ED25519_SIG_LEN), 'Ed25519 half removed'],
  ['stripped-pq', smsg, Buffer.concat([sbase.subarray(0, SH), sbase.subarray(SH + R.MLDSA65_SIG_LEN)]), 'ML-DSA half removed'],
  ['truncated-empty', smsg, Buffer.alloc(0), 'empty'],
  ['truncated-header', smsg, sbase.subarray(0, SH - 1), 'inside header'],
  ['truncated-one-byte', smsg, sbase.subarray(0, sbase.length - 1), 'last byte missing'],
  ['extended-one-byte', smsg, Buffer.concat([sbase, Buffer.from([0])]), 'trailing byte'],
  ['halves-swapped-keys', smsg, (() => { const o = R.sign(signB, smsg); return Buffer.concat([sbase.subarray(0, SH + R.MLDSA65_SIG_LEN), o.subarray(SH + R.MLDSA65_SIG_LEN)]); })(), 'Ed25519 half from another key'],
  ['kid-swapped', smsg, (() => { const o = Buffer.from(R.sign(signB, smsg)); signA.kid.copy(o, 7); return o; })(), 'signed by sign-b, kid rewritten to sign-a'],
];
const signNegVectors = signNeg.map(([name, m, s, reason]) => ({ name, reason, keyset: ['sign-a', 'sign-b'], message: hex(m), signature: hex(s) }));
signNegVectors.push({ name: 'wrong-key', reason: 'signed by sign-b; keyset only has sign-a', keyset: ['sign-a'], message: signVectors[2].message, signature: signVectors[2].signature });
for (const v of signNegVectors) {
  let threw = false;
  try { R.verify([signA, signB].filter((k) => v.keyset.includes(k.label)), Buffer.from(v.message, 'hex'), Buffer.from(v.signature, 'hex')); } catch { threw = true; }
  if (!threw) throw new Error('negative sign vector verified: ' + v.name);
}
write('sign-negative.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'Every vector must fail verify with the single verify error.',
  vectors: signNegVectors,
});

// ---------- tokens ----------
const NOW = 1798761600; // 2027-01-01T00:00:00Z
const claims = { iss: 'https://login.example.test', sub: 'user-123', aud: 'api.example.test', iat: NOW - 30, exp: NOW + 900, jti: 'vector-jti-1' };
const tok = R.tokenIssue(tokA, claims);
const opts = { now: NOW, iss: claims.iss, aud: claims.aud };
R.tokenCheck([tokA], tok, opts);
const [th, tp, ts] = tok.split('.');
const j = (o) => R.b64u(Buffer.from(JSON.stringify(o)));
const tokenNeg = [
  ['alg-none', j({ alg: 'none', kid: R.b64u(tokA.kid), typ: 'JWT' }) + '.' + tp + '.', 'alg none', opts],
  ['alg-rs256', j({ alg: 'RS256', kid: R.b64u(tokA.kid), typ: 'JWT' }) + '.' + tp + '.' + ts, 'classic alg never accepted by tokens.check', opts],
  ['payload-edited', th + '.' + j({ ...claims, sub: 'admin' }) + '.' + ts, 'claims edited', opts],
  ['signature-truncated', th + '.' + tp + '.' + ts.slice(0, -8), 'signature truncated', opts],
  ['signature-flipped', th + '.' + tp + '.' + R.b64u(flip(R.fromB64u(ts), 5)), 'signature bit flip', opts],
  ['unknown-kid', j({ alg: 'ML-DSA-65', kid: R.b64u(Buffer.alloc(8)), typ: 'JWT' }) + '.' + tp + '.' + ts, 'kid not in keyset', opts],
  ['expired', tok, 'checked at exp + 60s', { ...opts, now: claims.exp + R.MAX_SKEW }],
  ['wrong-audience', tok, 'aud mismatch', { ...opts, aud: 'other.example.test' }],
  ['wrong-issuer', tok, 'iss mismatch', { ...opts, iss: 'https://evil.example.test' }],
  ['two-parts', th + '.' + tp, 'not three parts', opts],
];
const tokenNegVectors = tokenNeg.map(([name, token, reason, o]) => ({ name, reason, token, now: o.now, iss: o.iss, aud: o.aud }));
for (const v of tokenNegVectors) {
  let threw = false;
  try { R.tokenCheck([tokA], v.token, v); } catch { threw = true; }
  if (!threw) throw new Error('negative token vector passed: ' + v.name);
}
write('tokens.json', {
  format: 'pql-vectors/v0', note: NOTE,
  description: 'tokens.check(keyset=[token-a], token, {now, iss, aud}). valid returns claims; every negative fails. ML-DSA signing is hedged: tokens.issue output is checked by tokens.check, not byte equality.',
  keyset: ['token-a'],
  valid: [{ name: 'valid', token: tok, now: NOW, iss: claims.iss, aud: claims.aud, claims }],
  negative: tokenNegVectors,
});
console.log('wrote vectors to', OUT);
