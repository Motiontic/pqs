// PQL v0 reference composition — TEST ONLY.
//
// Used to generate and re-check spec/vectors/*.json. It is not an SDK and is never shipped.
// Every primitive comes from node:crypto (OpenSSL >= 3.5); this file only composes them
// exactly as spec/envelope.md, spec/keyset.md, spec/suites.md and spec/tokens.md say.
import crypto from 'node:crypto';

export const MAGIC_SEAL = Buffer.from('PQL1', 'ascii');
export const MAGIC_SIG = Buffer.from('PQLG', 'ascii');
export const VERSION = 0x00;
export const SUITE_DEFAULT = 0x0001;
export const SUITE_LEGACY = 0x00ff;
export const PURPOSE = { seal: 0x01, sign: 0x02, token: 0x03 };

export const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // "\./" || "/^\"
export const XWING_PK_LEN = 1216;
export const XWING_CT_LEN = 1120;
export const MLKEM_PK_LEN = 1184;
export const MLKEM_CT_LEN = 1088;
export const NONCE_LEN = 12;
export const TAG_LEN = 16;
export const COMMIT_LEN = 32;
export const KID_LEN = 8;
export const SEAL_HEADER_LEN = 4 + 1 + 2 + KID_LEN + XWING_CT_LEN + NONCE_LEN; // 1147
export const SEAL_MIN_LEN = SEAL_HEADER_LEN + TAG_LEN + COMMIT_LEN; // 1195

export const MLDSA65_PK_LEN = 1952;
export const MLDSA65_SIG_LEN = 3309;
export const ED25519_PK_LEN = 32;
export const ED25519_SIG_LEN = 64;
export const SIG_HEADER_LEN = 4 + 1 + 2 + KID_LEN; // 15
export const COMPOSITE_SIG_LEN = MLDSA65_SIG_LEN + ED25519_SIG_LEN; // 3373
export const SIG_LEN = SIG_HEADER_LEN + COMPOSITE_SIG_LEN; // 3388

export const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
export const COMPOSITE_LABEL = Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512', 'ascii');

export const HKDF_SALT_SEAL = Buffer.from('PQL1 v0 seal', 'ascii');
export const INFO_DEK = Buffer.from('PQL1 dek', 'ascii');
export const INFO_COMMIT = Buffer.from('PQL1 commit', 'ascii');
export const KID_LABEL = Buffer.from('PQL1 kid', 'ascii');

export class PQLError extends Error {}

const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const sha512 = (b) => crypto.createHash('sha512').update(b).digest();
const sha3_256 = (b) => crypto.createHash('sha3-256').update(b).digest();
const shake256 = (b, n) => crypto.createHash('shake256', { outputLength: n }).update(b).digest();
const hkdf = (ikm, salt, info, n) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, n));

export const b64u = (b) => Buffer.from(b).toString('base64url');
export function fromB64u(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new PQLError('bad base64url');
  const b = Buffer.from(s, 'base64url');
  if (b64u(b) !== s) throw new PQLError('non-canonical base64url');
  return b;
}

// ---------- key ids (spec/keyset.md) ----------
export function kid(suite, purpose, publicKey) {
  return sha256(Buffer.concat([KID_LABEL, u16(suite), Buffer.from([purpose]), publicKey])).subarray(0, KID_LEN);
}

// ---------- X-Wing (spec/suites.md) ----------
const x25519Priv = (sk) => crypto.createPrivateKey({ key: sk, format: 'raw-private', asymmetricKeyType: 'x25519' });
const x25519Pub = (pk) => crypto.createPublicKey({ key: pk, format: 'raw-public', asymmetricKeyType: 'x25519' });
const x25519PubOf = (sk) => crypto.createPublicKey(x25519Priv(sk)).export({ format: 'raw-public' });
const x25519 = (sk, pk) => crypto.diffieHellman({ privateKey: x25519Priv(sk), publicKey: x25519Pub(pk) });

export function xwingExpand(seed) {
  if (seed.length !== 32) throw new PQLError('x-wing seed must be 32 bytes');
  const expanded = shake256(seed, 96);
  const mlkemSeed = expanded.subarray(0, 64);
  const skX = expanded.subarray(64, 96);
  const skM = crypto.createPrivateKey({ key: mlkemSeed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });
  const pkM = crypto.createPublicKey(skM).export({ format: 'raw-public' });
  const pkX = x25519PubOf(skX);
  return { skM, skX, pkM, pkX, publicKey: Buffer.concat([pkM, pkX]) };
}

export function xwingCombiner(ssM, ssX, ctX, pkX) {
  return sha3_256(Buffer.concat([ssM, ssX, ctX, pkX, XWING_LABEL]));
}

// Encapsulate. ML-KEM randomness comes from OpenSSL (no engine exposes derandomized ML-KEM
// encapsulation), so vectors record the result and inject it through the test-only hook.
export function xwingEncaps(publicKey, ekX = crypto.randomBytes(32)) {
  if (publicKey.length !== XWING_PK_LEN) throw new PQLError('bad x-wing public key');
  const pkM = publicKey.subarray(0, MLKEM_PK_LEN);
  const pkX = publicKey.subarray(MLKEM_PK_LEN);
  const kemPub = crypto.createPublicKey({ key: pkM, format: 'raw-public', asymmetricKeyType: 'ml-kem-768' });
  const { sharedKey: ssM, ciphertext: ctM } = crypto.encapsulate(kemPub);
  const ctX = x25519PubOf(ekX);
  const ssX = x25519(ekX, pkX);
  return { ciphertext: Buffer.concat([ctM, ctX]), sharedSecret: xwingCombiner(ssM, ssX, ctX, pkX), ssM, ssX };
}

export function xwingDecaps(seed, ciphertext) {
  if (ciphertext.length !== XWING_CT_LEN) throw new PQLError('bad x-wing ciphertext');
  const { skM, skX, pkX } = xwingExpand(seed);
  const ctM = ciphertext.subarray(0, MLKEM_CT_LEN);
  const ctX = ciphertext.subarray(MLKEM_CT_LEN);
  const ssM = crypto.decapsulate(skM, ctM);
  const ssX = x25519(skX, ctX);
  return { sharedSecret: xwingCombiner(ssM, ssX, ctX, pkX), ssM, ssX };
}

// ---------- seal / open (spec/envelope.md) ----------
export function sealKeys(sharedSecret, header) {
  const th = sha256(header);
  return {
    dek: hkdf(sharedSecret, HKDF_SALT_SEAL, Buffer.concat([INFO_DEK, th]), 32),
    commitment: hkdf(sharedSecret, HKDF_SALT_SEAL, Buffer.concat([INFO_COMMIT, th]), 32),
  };
}

// hooks: { encapsulation: { ciphertext, sharedSecret }, nonce } — TEST ONLY.
export function seal(key, plaintext, hooks = {}) {
  const enc = hooks.encapsulation ?? xwingEncaps(key.publicKey);
  const nonce = hooks.nonce ?? crypto.randomBytes(NONCE_LEN);
  const header = Buffer.concat([MAGIC_SEAL, Buffer.from([VERSION]), u16(SUITE_DEFAULT), key.kid, enc.ciphertext, nonce]);
  const { dek, commitment } = sealKeys(enc.sharedSecret, header);
  const c = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  c.setAAD(header);
  const body = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return { envelope: Buffer.concat([header, body, commitment]), dek, commitment, header };
}

export function parseSeal(envelope) {
  if (envelope.length < SEAL_MIN_LEN) throw new PQLError('truncated');
  if (!envelope.subarray(0, 4).equals(MAGIC_SEAL)) throw new PQLError('bad magic');
  if (envelope[4] !== VERSION) throw new PQLError('unsupported version');
  const suite = envelope.readUInt16BE(5);
  if (suite !== SUITE_DEFAULT) throw new PQLError('unsupported suite');
  let o = 7;
  const k = envelope.subarray(o, (o += KID_LEN));
  const kemCt = envelope.subarray(o, (o += XWING_CT_LEN));
  const nonce = envelope.subarray(o, (o += NONCE_LEN));
  const header = envelope.subarray(0, o);
  const body = envelope.subarray(o, envelope.length - COMMIT_LEN);
  const commitment = envelope.subarray(envelope.length - COMMIT_LEN);
  return { suite, kid: k, kemCt, nonce, header, body, commitment };
}

// keyset: array of { kid, seed, purpose, status }
export function open(keyset, envelope) {
  const p = parseSeal(envelope);
  const key = keyset.find((k) => k.purpose === 'seal' && k.kid.equals(p.kid));
  if (!key) throw new PQLError('unknown key');
  const { sharedSecret } = xwingDecaps(key.seed, p.kemCt);
  const { dek, commitment } = sealKeys(sharedSecret, p.header);
  if (!crypto.timingSafeEqual(commitment, p.commitment)) throw new PQLError('bad commitment');
  const d = crypto.createDecipheriv('aes-256-gcm', dek, p.nonce);
  d.setAAD(p.header);
  d.setAuthTag(p.body.subarray(p.body.length - TAG_LEN));
  try {
    return Buffer.concat([d.update(p.body.subarray(0, p.body.length - TAG_LEN)), d.final()]);
  } catch {
    throw new PQLError('aead failure');
  }
}

export const sealText = (envelope) => 'pql1.' + b64u(envelope);
export function parseSealText(text) {
  if (typeof text !== 'string' || !text.startsWith('pql1.')) throw new PQLError('bad text prefix');
  return fromB64u(text.slice(5));
}

// ---------- composite sign / verify (spec/suites.md, spec/envelope.md) ----------
export function compositeExpand(seed) {
  if (seed.length !== 64) throw new PQLError('composite seed must be 64 bytes');
  const skD = crypto.createPrivateKey({ key: seed.subarray(0, 32), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' });
  const skE = crypto.createPrivateKey({ key: seed.subarray(32), format: 'raw-private', asymmetricKeyType: 'ed25519' });
  const pkD = crypto.createPublicKey(skD).export({ format: 'raw-public' });
  const pkE = crypto.createPublicKey(skE).export({ format: 'raw-public' });
  return { skD, skE, publicKey: Buffer.concat([pkD, pkE]) };
}

export function compositeMessage(ctx, message) {
  if (ctx.length > 255) throw new PQLError('ctx too long');
  return Buffer.concat([COMPOSITE_PREFIX, COMPOSITE_LABEL, Buffer.from([ctx.length]), ctx, sha512(message)]);
}

export function sign(key, message) {
  const { skD, skE } = compositeExpand(key.seed);
  const header = Buffer.concat([MAGIC_SIG, Buffer.from([VERSION]), u16(SUITE_DEFAULT), key.kid]);
  const mp = compositeMessage(header, message);
  const sigD = crypto.sign(null, mp, { key: skD, context: COMPOSITE_LABEL });
  const sigE = crypto.sign(null, mp, skE);
  return Buffer.concat([header, sigD, sigE]);
}

export function verify(keyset, message, signature) {
  if (signature.length !== SIG_LEN) throw new PQLError('bad signature length');
  if (!signature.subarray(0, 4).equals(MAGIC_SIG)) throw new PQLError('bad magic');
  if (signature[4] !== VERSION) throw new PQLError('unsupported version');
  if (signature.readUInt16BE(5) !== SUITE_DEFAULT) throw new PQLError('unsupported suite');
  const header = signature.subarray(0, SIG_HEADER_LEN);
  const k = header.subarray(7);
  const key = keyset.find((x) => x.purpose === 'sign' && x.kid.equals(k));
  if (!key) throw new PQLError('unknown key');
  const pkD = crypto.createPublicKey({ key: key.publicKey.subarray(0, MLDSA65_PK_LEN), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });
  const pkE = crypto.createPublicKey({ key: key.publicKey.subarray(MLDSA65_PK_LEN), format: 'raw-public', asymmetricKeyType: 'ed25519' });
  const mp = compositeMessage(header, message);
  const sigD = signature.subarray(SIG_HEADER_LEN, SIG_HEADER_LEN + MLDSA65_SIG_LEN);
  const sigE = signature.subarray(SIG_HEADER_LEN + MLDSA65_SIG_LEN);
  const okD = crypto.verify(null, mp, { key: pkD, context: COMPOSITE_LABEL }, sigD);
  const okE = crypto.verify(null, mp, pkE, sigE);
  if (!(okD && okE)) throw new PQLError('bad signature');
  return true;
}

export const sigText = (sig) => 'pqlg.' + b64u(sig);
export function parseSigText(text) {
  if (typeof text !== 'string' || !text.startsWith('pqlg.')) throw new PQLError('bad text prefix');
  return fromB64u(text.slice(5));
}

// ---------- tokens (spec/tokens.md) ----------
export function tokenExpand(seed) {
  const sk = crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' });
  return { sk, publicKey: crypto.createPublicKey(sk).export({ format: 'raw-public' }) };
}

export function tokenIssue(key, claims) {
  const header = { alg: 'ML-DSA-65', kid: b64u(key.kid), typ: 'JWT' };
  const input = b64u(Buffer.from(JSON.stringify(header))) + '.' + b64u(Buffer.from(JSON.stringify(claims)));
  const sig = crypto.sign(null, Buffer.from(input, 'ascii'), tokenExpand(key.seed).sk);
  return input + '.' + b64u(sig);
}

const REQUIRED_CLAIMS = ['iss', 'sub', 'aud', 'iat', 'exp', 'jti'];
export const MAX_SKEW = 60;

export function tokenCheck(keyset, token, { now, iss, aud }) {
  if (typeof token !== 'string') throw new PQLError('bad token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new PQLError('bad token shape');
  let header, claims;
  try {
    header = JSON.parse(fromB64u(parts[0]).toString('utf8'));
    claims = JSON.parse(fromB64u(parts[1]).toString('utf8'));
  } catch {
    throw new PQLError('bad token encoding');
  }
  if (header === null || typeof header !== 'object' || header.alg !== 'ML-DSA-65') throw new PQLError('bad alg');
  if (header.crit !== undefined) throw new PQLError('unsupported crit');
  const k = fromB64u(String(header.kid ?? ''));
  const key = keyset.find((x) => x.purpose === 'token' && x.kid.equals(k));
  if (!key) throw new PQLError('unknown key');
  const pk = crypto.createPublicKey({ key: key.publicKey, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });
  const sig = fromB64u(parts[2]);
  if (sig.length !== MLDSA65_SIG_LEN || !crypto.verify(null, Buffer.from(parts[0] + '.' + parts[1], 'ascii'), pk, sig)) {
    throw new PQLError('bad signature');
  }
  if (claims === null || typeof claims !== 'object') throw new PQLError('bad claims');
  for (const c of REQUIRED_CLAIMS) if (claims[c] === undefined) throw new PQLError('missing claim ' + c);
  if (!Number.isInteger(claims.iat) || !Number.isInteger(claims.exp)) throw new PQLError('bad time claims');
  if (claims.iss !== iss) throw new PQLError('bad iss');
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(aud)) throw new PQLError('bad aud');
  if (now >= claims.exp + MAX_SKEW) throw new PQLError('expired');
  if (claims.iat > now + MAX_SKEW) throw new PQLError('issued in the future');
  return claims;
}

// =============================================================================================
// v0.1: PQL-HIGH (0x0002) and PQL-CNSA (0x0003), spec/suites.md §6-§8. Same rules as above:
// every primitive is node:crypto, this file only composes.
export const SUITE_HIGH = 0x0002;
export const SUITE_CNSA = 0x0003;
export const SUITE_NAMES = { 0x0001: 'PQL-DEFAULT', 0x0002: 'PQL-HIGH', 0x0003: 'PQL-CNSA' };
export const P384_N = Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', 'hex');
export const P384_SK_LEN = 48;
export const P384_PK_LEN = 97;
export const P384_SIG_LEN = 96;
export const MLKEM1024_PK_LEN = 1568;
export const MLKEM1024_CT_LEN = 1568;
export const MLDSA87_PK_LEN = 2592;
export const MLDSA87_SIG_LEN = 4627;
export const HIGH_KEM_LABEL = Buffer.from('PQL-HIGH MLKEM1024-P384', 'ascii');
export const COMPOSITE87_LABEL = Buffer.from('COMPSIG-MLDSA87-ECDSA-P384-SHA512', 'ascii');

// Per-suite sizes (spec/suites.md §8).
export const SIZES = {
  [SUITE_DEFAULT]: { sealSecret: 32, sealPublic: XWING_PK_LEN, kemCt: XWING_CT_LEN, signSecret: 64, signPublic: MLDSA65_PK_LEN + ED25519_PK_LEN, sigBody: COMPOSITE_SIG_LEN },
  [SUITE_HIGH]: { sealSecret: 64 + P384_SK_LEN, sealPublic: MLKEM1024_PK_LEN + P384_PK_LEN, kemCt: MLKEM1024_CT_LEN + P384_PK_LEN, signSecret: 32 + P384_SK_LEN, signPublic: MLDSA87_PK_LEN + P384_PK_LEN, sigBody: MLDSA87_SIG_LEN + P384_SIG_LEN },
  [SUITE_CNSA]: { sealSecret: 64, sealPublic: MLKEM1024_PK_LEN, kemCt: MLKEM1024_CT_LEN, signSecret: 32, signPublic: MLDSA87_PK_LEN, sigBody: MLDSA87_SIG_LEN },
};
export const sealHeaderLen = (suite) => 4 + 1 + 2 + KID_LEN + SIZES[suite].kemCt + NONCE_LEN;
export const sealMinLen = (suite) => sealHeaderLen(suite) + TAG_LEN + COMMIT_LEN;
export const sigLen = (suite) => SIG_HEADER_LEN + SIZES[suite].sigBody;

const sha384 = (b) => crypto.createHash('sha384').update(b).digest();
const hkdf384 = (ikm, salt, info, n) => Buffer.from(crypto.hkdfSync('sha384', ikm, salt, info, n));

// ---------- P-384 (spec/suites.md §6.1) ----------
export function p384CheckScalar(sk) {
  if (sk.length !== P384_SK_LEN || sk.every((x) => x === 0) || Buffer.compare(sk, P384_N) >= 0) throw new PQLError('bad p-384 scalar');
}
export function p384Private(sk) {
  p384CheckScalar(sk);
  return crypto.createPrivateKey({ key: sk, format: 'raw-private', asymmetricKeyType: 'ec', namedCurve: 'P-384' });
}
export function p384Public(pk) {
  if (pk.length !== P384_PK_LEN || pk[0] !== 0x04) throw new PQLError('bad p-384 point');
  return crypto.createPublicKey({ key: pk, format: 'raw-public', asymmetricKeyType: 'ec', namedCurve: 'P-384' });
}
const p384PubBytes = (k) => crypto.createPublicKey(k).export({ format: 'raw-public' });

// ---------- PQL-HIGH KEM: ML-KEM-1024 + P-384 (§6.2) ----------
export function highKemExpand(secret) {
  if (secret.length !== SIZES[SUITE_HIGH].sealSecret) throw new PQLError('bad high seal secret');
  const skM = crypto.createPrivateKey({ key: secret.subarray(0, 64), format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' });
  const skE = p384Private(secret.subarray(64));
  const pkM = crypto.createPublicKey(skM).export({ format: 'raw-public' });
  const pkE = p384PubBytes(skE);
  return { skM, skE, pkM, pkE, publicKey: Buffer.concat([pkM, pkE]) };
}
export const highCombiner = (ssM, ssE, ctE, pkE) => sha3_256(Buffer.concat([ssM, ssE, ctE, pkE, HIGH_KEM_LABEL]));
export function highKemEncaps(publicKey, ephemeral = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey) {
  if (publicKey.length !== SIZES[SUITE_HIGH].sealPublic) throw new PQLError('bad high public key');
  const pkM = publicKey.subarray(0, MLKEM1024_PK_LEN);
  const pkE = publicKey.subarray(MLKEM1024_PK_LEN);
  const kemPub = crypto.createPublicKey({ key: pkM, format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' });
  const { sharedKey: ssM, ciphertext: ctM } = crypto.encapsulate(kemPub);
  const ctE = p384PubBytes(ephemeral);
  const ssE = crypto.diffieHellman({ privateKey: ephemeral, publicKey: p384Public(pkE) });
  return { ciphertext: Buffer.concat([ctM, ctE]), sharedSecret: highCombiner(ssM, ssE, ctE, pkE), ssM, ssE };
}
export function highKemDecaps(secret, ciphertext) {
  if (ciphertext.length !== SIZES[SUITE_HIGH].kemCt) throw new PQLError('bad high kem ciphertext');
  const { skM, skE, pkE } = highKemExpand(secret);
  const ctM = ciphertext.subarray(0, MLKEM1024_CT_LEN);
  const ctE = ciphertext.subarray(MLKEM1024_CT_LEN);
  const ssM = crypto.decapsulate(skM, ctM);
  const ssE = crypto.diffieHellman({ privateKey: skE, publicKey: p384Public(ctE) });
  return { sharedSecret: highCombiner(ssM, ssE, ctE, pkE), ssM, ssE };
}

// ---------- PQL-CNSA KEM: ML-KEM-1024 (§7.1) ----------
export function cnsaKemExpand(secret) {
  if (secret.length !== 64) throw new PQLError('bad cnsa seal secret');
  const skM = crypto.createPrivateKey({ key: secret, format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' });
  return { skM, publicKey: crypto.createPublicKey(skM).export({ format: 'raw-public' }) };
}
export function cnsaKemEncaps(publicKey) {
  if (publicKey.length !== MLKEM1024_PK_LEN) throw new PQLError('bad cnsa public key');
  const kemPub = crypto.createPublicKey({ key: publicKey, format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' });
  const { sharedKey, ciphertext } = crypto.encapsulate(kemPub);
  return { ciphertext, sharedSecret: sharedKey };
}
export function cnsaKemDecaps(secret, ciphertext) {
  if (ciphertext.length !== MLKEM1024_CT_LEN) throw new PQLError('bad cnsa kem ciphertext');
  return { sharedSecret: crypto.decapsulate(cnsaKemExpand(secret).skM, ciphertext) };
}

// ---------- suite-generic seal / open ----------
export function sealPublicOf(suite, secret) {
  if (suite === SUITE_DEFAULT) return xwingExpand(secret).publicKey;
  if (suite === SUITE_HIGH) return highKemExpand(secret).publicKey;
  if (suite === SUITE_CNSA) return cnsaKemExpand(secret).publicKey;
  throw new PQLError('unsupported suite');
}
export function sealKeysFor(suite, sharedSecret, header) {
  if (suite === SUITE_DEFAULT) return sealKeys(sharedSecret, header);
  const th = sha384(header);
  return {
    th,
    dek: hkdf384(sharedSecret, HKDF_SALT_SEAL, Buffer.concat([INFO_DEK, th]), 32),
    commitment: hkdf384(sharedSecret, HKDF_SALT_SEAL, Buffer.concat([INFO_COMMIT, th]), 32),
  };
}
function kemEncaps(suite, publicKey) {
  if (suite === SUITE_DEFAULT) return xwingEncaps(publicKey);
  if (suite === SUITE_HIGH) return highKemEncaps(publicKey);
  return cnsaKemEncaps(publicKey);
}
function kemDecaps(suite, secret, ct) {
  if (suite === SUITE_DEFAULT) return xwingDecaps(secret, ct);
  if (suite === SUITE_HIGH) return highKemDecaps(secret, ct);
  return cnsaKemDecaps(secret, ct);
}

// key: { suite (id), kid, publicKey, seed (= secret) }; hooks as seal() above. TEST ONLY.
export function sealSuite(key, plaintext, hooks = {}) {
  const enc = hooks.encapsulation ?? kemEncaps(key.suite, key.publicKey);
  const nonce = hooks.nonce ?? crypto.randomBytes(NONCE_LEN);
  const header = Buffer.concat([MAGIC_SEAL, Buffer.from([VERSION]), u16(key.suite), key.kid, enc.ciphertext, nonce]);
  const { dek, commitment } = sealKeysFor(key.suite, enc.sharedSecret, header);
  const c = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  c.setAAD(header);
  const body = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return { envelope: Buffer.concat([header, body, commitment]), dek, commitment, header };
}

export function parseSealSuite(envelope) {
  if (envelope.length < 7) throw new PQLError('truncated');
  if (!envelope.subarray(0, 4).equals(MAGIC_SEAL)) throw new PQLError('bad magic');
  if (envelope[4] !== VERSION) throw new PQLError('unsupported version');
  const suite = envelope.readUInt16BE(5);
  if (!SIZES[suite]) throw new PQLError('unsupported suite');
  if (envelope.length < sealMinLen(suite)) throw new PQLError('truncated');
  let o = 7;
  const k = envelope.subarray(o, (o += KID_LEN));
  const kemCt = envelope.subarray(o, (o += SIZES[suite].kemCt));
  const nonce = envelope.subarray(o, (o += NONCE_LEN));
  return { suite, kid: k, kemCt, nonce, header: envelope.subarray(0, o), body: envelope.subarray(o, envelope.length - COMMIT_LEN), commitment: envelope.subarray(envelope.length - COMMIT_LEN) };
}

// keyset: array of { kid, seed, purpose, suite }
export function openSuite(keyset, envelope) {
  const p = parseSealSuite(envelope);
  const key = keyset.find((k) => k.purpose === 'seal' && k.kid.equals(p.kid));
  if (!key) throw new PQLError('unknown key');
  if (key.suite !== p.suite) throw new PQLError('key suite mismatch');
  const { sharedSecret } = kemDecaps(p.suite, key.seed, p.kemCt);
  const { dek, commitment } = sealKeysFor(p.suite, sharedSecret, p.header);
  if (!crypto.timingSafeEqual(commitment, p.commitment)) throw new PQLError('bad commitment');
  const d = crypto.createDecipheriv('aes-256-gcm', dek, p.nonce);
  d.setAAD(p.header);
  d.setAuthTag(p.body.subarray(p.body.length - TAG_LEN));
  try {
    return Buffer.concat([d.update(p.body.subarray(0, p.body.length - TAG_LEN)), d.final()]);
  } catch {
    throw new PQLError('aead failure');
  }
}

// ---------- PQL-HIGH sign: composite ML-DSA-87 + ECDSA-P384-SHA512 (§6.3) ----------
export function composite87Expand(secret) {
  if (secret.length !== SIZES[SUITE_HIGH].signSecret) throw new PQLError('bad high sign secret');
  const skD = crypto.createPrivateKey({ key: secret.subarray(0, 32), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' });
  const skE = p384Private(secret.subarray(32));
  const pkD = crypto.createPublicKey(skD).export({ format: 'raw-public' });
  return { skD, skE, publicKey: Buffer.concat([pkD, p384PubBytes(skE)]) };
}
export function composite87Message(ctx, message) {
  if (ctx.length > 255) throw new PQLError('ctx too long');
  return Buffer.concat([COMPOSITE_PREFIX, COMPOSITE87_LABEL, Buffer.from([ctx.length]), ctx, sha512(message)]);
}
export function cnsaSignExpand(secret) {
  if (secret.length !== 32) throw new PQLError('bad cnsa sign secret');
  const sk = crypto.createPrivateKey({ key: secret, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' });
  return { sk, publicKey: crypto.createPublicKey(sk).export({ format: 'raw-public' }) };
}
export function signPublicOf(suite, secret) {
  if (suite === SUITE_DEFAULT) return compositeExpand(secret).publicKey;
  if (suite === SUITE_HIGH) return composite87Expand(secret).publicKey;
  if (suite === SUITE_CNSA) return cnsaSignExpand(secret).publicKey;
  throw new PQLError('unsupported suite');
}

export function signSuite(key, message) {
  if (key.suite === SUITE_DEFAULT) return sign(key, message);
  const header = Buffer.concat([MAGIC_SIG, Buffer.from([VERSION]), u16(key.suite), key.kid]);
  if (key.suite === SUITE_HIGH) {
    const { skD, skE } = composite87Expand(key.seed);
    const mp = composite87Message(header, message);
    const sigD = crypto.sign(null, mp, { key: skD, context: COMPOSITE87_LABEL });
    const sigE = crypto.sign('sha512', mp, { key: skE, dsaEncoding: 'ieee-p1363' });
    return Buffer.concat([header, sigD, sigE]);
  }
  const { sk } = cnsaSignExpand(key.seed);
  return Buffer.concat([header, crypto.sign(null, message, { key: sk, context: header })]);
}

export function verifySuite(keyset, message, signature) {
  if (signature.length < SIG_HEADER_LEN) throw new PQLError('bad signature length');
  if (!signature.subarray(0, 4).equals(MAGIC_SIG)) throw new PQLError('bad magic');
  if (signature[4] !== VERSION) throw new PQLError('unsupported version');
  const suite = signature.readUInt16BE(5);
  if (!SIZES[suite]) throw new PQLError('unsupported suite');
  if (signature.length !== sigLen(suite)) throw new PQLError('bad signature length');
  const header = signature.subarray(0, SIG_HEADER_LEN);
  const key = keyset.find((x) => x.purpose === 'sign' && x.kid.equals(header.subarray(7)));
  if (!key) throw new PQLError('unknown key');
  if (key.suite !== suite) throw new PQLError('key suite mismatch');
  if (suite === SUITE_DEFAULT) return verify(keyset, message, signature);
  const body = signature.subarray(SIG_HEADER_LEN);
  if (suite === SUITE_HIGH) {
    const pkD = crypto.createPublicKey({ key: key.publicKey.subarray(0, MLDSA87_PK_LEN), format: 'raw-public', asymmetricKeyType: 'ml-dsa-87' });
    const pkE = p384Public(key.publicKey.subarray(MLDSA87_PK_LEN));
    const mp = composite87Message(header, message);
    const okD = crypto.verify(null, mp, { key: pkD, context: COMPOSITE87_LABEL }, body.subarray(0, MLDSA87_SIG_LEN));
    const okE = crypto.verify('sha512', mp, { key: pkE, dsaEncoding: 'ieee-p1363' }, body.subarray(MLDSA87_SIG_LEN));
    if (!(okD && okE)) throw new PQLError('bad signature');
    return true;
  }
  const pk = crypto.createPublicKey({ key: key.publicKey, format: 'raw-public', asymmetricKeyType: 'ml-dsa-87' });
  if (!crypto.verify(null, message, { key: pk, context: header }, body)) throw new PQLError('bad signature');
  return true;
}
