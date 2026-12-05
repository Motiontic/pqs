// pql.seal: seal / open with PQL-DEFAULT (X-Wing + AES-256-GCM + key commitment), spec/envelope.md.
import crypto from 'node:crypto';
import { PQLError, PQLOpenError } from '../errors.ts';
import { asBytes, b64u, fromB64uOrNull } from '../internal/bytes.ts';
import { MAX_PLAINTEXT, MAX_SEAL_TEXT } from '../internal/limits.ts';
import { xwingDecaps, xwingEncaps } from '../internal/xwing.ts';
import type { Encapsulation, XWingPrivate } from '../internal/xwing.ts';
import { cnsaKemDecaps, cnsaKemEncaps, highKemDecaps, highKemEncaps } from '../internal/suites_v01.ts';
import type { CnsaKemPrivate, HighKemPrivate } from '../internal/suites_v01.ts';
import {
  COMMIT_LEN, KID_LEN, MAGIC_SEAL, NONCE_LEN, SEAL_TEXT_PREFIX, SIZES, SUITE_BY_ID, TAG_LEN, VERSION, sealHeaderLen, sealMinLen,
} from '../internal/suite.ts';
import type { SuiteName } from '../internal/suite.ts';
import { findKey, privateEngineKey, requirePurpose } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';
import { openRefusal, requireSealSuite } from '../fips/internal.ts';

// Every KEM operation of the SDK goes through encaps/decaps (seal, open, and through them
// sealBatch, stream and rotate), so FIPS mode is enforced here as well as up front.

function encaps(suite: SuiteName, publicKey: Buffer): Encapsulation {
  requireSealSuite(suite);
  if (suite === 'PQL-HIGH') return highKemEncaps(publicKey);
  if (suite === 'PQL-CNSA') return cnsaKemEncaps(publicKey);
  return xwingEncaps(publicKey);
}
function decaps(suite: SuiteName, sk: object, ct: Buffer): Buffer {
  requireSealSuite(suite);
  if (suite === 'PQL-HIGH') return highKemDecaps(sk as HighKemPrivate, ct);
  if (suite === 'PQL-CNSA') return cnsaKemDecaps(sk as CnsaKemPrivate, ct);
  return xwingDecaps(sk as XWingPrivate, ct);
}
import { sealKeys, sealWith } from './core.ts';

export { MAX_PLAINTEXT, MAX_SEAL_TEXT };

/**
 * Seal `plaintext` to the keyset's primary key. Works with a public (encrypt-only) seal keyset.
 * Returns the binary PQL1 envelope; use toText() for the `pql1.` text form.
 */
export function seal(keyset: Keyset, plaintext: Uint8Array): Buffer {
  const ks = requirePurpose(keyset, 'seal');
  const pt = asBytes(plaintext, 'plaintext');
  if (pt.length > MAX_PLAINTEXT) throw new PQLError(`pql: plaintext is longer than ${MAX_PLAINTEXT} bytes; use pql.stream`);
  const key = ks.primary;
  requireSealSuite(key.suite);
  const enc = encaps(key.suite, key.publicKey);
  try {
    return sealWith(Buffer.from(key.kid, 'hex'), pt, enc, crypto.randomBytes(NONCE_LEN), key.suite);
  } finally {
    enc.sharedSecret.fill(0);
  }
}

/**
 * Open a PQL1 envelope (bytes or `pql1.` text). Fails closed: any failure (wrong keyset purpose,
 * truncation, bad magic/version/suite, unknown kid, missing secret, bad commitment, bad tag)
 * throws the single PQLOpenError and returns no plaintext. In FIPS mode an envelope of a suite
 * other than PQL-CNSA is refused with a PQLOpenError naming FIPS mode.
 */
export function open(keyset: Keyset, envelope: Uint8Array | string): Buffer {
  try {
    return openInner(keyset, envelope);
  } catch (e) {
    throw openRefusal(e) ?? new PQLOpenError('pql: open failed');
  }
}

function fail(): never {
  throw new PQLError('open');
}

function openInner(keyset: Keyset, envelope: Uint8Array | string): Buffer {
  const ks = requirePurpose(keyset, 'seal');
  const env = typeof envelope === 'string' ? fromText(envelope) : asBytes(envelope, 'envelope');
  // 1. length  2. magic/version  3. suite (and the suite's minimum and maximum length)
  if (env.length < 7) fail();
  if (!env.subarray(0, 4).equals(MAGIC_SEAL) || env[4] !== VERSION) fail();
  const suite = SUITE_BY_ID.get(env.readUInt16BE(5));
  if (suite === undefined) fail();
  requireSealSuite(suite);
  if (env.length < sealMinLen(suite) || env.length > sealMinLen(suite) + MAX_PLAINTEXT) fail();
  const headerLen = sealHeaderLen(suite);
  let o = 7;
  const kid = env.subarray(o, (o += KID_LEN));
  const kemCt = env.subarray(o, (o += SIZES[suite].kemCt));
  const nonce = env.subarray(o, (o += NONCE_LEN));
  const header = env.subarray(0, headerLen);
  const aead = env.subarray(headerLen, env.length - COMMIT_LEN);
  const commitment = env.subarray(env.length - COMMIT_LEN);
  // 4. kid lookup among seal keys (any status); the key must carry the envelope's suite
  const key = findKey(ks, kid);
  if (!key || key.suite !== suite) fail();
  const sk = privateEngineKey('seal', key);
  if (!sk) fail();
  // 5. decapsulate, derive dek + commitment from the header
  const ss = decaps(suite, sk, kemCt);
  let keys: { dek: Buffer; commitment: Buffer };
  try {
    keys = sealKeys(ss, header, suite);
  } finally {
    ss.fill(0);
  }
  const { dek, commitment: expected } = keys;
  try {
    // 6. commitment, constant time, before decryption
    if (!crypto.timingSafeEqual(expected, commitment)) fail();
    // 7. AES-256-GCM; plaintext is returned only after final() verified the tag
    const d = crypto.createDecipheriv('aes-256-gcm', dek, nonce);
    d.setAAD(header);
    d.setAuthTag(aead.subarray(aead.length - TAG_LEN));
    const head = d.update(aead.subarray(0, aead.length - TAG_LEN));
    try {
      d.final();
    } catch {
      head.fill(0);
      fail();
    }
    return head;
  } finally {
    dek.fill(0);
  }
}

/** `pql1.` || unpadded base64url(envelope) (spec/envelope.md §4). */
export function toText(envelope: Uint8Array): string {
  return SEAL_TEXT_PREFIX + b64u(asBytes(envelope, 'envelope'));
}

/**
 * Parse the `pql1.` text form. Strict: exact lowercase prefix, canonical unpadded base64url, at
 * most MAX_SEAL_TEXT characters (checked before decoding).
 */
export function fromText(text: string): Buffer {
  if (typeof text !== 'string' || text.length > MAX_SEAL_TEXT || !text.startsWith(SEAL_TEXT_PREFIX)) throw new PQLOpenError('pql: bad envelope text');
  const b = fromB64uOrNull(text.slice(SEAL_TEXT_PREFIX.length));
  if (b === null) throw new PQLOpenError('pql: bad envelope text');
  return b;
}
