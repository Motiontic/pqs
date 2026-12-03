// pqs.sign: detached PQSG signatures with PQS-DEFAULT composite ML-DSA-65 + Ed25519
// (spec/envelope.md §5, spec/suites.md §3).
import { PQSError, PQSVerifyError } from '../errors.ts';
import { asBytes, b64u, fromB64uOrNull, u16 } from '../internal/bytes.ts';
import type crypto from 'node:crypto';
import { compositeSign, compositeVerify } from '../internal/composite.ts';
import type { CompositePrivate, CompositePublic } from '../internal/composite.ts';
import { composite87Sign, composite87Verify, mldsa87Sign, mldsa87Verify } from '../internal/suites_v01.ts';
import type { Composite87Private, Composite87Public } from '../internal/suites_v01.ts';
import { KID_LEN, MAGIC_SIG, SIG_HEADER_LEN, SIG_TEXT_PREFIX, SUITE_BY_ID, SUITE_IDS, VERSION, sigLen } from '../internal/suite.ts';
import { findKey, privateEngineKey, requirePurpose, verifyEngineKey } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';

/** Sign `message` with the keyset's primary key. Returns the PQSG signature (3388 bytes for PQS-DEFAULT). */
export function sign(keyset: Keyset, message: Uint8Array): Buffer {
  const ks = requirePurpose(keyset, 'sign');
  const msg = asBytes(message, 'message');
  const key = ks.primary;
  const sk = privateEngineKey('sign', key);
  if (!sk) throw new PQSError('pqs: the primary sign key has no secret (public keyset)');
  const header = Buffer.concat([MAGIC_SIG, Buffer.from([VERSION]), u16(SUITE_IDS[key.suite]), Buffer.from(key.kid, 'hex')]);
  if (key.suite === 'PQS-HIGH') return Buffer.concat([header, composite87Sign(sk as Composite87Private, msg, header)]);
  if (key.suite === 'PQS-CNSA') return Buffer.concat([header, mldsa87Sign(sk as crypto.KeyObject, msg, header)]);
  return Buffer.concat([header, compositeSign(sk as CompositePrivate, msg, header)]);
}

/**
 * Verify a PQSG signature (bytes or `pqsg.` text) over `message`. Returns true, or throws the
 * single PQSVerifyError for any failure: wrong keyset purpose, wrong length, magic, version or
 * suite, unknown kid, or either component signature failing. Both halves are always checked.
 */
export function verify(keyset: Keyset, message: Uint8Array, signature: Uint8Array | string): true {
  let ok = false;
  try {
    ok = verifyInner(keyset, message, signature);
  } catch {
    ok = false;
  }
  if (!ok) throw new PQSVerifyError('pqs: verify failed');
  return true;
}

function verifyInner(keyset: Keyset, message: Uint8Array, signature: Uint8Array | string): boolean {
  const ks = requirePurpose(keyset, 'sign');
  const msg = asBytes(message, 'message');
  const sig = typeof signature === 'string' ? fromText(signature) : asBytes(signature, 'signature');
  if (sig.length < SIG_HEADER_LEN) return false;
  if (!sig.subarray(0, 4).equals(MAGIC_SIG) || sig[4] !== VERSION) return false;
  const suite = SUITE_BY_ID.get(sig.readUInt16BE(5));
  if (suite === undefined || sig.length !== sigLen(suite)) return false;
  const header = sig.subarray(0, SIG_HEADER_LEN);
  const key = findKey(ks, header.subarray(7, 7 + KID_LEN));
  if (!key || key.suite !== suite) return false;
  const pk = verifyEngineKey('sign', key);
  const body = sig.subarray(SIG_HEADER_LEN);
  if (suite === 'PQS-HIGH') return composite87Verify(pk as Composite87Public, msg, header, body);
  if (suite === 'PQS-CNSA') return mldsa87Verify(pk as crypto.KeyObject, msg, header, body);
  return compositeVerify(pk as CompositePublic, msg, header, body);
}

/** `pqsg.` || unpadded base64url(signature). */
export function toText(signature: Uint8Array): string {
  return SIG_TEXT_PREFIX + b64u(asBytes(signature, 'signature'));
}

/** Parse the `pqsg.` text form. Strict, like seal.fromText. */
export function fromText(text: string): Buffer {
  if (typeof text !== 'string' || !text.startsWith(SIG_TEXT_PREFIX)) throw new PQSVerifyError('pqs: bad signature text');
  const b = fromB64uOrNull(text.slice(SIG_TEXT_PREFIX.length));
  if (b === null) throw new PQSVerifyError('pqs: bad signature text');
  return b;
}
