// pqs.sign: detached PQSG signatures with PQS-DEFAULT composite ML-DSA-65 + Ed25519
// (spec/envelope.md §5, spec/suites.md §3).
import { PQSError, PQSVerifyError } from '../errors.ts';
import { asBytes, b64u, fromB64uOrNull, u16 } from '../internal/bytes.ts';
import { compositeSign, compositeVerify } from '../internal/composite.ts';
import type { CompositePrivate, CompositePublic } from '../internal/composite.ts';
import { KID_LEN, MAGIC_SIG, SIG_HEADER_LEN, SIG_LEN, SIG_TEXT_PREFIX, SUITE_DEFAULT, VERSION } from '../internal/suite.ts';
import { findKey, privateEngineKey, requirePurpose, verifyEngineKey } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';

/** Sign `message` with the keyset's primary key. Returns the 3388-byte PQSG signature. */
export function sign(keyset: Keyset, message: Uint8Array): Buffer {
  const ks = requirePurpose(keyset, 'sign');
  const msg = asBytes(message, 'message');
  const key = ks.primary;
  const sk = privateEngineKey('sign', key) as CompositePrivate | undefined;
  if (!sk) throw new PQSError('pqs: the primary sign key has no secret (public keyset)');
  const header = Buffer.concat([MAGIC_SIG, Buffer.from([VERSION]), u16(SUITE_DEFAULT), Buffer.from(key.kid, 'hex')]);
  return Buffer.concat([header, compositeSign(sk, msg, header)]);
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
  if (sig.length !== SIG_LEN) return false;
  if (!sig.subarray(0, 4).equals(MAGIC_SIG) || sig[4] !== VERSION) return false;
  if (sig.readUInt16BE(5) !== SUITE_DEFAULT) return false;
  const header = sig.subarray(0, SIG_HEADER_LEN);
  const key = findKey(ks, header.subarray(7, 7 + KID_LEN));
  if (!key) return false;
  const pk = verifyEngineKey('sign', key) as CompositePublic;
  return compositeVerify(pk, msg, header, sig.subarray(SIG_HEADER_LEN));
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
