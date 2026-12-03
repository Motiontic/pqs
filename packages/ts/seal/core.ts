// PQS1 envelope construction (spec/envelope.md §2). Not exported from the package entry point:
// package.json "exports" exposes only ".", so this file is reachable from the SDK's own modules
// and tests, never from an application.
//
// sealWith() is the TEST-ONLY HOOK of spec/envelope.md §6: it takes the encapsulation and nonce
// as arguments instead of drawing them. Production seal() (seal/index.ts) always passes a fresh
// X-Wing encapsulation and a fresh random nonce; no global or environment state is read.
import crypto from 'node:crypto';
import { hkdfSha256, sha256, u16 } from '../internal/bytes.ts';
import type { Encapsulation } from '../internal/xwing.ts';
import { MAGIC_SEAL, NONCE_LEN, SUITE_DEFAULT, VERSION, XWING_CT_LEN, KID_LEN } from '../internal/suite.ts';
import { PQSError } from '../errors.ts';

const SALT = Buffer.from('PQS1 v0 seal', 'ascii');
const INFO_DEK = Buffer.from('PQS1 dek', 'ascii');
const INFO_COMMIT = Buffer.from('PQS1 commit', 'ascii');

/** dek and commitment from the X-Wing shared secret and the whole header. */
export function sealKeys(sharedSecret: Uint8Array, header: Uint8Array): { dek: Buffer; commitment: Buffer } {
  const th = sha256(header);
  return {
    dek: hkdfSha256(sharedSecret, SALT, Buffer.concat([INFO_DEK, th]), 32),
    commitment: hkdfSha256(sharedSecret, SALT, Buffer.concat([INFO_COMMIT, th]), 32),
  };
}

export function sealWith(kid: Uint8Array, plaintext: Uint8Array, enc: Encapsulation, nonce: Uint8Array): Buffer {
  if (kid.length !== KID_LEN || enc.ciphertext.length !== XWING_CT_LEN || enc.sharedSecret.length !== 32 || nonce.length !== NONCE_LEN) {
    throw new PQSError('pqs: bad seal inputs');
  }
  const header = Buffer.concat([MAGIC_SEAL, Buffer.from([VERSION]), u16(SUITE_DEFAULT), kid, enc.ciphertext, nonce]);
  const { dek, commitment } = sealKeys(enc.sharedSecret, header);
  const c = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  c.setAAD(header);
  const body = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  dek.fill(0);
  return Buffer.concat([header, body, commitment]);
}
