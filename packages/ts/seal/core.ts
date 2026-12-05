// PQL1 envelope construction (spec/envelope.md §2). Not exported from the package entry point:
// package.json "exports" exposes only ".", so this file is reachable from the SDK's own modules
// and tests, never from an application.
//
// sealWith() is the TEST-ONLY HOOK of spec/envelope.md §6: it takes the encapsulation and nonce
// as arguments instead of drawing them. Production seal() (seal/index.ts) always passes a fresh
// X-Wing encapsulation and a fresh random nonce; no global or environment state is read.
import crypto from 'node:crypto';
import { hkdfSha256, sha256, u16 } from '../internal/bytes.ts';
import type { Encapsulation } from '../internal/xwing.ts';
import { MAGIC_SEAL, NONCE_LEN, SIZES, SUITE_IDS, VERSION, KID_LEN } from '../internal/suite.ts';
import type { SuiteName } from '../internal/suite.ts';
import { PQLError } from '../errors.ts';

const SALT = Buffer.from('PQL1 v0 seal', 'ascii');
const INFO_DEK = Buffer.from('PQL1 dek', 'ascii');
const INFO_COMMIT = Buffer.from('PQL1 commit', 'ascii');

/**
 * dek and commitment from the KEM shared secret and the whole header. PQL-DEFAULT uses SHA-256;
 * PQL-HIGH and PQL-CNSA use SHA-384 for the header hash and both HKDFs (spec/envelope.md §2).
 */
export function sealKeys(sharedSecret: Uint8Array, header: Uint8Array, suite: SuiteName = 'PQL-DEFAULT'): { dek: Buffer; commitment: Buffer } {
  if (suite !== 'PQL-DEFAULT') {
    const th = crypto.createHash('sha384').update(header).digest();
    const h = (info: Buffer) => Buffer.from(crypto.hkdfSync('sha384', sharedSecret, SALT, Buffer.concat([info, th]), 32));
    return { dek: h(INFO_DEK), commitment: h(INFO_COMMIT) };
  }
  const th = sha256(header);
  return {
    dek: hkdfSha256(sharedSecret, SALT, Buffer.concat([INFO_DEK, th]), 32),
    commitment: hkdfSha256(sharedSecret, SALT, Buffer.concat([INFO_COMMIT, th]), 32),
  };
}

export function sealWith(kid: Uint8Array, plaintext: Uint8Array, enc: Encapsulation, nonce: Uint8Array, suite: SuiteName = 'PQL-DEFAULT'): Buffer {
  if (kid.length !== KID_LEN || enc.ciphertext.length !== SIZES[suite].kemCt || enc.sharedSecret.length !== 32 || nonce.length !== NONCE_LEN) {
    throw new PQLError('pql: bad seal inputs');
  }
  const header = Buffer.concat([MAGIC_SEAL, Buffer.from([VERSION]), u16(SUITE_IDS[suite]), kid, enc.ciphertext, nonce]);
  const { dek, commitment } = sealKeys(enc.sharedSecret, header, suite);
  try {
    const c = crypto.createCipheriv('aes-256-gcm', dek, nonce);
    c.setAAD(header);
    const body = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
    return Buffer.concat([header, body, commitment]);
  } finally {
    dek.fill(0);
  }
}
