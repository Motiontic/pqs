// X-Wing hybrid KEM (ML-KEM-768 + X25519), composed exactly as spec/suites.md §2.
// Every primitive (SHAKE256, ML-KEM-768, X25519, SHA3-256) is node:crypto; this file only composes.
// Not exported from the package entry point.
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';
import { sha3_256, shake256 } from './bytes.ts';
import { MLKEM768_CT_LEN, MLKEM768_PK_LEN, XWING_CT_LEN, XWING_PK_LEN, XWING_SEED_LEN } from './suite.ts';

export const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // "\./" || "/^\"

export interface XWingPrivate {
  skM: crypto.KeyObject; // ML-KEM-768 private key
  skX: crypto.KeyObject; // X25519 private key
  pkX: Buffer; // X25519 public key (32)
  publicKey: Buffer; // pk_M || pk_X (1216)
}

export interface Encapsulation {
  ciphertext: Buffer; // ct_M || ct_X (1120)
  sharedSecret: Buffer; // 32
}

const x25519Public = (pk: Uint8Array) =>
  crypto.createPublicKey({ key: Buffer.from(pk), format: 'raw-public', asymmetricKeyType: 'x25519' } as never);
const rawPublic = (k: crypto.KeyObject): Buffer => k.export({ format: 'raw-public' } as never) as Buffer;

/** KeyGen(seed): expand the 32-byte seed and derive both component keys. */
export function xwingFromSeed(seed: Uint8Array): XWingPrivate {
  if (seed.length !== XWING_SEED_LEN) throw new PQLError('pql: x-wing seed must be 32 bytes');
  const expanded = shake256(seed, 96);
  let skM: crypto.KeyObject;
  let skX: crypto.KeyObject;
  try {
    skM = crypto.createPrivateKey({
      key: expanded.subarray(0, 64), // d || z, FIPS 203 64-byte seed
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    } as never);
    // The engine copies the key bytes, so the expansion is cleared right after import.
    skX = crypto.createPrivateKey({ key: expanded.subarray(64, 96), format: 'raw-private', asymmetricKeyType: 'x25519' } as never);
  } finally {
    expanded.fill(0);
  }
  const pkM = rawPublic(crypto.createPublicKey(skM));
  const pkX = rawPublic(crypto.createPublicKey(skX));
  return { skM, skX, pkX, publicKey: Buffer.concat([pkM, pkX]) };
}

export function xwingCombiner(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Buffer {
  const input = Buffer.concat([ssM, ssX, ctX, pkX, XWING_LABEL]);
  try {
    return sha3_256(input);
  } finally {
    input.fill(0); // holds both component shared secrets
  }
}

/** Encaps(pk). Randomness comes from the engine (ML-KEM) and node:crypto's CSPRNG (X25519). */
export function xwingEncaps(publicKey: Uint8Array): Encapsulation {
  if (publicKey.length !== XWING_PK_LEN) throw new PQLError('pql: bad x-wing public key');
  const pk = Buffer.from(publicKey);
  const pkM = pk.subarray(0, MLKEM768_PK_LEN);
  const pkX = pk.subarray(MLKEM768_PK_LEN);
  const kemPub = crypto.createPublicKey({ key: pkM, format: 'raw-public', asymmetricKeyType: 'ml-kem-768' } as never);
  const { sharedKey: ssM, ciphertext: ctM } = (crypto as unknown as {
    encapsulate(k: crypto.KeyObject): { sharedKey: Buffer; ciphertext: Buffer };
  }).encapsulate(kemPub);
  const ek = crypto.generateKeyPairSync('x25519');
  const ctX = rawPublic(ek.publicKey);
  try {
    const ssX = crypto.diffieHellman({ privateKey: ek.privateKey, publicKey: x25519Public(pkX) });
    try {
      return { ciphertext: Buffer.concat([ctM, ctX]), sharedSecret: xwingCombiner(ssM, ssX, ctX, pkX) };
    } finally {
      ssX.fill(0);
    }
  } finally {
    ssM.fill(0);
  }
}

/** Decaps(sk, ct). ML-KEM decapsulation uses implicit rejection; X25519 may throw on a low-order point. */
export function xwingDecaps(sk: XWingPrivate, ciphertext: Uint8Array): Buffer {
  if (ciphertext.length !== XWING_CT_LEN) throw new PQLError('pql: bad x-wing ciphertext');
  const ct = Buffer.from(ciphertext);
  const ctM = ct.subarray(0, MLKEM768_CT_LEN);
  const ctX = ct.subarray(MLKEM768_CT_LEN);
  const ssM = (crypto as unknown as { decapsulate(k: crypto.KeyObject, c: Buffer): Buffer }).decapsulate(sk.skM, ctM);
  try {
    const ssX = crypto.diffieHellman({ privateKey: sk.skX, publicKey: x25519Public(ctX) });
    try {
      return xwingCombiner(ssM, ssX, ctX, sk.pkX);
    } finally {
      ssX.fill(0);
    }
  } finally {
    ssM.fill(0);
  }
}
