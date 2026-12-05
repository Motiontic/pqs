// Composite ML-DSA-65 + Ed25519 (id-MLDSA65-Ed25519-SHA512, RFC 10073), composed exactly as
// spec/suites.md §3. ML-DSA-65, Ed25519 and SHA-512 are node:crypto; this file only composes.
// Not exported from the package entry point.
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';
import { sha512 } from './bytes.ts';
import { COMPOSITE_PK_LEN, COMPOSITE_SEED_LEN, ED25519_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN } from './suite.ts';

export const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
export const COMPOSITE_LABEL = Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512', 'ascii');

export interface CompositePrivate {
  skD: crypto.KeyObject; // ML-DSA-65
  skE: crypto.KeyObject; // Ed25519
  publicKey: Buffer; // pk_D || pk_E (1984)
}
export interface CompositePublic {
  pkD: crypto.KeyObject;
  pkE: crypto.KeyObject;
}

const rawPublic = (k: crypto.KeyObject): Buffer => k.export({ format: 'raw-public' } as never) as Buffer;

export function mldsa65FromSeed(seed: Uint8Array): crypto.KeyObject {
  if (seed.length !== MLDSA65_SEED_LEN) throw new PQLError('pql: ml-dsa-65 seed must be 32 bytes');
  const s = Buffer.from(seed);
  try {
    return crypto.createPrivateKey({ key: s, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' } as never);
  } finally {
    s.fill(0); // our copy; the engine keeps its own
  }
}
export function mldsa65Public(pk: Uint8Array): crypto.KeyObject {
  if (pk.length !== MLDSA65_PK_LEN) throw new PQLError('pql: bad ml-dsa-65 public key');
  return crypto.createPublicKey({ key: Buffer.from(pk), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' } as never);
}
export const publicBytes = (sk: crypto.KeyObject): Buffer => rawPublic(crypto.createPublicKey(sk));

export function compositeFromSeed(seed: Uint8Array): CompositePrivate {
  if (seed.length !== COMPOSITE_SEED_LEN) throw new PQLError('pql: composite seed must be 64 bytes');
  const s = Buffer.from(seed);
  let skD: crypto.KeyObject;
  let skE: crypto.KeyObject;
  try {
    skD = mldsa65FromSeed(s.subarray(0, 32));
    skE = crypto.createPrivateKey({ key: s.subarray(32), format: 'raw-private', asymmetricKeyType: 'ed25519' } as never);
  } finally {
    s.fill(0);
  }
  return { skD, skE, publicKey: Buffer.concat([publicBytes(skD), publicBytes(skE)]) };
}

// The Ed25519 public keys of small order (libsodium's blocklist: canonical and non-canonical
// encodings), compared with the sign bit cleared. Engines disagree on whether to accept them, so
// PQL refuses them itself and every SDK gives the same answer. A table compare, not curve math.
const ED25519_SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
].map((h) => Buffer.from(h, 'hex'));

/** True if a 32-byte Ed25519 public key has small order (public data: no constant time needed). */
export function ed25519SmallOrder(pk: Uint8Array): boolean {
  const k = Buffer.from(pk);
  k[31] &= 0x7f;
  return ED25519_SMALL_ORDER.some((b) => b.equals(k));
}

export function compositePublic(publicKey: Uint8Array): CompositePublic {
  if (publicKey.length !== COMPOSITE_PK_LEN) throw new PQLError('pql: bad composite public key');
  const pk = Buffer.from(publicKey);
  if (ed25519SmallOrder(pk.subarray(MLDSA65_PK_LEN))) throw new PQLError('pql: Ed25519 public key has small order');
  return {
    pkD: mldsa65Public(pk.subarray(0, MLDSA65_PK_LEN)),
    pkE: crypto.createPublicKey({ key: pk.subarray(MLDSA65_PK_LEN), format: 'raw-public', asymmetricKeyType: 'ed25519' } as never),
  };
}

/** M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M) */
export function compositeMessage(ctx: Uint8Array, message: Uint8Array): Buffer {
  if (ctx.length > 255) throw new PQLError('pql: composite ctx too long');
  return Buffer.concat([COMPOSITE_PREFIX, COMPOSITE_LABEL, Buffer.from([ctx.length]), ctx, sha512(message)]);
}

/** Returns sig_D || sig_E (3373 bytes). */
export function compositeSign(sk: CompositePrivate, message: Uint8Array, ctx: Uint8Array): Buffer {
  const mp = compositeMessage(ctx, message);
  const sigD = crypto.sign(null, mp, { key: sk.skD, context: COMPOSITE_LABEL } as never);
  const sigE = crypto.sign(null, mp, sk.skE);
  return Buffer.concat([sigD, sigE]);
}

/** Both components are always evaluated; valid only if both verify. Never throws. */
export function compositeVerify(pk: CompositePublic, message: Uint8Array, ctx: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== MLDSA65_SIG_LEN + ED25519_SIG_LEN) return false;
  const s = Buffer.from(sig);
  const mp = compositeMessage(ctx, message);
  let okD = false;
  let okE = false;
  try {
    okD = crypto.verify(null, mp, { key: pk.pkD, context: COMPOSITE_LABEL } as never, s.subarray(0, MLDSA65_SIG_LEN));
  } catch {
    okD = false;
  }
  try {
    okE = crypto.verify(null, mp, pk.pkE, s.subarray(MLDSA65_SIG_LEN));
  } catch {
    okE = false;
  }
  return okD && okE;
}
