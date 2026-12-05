// PQL-HIGH and PQL-CNSA compositions (spec/suites.md §6-§7). Every primitive (ML-KEM-1024,
// ML-DSA-87, P-384 ECDH/ECDSA, SHA3-256, SHA-512) is node:crypto; this file only composes.
// Not exported from the package entry point.
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';
import { sha3_256, sha512 } from './bytes.ts';
import type { Encapsulation } from './xwing.ts';
import { COMPOSITE_PREFIX } from './composite.ts';
import {
  MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM_SEED_LEN, P384_PK_LEN, P384_SIG_LEN, P384_SK_LEN, SIZES,
} from './suite.ts';

export const HIGH_KEM_LABEL = Buffer.from('PQL-HIGH MLKEM1024-P384', 'ascii');
export const COMPOSITE87_LABEL = Buffer.from('COMPSIG-MLDSA87-ECDSA-P384-SHA512', 'ascii');
const P384_N = Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', 'hex');

const rawPublic = (k: crypto.KeyObject): Buffer => k.export({ format: 'raw-public' } as never) as Buffer;

// ---------- P-384 encodings (§6.1) ----------
/** Range check on the bytes (1 <= d < n): OpenSSL would silently reduce an out-of-range scalar. */
export function p384Private(sk: Uint8Array): crypto.KeyObject {
  const d = Buffer.from(sk);
  try {
    if (d.length !== P384_SK_LEN || d.every((x) => x === 0) || Buffer.compare(d, P384_N) >= 0) throw new PQLError('pql: bad p-384 private key');
    return crypto.createPrivateKey({ key: d, format: 'raw-private', asymmetricKeyType: 'ec', namedCurve: 'P-384' } as never);
  } finally {
    d.fill(0); // our copy; the engine keeps its own
  }
}
/** Uncompressed SEC1 only (first byte 0x04); OpenSSL would also accept the hybrid 0x06/0x07 form. */
export function p384Public(pk: Uint8Array): crypto.KeyObject {
  if (pk.length !== P384_PK_LEN || pk[0] !== 0x04) throw new PQLError('pql: bad p-384 public key');
  return crypto.createPublicKey({ key: Buffer.from(pk), format: 'raw-public', asymmetricKeyType: 'ec', namedCurve: 'P-384' } as never);
}

// ---------- KEMs ----------
export interface HighKemPrivate {
  skM: crypto.KeyObject;
  skE: crypto.KeyObject;
  pkE: Buffer;
  publicKey: Buffer;
}
export function highKemFromSecret(secret: Uint8Array): HighKemPrivate {
  if (secret.length !== SIZES['PQL-HIGH'].secret.seal) throw new PQLError('pql: bad PQL-HIGH seal secret');
  const s = Buffer.from(secret);
  let skM: crypto.KeyObject;
  let skE: crypto.KeyObject;
  try {
    skM = crypto.createPrivateKey({ key: s.subarray(0, MLKEM_SEED_LEN), format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' } as never);
    skE = p384Private(s.subarray(MLKEM_SEED_LEN));
  } finally {
    s.fill(0);
  }
  const pkE = rawPublic(crypto.createPublicKey(skE));
  return { skM, skE, pkE, publicKey: Buffer.concat([rawPublic(crypto.createPublicKey(skM)), pkE]) };
}
function highCombiner(ssM: Uint8Array, ssE: Uint8Array, ctE: Uint8Array, pkE: Uint8Array): Buffer {
  const input = Buffer.concat([ssM, ssE, ctE, pkE, HIGH_KEM_LABEL]);
  try {
    return sha3_256(input);
  } finally {
    input.fill(0); // holds both component shared secrets
  }
}

type KemApi = { encapsulate(k: crypto.KeyObject): { sharedKey: Buffer; ciphertext: Buffer }; decapsulate(k: crypto.KeyObject, c: Buffer): Buffer };
const kem = crypto as unknown as KemApi;
const mlkem1024Public = (pk: Uint8Array) =>
  crypto.createPublicKey({ key: Buffer.from(pk), format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' } as never);

export function highKemEncaps(publicKey: Uint8Array): Encapsulation {
  if (publicKey.length !== SIZES['PQL-HIGH'].public.seal) throw new PQLError('pql: bad PQL-HIGH public key');
  const pk = Buffer.from(publicKey);
  const pkE = pk.subarray(MLKEM1024_PK_LEN);
  const { sharedKey: ssM, ciphertext: ctM } = kem.encapsulate(mlkem1024Public(pk.subarray(0, MLKEM1024_PK_LEN)));
  try {
    const eph = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const ctE = rawPublic(eph.publicKey);
    const ssE = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: p384Public(pkE) });
    try {
      return { ciphertext: Buffer.concat([ctM, ctE]), sharedSecret: highCombiner(ssM, ssE, ctE, pkE) };
    } finally {
      ssE.fill(0);
    }
  } finally {
    ssM.fill(0);
  }
}
export function highKemDecaps(sk: HighKemPrivate, ciphertext: Uint8Array): Buffer {
  if (ciphertext.length !== SIZES['PQL-HIGH'].kemCt) throw new PQLError('pql: bad PQL-HIGH kem ciphertext');
  const ct = Buffer.from(ciphertext);
  const ctE = ct.subarray(MLKEM1024_CT_LEN);
  const ssM = kem.decapsulate(sk.skM, ct.subarray(0, MLKEM1024_CT_LEN));
  try {
    const ssE = crypto.diffieHellman({ privateKey: sk.skE, publicKey: p384Public(ctE) });
    try {
      return highCombiner(ssM, ssE, ctE, sk.pkE);
    } finally {
      ssE.fill(0);
    }
  } finally {
    ssM.fill(0);
  }
}

export interface CnsaKemPrivate {
  skM: crypto.KeyObject;
  publicKey: Buffer;
}
export function cnsaKemFromSecret(secret: Uint8Array): CnsaKemPrivate {
  if (secret.length !== SIZES['PQL-CNSA'].secret.seal) throw new PQLError('pql: bad PQL-CNSA seal secret');
  const s = Buffer.from(secret);
  let skM: crypto.KeyObject;
  try {
    skM = crypto.createPrivateKey({ key: s, format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' } as never);
  } finally {
    s.fill(0);
  }
  return { skM, publicKey: rawPublic(crypto.createPublicKey(skM)) };
}
export function cnsaKemEncaps(publicKey: Uint8Array): Encapsulation {
  if (publicKey.length !== MLKEM1024_PK_LEN) throw new PQLError('pql: bad PQL-CNSA public key');
  const { sharedKey, ciphertext } = kem.encapsulate(mlkem1024Public(publicKey));
  return { ciphertext, sharedSecret: sharedKey };
}
export function cnsaKemDecaps(sk: CnsaKemPrivate, ciphertext: Uint8Array): Buffer {
  if (ciphertext.length !== MLKEM1024_CT_LEN) throw new PQLError('pql: bad PQL-CNSA kem ciphertext');
  return kem.decapsulate(sk.skM, Buffer.from(ciphertext));
}

// ---------- signatures ----------
export const mldsa87FromSeed = (seed: Uint8Array): crypto.KeyObject => {
  if (seed.length !== 32) throw new PQLError('pql: ml-dsa-87 seed must be 32 bytes');
  const s = Buffer.from(seed);
  try {
    return crypto.createPrivateKey({ key: s, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' } as never);
  } finally {
    s.fill(0);
  }
};
export const mldsa87Public = (pk: Uint8Array): crypto.KeyObject => {
  if (pk.length !== MLDSA87_PK_LEN) throw new PQLError('pql: bad ml-dsa-87 public key');
  return crypto.createPublicKey({ key: Buffer.from(pk), format: 'raw-public', asymmetricKeyType: 'ml-dsa-87' } as never);
};

export interface Composite87Private {
  skD: crypto.KeyObject;
  skE: crypto.KeyObject;
  publicKey: Buffer;
}
export interface Composite87Public {
  pkD: crypto.KeyObject;
  pkE: crypto.KeyObject;
}
export function composite87FromSecret(secret: Uint8Array): Composite87Private {
  if (secret.length !== SIZES['PQL-HIGH'].secret.sign) throw new PQLError('pql: bad PQL-HIGH sign secret');
  const s = Buffer.from(secret);
  let skD: crypto.KeyObject;
  let skE: crypto.KeyObject;
  try {
    skD = mldsa87FromSeed(s.subarray(0, 32));
    skE = p384Private(s.subarray(32));
  } finally {
    s.fill(0);
  }
  return { skD, skE, publicKey: Buffer.concat([rawPublic(crypto.createPublicKey(skD)), rawPublic(crypto.createPublicKey(skE))]) };
}
export function composite87Public(publicKey: Uint8Array): Composite87Public {
  if (publicKey.length !== SIZES['PQL-HIGH'].public.sign) throw new PQLError('pql: bad PQL-HIGH sign public key');
  const pk = Buffer.from(publicKey);
  return { pkD: mldsa87Public(pk.subarray(0, MLDSA87_PK_LEN)), pkE: p384Public(pk.subarray(MLDSA87_PK_LEN)) };
}
export function composite87Message(ctx: Uint8Array, message: Uint8Array): Buffer {
  if (ctx.length > 255) throw new PQLError('pql: composite ctx too long');
  return Buffer.concat([COMPOSITE_PREFIX, COMPOSITE87_LABEL, Buffer.from([ctx.length]), ctx, sha512(message)]);
}
export function composite87Sign(sk: Composite87Private, message: Uint8Array, ctx: Uint8Array): Buffer {
  const mp = composite87Message(ctx, message);
  const sigD = crypto.sign(null, mp, { key: sk.skD, context: COMPOSITE87_LABEL } as never);
  const sigE = crypto.sign('sha512', mp, { key: sk.skE, dsaEncoding: 'ieee-p1363' });
  return Buffer.concat([sigD, sigE]);
}
/** Both halves always evaluated; never throws. */
export function composite87Verify(pk: Composite87Public, message: Uint8Array, ctx: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== MLDSA87_SIG_LEN + P384_SIG_LEN) return false;
  const s = Buffer.from(sig);
  const mp = composite87Message(ctx, message);
  let okD = false;
  let okE = false;
  try {
    okD = crypto.verify(null, mp, { key: pk.pkD, context: COMPOSITE87_LABEL } as never, s.subarray(0, MLDSA87_SIG_LEN));
  } catch {
    okD = false;
  }
  try {
    okE = crypto.verify('sha512', mp, { key: pk.pkE, dsaEncoding: 'ieee-p1363' }, s.subarray(MLDSA87_SIG_LEN));
  } catch {
    okE = false;
  }
  return okD && okE;
}
export function mldsa87Sign(sk: crypto.KeyObject, message: Uint8Array, ctx: Uint8Array): Buffer {
  return crypto.sign(null, Buffer.from(message), { key: sk, context: Buffer.from(ctx) } as never);
}
export function mldsa87Verify(pk: crypto.KeyObject, message: Uint8Array, ctx: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== MLDSA87_SIG_LEN) return false;
  try {
    return crypto.verify(null, Buffer.from(message), { key: pk, context: Buffer.from(ctx) } as never, Buffer.from(sig));
  } catch {
    return false;
  }
}
