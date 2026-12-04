// Byte helpers and the strict base64url codec shared by every module (spec/envelope.md §4).
// Not exported from the package entry point.
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';

export const u8 = (n: number): Buffer => Buffer.from([n & 0xff]);
export function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}

export const sha256 = (b: Uint8Array): Buffer => crypto.createHash('sha256').update(b).digest();
export const sha512 = (b: Uint8Array): Buffer => crypto.createHash('sha512').update(b).digest();
export const sha3_256 = (b: Uint8Array): Buffer => crypto.createHash('sha3-256').update(b).digest();
export const shake256 = (b: Uint8Array, n: number): Buffer =>
  crypto.createHash('shake256', { outputLength: n }).update(b).digest();
export const hkdfSha256 = (ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, n: number): Buffer =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, n));

/** Copy-free view of any Uint8Array as a Buffer. Throws on anything that is not bytes. */
export function asBytes(x: unknown, what: string): Buffer {
  if (Buffer.isBuffer(x)) return x;
  if (x instanceof Uint8Array) return Buffer.from(x.buffer, x.byteOffset, x.byteLength);
  throw new PQLError(`pql: ${what} must be a Uint8Array`);
}

export const b64u = (b: Uint8Array): string => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('base64url');

const B64U_RE = /^[A-Za-z0-9_-]*$/;

/**
 * Strict unpadded base64url: RFC 4648 §5 alphabet only, no '=', no whitespace, and canonical
 * (the unused trailing bits of the last character must be zero). Returns null when invalid.
 */
export function fromB64uOrNull(s: unknown): Buffer | null {
  if (typeof s !== 'string' || !B64U_RE.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  return b.toString('base64url') === s ? b : null;
}

export function fromB64u(s: unknown, what: string): Buffer {
  const b = fromB64uOrNull(s);
  if (b === null) throw new PQLError(`pql: ${what} is not canonical unpadded base64url`);
  return b;
}
