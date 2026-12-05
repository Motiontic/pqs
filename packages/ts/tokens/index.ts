// pql.tokens: ML-DSA-65 JWS login tokens (spec/tokens.md). issue/check (§1-2, L01) and reference
// mode for cookies (§3, L05). Classical RS256/ES256 tokens are read only by pql.legacy.
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import { b64u, fromB64uOrNull } from '../internal/bytes.ts';
import { MAX_TOKEN_BYTES, overBytes } from '../internal/limits.ts';
import { MLDSA65_SIG_LEN } from '../internal/suite.ts';
import { findKey, privateEngineKey, requirePurpose, verifyEngineKey } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';

export const ALG = 'ML-DSA-65';
export const MAX_SKEW = 60; // seconds
export const DEFAULT_TTL = 900; // seconds
export { MAX_TOKEN_BYTES };

export interface Claims {
  iss: string;
  sub: string;
  aud: string | string[];
  iat: number;
  exp: number;
  jti: string;
  [claim: string]: unknown;
}

export interface IssueOptions {
  now?: number; // seconds since the epoch
  ttl?: number; // seconds, used when claims.exp is absent
}

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** Sign `claims` with the token keyset's primary key. Fills iat, exp and jti when absent. */
export function issue(keyset: Keyset, claims: Partial<Claims> & Record<string, unknown>, opts: IssueOptions = {}): string {
  const ks = requirePurpose(keyset, 'token');
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) throw new PQLError('pql: claims must be an object');
  const key = ks.primary;
  const sk = privateEngineKey('token', key) as crypto.KeyObject | undefined;
  if (!sk) throw new PQLError('pql: the primary token key has no secret (public keyset)');
  const now = opts.now ?? nowSeconds();
  const full: Record<string, unknown> = { ...claims };
  if (full.iat === undefined) full.iat = now;
  if (full.exp === undefined) full.exp = (full.iat as number) + (opts.ttl ?? DEFAULT_TTL);
  if (full.jti === undefined) full.jti = b64u(crypto.randomBytes(16));
  const problem = claimsProblem(full);
  if (problem) throw new PQLError(`pql: ${problem}`);
  const header = { alg: ALG, kid: b64u(Buffer.from(key.kid, 'hex')), typ: 'JWT' };
  const input = b64u(Buffer.from(JSON.stringify(header), 'utf8')) + '.' + b64u(Buffer.from(JSON.stringify(full), 'utf8'));
  // A token Check would refuse is never minted (spec/limits.md); 4412 = base64url length of the 3309-byte signature.
  if (input.length + 1 + 4412 > MAX_TOKEN_BYTES) throw new PQLError('pql: claims too large for a token');
  const sig = crypto.sign(null, Buffer.from(input, 'ascii'), sk);
  return input + '.' + b64u(sig);
}

export interface CheckOptions {
  iss: string;
  aud: string;
  now?: number; // seconds since the epoch
}

/** Check a token; returns its claims or throws the single PQLVerifyError (spec/tokens.md §2). */
export function check(keyset: Keyset, token: string, opts: CheckOptions): Claims {
  try {
    return checkInner(keyset, token, opts);
  } catch {
    throw new PQLVerifyError('pql: token check failed');
  }
}

function bad(): never {
  throw new PQLError('check');
}

function parseJsonObject(part: string): Record<string, unknown> {
  const b = fromB64uOrNull(part);
  if (b === null) bad();
  const v: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b));
  if (v === null || typeof v !== 'object' || Array.isArray(v)) bad();
  return v as Record<string, unknown>;
}

function checkInner(keyset: Keyset, token: string, opts: CheckOptions): Claims {
  const ks = requirePurpose(keyset, 'token');
  // The expected issuer and audience are required and non-empty in every SDK (an empty one would match an empty claim).
  if (typeof opts?.iss !== 'string' || opts.iss === '' || typeof opts?.aud !== 'string' || opts.aud === '') bad();
  const now = opts.now ?? nowSeconds();
  if (!Number.isFinite(now)) bad();
  // 1. size, shape and encoding
  if (typeof token !== 'string' || overBytes(token, MAX_TOKEN_BYTES)) bad();
  const parts = token.split('.');
  if (parts.length !== 3) bad();
  const header = parseJsonObject(parts[0]);
  const claims = parseJsonObject(parts[1]);
  // 2. alg, crit
  if (header.alg !== ALG) bad();
  if (Object.hasOwn(header, 'crit')) bad();
  // 3. kid of a token key (any status)
  const kid = fromB64uOrNull(header.kid);
  if (kid === null) bad();
  const key = findKey(ks, kid);
  if (!key) bad();
  // 4. signature over the input exactly as received
  const sig = fromB64uOrNull(parts[2]);
  if (sig === null || sig.length !== MLDSA65_SIG_LEN) bad();
  const pk = verifyEngineKey('token', key) as crypto.KeyObject;
  if (!crypto.verify(null, Buffer.from(parts[0] + '.' + parts[1], 'ascii'), pk, sig)) bad();
  // 5. claims
  if (claimsProblem(claims)) bad();
  if (claims.iss !== opts.iss) bad();
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(opts.aud)) bad();
  // 6. time, 60 s skew
  if (!(now < (claims.exp as number) + MAX_SKEW)) bad();
  if (!((claims.iat as number) <= now + MAX_SKEW)) bad();
  return claims as Claims;
}

function claimsProblem(c: Record<string, unknown>): string | null {
  if (typeof c.iss !== 'string' || c.iss === '') return 'claim iss must be a non-empty string';
  if (typeof c.sub !== 'string') return 'claim sub must be a string';
  const nonEmpty = (a: unknown) => typeof a === 'string' && a !== '';
  const audOk = nonEmpty(c.aud) || (Array.isArray(c.aud) && c.aud.length > 0 && c.aud.every(nonEmpty));
  if (!audOk) return 'claim aud must be a non-empty string or an array of non-empty strings';
  if (!Number.isSafeInteger(c.iat)) return 'claim iat must be an integer';
  if (!Number.isSafeInteger(c.exp)) return 'claim exp must be an integer';
  if (typeof c.jti !== 'string' || c.jti.length === 0) return 'claim jti must be a non-empty string';
  return null;
}

// ---------------------------------------------------------------------------------------------
// Reference mode (spec/tokens.md §3): the browser cookie carries only a 32-byte random id; the
// server stores the signed token under SHA-256(id) and runs the full check on every request.

export const REF_PREFIX = 'pqlr.';
export const REF_ID_LEN = 32;
const REF_RE = /^pqlr\.[A-Za-z0-9_-]{43}$/;

/**
 * Server-side token store. Keys are lowercase hex SHA-256(id) (referenceKey), values are signed
 * tokens. Methods may be sync or async (a Redis client fits directly).
 */
export interface ReferenceStore {
  get(key: string): string | null | undefined | Promise<string | null | undefined>;
  set(key: string, token: string, ttlSeconds: number): void | Promise<void>;
  delete(key: string): unknown;
}

/** In-process store with per-entry expiry. For a single process (tests, demos); use a shared store in production. */
export class MemoryStore implements ReferenceStore {
  #m = new Map<string, { token: string; expires: number }>();
  #clock: () => number;

  /** `clock` returns milliseconds since the epoch (default Date.now). */
  constructor(clock: () => number = Date.now) {
    this.#clock = clock;
  }

  get(key: string): string | null {
    const e = this.#m.get(key);
    if (!e) return null;
    if (this.#clock() >= e.expires) {
      this.#m.delete(key);
      return null;
    }
    return e.token;
  }

  set(key: string, token: string, ttlSeconds: number): void {
    const now = this.#clock();
    for (const [k, e] of this.#m) if (now >= e.expires) this.#m.delete(k);
    this.#m.set(key, { token, expires: now + ttlSeconds * 1000 });
  }

  delete(key: string): boolean {
    return this.#m.delete(key);
  }

  get size(): number {
    return this.#m.size;
  }
}

/** Store key for a cookie value: lowercase hex SHA-256(id). Null when the cookie is malformed. */
export function referenceKey(cookie: unknown): string | null {
  if (typeof cookie !== 'string' || cookie.length > MAX_TOKEN_BYTES || !REF_RE.test(cookie)) return null;
  const id = fromB64uOrNull(cookie.slice(REF_PREFIX.length));
  if (id === null || id.length !== REF_ID_LEN) return null;
  return crypto.createHash('sha256').update(id).digest('hex');
}

export interface ReferenceToken {
  cookie: string; // "pqlr." || b64u(32 random bytes), ~48 bytes
  token: string; // the signed token, kept server-side only
  ttl: number; // seconds the store keeps it (exp - now)
}

/** Issue a token and store it; returns the cookie value to hand to the browser. */
export async function issueReference(
  keyset: Keyset,
  store: ReferenceStore,
  claims: Partial<Claims> & Record<string, unknown>,
  opts: IssueOptions = {},
): Promise<ReferenceToken> {
  const now = opts.now ?? nowSeconds();
  const token = issue(keyset, claims, { ...opts, now });
  const exp = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).exp as number;
  const ttl = exp - now;
  if (!(ttl > 0)) throw new PQLError('pql: reference token is already expired');
  const id = crypto.randomBytes(REF_ID_LEN);
  const cookie = REF_PREFIX + b64u(id);
  await store.set(referenceKey(cookie) as string, token, ttl);
  return { cookie, token, ttl };
}

/**
 * Resolve a cookie value and run the full check on the stored token. Malformed cookies, unknown
 * ids, store failures and every check failure throw the single PQLVerifyError.
 */
export async function checkReference(keyset: Keyset, store: ReferenceStore, cookie: unknown, opts: CheckOptions): Promise<Claims> {
  const key = referenceKey(cookie);
  if (key === null) throw new PQLVerifyError('pql: token check failed');
  let token: unknown;
  try {
    token = await store.get(key);
  } catch {
    throw new PQLVerifyError('pql: token check failed');
  }
  if (typeof token !== 'string') throw new PQLVerifyError('pql: token check failed');
  return check(keyset, token, opts);
}

/** Logout: delete the stored token. Malformed cookies are ignored. */
export async function revokeReference(store: ReferenceStore, cookie: unknown): Promise<void> {
  const key = referenceKey(cookie);
  if (key !== null) await store.delete(key);
}

const COOKIE_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** Set-Cookie header value for a reference cookie: HttpOnly; Secure; SameSite=Lax (spec/tokens.md §3). */
export function setCookieHeader(name: string, ref: Pick<ReferenceToken, 'cookie' | 'ttl'>): string {
  if (!COOKIE_NAME_RE.test(name)) throw new PQLError('pql: bad cookie name');
  if (referenceKey(ref.cookie) === null) throw new PQLError('pql: bad reference cookie');
  if (!Number.isSafeInteger(ref.ttl) || ref.ttl <= 0) throw new PQLError('pql: bad cookie ttl');
  return `${name}=${ref.cookie}; Path=/; Max-Age=${ref.ttl}; HttpOnly; Secure; SameSite=Lax`;
}
