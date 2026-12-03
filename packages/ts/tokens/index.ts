// pqs.tokens: ML-DSA-65 JWS login tokens (spec/tokens.md §1-2). L01 ships issue/check so the
// token vectors and token-keyset domain separation are covered; reference mode (§3) and
// legacy JWT verification are added by L05.
import crypto from 'node:crypto';
import { PQSError, PQSVerifyError } from '../errors.ts';
import { b64u, fromB64uOrNull } from '../internal/bytes.ts';
import { MLDSA65_SIG_LEN } from '../internal/suite.ts';
import { findKey, privateEngineKey, requirePurpose, verifyEngineKey } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';

export const ALG = 'ML-DSA-65';
export const MAX_SKEW = 60; // seconds
export const DEFAULT_TTL = 900; // seconds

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
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) throw new PQSError('pqs: claims must be an object');
  const key = ks.primary;
  const sk = privateEngineKey('token', key) as crypto.KeyObject | undefined;
  if (!sk) throw new PQSError('pqs: the primary token key has no secret (public keyset)');
  const now = opts.now ?? nowSeconds();
  const full: Record<string, unknown> = { ...claims };
  if (full.iat === undefined) full.iat = now;
  if (full.exp === undefined) full.exp = (full.iat as number) + (opts.ttl ?? DEFAULT_TTL);
  if (full.jti === undefined) full.jti = b64u(crypto.randomBytes(16));
  const problem = claimsProblem(full);
  if (problem) throw new PQSError(`pqs: ${problem}`);
  const header = { alg: ALG, kid: b64u(Buffer.from(key.kid, 'hex')), typ: 'JWT' };
  const input = b64u(Buffer.from(JSON.stringify(header), 'utf8')) + '.' + b64u(Buffer.from(JSON.stringify(full), 'utf8'));
  const sig = crypto.sign(null, Buffer.from(input, 'ascii'), sk);
  return input + '.' + b64u(sig);
}

export interface CheckOptions {
  iss: string;
  aud: string;
  now?: number; // seconds since the epoch
}

/** Check a token; returns its claims or throws the single PQSVerifyError (spec/tokens.md §2). */
export function check(keyset: Keyset, token: string, opts: CheckOptions): Claims {
  try {
    return checkInner(keyset, token, opts);
  } catch {
    throw new PQSVerifyError('pqs: token check failed');
  }
}

function bad(): never {
  throw new PQSError('check');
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
  if (typeof opts?.iss !== 'string' || typeof opts?.aud !== 'string') bad();
  const now = opts.now ?? nowSeconds();
  if (!Number.isFinite(now)) bad();
  // 1. shape and encoding
  if (typeof token !== 'string') bad();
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
  if (typeof c.iss !== 'string') return 'claim iss must be a string';
  if (typeof c.sub !== 'string') return 'claim sub must be a string';
  const audOk = typeof c.aud === 'string' || (Array.isArray(c.aud) && c.aud.length > 0 && c.aud.every((a) => typeof a === 'string'));
  if (!audOk) return 'claim aud must be a string or an array of strings';
  if (!Number.isSafeInteger(c.iat)) return 'claim iat must be an integer';
  if (!Number.isSafeInteger(c.exp)) return 'claim exp must be an integer';
  if (typeof c.jti !== 'string' || c.jti.length === 0) return 'claim jti must be a non-empty string';
  return null;
}
