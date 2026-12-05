// pql.legacy: read-only verification of classical RS256 / ES256 JWTs during migration
// (spec/suites.md §5, PQL-LEGACY). There is deliberately no issue or sign function, and loadJwks
// refuses JWKs that carry private key material, so this module can never mint a classical token.
// New tokens are issued only by pql.tokens (ML-DSA-65).
//
// verifyJwt is off by default: it throws PQLError unless opts.policy is a policy from policy.load() /
// policy.parse() that says `legacy: verify-only` (policy.DEFAULTS says deny).
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import { fromB64uOrNull } from '../internal/bytes.ts';
import { MAX_JWKS_BYTES, MAX_JWT_BYTES, MAX_RSA_BITS, MIN_RSA_BITS, overBytes } from '../internal/limits.ts';
import { isLoaded, type Policy } from '../policy/index.ts';

export type LegacyAlg = 'RS256' | 'ES256';
export const ALGS: readonly LegacyAlg[] = Object.freeze(['RS256', 'ES256']);
export const MAX_SKEW = 60; // seconds
export { MAX_JWKS_BYTES, MAX_JWT_BYTES, MAX_RSA_BITS, MIN_RSA_BITS };
/** RSA public exponent bounds (spec/limits.md): odd, 3 <= e <= 2^31 - 1, as in the Go SDK. */
export const MIN_RSA_EXPONENT = 3;
export const MAX_RSA_EXPONENT = 0x7fffffff;

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

interface LegacyKey {
  readonly kid: string | undefined;
  readonly alg: LegacyAlg;
  readonly key: crypto.KeyObject;
  readonly sigLen: number; // RS256: modulus bytes; ES256: 64
}

const KEYS = new WeakSet<LegacyKeys>();

/** Public classical verification keys loaded from a JWKS. Opaque. */
export class LegacyKeys {
  readonly #keys: readonly LegacyKey[];

  /** @internal Use loadJwks(). */
  constructor(keys: readonly LegacyKey[], token: symbol) {
    if (token !== CONSTRUCT) throw new PQLError('pql: use legacy.loadJwks()');
    this.#keys = Object.freeze([...keys]);
    Object.freeze(this);
    KEYS.add(this);
  }

  /** @internal */
  static keysOf(k: LegacyKeys): readonly LegacyKey[] {
    return k.#keys;
  }

  get size(): number {
    return this.#keys.length;
  }
}

const CONSTRUCT = Symbol('pql.legacy.construct');

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

function b64uField(jwk: Record<string, unknown>, name: string): Buffer {
  const b = fromB64uOrNull(jwk[name]);
  if (b === null || b.length === 0) throw new PQLError(`pql: JWK member ${name} is not base64url`);
  return b;
}

/** The public exponent as a number when it is odd and 3 <= e <= 2^31 - 1 (big-endian, leading zeros allowed), else null. */
function rsaExponent(e: Buffer): number | null {
  let i = 0;
  while (i < e.length && e[i] === 0) i++;
  if (e.length - i > 4) return null;
  let v = 0;
  for (; i < e.length; i++) v = v * 256 + e[i];
  return v >= MIN_RSA_EXPONENT && v <= MAX_RSA_EXPONENT && v % 2 === 1 ? v : null;
}

function loadJwk(jwk: unknown): LegacyKey {
  if (!isObj(jwk)) throw new PQLError('pql: JWK must be an object');
  for (const m of PRIVATE_MEMBERS) {
    if (Object.hasOwn(jwk, m)) throw new PQLError('pql: legacy keys are public only (JWK has private or symmetric material)');
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') throw new PQLError('pql: JWK use must be sig');
  if (jwk.key_ops !== undefined) {
    if (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify')) throw new PQLError('pql: JWK key_ops must allow verify');
  }
  if (jwk.kid !== undefined && typeof jwk.kid !== 'string') throw new PQLError('pql: JWK kid must be a string');
  const kid = jwk.kid as string | undefined;
  if (jwk.kty === 'RSA') {
    if (jwk.alg !== undefined && jwk.alg !== 'RS256') throw new PQLError('pql: RSA JWK alg must be RS256');
    const n = b64uField(jwk, 'n');
    const e = b64uField(jwk, 'e');
    if (n[0] === 0) throw new PQLError('pql: RSA modulus has a leading zero byte');
    const bits = n.length * 8 - Math.clz32(n[0]) + 24;
    if (bits < MIN_RSA_BITS || bits > MAX_RSA_BITS) throw new PQLError(`pql: RSA keys must be ${MIN_RSA_BITS} to ${MAX_RSA_BITS} bits`);
    if (rsaExponent(e) === null) throw new PQLError('pql: bad RSA exponent');
    const key = crypto.createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e } as crypto.webcrypto.JsonWebKey, format: 'jwk' });
    return { kid, alg: 'RS256', key, sigLen: n.length };
  }
  if (jwk.kty === 'EC') {
    if (jwk.alg !== undefined && jwk.alg !== 'ES256') throw new PQLError('pql: EC JWK alg must be ES256');
    if (jwk.crv !== 'P-256') throw new PQLError('pql: EC JWK curve must be P-256');
    if (b64uField(jwk, 'x').length !== 32 || b64uField(jwk, 'y').length !== 32) throw new PQLError('pql: bad P-256 coordinates');
    const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } as crypto.webcrypto.JsonWebKey, format: 'jwk' });
    return { kid, alg: 'ES256', key, sigLen: 64 };
  }
  throw new PQLError('pql: JWK kty must be RSA or EC');
}

/**
 * Load the public keys of a legacy issuer from a JWKS ({"keys": [...]}, JSON text or object).
 * Only RSA (2048 to 8192 bits, odd 3 <= e <= 2^31 - 1, RS256) and EC P-256 (ES256) public keys;
 * private members are refused. JSON text over MAX_JWKS_BYTES (1 MiB) is rejected before parsing.
 */
export function loadJwks(input: string | object): LegacyKeys {
  let obj: unknown = input;
  if (typeof input === 'string') {
    if (overBytes(input, MAX_JWKS_BYTES)) throw new PQLError(`pql: JWKS is larger than ${MAX_JWKS_BYTES} bytes`);
    try {
      obj = JSON.parse(input);
    } catch {
      throw new PQLError('pql: JWKS is not valid JSON');
    }
  }
  if (!isObj(obj) || !Array.isArray(obj.keys) || obj.keys.length === 0) throw new PQLError('pql: JWKS must be {"keys": [...]} with at least one key');
  const keys: LegacyKey[] = [];
  const kids = new Set<string>();
  for (const j of obj.keys) {
    let k: LegacyKey;
    try {
      k = loadJwk(j);
    } catch (e) {
      if (e instanceof PQLError) throw e;
      throw new PQLError('pql: bad JWK');
    }
    if (k.kid !== undefined) {
      if (kids.has(k.kid)) throw new PQLError('pql: duplicate JWK kid');
      kids.add(k.kid);
    }
    keys.push(k);
  }
  return new LegacyKeys(keys, CONSTRUCT);
}

export interface VerifyOptions {
  iss: string;
  aud: string;
  /** The app's policy from policy.load() / policy.parse(). verifyJwt refuses unless its legacy is 'verify-only'; none means deny. */
  policy?: Policy;
  now?: number; // seconds since the epoch
}

export interface LegacyClaims {
  iss: string;
  aud: string | string[];
  exp: number;
  [claim: string]: unknown;
}

/**
 * Verify a classical RS256 / ES256 JWT (read-only migration path). Returns its claims or throws
 * the single PQLVerifyError. Rules: three canonical base64url parts; alg exactly RS256 or ES256
 * (none, HS*, PS*, ML-DSA-65 and anything else rejected); no crit; the key is chosen by kid when
 * the header has one and must match the alg; iss equals, aud contains the expected audience; exp
 * required, iat / nbf optional, all with 60 s skew.
 *
 * Throws PQLError (never PQLVerifyError), before looking at the token or the keys, unless opts.policy
 * is a policy from policy.load() / policy.parse() whose legacy is 'verify-only'. No policy means the
 * default policy, which says deny. Hand-built objects are refused (TS has no nominal types, so the
 * parsed policy is the proof the app opted in).
 */
export function verifyJwt(token: string, keys: LegacyKeys, opts: VerifyOptions): LegacyClaims {
  if (legacyMode(opts) !== 'verify-only') {
    throw new PQLError('pql: legacy token verification is off: pass a policy that says legacy: verify-only (the default is deny)');
  }
  try {
    return verifyInner(token, keys, opts);
  } catch {
    throw new PQLVerifyError('pql: legacy token verification failed');
  }
}

/**
 * The legacy mode of opts.policy, or 'deny'. Only an own `policy` property counts (never one inherited
 * from a polluted Object.prototype), and only a policy made by policy.parse()/load(), which is frozen.
 * A throwing getter counts as deny.
 */
function legacyMode(opts: unknown): unknown {
  try {
    if (typeof opts !== 'object' || opts === null || !Object.hasOwn(opts, 'policy')) return 'deny';
    const p: unknown = (opts as { policy?: unknown }).policy;
    return isLoaded(p) ? p.legacy : 'deny';
  } catch {
    return 'deny';
  }
}

function bad(): never {
  throw new PQLError('verify');
}

function parseJsonObject(part: string): Record<string, unknown> {
  const b = fromB64uOrNull(part);
  if (b === null) bad();
  const v: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b));
  if (!isObj(v)) bad();
  return v;
}

function verifyInner(token: string, keys: LegacyKeys, opts: VerifyOptions): LegacyClaims {
  if (!(keys instanceof LegacyKeys) || !KEYS.has(keys)) bad();
  if (typeof opts?.iss !== 'string' || typeof opts?.aud !== 'string') bad();
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(now)) bad();
  if (typeof token !== 'string' || overBytes(token, MAX_JWT_BYTES)) bad();
  const parts = token.split('.');
  if (parts.length !== 3) bad();
  const header = parseJsonObject(parts[0]);
  const claims = parseJsonObject(parts[1]);
  const alg = header.alg;
  if (alg !== 'RS256' && alg !== 'ES256') bad();
  if (Object.hasOwn(header, 'crit')) bad();
  if (header.kid !== undefined && typeof header.kid !== 'string') bad();
  const sig = fromB64uOrNull(parts[2]);
  if (sig === null) bad();
  const input = Buffer.from(parts[0] + '.' + parts[1], 'ascii');
  const candidates = LegacyKeys.keysOf(keys).filter((k) => k.alg === alg && (header.kid === undefined || k.kid === header.kid));
  let ok = false;
  for (const k of candidates) {
    if (sig.length !== k.sigLen) continue;
    const v = alg === 'ES256'
      ? crypto.verify('sha256', input, { key: k.key, dsaEncoding: 'ieee-p1363' }, sig)
      : crypto.verify('sha256', input, { key: k.key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
    if (v) {
      ok = true;
      break;
    }
  }
  if (!ok) bad();
  if (typeof claims.iss !== 'string' || claims.iss !== opts.iss) bad();
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.every((a) => typeof a === 'string') || !auds.includes(opts.aud)) bad();
  if (!Number.isSafeInteger(claims.exp)) bad();
  if (!(now < (claims.exp as number) + MAX_SKEW)) bad();
  for (const t of ['iat', 'nbf']) {
    if (claims[t] === undefined) continue;
    if (!Number.isSafeInteger(claims[t])) bad();
    if (!((claims[t] as number) <= now + MAX_SKEW)) bad();
  }
  return claims as LegacyClaims;
}
