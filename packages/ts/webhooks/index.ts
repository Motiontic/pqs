// pql.webhooks: sign and verify HTTP webhook deliveries with ML-DSA-44 (FIPS 204).
//
//   const key = generateKey();                       // sender
//   const header = sign(key, body);                  // value of the PQL-Webhook-Signature header
//   const v = new Verifier([key.public], { cache }); // receiver: trusted keys + a shared ReplayCache
//   const kid = v.verify(header, body);              // throws WebhookError (err.reason) if rejected
//
// Wire format v1 (identical in packages/{go,py,ts}/webhooks):
//   secret = 32-byte ML-DSA-44 seed; public = 1312-byte ML-DSA-44 public key
//   kid    = lowercase hex( SHA-256("PQL1 webhook kid" || public)[0:8] )
//   M      = kid || "." || t || "." || body          (t: ASCII decimal Unix seconds)
//   sig    = ML-DSA-44.Sign(secret, M, context = "PQL webhook v1")   (2420 bytes, hedged)
//   header = "t=" t ",kid=" kid ",sig=" base64url(sig)
//
// PQL never implements primitive math: ML-DSA-44 and SHA-256 are node:crypto.
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import { asBytes, b64u, fromB64uOrNull, sha256 } from '../internal/bytes.ts';
import { MAX_WEBHOOK_HEADER_BYTES, overBytes } from '../internal/limits.ts';

export const HEADER = 'PQL-Webhook-Signature';
export const CONTEXT = Buffer.from('PQL webhook v1', 'ascii');
export const DEFAULT_TOLERANCE = 300; // seconds, either direction
export const DEFAULT_CACHE_SIZE = 100_000;
export { MAX_WEBHOOK_HEADER_BYTES };

const SEED_LEN = 32;
const PUBLIC_LEN = 1312;
const SIGNATURE_LEN = 2420;
const KID_LABEL = Buffer.from('PQL1 webhook kid', 'ascii');
const HEADER_RE = /^t=(0|[1-9][0-9]{0,11}),kid=([0-9a-f]{16}),sig=([A-Za-z0-9_-]+)$/;

export type Reason = 'malformed' | 'unknown_key' | 'expired' | 'bad_signature' | 'replay' | 'cache_full';

/** A rejected delivery. `reason` is a stable string, the same in every SDK. */
export class WebhookError extends PQLVerifyError {
  readonly reason: Reason;
  constructor(reason: Reason) {
    super(`pql: webhook rejected: ${reason}`);
    this.reason = reason;
  }
}

// ---- keys -----------------------------------------------------------------------------------

export interface SigningKey {
  readonly kid: string;
  readonly public: Buffer;
  /** Secret: never log or commit it. */
  readonly seed: Buffer;
}

/** kid of an ML-DSA-44 public key: 16 lowercase hex characters. */
export function keyId(publicKey: Uint8Array): string {
  const p = asBytes(publicKey, 'public key');
  if (p.length !== PUBLIC_LEN) throw new PQLError(`pql: webhook public key must be ${PUBLIC_LEN} bytes`);
  return sha256(Buffer.concat([KID_LABEL, p])).subarray(0, 8).toString('hex');
}

function privateKey(seed: Uint8Array): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.from(seed), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-44' } as never);
}

export function keyFromSeed(seed: Uint8Array): SigningKey {
  const s = asBytes(seed, 'seed');
  if (s.length !== SEED_LEN) throw new PQLError(`pql: webhook seed must be ${SEED_LEN} bytes`);
  const pub = crypto.createPublicKey(privateKey(s)).export({ format: 'raw-public' } as never) as Buffer;
  const key = { kid: keyId(pub), public: pub, seed: Buffer.from(s) };
  // Keep the seed out of console.log / JSON.stringify.
  Object.defineProperty(key, 'seed', { enumerable: false });
  return Object.freeze(key);
}

export function generateKey(): SigningKey {
  return keyFromSeed(crypto.randomBytes(SEED_LEN));
}

// ---- sign -----------------------------------------------------------------------------------

function message(kid: string, t: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from(`${kid}.${t}.`, 'ascii'), body]);
}

/** PQL-Webhook-Signature header value for `body` (timestamp: Unix seconds, default now). */
export function sign(key: SigningKey, body: Uint8Array, timestamp?: number): string {
  const b = asBytes(body, 'body');
  const t = timestamp ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(t) || t < 0 || t >= 1e12) throw new PQLError('pql: timestamp must be a non-negative integer of at most 12 digits');
  const sig = crypto.sign(null, message(key.kid, t, b), { key: privateKey(key.seed), context: CONTEXT } as never);
  return `t=${t},kid=${key.kid},sig=${b64u(sig)}`;
}

// ---- replay cache ---------------------------------------------------------------------------

/**
 * Remembers accepted deliveries until their timestamp leaves the window. When full it rejects new
 * deliveries (fail closed) instead of forgetting ones that could still be replayed.
 */
export class ReplayCache {
  readonly #max: number;
  readonly #seen = new Map<string, number>();
  constructor(maxEntries = DEFAULT_CACHE_SIZE) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) throw new PQLError('pql: maxEntries must be positive');
    this.#max = maxEntries;
  }
  get size(): number {
    return this.#seen.size;
  }
  /** @internal */
  add(key: string, expires: number, now: number): Reason | null {
    const exp = this.#seen.get(key);
    if (exp !== undefined && exp >= now) return 'replay';
    if (this.#seen.size >= this.#max) {
      for (const [k, e] of this.#seen) if (e < now) this.#seen.delete(k);
      if (this.#seen.size >= this.#max) return 'cache_full';
    }
    this.#seen.set(key, expires);
    return null;
  }
}

// ---- verify ---------------------------------------------------------------------------------

export interface VerifierOptions {
  tolerance?: number; // seconds, default 300
  /** Required: remembers accepted deliveries. Share one per receiver (all its Verifiers). */
  cache: ReplayCache;
  clock?: () => number; // milliseconds, default Date.now
}

export class Verifier {
  readonly #keys = new Map<string, crypto.KeyObject>();
  readonly #tolerance: number;
  readonly #cache: ReplayCache;
  readonly #clock: () => number;

  /** The replay cache is required: a private one per Verifier would lose replays across instances. */
  constructor(publicKeys: Iterable<Uint8Array>, opts: VerifierOptions) {
    if (!(opts?.cache instanceof ReplayCache)) throw new PQLError('pql: Verifier needs a shared ReplayCache ({ cache })');
    const tol = opts.tolerance ?? DEFAULT_TOLERANCE;
    if (!Number.isSafeInteger(tol) || tol <= 0) throw new PQLError('pql: tolerance must be a positive number of seconds');
    for (const p of publicKeys) {
      const kid = keyId(p);
      this.#keys.set(kid, crypto.createPublicKey({ key: Buffer.from(p), format: 'raw-public', asymmetricKeyType: 'ml-dsa-44' } as never));
    }
    if (this.#keys.size === 0) throw new PQLError('pql: no trusted webhook keys');
    this.#tolerance = tol;
    this.#cache = opts.cache;
    this.#clock = opts.clock ?? Date.now;
  }

  get kids(): string[] {
    return [...this.#keys.keys()].sort();
  }

  /**
   * Returns the signer's kid, or throws WebhookError naming the reason. Checks run in this order:
   * header format, known kid, timestamp window, signature, replay. A delivery is only recorded in
   * the replay cache after its signature verified.
   */
  verify(header: string | null | undefined, body: Uint8Array): string {
    const b = asBytes(body, 'body');
    // The header is bounded (8 KiB) before the regex; the body is bounded by the caller's HTTP server.
    const m = typeof header === 'string' && !overBytes(header, MAX_WEBHOOK_HEADER_BYTES) ? HEADER_RE.exec(header) : null;
    if (!m) throw new WebhookError('malformed');
    const t = Number(m[1]);
    const kid = m[2];
    const sig = fromB64uOrNull(m[3]);
    if (sig === null || sig.length !== SIGNATURE_LEN) throw new WebhookError('malformed');
    const pk = this.#keys.get(kid);
    if (!pk) throw new WebhookError('unknown_key');
    const now = Math.floor(this.#clock() / 1000);
    if (t > now + this.#tolerance || t < now - this.#tolerance) throw new WebhookError('expired');
    const msg = message(kid, t, b);
    let ok = false;
    try {
      ok = crypto.verify(null, msg, { key: pk, context: CONTEXT } as never, sig);
    } catch {
      ok = false;
    }
    if (!ok) throw new WebhookError('bad_signature');
    const r = this.#cache.add(sha256(msg).toString('hex'), t + this.#tolerance, now);
    if (r) throw new WebhookError(r);
    return kid;
  }
}

/**
 * One-shot `new Verifier(publicKeys, { cache }).verify(header, body)`. The replay cache is
 * required: without one shared across calls, replays could not be detected.
 */
export function verify(publicKeys: Iterable<Uint8Array>, header: string | null | undefined, body: Uint8Array, opts: VerifierOptions): string {
  return new Verifier(publicKeys, opts).verify(header, body);
}
