// pql.keyset: create, load, add, promote, retire, serialize (spec/keyset.md).
//
// A Keyset is immutable: add/promote/retire return a new Keyset. Secret seeds are never stored on
// an enumerable property, so they do not show up in console.log, JSON.stringify or util.inspect;
// only toJSON(ks, { secret: true }) writes them out.
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';
import { b64u, fromB64uOrNull, sha256, u16, u8 } from '../internal/bytes.ts';
import { MAX_KEYSET_BYTES, overBytes } from '../internal/limits.ts';
import { compositeFromSeed, compositePublic, mldsa65FromSeed, mldsa65Public, publicBytes } from '../internal/composite.ts';
import { xwingFromSeed } from '../internal/xwing.ts';
import { requireSealSuite } from '../fips/internal.ts';
import { KID_LEN, PURPOSE_CODE, SIZES, SUITE_IDS, SUITE_NAME_DEFAULT, isPurpose, isSuiteName } from '../internal/suite.ts';
import type { Purpose, SuiteName } from '../internal/suite.ts';
import {
  cnsaKemFromSecret, composite87FromSecret, composite87Public, highKemFromSecret, mldsa87FromSeed, mldsa87Public, p384Public,
} from '../internal/suites_v01.ts';

export type { Purpose, SuiteName };
export type Status = 'primary' | 'active' | 'retired';
// Engine key material per (purpose, suite); opaque outside the SDK.
type PrivKey = object;
type PubKey = object;

export const FORMAT_VERSION = 0;

/** One key of a keyset. Public fields only; the secret seed is held privately. */
export interface Key {
  readonly kid: string; // 16 lowercase hex chars
  readonly suite: SuiteName;
  readonly status: Status;
  readonly created: string; // RFC 3339 UTC, e.g. 2026-12-03T16:00:00Z
  readonly publicKey: Buffer;
  readonly hasSecret: boolean;
}

export interface KeyJSON {
  kid: string;
  suite: string;
  status: Status;
  created: string;
  public: string;
  secret?: string;
}

export interface KeysetJSON {
  pql_keyset: number;
  purpose: Purpose;
  keys: KeyJSON[];
}

// Secret seeds and derived engine keys, keyed by the frozen Key object.
const SECRETS = new WeakMap<Key, Buffer>();
const PRIVATE_CACHE = new WeakMap<Key, PrivKey>();
const PUBLIC_CACHE = new WeakMap<Key, PubKey>();
const KEYSETS = new WeakSet<Keyset>();

export class Keyset {
  readonly purpose: Purpose;
  readonly keys: readonly Key[];

  /** @internal Use create() or load(). */
  constructor(purpose: Purpose, keys: readonly Key[], token: symbol) {
    if (token !== CONSTRUCT) throw new PQLError('pql: use keyset.create() or keyset.load()');
    this.purpose = purpose;
    this.keys = Object.freeze([...keys]);
    Object.freeze(this);
    KEYSETS.add(this);
  }

  get primary(): Key {
    return this.keys.find((k) => k.status === 'primary') as Key;
  }

  /** True when every key carries its secret seed. */
  get isPrivate(): boolean {
    return this.keys.every((k) => k.hasSecret);
  }

  toJSON(): KeysetJSON {
    return toJSON(this, { secret: false });
  }
}

const CONSTRUCT = Symbol('pql.keyset.construct');

// ---------------------------------------------------------------------------------------------
// Key ids and derivation

/** kid = SHA-256("PQL1 kid" || u16(suite) || u8(purpose) || public)[0:8] (spec/keyset.md §2). */
export function computeKid(purpose: Purpose, publicKey: Uint8Array, suite: number = SUITE_IDS['PQL-DEFAULT']): Buffer {
  return sha256(Buffer.concat([Buffer.from('PQL1 kid', 'ascii'), u16(suite), u8(PURPOSE_CODE[purpose]), publicKey])).subarray(0, KID_LEN);
}

const secretLen = (purpose: Purpose, suite: SuiteName): number | undefined => SIZES[suite].secret[purpose];
const publicLen = (purpose: Purpose, suite: SuiteName): number | undefined => SIZES[suite].public[purpose];

function derive(purpose: Purpose, secret: Buffer, suite: SuiteName = SUITE_NAME_DEFAULT): { publicKey: Buffer; priv: PrivKey } {
  const want = secretLen(purpose, suite);
  if (want === undefined) throw new PQLError(`pql: ${suite} has no ${purpose} keys`);
  if (secret.length !== want) throw new PQLError(`pql: ${suite} ${purpose} secret must be ${want} bytes`);
  if (suite === 'PQL-HIGH') {
    const priv = purpose === 'seal' ? highKemFromSecret(secret) : composite87FromSecret(secret);
    return { publicKey: priv.publicKey, priv };
  }
  if (suite === 'PQL-CNSA') {
    if (purpose === 'seal') {
      const priv = cnsaKemFromSecret(secret);
      return { publicKey: priv.publicKey, priv };
    }
    const priv = mldsa87FromSeed(secret);
    return { publicKey: publicBytes(priv), priv };
  }
  if (purpose === 'seal') {
    const priv = xwingFromSeed(secret);
    return { publicKey: priv.publicKey, priv };
  }
  if (purpose === 'sign') {
    const priv = compositeFromSeed(secret);
    return { publicKey: priv.publicKey, priv };
  }
  const priv = mldsa65FromSeed(secret);
  return { publicKey: publicBytes(priv), priv };
}

function makeKey(
  purpose: Purpose,
  fields: { suite: SuiteName; status: Status; created: string; publicKey: Buffer; secret?: Buffer },
  priv?: PrivKey,
): Key {
  const key: Key = Object.freeze({
    kid: computeKid(purpose, fields.publicKey, SUITE_IDS[fields.suite]).toString('hex'),
    suite: fields.suite,
    status: fields.status,
    created: fields.created,
    publicKey: fields.publicKey,
    hasSecret: fields.secret !== undefined,
  });
  if (fields.secret !== undefined) SECRETS.set(key, fields.secret);
  if (priv !== undefined) PRIVATE_CACHE.set(key, priv);
  return key;
}

function withStatus(purpose: Purpose, k: Key, status: Status): Key {
  if (k.status === status) return k;
  const nk = makeKey(purpose, { suite: k.suite, status, created: k.created, publicKey: k.publicKey, secret: SECRETS.get(k) });
  const priv = PRIVATE_CACHE.get(k);
  if (priv !== undefined) PRIVATE_CACHE.set(nk, priv);
  const pub = PUBLIC_CACHE.get(k);
  if (pub !== undefined) PUBLIC_CACHE.set(nk, pub);
  return nk;
}

const nowRfc3339 = (): string => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

/** Fresh secret for (purpose, suite). P-384 scalars come from the engine's key generation. */
function freshSecret(purpose: Purpose, suite: SuiteName): Buffer {
  const len = secretLen(purpose, suite) as number;
  if (suite !== 'PQL-HIGH') return crypto.randomBytes(len);
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey;
  const scalar = ec.export({ format: 'raw-private' } as never) as Buffer;
  const seed = crypto.randomBytes(len - scalar.length);
  try {
    return Buffer.concat([seed, scalar]);
  } finally {
    seed.fill(0);
    scalar.fill(0);
  }
}

function newKey(purpose: Purpose, status: Status, suite: SuiteName): Key {
  const secret = freshSecret(purpose, suite);
  const { publicKey, priv } = derive(purpose, secret, suite);
  return makeKey(purpose, { suite, status, created: nowRfc3339(), publicKey, secret }, priv);
}

// ---------------------------------------------------------------------------------------------
// Public API

export interface CreateOptions {
  suite?: SuiteName;
}

/**
 * New private keyset with one freshly generated primary key. In FIPS mode a seal keyset must be
 * PQL-CNSA.
 */
export function create(purpose: Purpose, opts: CreateOptions = {}): Keyset {
  if (!isPurpose(purpose)) throw new PQLError('pql: keyset purpose must be seal, sign or token');
  const suite = opts.suite ?? SUITE_NAME_DEFAULT;
  checkSuite(purpose, suite);
  if (purpose === 'seal') requireSealSuite(suite);
  return new Keyset(purpose, [newKey(purpose, 'primary', suite)], CONSTRUCT);
}

/**
 * Add a freshly generated key with status `active` to a private keyset. The primary is unchanged.
 * Without `opts.suite` the new key has the primary key's suite.
 */
export function add(ks: Keyset, opts: CreateOptions = {}): Keyset {
  assertKeyset(ks);
  if (!ks.isPrivate) throw new PQLError('pql: add needs a private keyset');
  const suite = opts.suite ?? ks.primary.suite;
  checkSuite(ks.purpose, suite);
  if (ks.purpose === 'seal') requireSealSuite(suite);
  const k = newKey(ks.purpose, 'active', suite);
  if (ks.keys.some((x) => x.kid === k.kid)) throw new PQLError('pql: duplicate kid');
  return new Keyset(ks.purpose, [...ks.keys, k], CONSTRUCT);
}

/** Make `kid` the primary; the old primary becomes `active`. A retired key can be promoted back. */
export function promote(ks: Keyset, kid: string | Uint8Array): Keyset {
  assertKeyset(ks);
  const id = kidHex(kid);
  const target = ks.keys.find((k) => k.kid === id);
  if (!target) throw new PQLError('pql: no key with that kid');
  return new Keyset(
    ks.purpose,
    ks.keys.map((k) => (k.kid === id ? withStatus(ks.purpose, k, 'primary') : k.status === 'primary' ? withStatus(ks.purpose, k, 'active') : k)),
    CONSTRUCT,
  );
}

/** Mark `kid` retired: it still opens/verifies/checks but never seals/signs/issues. */
export function retire(ks: Keyset, kid: string | Uint8Array): Keyset {
  assertKeyset(ks);
  const id = kidHex(kid);
  const target = ks.keys.find((k) => k.kid === id);
  if (!target) throw new PQLError('pql: no key with that kid');
  if (target.status === 'primary') throw new PQLError('pql: the primary key cannot be retired; promote another key first');
  return new Keyset(ks.purpose, ks.keys.map((k) => (k.kid === id ? withStatus(ks.purpose, k, 'retired') : k)), CONSTRUCT);
}

/** The same keyset without any secret seeds (what an encrypt-only or verify-only service loads). */
export function toPublic(ks: Keyset): Keyset {
  assertKeyset(ks);
  return new Keyset(
    ks.purpose,
    ks.keys.map((k) => {
      const nk = makeKey(ks.purpose, { suite: k.suite, status: k.status, created: k.created, publicKey: k.publicKey });
      const pub = PUBLIC_CACHE.get(k);
      if (pub !== undefined) PUBLIC_CACHE.set(nk, pub);
      return nk;
    }),
    CONSTRUCT,
  );
}

/** Keyset file object (spec/keyset.md §4). Secrets are written only with { secret: true }. */
export function toJSON(ks: Keyset, opts: { secret?: boolean } = {}): KeysetJSON {
  assertKeyset(ks);
  // Asking for secrets from a public keyset is a mistake: fail loudly rather than write the public form.
  if (opts.secret === true && ks.keys.some((k) => !SECRETS.has(k))) throw new PQLError('pql: { secret: true } needs a private keyset');
  return {
    pql_keyset: FORMAT_VERSION,
    purpose: ks.purpose,
    keys: ks.keys.map((k) => {
      const o: KeyJSON = { kid: k.kid, suite: k.suite, status: k.status, created: k.created, public: b64u(k.publicKey) };
      const s = SECRETS.get(k);
      if (opts.secret === true && s !== undefined) o.secret = b64u(s);
      return o;
    }),
  };
}

/** JSON text of the keyset file. */
export function serialize(ks: Keyset, opts: { secret?: boolean } = {}): string {
  return JSON.stringify(toJSON(ks, opts), null, 2) + '\n';
}

export { MAX_KEYSET_BYTES };

const TOP_FIELDS = new Set(['pql_keyset', 'purpose', 'keys']);
const KEY_FIELDS = new Set(['kid', 'suite', 'status', 'created', 'public', 'secret']);
const CREATED_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?Z$/;
const KID_RE = /^[0-9a-f]{16}$/;

/** `created` (spec/keyset.md §4.1): YYYY-MM-DDTHH:MM:SS[.F]Z, F 1-9 digits, a real UTC calendar time. */
function validCreated(s: unknown): s is string {
  if (typeof s !== 'string') return false;
  const m = CREATED_RE.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return y >= 1 && mo >= 1 && mo <= 12 && d >= 1 && d <= days[mo - 1] && h <= 23 && mi <= 59 && se <= 59;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** JSON text of a keyset file: UTF-8, no byte-order mark, `pql_keyset` written exactly `0`. */
function parseText(input: string | Uint8Array): unknown {
  let text: string;
  if (typeof input === 'string') {
    text = input;
  } else {
    try {
      text = UTF8.decode(input);
    } catch {
      throw new PQLError('pql: keyset is not valid UTF-8');
    }
  }
  if (text.charCodeAt(0) === 0xfeff) throw new PQLError('pql: keyset must not start with a byte-order mark');
  let badVersion = false;
  let obj: unknown;
  try {
    // A pql_keyset member anywhere but the top level is an unknown member and rejected later.
    obj = JSON.parse(text, (key: string, value: unknown, ctx?: { source?: string }) => {
      if (key === 'pql_keyset' && typeof value === 'number' && ctx?.source !== '0') badVersion = true;
      return value;
    });
  } catch {
    throw new PQLError('pql: keyset is not valid JSON');
  }
  if (badVersion) throw new PQLError('pql: unsupported keyset format version (pql_keyset must be written 0)');
  rejectDuplicateMembers(text);
  return obj;
}

const JSON_WS = new Set([0x20, 0x09, 0x0a, 0x0d]);

/**
 * Throws if any object repeats a member name (escapes decoded, at any depth). JSON.parse keeps the
 * last value silently, and parsers disagree on what an overwritten value may contain, so
 * spec/keyset.md §4.1 rejects duplicates outright. Runs only on text JSON.parse has accepted, so it
 * tracks object nesting and member names and needs no other JSON grammar.
 */
function rejectDuplicateMembers(text: string): void {
  const stack: (Set<string> | null)[] = []; // a Set of names per open object, null per open array
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x7b) stack.push(new Set()); // {
    else if (c === 0x5b) stack.push(null); // [
    else if (c === 0x7d || c === 0x5d) stack.pop(); // } ]
    else if (c === 0x22) { // a string: skip to its closing quote, past backslash escapes
      let j = i + 1;
      while (text.charCodeAt(j) !== 0x22) j += text.charCodeAt(j) === 0x5c ? 2 : 1;
      let k = j + 1;
      while (JSON_WS.has(text.charCodeAt(k))) k++;
      const names = stack[stack.length - 1];
      if (names && text.charCodeAt(k) === 0x3a) { // followed by ':' inside an object: a member name
        const name = JSON.parse(text.slice(i, j + 1)) as string;
        if (names.has(name)) throw new PQLError('pql: keyset repeats a member name');
        names.add(name);
      }
      i = j;
    }
  }
}

/**
 * Load a keyset file (JSON text or the parsed object) by the strict rules of spec/keyset.md §4.1:
 * UTF-8 without a byte-order mark, exact case-sensitive member names that appear once per object,
 * `pql_keyset` written exactly `0`, `created` a real UTC calendar time (year 0001-9999) ending in Z. Also rejects another format version, unknown or reserved suites, bad statuses, zero or several primaries, duplicate
 * kids, a mix of keys with and without secrets (a keyset is all public or all private), and any key whose `public` does not match its `secret` or whose `kid` does not match its
 * `public`. JSON text over MAX_KEYSET_BYTES (1 MiB) is rejected before parsing.
 */
export function load(input: string | Uint8Array | object): Keyset {
  let obj: unknown = input;
  if (typeof input === 'string' || input instanceof Uint8Array) {
    const tooBig = typeof input === 'string' ? overBytes(input, MAX_KEYSET_BYTES) : input.byteLength > MAX_KEYSET_BYTES;
    if (tooBig) throw new PQLError(`pql: keyset is larger than ${MAX_KEYSET_BYTES} bytes`);
    obj = parseText(input);
  }
  if (!isPlainObject(obj)) throw new PQLError('pql: keyset must be a JSON object');
  for (const f of Object.keys(obj)) if (!TOP_FIELDS.has(f)) throw new PQLError(`pql: unknown keyset field ${JSON.stringify(f)}`);
  if (!Object.is(obj.pql_keyset, FORMAT_VERSION)) throw new PQLError('pql: unsupported keyset format version');
  const purpose = obj.purpose;
  if (!isPurpose(purpose)) throw new PQLError('pql: keyset purpose must be seal, sign or token');
  if (!Array.isArray(obj.keys) || obj.keys.length === 0) throw new PQLError('pql: keyset must hold at least one key');

  const keys: Key[] = [];
  const seen = new Set<string>();
  for (const raw of obj.keys as unknown[]) {
    if (!isPlainObject(raw)) throw new PQLError('pql: keyset key must be an object');
    for (const f of Object.keys(raw)) if (!KEY_FIELDS.has(f)) throw new PQLError(`pql: unknown key field ${JSON.stringify(f)}`);
    const suite = raw.suite;
    checkSuite(purpose, suite);
    const status = raw.status;
    if (status !== 'primary' && status !== 'active' && status !== 'retired') throw new PQLError('pql: bad key status');
    if (!validCreated(raw.created)) throw new PQLError('pql: bad key created timestamp');
    const publicKey = fromB64uOrNull(raw.public);
    if (publicKey === null || publicKey.length !== publicLen(purpose, suite)) throw new PQLError('pql: bad public key');
    let secret: Buffer | undefined;
    let priv: PrivKey | undefined;
    if (raw.secret !== undefined) {
      const s = fromB64uOrNull(raw.secret);
      if (s === null || s.length !== secretLen(purpose, suite)) throw new PQLError('pql: bad secret');
      let d: { publicKey: Buffer; priv: PrivKey };
      try {
        d = derive(purpose, s, suite);
      } catch {
        throw new PQLError('pql: bad secret');
      }
      if (!d.publicKey.equals(publicKey)) throw new PQLError('pql: public key does not match secret');
      secret = s;
      priv = d.priv;
    } else {
      // Fail early on public bytes the engine will not import.
      try {
        publicEngineKey(purpose, suite, publicKey);
      } catch {
        throw new PQLError('pql: bad public key');
      }
    }
    if (typeof raw.kid !== 'string' || !KID_RE.test(raw.kid)) throw new PQLError('pql: bad kid');
    const key = makeKey(purpose, { suite, status, created: raw.created, publicKey, secret }, priv);
    if (key.kid !== raw.kid) throw new PQLError('pql: kid does not match public key');
    if (seen.has(key.kid)) throw new PQLError('pql: duplicate kid');
    seen.add(key.kid);
    keys.push(key);
  }
  if (keys.some((k) => k.hasSecret) && keys.some((k) => !k.hasSecret)) {
    throw new PQLError('pql: keyset mixes keys with and without secrets; a keyset is all public or all private');
  }
  const primaries = keys.filter((k) => k.status === 'primary').length;
  if (primaries !== 1) throw new PQLError('pql: keyset must have exactly one primary key');
  return new Keyset(purpose, keys, CONSTRUCT);
}

/**
 * Build a keyset from raw secret seeds. Each seed's public key and kid are derived. The first
 * entry is primary unless statuses are given. Used for importing seeds from a secret store and by
 * the vector tests.
 */
export function fromSecrets(
  purpose: Purpose,
  entries: ReadonlyArray<{ secret: Uint8Array; status?: Status; created?: string; suite?: SuiteName }>,
): Keyset {
  if (!isPurpose(purpose)) throw new PQLError('pql: keyset purpose must be seal, sign or token');
  return load({
    pql_keyset: FORMAT_VERSION,
    purpose,
    keys: entries.map((e, i) => {
      const secret = Buffer.from(e.secret);
      const suite = e.suite ?? SUITE_NAME_DEFAULT;
      checkSuite(purpose, suite);
      const { publicKey } = derive(purpose, secret, suite);
      return {
        kid: computeKid(purpose, publicKey, SUITE_IDS[suite]).toString('hex'),
        suite,
        status: e.status ?? (i === 0 ? 'primary' : 'active'),
        created: e.created ?? nowRfc3339(),
        public: b64u(publicKey),
        secret: b64u(secret),
      };
    }),
  });
}

// ---------------------------------------------------------------------------------------------
// Helpers shared with seal/sign/tokens (not part of the documented API).

export function isKeyset(x: unknown): x is Keyset {
  return typeof x === 'object' && x !== null && KEYSETS.has(x as Keyset);
}

function assertKeyset(ks: unknown): asserts ks is Keyset {
  if (!isKeyset(ks)) throw new PQLError('pql: expected a Keyset from keyset.create() or keyset.load()');
}

/** Throws unless `ks` is a Keyset of exactly `purpose` (domain separation, spec/keyset.md §1). */
export function requirePurpose(ks: unknown, purpose: Purpose): Keyset {
  assertKeyset(ks);
  if (ks.purpose !== purpose) throw new PQLError(`pql: a ${ks.purpose} keyset cannot be used for ${purpose}`);
  return ks;
}

export function findKey(ks: Keyset, kid: Uint8Array): Key | undefined {
  if (kid.length !== KID_LEN) return undefined;
  const id = Buffer.from(kid).toString('hex');
  return ks.keys.find((k) => k.kid === id);
}

/** Engine private key for `key`, derived from its seed on first use. Undefined for public keys. */
export function privateEngineKey(purpose: Purpose, key: Key): PrivKey | undefined {
  const cached = PRIVATE_CACHE.get(key);
  if (cached !== undefined) return cached;
  const s = SECRETS.get(key);
  if (s === undefined) return undefined;
  const { priv } = derive(purpose, s, key.suite);
  PRIVATE_CACHE.set(key, priv);
  return priv;
}

function publicEngineKey(purpose: Purpose, suite: SuiteName, publicKey: Buffer): PubKey | undefined {
  if (publicKey.length !== publicLen(purpose, suite)) throw new PQLError('pql: bad public key');
  if (suite === 'PQL-HIGH') {
    if (purpose === 'sign') return composite87Public(publicKey);
    // seal: ML-KEM-1024 key || P-384 point; both are imported so bad bytes fail at load time
    crypto.createPublicKey({ key: publicKey.subarray(0, publicKey.length - 97), format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' } as never);
    p384Public(publicKey.subarray(publicKey.length - 97));
    return undefined;
  }
  if (suite === 'PQL-CNSA') {
    if (purpose === 'sign') return mldsa87Public(publicKey);
    crypto.createPublicKey({ key: publicKey, format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' } as never);
    return undefined;
  }
  if (purpose === 'sign') return compositePublic(publicKey);
  if (purpose === 'token') return mldsa65Public(publicKey);
  return undefined; // seal: the public key is used as raw bytes by encapsulation
}

/** Engine public key for verification (per suite: composite pair or ML-DSA key). Cached. */
export function verifyEngineKey(purpose: 'sign' | 'token', key: Key): PubKey {
  const cached = PUBLIC_CACHE.get(key);
  if (cached !== undefined) return cached;
  const pub = publicEngineKey(purpose, key.suite, key.publicKey) as PubKey;
  PUBLIC_CACHE.set(key, pub);
  return pub;
}

function kidHex(kid: string | Uint8Array): string {
  if (typeof kid === 'string') {
    if (!KID_RE.test(kid)) throw new PQLError('pql: kid must be 16 lowercase hex characters');
    return kid;
  }
  if (kid instanceof Uint8Array && kid.length === KID_LEN) return Buffer.from(kid).toString('hex');
  throw new PQLError('pql: kid must be 8 bytes');
}

function checkSuite(purpose: Purpose, suite: unknown): asserts suite is SuiteName {
  if (isSuiteName(suite)) {
    if (purpose === 'token' && suite !== SUITE_NAME_DEFAULT) throw new PQLError(`pql: token keysets are PQL-DEFAULT only (${suite} has no token keys)`);
    return;
  }
  if (suite === 'PQL-LEGACY') throw new PQLError('pql: PQL-LEGACY keys never appear in seal/sign/token keysets');
  throw new PQLError('pql: unknown suite');
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x);
}
