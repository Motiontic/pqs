// pql.audit: signed agent tool calls (pql-call/v0) and the hash-chained, signed audit log
// (pql-audit/v0). Format: packages/go/audit/FORMAT.md. Signatures are PQLG composite
// ML-DSA-65 + Ed25519 (../sign); hashes are SHA-256 from node:crypto. No new primitives.
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import type { Keyset } from '../keyset/index.ts';
import { requirePurpose } from '../keyset/index.ts';
import * as sign from '../sign/index.ts';
import { MAX_AUDIT_CALL_BYTES, MAX_AUDIT_LINE_BYTES, overBytes } from '../internal/limits.ts';

export const CALL_VERSION = 'pql-call/v0';
export const LOG_VERSION = 'pql-audit/v0';
export const MAX_ARGS_BYTES = 65536;
export { MAX_AUDIT_CALL_BYTES, MAX_AUDIT_LINE_BYTES };
export const DEFAULT_MAX_SKEW_MS = 120_000;
export const ZERO_HASH = '0'.repeat(64);

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const INT_RE = /^(0|[1-9][0-9]*)$/;

const sha256Hex = (b: Uint8Array | string): string => crypto.createHash('sha256').update(b).digest('hex');
const utf8 = (s: string): Buffer => Buffer.from(s, 'utf8');
const isSafeInt = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;

// ---------------------------------------------------------------------------------------------
// Signed tool calls

export interface Call {
  v: string;
  agent: string;
  tool: string;
  args: string;
  args_sha256: string;
  nonce: string;
  ts: number;
  sig: string;
}

export type Reason = 'malformed' | 'args' | 'agent' | 'signature' | 'stale' | 'replay';

/** Thrown by verifyCall when a call is refused; `reason` names the first failed check. */
export class CallError extends PQLVerifyError {
  readonly reason: Reason;
  constructor(reason: Reason) {
    super(`pql: call refused: ${reason}`);
    this.reason = reason;
  }
}

/** The bytes a call signature covers (FORMAT.md §1). */
export function callMessage(agent: string, tool: string, argsSha256: string, nonce: string, ts: number): Buffer {
  return utf8(`PQL-CALL v0\n${agent}\n${tool}\n${argsSha256}\n${nonce}\n${ts}\n`);
}

export interface SignCallInput {
  agent: string;
  tool: string;
  /** JSON text, or any JSON value (serialized with JSON.stringify). */
  args: unknown;
  /** Signing time in ms (Date.now() by default). */
  now?: number;
}

/** Sign a tool call with the primary key of a private sign keyset. */
export function signCall(keyset: Keyset, input: SignCallInput): Call {
  requirePurpose(keyset, 'sign');
  const { agent, tool } = input;
  if (typeof agent !== 'string' || !ID_RE.test(agent) || typeof tool !== 'string' || !ID_RE.test(tool)) {
    throw new PQLError('pql: audit: bad agent or tool id');
  }
  const args = typeof input.args === 'string' ? input.args : JSON.stringify(input.args);
  if (typeof args !== 'string' || !args.isWellFormed() || utf8(args).length > MAX_ARGS_BYTES) {
    throw new PQLError('pql: audit: args must be well-formed text of at most 65536 UTF-8 bytes');
  }
  const ts = input.now ?? Date.now();
  if (!isSafeInt(ts)) throw new PQLError('pql: audit: bad timestamp');
  const argsSha256 = sha256Hex(utf8(args));
  const nonce = crypto.randomBytes(16).toString('hex');
  const sig = sign.toText(sign.sign(keyset, callMessage(agent, tool, argsSha256, nonce, ts)));
  return { v: CALL_VERSION, agent, tool, args, args_sha256: argsSha256, nonce, ts, sig };
}

/** Remembers accepted (agent, nonce) pairs for the freshness window. */
export class ReplayCache {
  #seen = new Map<string, number>(); // agent "\n" nonce -> expiry (ms)

  /** Records the pair; false if it was already there. Expired pairs are dropped first. */
  add(agent: string, nonce: string, expiry: number, now: number): boolean {
    for (const [k, exp] of this.#seen) if (exp < now) this.#seen.delete(k);
    const k = `${agent}\n${nonce}`;
    if (this.#seen.has(k)) return false;
    this.#seen.set(k, expiry);
    return true;
  }

  get size(): number {
    return this.#seen.size;
  }
}

export interface VerifyCallOptions {
  /** The public sign keyset for an agent id, or null/undefined if the agent is unknown. */
  keysFor: (agent: string) => Keyset | null | undefined;
  /** Verification time in ms (Date.now() by default). */
  now?: number;
  maxSkewMs?: number;
  /** Required: a repeated (agent, nonce) is refused and accepted calls are recorded. */
  replay: ReplayCache;
}

/**
 * Strictly parse a call from JSON text: exactly the FORMAT.md members with the right types. Text
 * over MAX_AUDIT_CALL_BYTES (512 KiB) is refused as malformed before parsing.
 */
export function parseCall(text: string): Call {
  if (typeof text !== 'string' || overBytes(text, MAX_AUDIT_CALL_BYTES)) throw new CallError('malformed');
  const o = strictParse(text, ['v', 'agent', 'tool', 'args', 'args_sha256', 'nonce', 'ts', 'sig'], ['ts']);
  if (!o) throw new CallError('malformed');
  return o as unknown as Call;
}

/**
 * Verify a call (an object, or JSON text). Returns the call when accepted; throws CallError with
 * the first failed check otherwise (FORMAT.md §1). The nonce is recorded only for accepted calls.
 */
export function verifyCall(call: unknown, opts: VerifyCallOptions): Call {
  if (!(opts?.replay instanceof ReplayCache)) throw new PQLError('pql: audit: verifyCall needs a shared ReplayCache ({ replay })');
  let c: Call;
  if (typeof call === 'string') c = parseCall(call);
  else if (call !== null && typeof call === 'object' && !Array.isArray(call)) c = call as Call;
  else throw new CallError('malformed');
  const keys = Object.keys(c);
  const want = ['v', 'agent', 'tool', 'args', 'args_sha256', 'nonce', 'ts', 'sig'];
  if (
    keys.length !== want.length || !want.every((k) => Object.hasOwn(c, k)) ||
    c.v !== CALL_VERSION || typeof c.agent !== 'string' || !ID_RE.test(c.agent) ||
    typeof c.tool !== 'string' || !ID_RE.test(c.tool) || typeof c.args !== 'string' || !c.args.isWellFormed() ||
    utf8(c.args).length > MAX_ARGS_BYTES || typeof c.args_sha256 !== 'string' || !HEX64_RE.test(c.args_sha256) ||
    typeof c.nonce !== 'string' || !NONCE_RE.test(c.nonce) || !isSafeInt(c.ts) ||
    typeof c.sig !== 'string' || !c.sig.startsWith('pqlg.')
  ) {
    throw new CallError('malformed');
  }
  if (sha256Hex(utf8(c.args)) !== c.args_sha256) throw new CallError('args');
  const ks = opts.keysFor(c.agent);
  if (!ks) throw new CallError('agent');
  try {
    sign.verify(ks, callMessage(c.agent, c.tool, c.args_sha256, c.nonce, c.ts), c.sig);
  } catch {
    throw new CallError('signature');
  }
  const now = opts.now ?? Date.now();
  const skew = opts.maxSkewMs && opts.maxSkewMs > 0 ? opts.maxSkewMs : DEFAULT_MAX_SKEW_MS;
  if (Math.abs(now - c.ts) > skew) throw new CallError('stale');
  if (!opts.replay.add(c.agent, c.nonce, c.ts + skew, now)) throw new CallError('replay');
  return { v: c.v, agent: c.agent, tool: c.tool, args: c.args, args_sha256: c.args_sha256, nonce: c.nonce, ts: c.ts, sig: c.sig };
}

// ---------------------------------------------------------------------------------------------
// Audit log

export interface Entry {
  v: string;
  seq: number;
  ts: number;
  prev: string;
  event: string;
  hash: string;
  sig: string;
}

/** The bytes an entry's hash and signature cover (FORMAT.md §2). */
export function entryMessage(seq: number, ts: number, prev: string, event: string): Buffer {
  return utf8(`PQL-AUDIT v0\n${seq}\n${ts}\n${prev}\n${sha256Hex(utf8(event))}\n`);
}

function eventText(event: unknown): string {
  const ev = typeof event === 'string' ? event : JSON.stringify(event);
  if (typeof ev !== 'string' || !ev.isWellFormed()) throw new PQLError('pql: audit: event must be well-formed text');
  return ev;
}

function buildEntry(keyset: Keyset, seq: number, ts: number, prev: string, event: string): Entry {
  if (!isSafeInt(ts)) throw new PQLError('pql: audit: bad timestamp');
  const msg = entryMessage(seq, ts, prev, event);
  return { v: LOG_VERSION, seq, ts, prev, event, hash: sha256Hex(msg), sig: sign.toText(sign.sign(keyset, msg)) };
}

/** Append-only audit log writer held in memory. */
export class AuditLog {
  readonly #keyset: Keyset;
  readonly #lines: string[] = [];
  #head = ZERO_HASH;
  #lastTs = 0;

  /** Signs with the primary key of a private sign keyset. */
  constructor(keyset: Keyset) {
    this.#keyset = requirePurpose(keyset, 'sign');
  }

  /** Sign and chain `event` (a string, or a JSON value serialized with JSON.stringify). */
  append(event: unknown, now: number = Date.now()): Entry {
    const e = buildEntry(this.#keyset, this.#lines.length, Math.max(now, this.#lastTs), this.#head, boundedEvent(event));
    this.#lines.push(entryLine(e));
    this.#head = e.hash;
    this.#lastTs = e.ts;
    return e;
  }

  /** The log as JSON Lines. */
  text(): string {
    return this.#lines.join('');
  }

  get head(): string {
    return this.#head;
  }

  get length(): number {
    return this.#lines.length;
  }
}

/** Convenience: append one event to `logText` (JSON Lines written by this format) and return the new text. */
export function append(keyset: Keyset, logText: string, event: unknown, now: number = Date.now()): string {
  requirePurpose(keyset, 'sign');
  const lines = splitLines(logText);
  let prev = ZERO_HASH;
  let lastTs = 0;
  if (lines.length) {
    const lastLine = lines[lines.length - 1];
    const last = overBytes(lastLine, MAX_AUDIT_LINE_BYTES) ? null : strictParse(lastLine, ENTRY_KEYS, ['seq', 'ts']);
    if (!last || last.seq !== lines.length - 1 || typeof last.hash !== 'string' || !HEX64_RE.test(last.hash)) {
      throw new PQLError('pql: audit: the last entry is malformed');
    }
    prev = last.hash;
    lastTs = last.ts as number;
  }
  const e = buildEntry(keyset, lines.length, Math.max(now, lastTs), prev, boundedEvent(event));
  const base = logText.length && !logText.endsWith('\n') ? logText + '\n' : logText;
  return base + entryLine(e);
}

// The writer never produces a line that verify would reject (spec/limits.md): the event is checked
// before signing, and the finished line (without its newline) before it is added.
function boundedEvent(event: unknown): string {
  const ev = eventText(event);
  if (overBytes(ev, MAX_AUDIT_LINE_BYTES)) throw new PQLError('pql: audit: event too large for one log line');
  return ev;
}

function entryLine(e: Entry): string {
  const line = JSON.stringify(e);
  if (overBytes(line, MAX_AUDIT_LINE_BYTES)) throw new PQLError('pql: audit: event too large for one log line');
  return line + '\n';
}

/**
 * What the verifier kept elsewhere to detect a truncated or rewritten log: the expected entry
 * count and head hash (AuditLog.length / AuditLog.head, or the last verify result). Without one,
 * cutting entries off the end is undetectable, so skipping it takes an explicit { unanchored: true }.
 */
export type Anchor = { length: number; head: string } | { unanchored: true };

export type VerifyResult =
  | { ok: true; entries: number; head: string; firstBad: -1 }
  | { ok: false; entries: number; head: string; firstBad: number; reason: string };

const ENTRY_KEYS = ['v', 'seq', 'ts', 'prev', 'event', 'hash', 'sig'];

/**
 * Verify an audit log (JSON Lines) with the writer's public sign keyset. Returns the first bad
 * entry (0-based) and why, or ok with the entry count and head hash (FORMAT.md §2). A line over
 * MAX_AUDIT_LINE_BYTES (1 MiB) is malformed and is not parsed. `anchor` is required: the expected
 * { length, head }, or { unanchored: true } to accept a log that may have been cut short.
 */
export function verify(keyset: Keyset, logText: string | Uint8Array, anchor: Anchor): VerifyResult {
  requirePurpose(keyset, 'sign');
  const a = anchor as { length?: unknown; head?: unknown; unanchored?: unknown } | null | undefined;
  const unanchored = a?.unanchored === true;
  if (!unanchored && !(isSafeInt(a?.length) && typeof a?.head === 'string' && HEX64_RE.test(a.head))) {
    throw new PQLError('pql: audit: verify needs an anchor { length, head }, or { unanchored: true } to skip the truncation check');
  }
  if (unanchored && (a?.length !== undefined || a?.head !== undefined)) throw new PQLError('pql: audit: an anchor is either { length, head } or { unanchored: true }');
  const text = typeof logText === 'string' ? logText : Buffer.from(logText).toString('utf8');
  const lines = splitLines(text);
  let prev = ZERO_HASH;
  let lastTs = 0;
  const bad = (i: number, reason: string): VerifyResult => ({ ok: false, entries: lines.length, head: prev, firstBad: i, reason });
  for (let i = 0; i < lines.length; i++) {
    const e = overBytes(lines[i], MAX_AUDIT_LINE_BYTES) ? null : strictParse(lines[i], ENTRY_KEYS, ['seq', 'ts']);
    if (
      !e || e.v !== LOG_VERSION || !isSafeInt(e.seq) || !isSafeInt(e.ts) || typeof e.prev !== 'string' || !HEX64_RE.test(e.prev) ||
      typeof e.event !== 'string' || !e.event.isWellFormed() || typeof e.hash !== 'string' || !HEX64_RE.test(e.hash) || typeof e.sig !== 'string'
    ) {
      return bad(i, 'malformed');
    }
    if (e.seq !== i) return bad(i, 'seq');
    if (e.prev !== prev) return bad(i, 'chain');
    if (e.ts < lastTs) return bad(i, 'ts');
    const msg = entryMessage(e.seq, e.ts, e.prev, e.event);
    if (sha256Hex(msg) !== e.hash) return bad(i, 'hash');
    try {
      sign.verify(keyset, msg, e.sig);
    } catch {
      return bad(i, 'signature');
    }
    prev = e.hash;
    lastTs = e.ts;
  }
  const n = lines.length;
  if (!unanchored) {
    const { length, head } = a as { length: number; head: string };
    if (n !== length) return bad(Math.min(n, length), 'length');
    if (prev !== head) return bad(Math.max(n - 1, 0), 'head');
  }
  return { ok: true, entries: n, head: prev, firstBad: -1 };
}

function splitLines(text: string): string[] {
  if (!text.length) return [];
  return (text.endsWith('\n') ? text.slice(0, -1) : text).split('\n');
}

type Obj = Record<string, unknown> & { seq?: number; ts?: number; hash?: string };

/**
 * JSON.parse with exactly `keys` as members. Members named in `ints` must be written as plain
 * non-negative decimal integers ("1.0", "1e0" and "-0" are rejected, as in the Go and Python SDKs);
 * the source text of numbers is read with the reviver's context argument.
 */
function strictParse(text: string, keys: string[], ints: string[]): Obj | null {
  let badNumber = false;
  let o: unknown;
  try {
    o = JSON.parse(text, function (this: unknown, key: string, value: unknown, ctx?: { source?: string }) {
      if (typeof value === 'number' && this !== null && typeof this === 'object' && !Array.isArray(this)) {
        if (ints.includes(key) && !(ctx && typeof ctx.source === 'string' && INT_RE.test(ctx.source))) badNumber = true;
      }
      return value;
    });
  } catch {
    return null;
  }
  if (badNumber || o === null || typeof o !== 'object' || Array.isArray(o)) return null;
  const got = Object.keys(o);
  if (got.length !== keys.length || !keys.every((k) => Object.hasOwn(o as object, k))) return null;
  return o as Obj;
}
