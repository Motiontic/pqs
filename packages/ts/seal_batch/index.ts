// pql.sealBatch: many small values (database fields) under one wrapped data key.
//
// One X-Wing encapsulation per batch: the data key is wrapped once in a data-key record
// (pql.rotate) and every field is AES-256-GCM under it, bound to its context (table, column,
// row id) through the associated data. Same bytes as the Go and Python SDKs.
//
// Field v0 (29 bytes of overhead):  0x00 || nonce (12) || AES-256-GCM(dk, nonce, aad, pt) || tag
//   aad = "PQLF v0" || batch id (16) || u16 len || table || u16 len || column || u16 len || row
import crypto from 'node:crypto';
import { PQLError, PQLOpenError } from '../errors.ts';
import { asBytes, u16 } from '../internal/bytes.ts';
import { MAX_PLAINTEXT } from '../internal/limits.ts';
import type { Keyset } from '../keyset/index.ts';
import { KIND_BATCH, newDataKey, openDataKey } from '../rotate/index.ts';

export interface Context {
  table: string;
  column: string;
  row: string;
}

const VERSION = 0x00;
const NONCE_LEN = 12;
const TAG_LEN = 16;
export const FIELD_OVERHEAD = 1 + NONCE_LEN + TAG_LEN; // 29
export const MAX_FIELDS = 1 << 24;
/** Longest field Opener.open accepts: FIELD_OVERHEAD + MAX_PLAINTEXT. */
export const MAX_FIELD_LEN = FIELD_OVERHEAD + MAX_PLAINTEXT;
export { MAX_PLAINTEXT };
const LABEL = Buffer.from('PQLF v0', 'ascii');
// Clears a Sealer's or Opener's data key; used by the one-shot sealBatch/openBatch (not exported).
const WIPE = Symbol('pql.sealBatch.wipe');

/**
 * Associated data binding a field to its batch and (table, column, row). No part may be empty: a
 * field that is not bound to its exact location could be moved elsewhere and still open.
 */
export function aad(batchId: Uint8Array, ctx: Context): Buffer {
  if (!ctx || typeof ctx.table !== 'string' || typeof ctx.column !== 'string' || typeof ctx.row !== 'string') {
    throw new PQLError('pql: context must be { table, column, row } strings');
  }
  if (ctx.table === '' || ctx.column === '' || ctx.row === '') {
    throw new PQLError('pql: sealBatch: empty context part; give the table, column and row id the field belongs to');
  }
  const parts: Buffer[] = [LABEL, Buffer.from(batchId)];
  for (const p of [ctx.table, ctx.column, ctx.row]) {
    const b = Buffer.from(p, 'utf8');
    if (b.length > 0xffff) throw new PQLError('pql: sealBatch: context part longer than 65535 bytes');
    parts.push(u16(b.length), b);
  }
  return Buffer.concat(parts);
}

/** Seals the fields of one batch. */
export class Sealer {
  readonly id: Buffer;
  readonly record: Buffer;
  #key: Buffer;
  #n = 0;

  constructor(keyset: Keyset) {
    const dk = newDataKey(keyset, KIND_BATCH);
    this.id = dk.id;
    this.record = dk.record;
    this.#key = dk.dataKey;
  }

  seal(ctx: Context, plaintext: Uint8Array): Buffer {
    const pt = asBytes(plaintext, 'plaintext');
    if (pt.length > MAX_PLAINTEXT) throw new PQLError(`pql: sealBatch: plaintext is longer than ${MAX_PLAINTEXT} bytes`);
    const a = aad(this.id, ctx);
    if (this.#n >= MAX_FIELDS) throw new PQLError('pql: sealBatch: batch is full; start a new batch');
    this.#n++;
    const nonce = crypto.randomBytes(NONCE_LEN);
    const c = crypto.createCipheriv('aes-256-gcm', this.#key, nonce);
    c.setAAD(a);
    return Buffer.concat([Buffer.from([VERSION]), nonce, c.update(pt), c.final(), c.getAuthTag()]);
  }

  [WIPE](): void {
    this.#key.fill(0);
  }
}

/** Opens the fields of one batch. The constructor throws PQLOpenError if the record does not open. */
export class Opener {
  readonly id: Buffer;
  #key: Buffer;

  constructor(keyset: Keyset, record: Uint8Array) {
    const { dataKey, id } = openDataKey(keyset, record, KIND_BATCH);
    this.id = id;
    this.#key = dataKey;
  }

  /** Throws the single PQLOpenError on any failure; never returns partial plaintext. */
  open(ctx: Context, field: Uint8Array): Buffer {
    try {
      const f = asBytes(field, 'field');
      if (f.length < FIELD_OVERHEAD || f.length > MAX_FIELD_LEN || f[0] !== VERSION) throw new PQLError('framing');
      const d = crypto.createDecipheriv('aes-256-gcm', this.#key, f.subarray(1, 1 + NONCE_LEN));
      d.setAAD(aad(this.id, ctx));
      d.setAuthTag(f.subarray(f.length - TAG_LEN));
      const head = d.update(f.subarray(1 + NONCE_LEN, f.length - TAG_LEN));
      try {
        d.final();
      } catch (e) {
        head.fill(0);
        throw e;
      }
      return head;
    } catch {
      throw new PQLOpenError('pql: open failed');
    }
  }

  [WIPE](): void {
    this.#key.fill(0);
  }
}

export interface Item {
  context: Context;
  plaintext: Uint8Array;
}

/** Seal every item under one new data key. */
export function sealBatch(keyset: Keyset, items: readonly Item[]): { record: Buffer; fields: Buffer[] } {
  if (items.length > MAX_FIELDS) throw new PQLError('pql: sealBatch: too many items');
  const s = new Sealer(keyset);
  try {
    return { record: s.record, fields: items.map((it) => s.seal(it.context, it.plaintext)) };
  } finally {
    s[WIPE]();
  }
}

/** Open fields sealed by sealBatch. All or nothing: any failure throws PQLOpenError. */
export function openBatch(keyset: Keyset, record: Uint8Array, contexts: readonly Context[], fields: readonly Uint8Array[]): Buffer[] {
  if (contexts.length !== fields.length) throw new PQLOpenError('pql: open failed');
  const o = new Opener(keyset, record);
  const out: Buffer[] = [];
  try {
    for (let i = 0; i < fields.length; i++) out.push(o.open(contexts[i], fields[i]));
  } catch (e) {
    for (const p of out) p.fill(0);
    throw e;
  } finally {
    o[WIPE]();
  }
  return out;
}
