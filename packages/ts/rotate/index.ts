// pql.rotate: data-key records and the rotation step that re-wraps them.
//
// Batch sealing (pql.sealBatch) and streams (pql.stream) encrypt data under a random 32-byte data
// key stored next to the data in a data-key record. Only the record depends on a keyset key, so
// rotating the keyset re-wraps records and never touches the bulk data.
//
// Data-key record v0 ("PQLK"), integers big-endian (same bytes in the Go and Python SDKs):
//
//   offset  size  field
//   0       4     magic "PQLK"
//   4       1     version 0x00
//   5       1     kind: 0x01 batch, 0x02 stream
//   6       16    id (random; stable across rotation)
//   22      1249  PQL1 envelope (spec/envelope.md) of: record[0:22] || data key (32)
//
// The record length is fixed for a PQL-DEFAULT envelope, so v0 records are wrapped only to a
// PQL-DEFAULT primary key; a PQL-HIGH / PQL-CNSA primary is refused (PQLError) instead of writing
// a record that no SDK would read back. Records under PQL-DEFAULT keys still open from a keyset
// that also holds keys of other suites.
//
// FIPS mode allows only PQL-CNSA seal keys, so v0 records (always PQL-DEFAULT) are refused there,
// and with them sealBatch and stream: PQLError when sealing, PQLOpenError when opening, both
// naming FIPS mode.
import crypto from 'node:crypto';
import { PQLError, PQLOpenError } from '../errors.ts';
import { asBytes } from '../internal/bytes.ts';
import { requirePurpose } from '../keyset/index.ts';
import type { Keyset } from '../keyset/index.ts';
import * as seal from '../seal/index.ts';
import { openRefusal, requireSealSuite } from '../fips/internal.ts';

export const KIND_BATCH = 0x01;
export const KIND_STREAM = 0x02;
export type Kind = typeof KIND_BATCH | typeof KIND_STREAM;

const MAGIC = Buffer.from('PQLK', 'ascii');
const VERSION = 0x00;
export const ID_LEN = 16;
export const DATA_KEY_LEN = 32;
export const PREFIX_LEN = 4 + 1 + 1 + ID_LEN; // 22
export const RECORD_LEN = PREFIX_LEN + 1195 + PREFIX_LEN + DATA_KEY_LEN; // 1271
const KID_OFF = PREFIX_LEN + 7;
const KID_LEN = 8;

export interface DataKey {
  record: Buffer;
  dataKey: Buffer;
  id: Buffer;
}

function requireDefaultPrimary(keyset: Keyset): void {
  requireSealSuite('PQL-DEFAULT');
  if (requirePurpose(keyset, 'seal').primary.suite !== 'PQL-DEFAULT') throw new PQLError('pql: rotate: data-key records v0 need a PQL-DEFAULT primary key');
}

/** A fresh data key wrapped to the keyset's primary key (a public seal keyset is enough). */
export function newDataKey(keyset: Keyset, kind: Kind): DataKey {
  if (kind !== KIND_BATCH && kind !== KIND_STREAM) throw new PQLError('pql: rotate: unknown data-key kind');
  requireDefaultPrimary(keyset);
  const id = crypto.randomBytes(ID_LEN);
  const dataKey = crypto.randomBytes(DATA_KEY_LEN);
  const prefix = Buffer.concat([MAGIC, Buffer.from([VERSION, kind]), id]);
  const pt = Buffer.concat([prefix, dataKey]);
  try {
    return { record: Buffer.concat([prefix, seal.seal(keyset, pt)]), dataKey, id };
  } finally {
    pt.fill(0);
  }
}

function unwrap(keyset: Keyset, record: Uint8Array): Buffer {
  const rec = asBytes(record, 'record');
  if (rec.length !== RECORD_LEN || !rec.subarray(0, 4).equals(MAGIC) || rec[4] !== VERSION) throw new PQLError('framing');
  if (rec[5] !== KIND_BATCH && rec[5] !== KIND_STREAM) throw new PQLError('kind');
  const pt = seal.open(keyset, rec.subarray(PREFIX_LEN));
  if (pt.length !== PREFIX_LEN + DATA_KEY_LEN || !crypto.timingSafeEqual(pt.subarray(0, PREFIX_LEN), rec.subarray(0, PREFIX_LEN))) {
    pt.fill(0);
    throw new PQLError('prefix');
  }
  return pt;
}

/** Unwrap a record of the expected kind. Any failure throws the single PQLOpenError. */
export function openDataKey(keyset: Keyset, record: Uint8Array, kind: Kind): { dataKey: Buffer; id: Buffer } {
  let pt: Buffer;
  try {
    requireSealSuite('PQL-DEFAULT');
    pt = unwrap(keyset, record);
  } catch (e) {
    throw openRefusal(e) ?? new PQLOpenError('pql: open failed');
  }
  if (record[5] !== kind) {
    pt.fill(0);
    throw new PQLOpenError('pql: open failed');
  }
  const dataKey = Buffer.from(pt.subarray(PREFIX_LEN));
  pt.fill(0);
  return { dataKey, id: Buffer.from(record.subarray(6, PREFIX_LEN)) };
}

function wellFormed(record: Uint8Array): boolean {
  return record instanceof Uint8Array && record.length === RECORD_LEN && Buffer.from(record.subarray(0, 4)).equals(MAGIC) && record[4] === VERSION;
}

/** The id of a well-formed record (not authenticated: openDataKey checks it), or null. */
export function recordId(record: Uint8Array): Buffer | null {
  return wellFormed(record) ? Buffer.from(record.subarray(6, PREFIX_LEN)) : null;
}

/** Lowercase-hex kid of the keyset key that wraps the record, or null. */
export function recordKid(record: Uint8Array): string | null {
  return wellFormed(record) ? Buffer.from(record.subarray(KID_OFF, KID_OFF + KID_LEN)).toString('hex') : null;
}

/**
 * Re-wrap a record's data key to the keyset's current primary key. Id, kind and data key are
 * unchanged, so the protected data stays readable untouched. A record already under the primary
 * comes back unchanged with changed = false. Throws PQLOpenError when the record does not open.
 */
export function rewrap(keyset: Keyset, record: Uint8Array): { record: Buffer; changed: boolean } {
  let pt: Buffer;
  try {
    requireSealSuite('PQL-DEFAULT');
    pt = unwrap(keyset, record);
  } catch (e) {
    throw openRefusal(e) ?? new PQLOpenError('pql: open failed');
  }
  try {
    const rec = Buffer.from(record);
    if (rec.subarray(KID_OFF, KID_OFF + KID_LEN).toString('hex') === keyset.primary.kid) return { record: rec, changed: false };
    requireDefaultPrimary(keyset);
    return { record: Buffer.concat([rec.subarray(0, PREFIX_LEN), seal.seal(keyset, pt)]), changed: true };
  } finally {
    pt.fill(0);
  }
}

export interface RewrapStats {
  seen: number;
  rewrapped: number;
  failed: number;
}

/** The rotation job: re-wrap every record not under the primary and hand (old, new) to store. */
export async function rewrapAll(
  keyset: Keyset,
  records: Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
  store: (old: Uint8Array, updated: Buffer) => void | Promise<void>,
): Promise<RewrapStats> {
  requireSealSuite('PQL-DEFAULT'); // refuse up front rather than count every record as failed
  const st: RewrapStats = { seen: 0, rewrapped: 0, failed: 0 };
  for await (const rec of records) {
    st.seen++;
    try {
      const r = rewrap(keyset, rec);
      if (r.changed) {
        await store(rec, r.record);
        st.rewrapped++;
      }
    } catch {
      st.failed++;
    }
  }
  return st;
}
