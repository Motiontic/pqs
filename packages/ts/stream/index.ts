// pql.stream: chunked AEAD streams for large data (same bytes as the Go and Python SDKs).
//
//   stream  = record || chunk_0 || ... || chunk_last
//   record  = data-key record of kind stream (pql.rotate, 1271 bytes)
//   chunk_i = AES-256-GCM(data key, nonce_i, aad, plaintext_i) || tag (16)
//   nonce_i = 0x00 * 7 || u32(i) || final    (final = 0x01 on the last chunk)
//   aad     = record[0:22]
//
// Every chunk but the last holds exactly 64 KiB of plaintext; the last holds 0..64 KiB - 1 (an
// exact multiple ends with an empty final chunk). Index and final flag in the nonce catch
// truncation and reordered, dropped, duplicated or swapped chunks.
//
//   await pipeline(fs.createReadStream(src), (s) => stream.sealStream(ks, s), fs.createWriteStream(dst));
//
// A chunk's plaintext is yielded only after its tag verifies, but the stream is complete only when
// openStream finishes without throwing: on PQLOpenError discard everything already consumed.
import crypto from 'node:crypto';
import { PQLError, PQLOpenError } from '../errors.ts';
import { asBytes } from '../internal/bytes.ts';
import type { Keyset } from '../keyset/index.ts';
import { KIND_STREAM, PREFIX_LEN, RECORD_LEN, newDataKey, openDataKey } from '../rotate/index.ts';
import { openRefusal } from '../fips/internal.ts';

export const CHUNK_SIZE = 64 * 1024;
export const TAG_LEN = 16;
export const HEADER_LEN = RECORD_LEN;
const WIRE = CHUNK_SIZE + TAG_LEN;
const MAX_CHUNKS = 0xffffffff;

type Source = Iterable<Uint8Array> | AsyncIterable<Uint8Array>;

function nonce(i: number, final: boolean): Buffer {
  const n = Buffer.alloc(12);
  n.writeUInt32BE(i, 7);
  n[11] = final ? 1 : 0;
  return n;
}

function encrypt(key: Buffer, i: number, final: boolean, ad: Buffer, pt: Buffer): Buffer {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce(i, final));
  c.setAAD(ad);
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
}

function decrypt(key: Buffer, i: number, final: boolean, ad: Buffer, chunk: Buffer): Buffer {
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce(i, final));
  d.setAAD(ad);
  d.setAuthTag(chunk.subarray(chunk.length - TAG_LEN));
  const head = d.update(chunk.subarray(0, chunk.length - TAG_LEN));
  try {
    d.final();
  } catch (e) {
    head.fill(0);
    throw e;
  }
  return head;
}

/** Growable byte queue so we never re-concatenate the whole buffer per piece. */
class Queue {
  #parts: Buffer[] = [];
  length = 0;
  push(b: Buffer): void {
    if (b.length) {
      this.#parts.push(b);
      this.length += b.length;
    }
  }
  take(n: number): Buffer {
    const out = Buffer.allocUnsafe(n);
    let o = 0;
    while (o < n) {
      const p = this.#parts[0];
      const k = Math.min(p.length, n - o);
      p.copy(out, o, 0, k);
      o += k;
      if (k === p.length) this.#parts.shift();
      else this.#parts[0] = p.subarray(k);
    }
    this.length -= n;
    return out;
  }
}

/** Seal plaintext pieces (any sizes) into stream bytes: the header, then one chunk at a time. */
export async function* sealStream(keyset: Keyset, source: Source): AsyncGenerator<Buffer> {
  const { record, dataKey } = newDataKey(keyset, KIND_STREAM);
  const ad = record.subarray(0, PREFIX_LEN);
  try {
    yield record;
    const q = new Queue();
    let index = 0;
    for await (const piece of source) {
      q.push(asBytes(piece, 'stream data'));
      // Hold back a full chunk until more data arrives: only the end knows which chunk is last.
      while (q.length > CHUNK_SIZE) {
        if (index >= MAX_CHUNKS) throw new PQLError('pql: stream: too many chunks');
        yield encrypt(dataKey, index++, false, ad, q.take(CHUNK_SIZE));
      }
    }
    if (q.length === CHUNK_SIZE) yield encrypt(dataKey, index++, false, ad, q.take(CHUNK_SIZE));
    if (index > MAX_CHUNKS) throw new PQLError('pql: stream: too many chunks');
    yield encrypt(dataKey, index, true, ad, q.take(q.length));
  } finally {
    dataKey.fill(0);
  }
}

async function* openInner(keyset: Keyset, source: Source): AsyncGenerator<Buffer> {
  const q = new Queue();
  const it = (Symbol.asyncIterator in (source as object)
    ? (source as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]()
    : (source as Iterable<Uint8Array>)[Symbol.iterator]()) as AsyncIterator<Uint8Array> | Iterator<Uint8Array>;
  let eof = false;
  const fill = async (n: number): Promise<void> => {
    while (q.length < n && !eof) {
      const r = await it.next();
      if (r.done) eof = true;
      else q.push(asBytes(r.value, 'stream data'));
    }
  };
  await fill(HEADER_LEN);
  if (q.length < HEADER_LEN) throw new PQLError('truncated header');
  const record = q.take(HEADER_LEN);
  const { dataKey } = openDataKey(keyset, record, KIND_STREAM);
  const ad = record.subarray(0, PREFIX_LEN);
  try {
    for (let index = 0; ; index++) {
      if (index > MAX_CHUNKS) throw new PQLError('too many chunks');
      // One byte of look-ahead tells a full chunk that is not last from a cut stream.
      await fill(WIRE + 1);
      let final: boolean;
      let chunk: Buffer;
      if (q.length > WIRE) {
        chunk = q.take(WIRE);
        final = false;
      } else if (q.length === WIRE) {
        throw new PQLError('final chunk missing');
      } else {
        chunk = q.take(q.length);
        final = true;
      }
      if (chunk.length < TAG_LEN) throw new PQLError('truncated chunk');
      const pt = decrypt(dataKey, index, final, ad, chunk);
      if (pt.length) yield pt;
      if (final) return;
    }
  } finally {
    dataKey.fill(0);
  }
}

/**
 * Open stream bytes given as pieces of any size (a Node Readable works); yields verified plaintext.
 * Any failure throws the single PQLOpenError.
 */
export async function* openStream(keyset: Keyset, source: Source): AsyncGenerator<Buffer> {
  try {
    yield* openInner(keyset, source);
  } catch (e) {
    throw openRefusal(e) ?? new PQLOpenError('pql: open failed');
  }
}
