import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PQLOpenError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as rotate from '../rotate/index.ts';
import * as stream from './index.ts';

const C = stream.CHUNK_SIZE;
const H = stream.HEADER_LEN;
const W = C + 16;
const ks = keyset.create('seal');

async function collect(g: AsyncIterable<Buffer>): Promise<Buffer> {
  const out: Buffer[] = [];
  for await (const b of g) out.push(b);
  return Buffer.concat(out);
}
const seal = (pt: Buffer, k = ks) => collect(stream.sealStream(k, [pt]));
const open = (s: Buffer, k = ks) => collect(stream.openStream(k, [s]));

function chunks(s: Buffer): Buffer[] {
  let body = s.subarray(H);
  const out: Buffer[] = [];
  while (body.length > W) {
    out.push(body.subarray(0, W));
    body = body.subarray(W);
  }
  return [...out, body];
}

test('round-trips sizes with exact wire length', async () => {
  for (const n of [0, 1, C - 1, C, C + 1, 3 * C, 3 * C + 77]) {
    const pt = crypto.randomBytes(n);
    const s = await seal(pt, keyset.toPublic(ks));
    const full = Math.floor(n / C);
    assert.equal(s.length, H + full * W + (n - full * C) + 16, `n=${n}`);
    assert.deepEqual(await open(s), pt);
  }
});

test('small pieces in and out', async () => {
  const pt = crypto.randomBytes(2 * C + 5);
  const pieces: Buffer[] = [];
  for (let i = 0; i < pt.length; i += 1000) pieces.push(pt.subarray(i, i + 1000));
  const s = await collect(stream.sealStream(ks, pieces));
  const tiny: Buffer[] = [];
  for (let i = 0; i < s.length; i += 777) tiny.push(s.subarray(i, i + 777));
  assert.deepEqual(await collect(stream.openStream(ks, tiny)), pt);
});

test('truncation, reorder, swap, duplicate and tampering fail', async () => {
  const pt = crypto.randomBytes(3 * C + 100);
  const s = await seal(pt);
  const head = s.subarray(0, H);
  const cs = chunks(s);
  assert.equal(cs.length, 4);
  const other = await seal(pt);
  const ocs = chunks(other);
  const flip = (b: Buffer, i: number) => { const x = Buffer.from(b); x[i] ^= 1; return x; };
  const cases: Record<string, Buffer> = {
    'truncate mid-chunk': s.subarray(0, s.length - 50),
    'truncate at boundary': Buffer.concat([head, ...cs.slice(0, 3)]),
    'drop middle': Buffer.concat([head, cs[0], cs[2], cs[3]]),
    reorder: Buffer.concat([head, cs[1], cs[0], cs[2], cs[3]]),
    duplicate: Buffer.concat([head, cs[0], cs[0], cs[1], cs[2], cs[3]]),
    'swap from other stream': Buffer.concat([head, cs[0], ocs[1], cs[2], cs[3]]),
    'other header': Buffer.concat([other.subarray(0, H), ...cs]),
    'trailing byte': Buffer.concat([s, Buffer.from([0])]),
    empty: Buffer.alloc(0),
    'header only': head,
    'flip chunk': flip(s, H + 10),
    'flip tag': flip(s, s.length - 1),
    'flip header': flip(s, 8),
    'final first': Buffer.concat([head, cs[3]]),
  };
  for (const [name, bad] of Object.entries(cases)) await assert.rejects(open(bad), PQLOpenError, name);
  const s2 = await seal(Buffer.alloc(2 * C));
  await assert.rejects(open(s2.subarray(0, s2.length - 16)), PQLOpenError);
  await assert.rejects(open(s, keyset.toPublic(ks)), PQLOpenError);
});

test('rotation re-wraps only the header', async () => {
  const pt = crypto.randomBytes(C + 3);
  const s = await seal(pt);
  let ks2 = keyset.add(ks);
  ks2 = keyset.promote(ks2, ks2.keys[1].kid);
  const r = rotate.rewrap(ks2, s.subarray(0, H));
  assert.equal(r.changed, true);
  const j = keyset.toJSON(ks2, { secret: true });
  const dropped = keyset.load({ ...j, keys: j.keys.filter((k) => k.kid !== ks.primary.kid) });
  assert.deepEqual(await open(Buffer.concat([r.record, s.subarray(H)]), dropped), pt);
});
