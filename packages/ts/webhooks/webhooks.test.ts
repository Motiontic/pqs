// pql.webhooks: ML-DSA-44 webhook signatures, 5-minute window and replay cache.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PQLError, PQLVerifyError } from '../errors.ts';
import { b64u, fromB64uOrNull } from '../internal/bytes.ts';
import * as W from './index.ts';

const T0 = 1_800_000_000;

function pair(cacheSize?: number) {
  const clock = { now: T0 * 1000 };
  const key = W.generateKey();
  const v = new W.Verifier([key.public], { clock: () => clock.now, cache: new W.ReplayCache(cacheSize) });
  return { key, v, clock };
}

function rejects(fn: () => unknown, reason: W.Reason) {
  assert.throws(fn, (e: unknown) => e instanceof W.WebhookError && e instanceof PQLVerifyError && e.reason === reason);
}

const enc = (s: string) => Buffer.from(s);

test('sign and verify', () => {
  const { key, v } = pair();
  const body = enc('{"type":"invoice.paid"}');
  const h = W.sign(key, body, T0);
  assert.ok(h.startsWith(`t=${T0},kid=${key.kid},sig=`));
  assert.equal(v.verify(h, body), key.kid);
});

test('key from seed, sizes, secret not enumerable', () => {
  const { key } = pair();
  const k2 = W.keyFromSeed(key.seed);
  assert.equal(k2.kid, key.kid);
  assert.ok(k2.public.equals(key.public));
  assert.equal(key.public.length, 1312);
  assert.match(key.kid, /^[0-9a-f]{16}$/);
  assert.ok(!JSON.stringify(key).includes('seed'));
  assert.throws(() => W.keyFromSeed(Buffer.alloc(31)), PQLError);
  assert.throws(() => new W.Verifier([], { cache: new W.ReplayCache() }), PQLError);
  assert.throws(() => new W.Verifier([Buffer.alloc(10)], { cache: new W.ReplayCache() }), PQLError);
});

test('replay rejected', () => {
  const { key, v } = pair();
  const body = enc('hello');
  const h = W.sign(key, body, T0);
  v.verify(h, body);
  rejects(() => v.verify(h, body), 'replay');
  rejects(() => v.verify(W.sign(key, body, T0), body), 'replay');
  v.verify(W.sign(key, body, T0 + 1), body);
});

test('edited body rejected and not recorded', () => {
  const { key, v } = pair();
  const h = W.sign(key, enc('{"amount":10}'), T0);
  rejects(() => v.verify(h, enc('{"amount":99}')), 'bad_signature');
  v.verify(h, enc('{"amount":10}'));
});

test('tampered timestamp or signature rejected', () => {
  const { key, v } = pair();
  const h = W.sign(key, enc('x'), T0);
  rejects(() => v.verify(h.replace(`t=${T0}`, `t=${T0 + 1}`), enc('x')), 'bad_signature');
  const sig = fromB64uOrNull(h.split(',sig=')[1])!;
  sig[100] ^= 1;
  rejects(() => v.verify(`t=${T0},kid=${key.kid},sig=${b64u(sig)}`, enc('x')), 'bad_signature');
});

test('unknown key rejected; claiming a trusted kid fails the signature', () => {
  const { key, v } = pair();
  const rogue = W.generateKey();
  rejects(() => v.verify(W.sign(rogue, enc('x'), T0), enc('x')), 'unknown_key');
  rejects(() => v.verify(W.sign(rogue, enc('x'), T0).replace(rogue.kid, key.kid), enc('x')), 'bad_signature');
});

test('5-minute window', () => {
  const { key, v } = pair();
  for (const d of [-300, 300, -240, 0]) v.verify(W.sign(key, enc(String(d)), T0 + d), enc(String(d)));
  for (const d of [-301, 301, -3600, 86400]) rejects(() => v.verify(W.sign(key, enc(String(d)), T0 + d), enc(String(d))), 'expired');
});

test('malformed headers', () => {
  const { key, v } = pair();
  const good = W.sign(key, enc(''), T0);
  const sig = good.split(',sig=')[1];
  const kid = key.kid;
  for (const h of [
    '', null, undefined, 'garbage', good + ',', ' ' + good, good.replace('t=', 'T='),
    `kid=${kid},t=${T0},sig=${sig}`, `t=0${T0},kid=${kid},sig=${sig}`, `t=-1,kid=${kid},sig=${sig}`,
    `t=${T0},kid=${kid.toUpperCase()},sig=${sig}`, `t=${T0},kid=${kid.slice(0, 15)},sig=${sig}`,
    `t=${T0},kid=${kid},sig=${sig}=`, `t=${T0},kid=${kid},sig=${sig.slice(0, -4)}`,
    `t=1800000000000,kid=${kid},sig=${sig}`, good + '\n',
  ]) {
    rejects(() => v.verify(h, enc('')), 'malformed');
  }
  v.verify(good, enc(''));
});

test('full replay cache fails closed, then frees expired entries', () => {
  const { key, v, clock } = pair(2);
  for (let i = 0; i < 2; i++) v.verify(W.sign(key, Buffer.from([i]), T0), Buffer.from([i]));
  rejects(() => v.verify(W.sign(key, Buffer.from([9]), T0), Buffer.from([9])), 'cache_full');
  clock.now += 301_000;
  v.verify(W.sign(key, Buffer.from([9]), T0 + 301), Buffer.from([9]));
});

test('one-shot verify needs a shared cache', () => {
  const { key } = pair();
  const cache = new W.ReplayCache();
  const h = W.sign(key, enc('x'));
  assert.equal(W.verify([key.public], h, enc('x'), { cache }), key.kid);
  rejects(() => W.verify([key.public], h, enc('x'), { cache }), 'replay');
  assert.throws(() => W.verify([key.public], h, enc('x'), {} as never), PQLError);
});

test('bad arguments', () => {
  const { key } = pair();
  assert.throws(() => new W.Verifier([key.public], { tolerance: 0, cache: new W.ReplayCache() }), PQLError);
  assert.throws(() => W.sign(key, enc('x'), -1), PQLError);
  assert.throws(() => W.sign(key, 'text' as never), PQLError);
});

test('signature header over MAX_WEBHOOK_HEADER_BYTES is malformed, checked before the regex', () => {
  const { key, v } = pair();
  const body = enc('x');
  const h = W.sign(key, body, T0);
  assert.equal(W.MAX_WEBHOOK_HEADER_BYTES, 8192);
  assert.ok(h.length < W.MAX_WEBHOOK_HEADER_BYTES);
  // No well-formed header comes near the limit (the signature is fixed length), so only over-limit
  // inputs are meaningful here: ASCII, and multi-byte text short in UTF-16 but long in UTF-8.
  rejects(() => v.verify(h + ' '.repeat(W.MAX_WEBHOOK_HEADER_BYTES + 1 - h.length), body), 'malformed');
  rejects(() => v.verify('t=' + '9'.repeat(W.MAX_WEBHOOK_HEADER_BYTES), body), 'malformed');
  rejects(() => v.verify('é'.repeat(W.MAX_WEBHOOK_HEADER_BYTES / 2 + 1), body), 'malformed');
  assert.equal(v.verify(h, body), key.kid);
});

// The size check runs before the header regex: a header at the limit reaches the regex, one byte over
// does not. No well-formed header comes near 8 KiB, so the regex call is the observable step (RegExp
// exec is counted for this one synchronous call). Removing the size check fails this.
test('verify checks the header size before the regex', () => {
  const { key, v } = pair();
  const body = enc('x');
  const prefix = W.sign(key, body, T0).split(',sig=')[0] + ',sig=';
  const execs = (h: string): number => {
    const exec = RegExp.prototype.exec;
    let n = 0;
    RegExp.prototype.exec = function (this: RegExp, s: string) { if (s === h) n++; return exec.call(this, s); };
    try {
      rejects(() => v.verify(h, body), 'malformed');
    } finally {
      RegExp.prototype.exec = exec;
    }
    return n;
  };
  const at = prefix + 'A'.repeat(W.MAX_WEBHOOK_HEADER_BYTES - prefix.length);
  assert.equal(execs(at), 1, 'control: a header at the limit reaches the regex');
  assert.equal(execs(at + 'A'), 0, 'a header over the limit reached the regex');
});

test('Verifier needs a replay cache: no private default that would lose replays across instances', () => {
  const key = W.generateKey();
  assert.throws(() => new (W.Verifier as unknown as new (k: Uint8Array[]) => W.Verifier)([key.public]), /ReplayCache/);
  assert.throws(() => new W.Verifier([key.public], {} as never), /ReplayCache/);
  assert.throws(() => new W.Verifier([key.public], { cache: new Map() } as never), /ReplayCache/);
  // Two Verifiers sharing one cache catch a replay across them.
  const cache = new W.ReplayCache();
  const h = W.sign(key, enc('x'));
  assert.equal(new W.Verifier([key.public], { cache }).verify(h, enc('x')), key.kid);
  rejects(() => new W.Verifier([key.public], { cache }).verify(h, enc('x')), 'replay');
});
