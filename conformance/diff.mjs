// Cross-SDK differential fuzzer (SPEC acceptance 4): the same mutated bytes go to ts, py and go,
// and the three must agree exactly.
//
//   node conformance/diff.mjs [--seed HEX] [--iterations N] [--producer ts|py|go] [--ops LIST]
//                             [--batch N] [--keep]
//   node conformance/diff.mjs --replay CRASH_DIR
//
// Setup: ONE SDK (the producer; picked from the seed so it rotates across runs, or --producer)
// creates seal and sign keysets for PQL-DEFAULT, PQL-HIGH and PQL-CNSA and a token keyset, and
// produces valid artifacts: envelopes (binary + pql1. text), signatures (binary + pqlg. text) with
// their messages, and tokens (some built to sit exactly on the expiry/iat skew boundaries).
// Round 0 sends every artifact unmodified and checks the expected outcome, so a broken harness
// cannot pass by having every SDK reject everything.
//
// Each round then mutates --batch (default 200) artifacts (bit flips, byte insert/delete,
// truncation, splices, suite-id rewrites, base64 alphabet/padding/case tweaks, keyset JSON edits,
// token part edits; a few unmodified) and sends the SAME inputs to a long-running batch driver of
// each SDK (JSON lines on stdin/stdout; protocol in conformance/README.md). Each input runs
// seal.open, sign.verify, tokens.check or keyset.load, and each SDK answers accept (with the SHA-256
// of the plaintext, or of the canonical JSON of the claims or of the loaded keyset) or reject (with
// a canonical error class: open-error, verify-error, keyset-error, else "other").
//
// Pass = for every input, all three accept with the same hash, or all three reject; and no SDK ever
// answers "other" (an unexpected exception type is a failure on its own). Anything else writes the
// input, each SDK's answer and the keyset files it needs to $PQL_FUZZ_CRASH_DIR (default
// $TMPDIR/pql-diff-crashers), prints the seed and exits 1. `--replay DIR` re-runs one saved input.
//
// Time box: PQL_DIFF_SECONDS (default 10) for the fuzzing phase; --iterations N stops after N
// mutated inputs (with both, whichever comes first). The seed fixes every mutation choice and the
// fixture plaintexts; keys and ciphertexts are fresh per run, so the crash dir is the exact
// reproducer. Private test keysets live in a temp dir (0600) deleted on exit and on interrupt.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LANGS = ['ts', 'py', 'go'];
const SUITES = { 'PQL-DEFAULT': 0x0001, 'PQL-HIGH': 0x0002, 'PQL-CNSA': 0x0003 };
const OPS = ['open', 'verify', 'check', 'load'];
const ISS = 'https://issuer.pql.test';
const AUD = 'pql-diff';
const NOW = 1798761600; // 2027-01-01T00:00:00Z, fixed so expiry cannot differ between SDKs
const USAGE = 'usage: node conformance/diff.mjs [--seed HEX] [--iterations N] [--producer ts|py|go] [--ops open,verify,check,load] [--batch N] [--keep] | --replay CRASH_DIR';

let opts;
try {
  ({ values: opts } = parseArgs({
    options: {
      seed: { type: 'string' }, iterations: { type: 'string' }, producer: { type: 'string' }, ops: { type: 'string' },
      batch: { type: 'string' }, keep: { type: 'boolean' }, replay: { type: 'string' },
    },
    strict: true, allowPositionals: false,
  }));
  if (opts.seed !== undefined && !/^[0-9a-fA-F]{1,16}$/.test(opts.seed)) throw new Error(`--seed must be 1-16 hex digits, got '${opts.seed}'`);
  for (const k of ['iterations', 'batch']) if (opts[k] !== undefined && !/^[1-9]\d*$/.test(opts[k])) throw new Error(`--${k} must be a positive integer, got '${opts[k]}'`);
  if (opts.producer !== undefined && !LANGS.includes(opts.producer)) throw new Error(`--producer must be ts, py or go, got '${opts.producer}'`);
  if (opts.ops !== undefined && !opts.ops.split(',').every((o) => OPS.includes(o))) throw new Error(`--ops must list ${OPS.join('/')}, got '${opts.ops}'`);
  if (opts.replay !== undefined && (opts.replay === '' || opts.replay.startsWith('-'))) throw new Error('--replay needs a crash dir');
  const envSec = process.env.PQL_DIFF_SECONDS;
  if (envSec !== undefined && !/^\d+(\.\d+)?$/.test(envSec)) throw new Error(`PQL_DIFF_SECONDS must be a number, got '${envSec}'`);
} catch (e) {
  console.error(`diff: ${USAGE}\ndiff: ${e.message}`);
  process.exit(2);
}
const SEED = (opts.seed ?? crypto.randomBytes(8).toString('hex')).toLowerCase().padStart(16, '0');
const ITERATIONS = opts.iterations ? Number(opts.iterations) : null;
const SECONDS = process.env.PQL_DIFF_SECONDS !== undefined ? Number(process.env.PQL_DIFF_SECONDS) : (ITERATIONS ? null : 10);
const BATCH = opts.batch ? Number(opts.batch) : 200;
const ENABLED = new Set(opts.ops ? opts.ops.split(',') : OPS);
const PRODUCER = opts.producer ?? LANGS[Number(BigInt(`0x${SEED}`) % 3n)];
const CRASH_DIR = path.resolve(process.env.PQL_FUZZ_CRASH_DIR || path.join(os.tmpdir(), 'pql-diff-crashers'));
const keep = opts.keep === true;

// ---- work dir, children, cleanup (mirrors matrix.mjs) ----
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-diff-'));
let cleaned = false;
function cleanup() {
  if (cleaned) return;
  cleaned = true;
  for (const c of children) c.kill('SIGKILL');
  if (keep) console.log(`diff: kept work dir ${work} (contains private test keysets; delete it)`);
  else fs.rmSync(work, { recursive: true, force: true });
}
const children = new Set();
for (const [sig, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]]) {
  process.on(sig, () => {
    console.error(`diff: interrupted (${sig})`);
    cleanup();
    process.exit(code);
  });
}

function exec(cmd, argv, o) {
  return new Promise((resolve, reject) => {
    const c = spawn(cmd, argv, { ...o, stdio: ['ignore', 'inherit', 'inherit'] });
    children.add(c);
    c.on('error', (e) => { children.delete(c); reject(e); });
    c.on('exit', (status, signal) => {
      children.delete(c);
      if (status === 0) resolve();
      else reject(new Error(`command failed (${signal ?? `exit ${status}`}): ${[cmd, ...argv].join(' ')}`));
    });
  });
}
function driverCmd(lang) {
  if (lang === 'ts') return { cmd: process.execPath, pre: [path.join(ROOT, 'conformance/drivers/ts.ts')], env: {} };
  if (lang === 'py') return { cmd: 'python3', pre: [path.join(ROOT, 'conformance/drivers/py.py')], env: { PYTHONPATH: path.join(ROOT, 'packages/py') } };
  return { cmd: path.join(work, 'go-driver'), pre: [], env: {} };
}
const runDriver = (lang, verb, jobPath) => {
  const d = driverCmd(lang);
  return exec(d.cmd, [...d.pre, verb, jobPath], { cwd: ROOT, env: { ...process.env, ...d.env } });
};
const writeJSON = (p, o) => fs.writeFileSync(p, JSON.stringify(o, null, 2));

/** A long-running `<driver> batch CONFIG` process: one JSON request line in, one result line out. */
class BatchDriver {
  constructor(lang, cfgPath) {
    const d = driverCmd(lang);
    this.lang = lang;
    this.stderr = '';
    this.buf = '';
    this.results = [];
    this.want = 0;
    this.waiter = null;
    this.dead = null;
    this.c = spawn(d.cmd, [...d.pre, 'batch', cfgPath], { cwd: ROOT, env: { ...process.env, ...d.env }, stdio: ['pipe', 'pipe', 'pipe'] });
    children.add(this.c);
    this.c.stdin.on('error', () => {}); // EPIPE after a crash; reported through 'exit'
    this.c.stderr.on('data', (b) => { this.stderr = (this.stderr + b).slice(-4000); });
    this.c.stdout.on('data', (b) => {
      this.buf += b;
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i);
        this.buf = this.buf.slice(i + 1);
        if (line.trim() === '') continue;
        try { this.results.push(JSON.parse(line)); } catch { this.fail(`unparseable output line: ${line.slice(0, 200)}`); return; }
      }
      if (this.waiter && this.results.length >= this.want) this.waiter.resolve(this.results.splice(0, this.want));
    });
    this.c.on('error', (e) => this.fail(String(e)));
    this.c.on('exit', (status, signal) => { children.delete(this.c); this.fail(`exited (${signal ?? `exit ${status}`})`); });
  }
  fail(why) {
    if (this.dead) return;
    this.dead = why;
    if (this.waiter) this.waiter.reject(Object.assign(new Error(`${this.lang} driver ${why}`), { received: this.results.length, stderr: this.stderr }));
  }
  /** Send the requests; resolves to one result per request, in order. */
  run(reqs, timeoutMs = 300_000) {
    if (this.dead) return Promise.reject(Object.assign(new Error(`${this.lang} driver ${this.dead}`), { received: 0, stderr: this.stderr }));
    this.want = reqs.length;
    const p = new Promise((resolve, reject) => { this.waiter = { resolve, reject }; });
    const t = setTimeout(() => this.fail(`timed out after ${timeoutMs / 1000}s`), timeoutMs);
    this.c.stdin.write(reqs.map((r) => JSON.stringify(r)).join('\n') + '\n');
    return p.finally(() => { clearTimeout(t); this.waiter = null; });
  }
  close() { this.c.stdin.end(); }
}

// ---- seeded PRNG (sfc32 over the 64-bit seed) ----
function makeRng(seedHex) {
  const s = BigInt(`0x${seedHex}`);
  let a = Number(s >> 32n) >>> 0, b = Number(s & 0xffffffffn) >>> 0, c = (a ^ 0x9e3779b9) >>> 0, d = (b ^ 0x7f4a7c15) >>> 0;
  const next = () => {
    a >>>= 0; b >>>= 0; c >>>= 0; d >>>= 0;
    const t = (a + b) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    d = (d + 1) | 0;
    const r = (t + d) | 0;
    c = (c + r) | 0;
    return r >>> 0;
  };
  for (let i = 0; i < 20; i++) next();
  const R = {
    u32: next,
    int: (n) => (n <= 0 ? 0 : next() % n),
    chance: (p) => next() / 0x100000000 < p,
    pick: (arr) => arr[next() % arr.length],
    bytes: (n) => { const o = Buffer.alloc(n); for (let i = 0; i < n; i++) o[i] = next() & 0xff; return o; },
  };
  return R;
}

// ---- mutators ----
const INTERESTING = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff];
const SUITE_IDS = [0x0000, 0x0001, 0x0002, 0x0003, 0x00ff, 0xff00, 0xffff];
const b64u = (b) => b.toString('base64url');
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Valid UTF-8 or the replacement-char round trip (text inputs are strings in every SDK). */
const toUtf8 = (b) => Buffer.from(b.toString('utf8'), 'utf8');

function mutateBytes(R, buf, corpus, log) {
  const b = Buffer.from(buf);
  const kind = R.int(12);
  switch (kind) {
    case 0: case 1: { // bit flips
      if (!b.length) break;
      const n = 1 + R.int(R.chance(0.7) ? 1 : 8);
      for (let i = 0; i < n; i++) b[R.int(b.length)] ^= 1 << R.int(8);
      log.push(`bitflip×${n}`);
      return b;
    }
    case 2: { // interesting byte
      if (!b.length) break;
      const i = R.int(b.length);
      b[i] = R.pick(INTERESTING);
      log.push(`set@${i}`);
      return b;
    }
    case 3: { // insert random bytes
      const i = R.int(b.length + 1), n = 1 + R.int(16);
      log.push(`insert${n}@${i}`);
      return Buffer.concat([b.subarray(0, i), R.bytes(n), b.subarray(i)]);
    }
    case 4: { // delete a range
      if (!b.length) break;
      const i = R.int(b.length), n = 1 + R.int(Math.min(32, b.length - i));
      log.push(`delete${n}@${i}`);
      return Buffer.concat([b.subarray(0, i), b.subarray(i + n)]);
    }
    case 5: { // truncate (anywhere, or just a few bytes off the end)
      const at = R.chance(0.5) ? R.int(b.length + 1) : Math.max(0, b.length - 1 - R.int(4));
      log.push(`truncate@${at}`);
      return b.subarray(0, at);
    }
    case 6: { // append
      log.push('append');
      return Buffer.concat([b, R.chance(0.5) ? Buffer.from([R.pick(INTERESTING)]) : R.bytes(1 + R.int(64))]);
    }
    case 7: case 8: { // splice with another artifact
      const o = R.pick(corpus).data;
      const i = R.int(b.length + 1), j = R.int(o.length + 1);
      log.push(`splice@${i}/${j}`);
      return R.chance(0.5) ? Buffer.concat([b.subarray(0, i), o.subarray(j)]) : Buffer.concat([b.subarray(0, i), o.subarray(j, j + 1 + R.int(64)), b.subarray(i)]);
    }
    case 9: { // duplicate a chunk
      if (!b.length) break;
      const i = R.int(b.length), n = 1 + R.int(Math.min(64, b.length - i));
      log.push(`dup${n}@${i}`);
      return Buffer.concat([b.subarray(0, i + n), b.subarray(i, i + n), b.subarray(i + n)]);
    }
    case 10: { // overwrite with a chunk from another artifact at the same offset
      const o = R.pick(corpus).data;
      if (!b.length || !o.length) break;
      const i = R.int(Math.min(b.length, o.length)), n = 1 + R.int(32);
      o.copy(b, i, i, Math.min(o.length, i + n));
      log.push(`overwrite@${i}`);
      return b;
    }
    default: break;
  }
  log.push('empty-or-noop');
  return R.chance(0.1) ? Buffer.alloc(0) : b;
}

/** Header-aware edits of a binary envelope/signature (spec/envelope.md: magic, version, suite, kid). */
function mutateHeader(R, buf, corpus, log) {
  const b = Buffer.from(buf);
  if (b.length < 15) return mutateBytes(R, b, corpus, log);
  switch (R.int(5)) {
    case 0: { const id = R.chance(0.8) ? R.pick(SUITE_IDS) : R.int(0x10000); b.writeUInt16BE(id, 5); log.push(`suite=${id}`); return b; }
    case 1: { b[4] = R.pick([0x01, 0xff, R.int(256)]); log.push(`version=${b[4]}`); return b; }
    case 2: { const m = R.pick(['PQLG', 'PQL1', 'pql1', 'PQL0', 'PQL2']); b.write(m, 0, 'latin1'); log.push(`magic=${m}`); return b; }
    case 3: { // kid of another artifact
      const o = R.pick(corpus).data;
      if (o.length >= 15) { o.copy(b, 7, 7, 15); log.push('kid-swap'); } else b[7 + R.int(8)] ^= 0x80;
      return b;
    }
    default: { b.writeUInt16BE(R.pick(SUITE_IDS), 5); log.push('suite+bitflip'); return mutateBytes(R, b, corpus, log); }
  }
}

const B64_ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
/** String-level edits of a text form (pql1./pqlg. or a JWS token). */
function mutateText(R, s, log) {
  const at = R.int(s.length + 1);
  switch (R.int(14)) {
    case 0: log.push('prefix-upper'); return s.replace(/^pql[1g]\./, (m) => m.toUpperCase());
    case 1: log.push('prefix-mixed'); return s.replace(/^pql/, R.pick(['Pql', 'pQl', 'PQL', 'pqL']));
    case 2: log.push('prefix-swap'); return s.startsWith('pql1.') ? `pqlg.${s.slice(5)}` : s.startsWith('pqlg.') ? `pql1.${s.slice(5)}` : `pql1.${s}`;
    case 3: log.push('prefix-strip'); return s.replace(/^pql[1g]\./, R.pick(['', 'pql1', 'pql1..', 'pql.', ' pql1.']));
    case 4: { const p = R.pick(['=', '==', '===']); log.push(`pad${p.length}`); return s + p; }
    case 5: { // standard-alphabet characters
      const c = R.pick(['+', '/']);
      const i = s.lastIndexOf('.') + 1 + R.int(Math.max(1, s.length - s.lastIndexOf('.') - 1));
      log.push(`std-alpha@${i}`);
      return s.slice(0, i) + c + s.slice(i + 1);
    }
    case 6: { const w = R.pick([' ', '\n', '\r\n', '\t', ' ']); log.push('whitespace'); return s.slice(0, at) + w + s.slice(at); }
    case 7: log.push('trailing-nl'); return `${s}\n`;
    case 8: { // non-canonical trailing bits: change the last character within its unused low bits
      const last = s[s.length - 1];
      const i = B64_ALPH.indexOf(last);
      if (i < 0) return s;
      log.push('last-char');
      return s.slice(0, -1) + B64_ALPH[(i & ~3) | R.int(4)];
    }
    case 9: { log.push(`delchar@${at}`); return s.slice(0, at) + s.slice(at + 1); }
    case 10: { log.push(`inschar@${at}`); return s.slice(0, at) + R.pick(B64_ALPH) + s.slice(at); }
    case 11: { log.push('nonascii'); return s.slice(0, at) + R.pick(['é', '\u0000', ' ', '🔑', '﻿', 'ａ']) + s.slice(at); }
    case 12: { log.push('case-flip'); const i = R.int(s.length); const c = s[i] ?? ''; return s.slice(0, i) + (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase()) + s.slice(i + 1); }
    default: { log.push(`truncchars@${at}`); return s.slice(0, at); }
  }
}

/** Envelope/signature text: decode the body, mutate the bytes, re-encode; or edit the string. */
function mutateArmored(R, data, corpus, log) {
  const s = data.toString('utf8');
  const m = /^(pql[1g]\.)(.*)$/s.exec(s);
  if (m && R.chance(0.55)) {
    const raw = Buffer.from(m[2], 'base64url');
    const out = R.chance(0.4) ? mutateHeader(R, raw, corpus, log) : mutateBytes(R, raw, corpus, log);
    return Buffer.from(m[1] + b64u(out), 'utf8');
  }
  if (R.chance(0.15)) return toUtf8(mutateBytes(R, data, corpus, log));
  return Buffer.from(mutateText(R, s, log), 'utf8');
}

const decodePart = (p) => { try { const o = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); return isObj(o) ? o : null; } catch { return null; } };
const encodePart = (o) => b64u(Buffer.from(typeof o === 'string' ? o : JSON.stringify(o), 'utf8'));

function mutateToken(R, data, corpus, log) {
  const s = data.toString('utf8');
  const parts = s.split('.');
  if (parts.length === 3 && R.chance(0.6)) {
    const [h, c, sig] = parts;
    switch (R.int(7)) {
      case 0: { // header edits
        const o = decodePart(h) ?? {};
        const e = R.int(6);
        if (e === 0) o.alg = R.pick(['none', 'RS256', 'ES256', 'ML-DSA-44', 'ML-DSA-87', 'ml-dsa-65', 'ML-DSA-65 ', 'HS256']);
        else if (e === 1) o.crit = R.pick([[], ['exp'], 'exp']);
        else if (e === 2) delete o[R.pick(['alg', 'kid', 'typ'])];
        else if (e === 3) o.kid = R.pick([Buffer.from(String(o.kid ?? ''), 'base64url').toString('hex'), `${o.kid}=`, String(o.kid ?? '').toUpperCase(), '']);
        else if (e === 4) o.typ = R.pick(['JWS', 'jwt', 1, null]);
        else o.extra = 'x';
        log.push(`hdr-edit${e}`);
        return Buffer.from(`${encodePart(o)}.${c}.${sig}`, 'utf8');
      }
      case 1: { // header as text with a duplicate alg (last wins in most parsers)
        const o = decodePart(h) ?? {};
        log.push('hdr-dup-alg');
        return Buffer.from(`${encodePart(`{"alg":"none",${JSON.stringify(o).slice(1)}`)}.${c}.${sig}`, 'utf8');
      }
      case 2: { // claims edits (break the signature; must still reject identically)
        const o = decodePart(c) ?? {};
        const k = R.pick(['iss', 'aud', 'exp', 'iat', 'sub', 'jti']);
        o[k] = R.pick([null, 0, -1, 1e300, '', [], [AUD], 'x', NOW + 1e6, 1.5]);
        log.push(`claim-${k}`);
        return Buffer.from(`${h}.${encodePart(o)}.${sig}`, 'utf8');
      }
      case 3: { // signature bytes
        const raw = Buffer.from(sig, 'base64url');
        log.push('sig-bytes');
        return Buffer.from(`${h}.${c}.${b64u(mutateBytes(R, raw, corpus, log))}`, 'utf8');
      }
      case 4: { // swap a part from another token
        const others = corpus.filter((x) => x.op === 'check');
        const op = R.pick(others).data.toString('utf8').split('.');
        const i = R.int(3);
        const np = [h, c, sig];
        np[i] = op[i] ?? '';
        log.push(`part-swap${i}`);
        return Buffer.from(np.join('.'), 'utf8');
      }
      case 5: { log.push('part-count'); return Buffer.from(R.pick([`${h}.${c}`, `${s}.`, `${s}.${sig}`, `.${s}`, `${h}..${sig}`]), 'utf8'); }
      default: { // whitespace-padded JSON in the header (canonical b64 of a different JSON text)
        log.push('hdr-ws');
        return Buffer.from(`${encodePart(` ${Buffer.from(h, 'base64url').toString('utf8')} `)}.${c}.${sig}`, 'utf8');
      }
    }
  }
  if (R.chance(0.2)) return toUtf8(mutateBytes(R, data, corpus, log));
  return Buffer.from(mutateText(R, s, log), 'utf8');
}

const CREATED = ['2026-12-03T16:00:00+00:00', '2026-12-03T16:00:00.123456789Z', '2026-12-03T16:00:00.1234567891Z', '2026-12-03 16:00:00Z',
  '2026-12-03t16:00:00z', '2026-12-03', '2026-13-03T16:00:00Z', '2026-02-30T16:00:00Z', '2026-12-03T24:00:00Z', '2026-12-03T16:00:60Z',
  '2026-12-03T16:00:00-23:59', '+2026-12-03T16:00:00Z', '20261203T160000Z', 'x', '', '0000-01-01T00:00:00Z', '9999-12-31T23:59:59Z'];
const JVALS = [null, 0, 1, -1, '', 'x', [], {}, true, false, 'seal', 'sign', 'token', 'primary', 'PQL-DEFAULT'];
const caseFlip = (k) => (R) => (k === '' ? 'X' : R.pick([k.toUpperCase(), k[0].toUpperCase() + k.slice(1), k.replace(/_/g, '-')]));

/**
 * Structure-aware keyset file edits (spec/keyset.md), then occasionally raw byte edits. Earlier
 * edits can leave any JSON shape (a key that is a string, an empty object, an array at the top), so
 * every edit checks the shape it needs and falls back to a raw byte edit when it is not there.
 */
function mutateKeyset(R, data, corpus, log) {
  let obj;
  try { obj = JSON.parse(data.toString('utf8')); } catch { return mutateBytes(R, data, corpus, log); }
  if (!isObj(obj) || !Array.isArray(obj.keys) || !obj.keys.length) return mutateBytes(R, data, corpus, log);
  const keys = obj.keys;
  const objKeys = keys.filter(isObj);
  const key = objKeys.length ? R.pick(objKeys) : null;
  const other = () => {
    const o = corpus.filter((x) => x.op === 'load');
    try { const j = JSON.parse(R.pick(o).data.toString('utf8')); return isObj(j) && Array.isArray(j.keys) ? j.keys.filter(isObj) : []; } catch { return []; }
  };
  let text = null;
  let e = R.int(22);
  // Edits that need a field to rename/delete, or a key object, fall back to a raw edit without one.
  if ((e <= 1 && !Object.keys(obj).length) || (e >= 5 && e <= 15 && (key === null || ((e === 5 || e === 6) && !Object.keys(key).length)))) e = 99;
  switch (e) {
    case 0: { const f = R.pick(Object.keys(obj)); delete obj[f]; log.push(`del-top:${f}`); break; }
    case 1: { const f = R.pick(Object.keys(obj)); const v = obj[f]; delete obj[f]; obj[caseFlip(f)(R)] = v; log.push(`case-top:${f}`); break; }
    case 2: { obj[R.pick(['extra', 'Keys', 'version', ''])] = R.pick(JVALS); log.push('add-top'); break; }
    case 3: { const f = R.pick(['pql_keyset', 'purpose', 'keys']); obj[f] = R.pick(JVALS); log.push(`set-top:${f}`); break; }
    case 4: { // other spellings of the pql_keyset number (same value, or one off)
      const n = Number.isInteger(obj.pql_keyset) ? obj.pql_keyset : 0;
      const v = R.pick([`${n}.0`, `${n}e0`, `${n}E+0`, `-${n}`, `0${n}`, `"${n}"`, `${n}.00000000000000001`, `${n + 1}`, `${n - 1}`, 'true', 'null', '18446744073709551616']);
      text = JSON.stringify(obj).replace(/"pql_keyset":-?\d+/, `"pql_keyset":${v}`);
      log.push(`fmt=${v}`);
      break;
    }
    case 5: { const f = R.pick(Object.keys(key)); delete key[f]; log.push(`del-key:${f}`); break; }
    case 6: { const f = R.pick(Object.keys(key)); const v = key[f]; delete key[f]; key[caseFlip(f)(R)] = v; log.push(`case-key:${f}`); break; }
    case 7: { key[R.pick(['extra', 'alg', 'Kid'])] = R.pick(JVALS); log.push('add-key-field'); break; }
    case 8: { key.status = R.pick(['primary', 'active', 'retired', 'PRIMARY', 'Primary', '', null, 'revoked']); log.push(`status=${key.status}`); break; }
    case 9: { key.suite = R.pick([...Object.keys(SUITES), 'PQL-LEGACY', 'pql-default', 'PQL-DEFAULT ', '', 1, null]); log.push(`suite=${key.suite}`); break; }
    case 10: { key.created = R.pick(CREATED); log.push(`created=${key.created}`); break; }
    case 11: { key.kid = R.pick([String(key.kid).toUpperCase(), String(key.kid).slice(1), `${key.kid}00`, '', String(key.kid).replace(/^./, 'g')]); log.push('kid-edit'); break; }
    case 12: case 13: { // public/secret encoding edits
      const f = key.secret !== undefined && R.chance(0.5) ? 'secret' : 'public';
      const v = String(key[f] ?? '');
      const t = R.int(7);
      key[f] = [`${v}=`, v.replace(/-/g, '+').replace(/_/g, '/'), v.slice(0, -1), v.slice(0, -4), `${v}A`, v.replace(/.$/, (c) => B64_ALPH[(B64_ALPH.indexOf(c) & ~3) | 1]), ` ${v}`][t];
      log.push(`${f}-enc${t}`);
      break;
    }
    case 14: { // public/secret value edits (valid encoding, wrong key)
      const f = key.secret !== undefined && R.chance(0.5) ? 'secret' : 'public';
      const raw = Buffer.from(String(key[f] ?? ''), 'base64url');
      if (raw.length) raw[R.int(raw.length)] ^= 1 << R.int(8);
      key[f] = b64u(raw);
      log.push(`${f}-flip`);
      break;
    }
    case 15: { if (key.secret !== undefined) delete key.secret; else { const s = other().find((k) => typeof k.secret === 'string')?.secret; if (s) key.secret = s; } log.push('secret-toggle'); break; }
    case 16: { // key list edits
      const t = R.int(5);
      if (t === 0) keys.push(JSON.parse(JSON.stringify(R.pick(keys))));
      else if (t === 1 && keys.length > 1) keys.splice(R.int(keys.length), 1);
      else if (t === 2) keys.reverse();
      else if (t === 3) keys.push(R.pick(JVALS));
      else { for (const k of objKeys) k.status = R.pick(['primary', 'active']); }
      log.push(`keys-edit${t}`);
      break;
    }
    case 17: { // merge a key from another keyset (another suite or purpose): mixed keysets
      const o = other();
      if (o.length) { const k = JSON.parse(JSON.stringify(R.pick(o))); if (R.chance(0.7)) k.status = 'active'; keys.push(k); }
      log.push('merge-key');
      break;
    }
    case 18: { // text-level duplicate field (JSON parsers differ on which one wins)
      const s = JSON.stringify(obj);
      const dup = R.pick(['"purpose":"seal",', '"purpose":"token",', '"pql_keyset":2,', '"keys":[],']);
      text = R.chance(0.5) ? `{${dup}${s.slice(1)}` : `${s.slice(0, -1)},${dup.slice(0, -1)}}`;
      log.push('dup-field');
      break;
    }
    case 19: { // text-level escapes in names and values
      const s = JSON.stringify(obj);
      text = R.pick([s.replace('"purpose"', '"purpos\\u0065"'), s.replace('"status"', '"st\\u0061tus"'), s.replace(/"(seal|sign|token)"/, (m, p) => `"\\u00${p.charCodeAt(0).toString(16)}${p.slice(1)}"`), s.replace('"kid":"', '"kid":"\\u0030')]);
      log.push('escape');
      break;
    }
    case 20: { // framing: BOM, whitespace, trailing data, pretty print
      const s = JSON.stringify(obj, null, R.chance(0.5) ? 2 : 0);
      text = R.pick([`﻿${s}`, ` \n${s}\n `, `${s}x`, `${s}{}`, `${s}\u0000`, `[${s}]`, s.replace(/":/g, '" : ')]);
      log.push('framing');
      break;
    }
    default: { log.push('raw'); return mutateBytes(R, data, corpus, log); }
  }
  return Buffer.from(text ?? JSON.stringify(obj), 'utf8');
}

/** One mutated input from one corpus entry: 1-3 stacked edits, or (5%) the artifact unmodified. */
function mutate(R, base, corpus) {
  const log = [];
  let data = base.data;
  let msg = base.msg;
  if (!R.chance(0.05)) {
    const n = 1 + (R.chance(0.3) ? R.int(3) : 0);
    for (let k = 0; k < n; k++) {
      if (base.op === 'load') data = mutateKeyset(R, data, corpus, log);
      else if (base.op === 'check') data = mutateToken(R, data, corpus, log);
      else if (base.text) data = mutateArmored(R, data, corpus, log);
      else data = R.chance(0.35) ? mutateHeader(R, data, corpus, log) : mutateBytes(R, data, corpus, log);
    }
    if (base.op === 'verify' && R.chance(0.05)) { msg = mutateBytes(R, msg, corpus, log); log.push('(msg)'); }
  } else log.push('identity');
  if (base.text || base.op === 'check') data = toUtf8(data);
  return { op: base.op, suite: base.suite, text: base.text, label: base.label, mutations: log, data, msg };
}

// ---- judging ----
const reqOf = (x) => ({ op: x.op, suite: x.suite, text: !!x.text, data: x.data.toString('base64'), ...(x.msg ? { msg: x.msg.toString('base64') } : {}) });
/** Why the three answers are not one answer, or null. */
function disagreement(rs) {
  const other = LANGS.filter((l) => rs[l].r !== 'accept' && rs[l].r !== 'reject' || rs[l].e === 'other');
  if (other.length) return `unexpected error/answer in ${other.join(', ')}`;
  const r = new Set(LANGS.map((l) => rs[l].r));
  if (r.size > 1) return `accept/reject split: ${LANGS.map((l) => `${l}=${rs[l].r}`).join(' ')}`;
  const key = new Set(LANGS.map((l) => (rs[l].r === 'accept' ? `h:${rs[l].h ?? ''}` : `e:${rs[l].e}`)));
  if (key.size > 1) return rs.ts.r === 'accept' ? 'accepted with different output' : 'different error classes';
  return null;
}

function saveCrash(x, rs, why, keysetFiles, meta) {
  fs.mkdirSync(CRASH_DIR, { recursive: true, mode: 0o700 });
  const dir = fs.mkdtempSync(path.join(CRASH_DIR, `diff-${meta.seed}-${x.op}-`));
  fs.chmodSync(dir, 0o700);
  const kdir = path.join(dir, 'keysets');
  fs.mkdirSync(kdir, { mode: 0o700 });
  const ks = {};
  for (const [role, file] of Object.entries(keysetFiles)) {
    if (!file) continue;
    const dst = path.join(kdir, `${role}.json`);
    fs.copyFileSync(file, dst);
    fs.chmodSync(dst, 0o600);
    ks[role] = `keysets/${role}.json`;
  }
  const c = { why, ...meta, op: x.op, suite: x.suite, text: !!x.text, label: x.label, mutations: x.mutations, iss: ISS, aud: AUD, now: NOW, keysets: ks,
    data_b64: x.data.toString('base64'), ...(x.msg ? { msg_b64: x.msg.toString('base64') } : {}), results: rs };
  fs.writeFileSync(path.join(dir, 'case.json'), JSON.stringify(c, null, 2), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, 'input.bin'), x.data, { mode: 0o600 });
  return dir;
}

function printCase(x, rs, why) {
  console.log(`DISAGREE ${x.op} ${x.suite}${x.text ? ' text' : ''} from ${x.label} via [${x.mutations.join(' ')}]: ${why}`);
  for (const l of LANGS) console.log(`  ${l}: ${JSON.stringify(rs[l])}`);
  const shown = x.data.length > 160 ? `${x.data.subarray(0, 160).toString('base64')}… (${x.data.length} bytes)` : x.data.toString('base64');
  console.log(`  input (base64): ${shown}`);
}

async function buildGo() {
  await exec('go', ['build', '-trimpath', '-o', path.join(work, 'go-driver'), '.'], {
    cwd: path.join(ROOT, 'conformance/drivers/go'),
    env: { ...process.env, CGO_ENABLED: '0' },
  });
}

// ---- replay one saved input ----
async function replay(dir) {
  const c = JSON.parse(fs.readFileSync(path.join(dir, 'case.json'), 'utf8'));
  await buildGo();
  const k = (role) => (c.keysets[role] ? path.join(dir, c.keysets[role]) : undefined);
  const cfgPath = path.join(work, 'batch.json');
  writeJSON(cfgPath, { keysets: { [c.suite]: { seal: k('seal'), sign: k('sign') } }, token: k('token'), iss: c.iss, aud: c.aud, now: c.now });
  const x = { op: c.op, suite: c.suite, text: c.text, label: c.label, mutations: c.mutations, data: Buffer.from(c.data_b64, 'base64'), msg: c.msg_b64 ? Buffer.from(c.msg_b64, 'base64') : undefined };
  const drivers = Object.fromEntries(LANGS.map((l) => [l, new BatchDriver(l, cfgPath)]));
  const out = await Promise.all(LANGS.map((l) => drivers[l].run([reqOf(x)])));
  const rs = Object.fromEntries(LANGS.map((l, i) => [l, out[i][0]]));
  for (const l of LANGS) drivers[l].close();
  const why = disagreement(rs);
  if (why) printCase(x, rs, why);
  else console.log(`diff: replay agrees: ${JSON.stringify(rs.ts)}`);
  return why ? 1 : 0;
}

// ---- setup: one producer makes keysets and valid artifacts ----
async function setup(R) {
  const FIXTURES = [['empty', Buffer.alloc(0)], ['one', Buffer.from([0x00])], ['b16', R.bytes(16)], ['b17', R.bytes(17)], ['b200', R.bytes(200)],
    ['utf8', Buffer.from('PQL diff — ключ 鍵 🔑\n', 'utf8')]];
  const inDir = path.join(work, 'in');
  fs.mkdirSync(inDir);
  for (const [n, d] of FIXTURES) fs.writeFileSync(path.join(inDir, n), d);
  const corpus = [];
  const files = {};
  const loadEntry = (file, suite, label) => corpus.push({ op: 'load', suite, text: false, label, data: fs.readFileSync(file), expect: 'accept' });
  for (const suite of Object.keys(SUITES)) {
    const dir = path.join(work, suite);
    fs.mkdirSync(dir, { mode: 0o700 });
    const keysets = Object.fromEntries(['seal_private', 'seal_public', 'sign_private', 'sign_public'].map((k) => [k, path.join(dir, `${k}.json`)]));
    const out = (kind, n, ext) => path.join(dir, `${kind}.${n}.${ext}`);
    const job = path.join(dir, 'produce.json');
    writeJSON(job, {
      suite, keysets,
      seal: FIXTURES.map(([n]) => ({ input: path.join(inDir, n), out_bin: out('seal', n, 'bin'), out_text: out('seal', n, 'txt') })),
      sign: FIXTURES.map(([n]) => ({ input: path.join(inDir, n), out_bin: out('sign', n, 'bin'), out_text: out('sign', n, 'txt') })),
    });
    console.log(`==> setup: ${PRODUCER} produces ${suite}`);
    await runDriver(PRODUCER, 'produce', job);
    files[suite] = { seal: keysets.seal_private, sign: keysets.sign_public };
    for (const [n, d] of FIXTURES) {
      corpus.push({ op: 'open', suite, text: false, label: `${suite}/seal.${n}.bin`, data: fs.readFileSync(out('seal', n, 'bin')), expect: 'accept' });
      corpus.push({ op: 'open', suite, text: true, label: `${suite}/seal.${n}.txt`, data: fs.readFileSync(out('seal', n, 'txt')), expect: 'accept' });
      corpus.push({ op: 'verify', suite, text: false, label: `${suite}/sign.${n}.bin`, data: fs.readFileSync(out('sign', n, 'bin')), msg: d, expect: 'accept' });
      corpus.push({ op: 'verify', suite, text: true, label: `${suite}/sign.${n}.txt`, data: fs.readFileSync(out('sign', n, 'txt')), msg: d, expect: 'accept' });
    }
    for (const [k, f] of Object.entries(keysets)) loadEntry(f, suite, `${suite}/${k}`);
  }
  // Tokens (PQL-DEFAULT only in v0.1). Boundary cases follow spec/tokens.md §2.6.
  const base = { iss: ISS, sub: 'user-1', aud: AUD, iat: NOW - 10, exp: NOW + 600, jti: 'j-base' };
  const TOKENS = [
    ['valid', base, 'accept'],
    ['aud-array', { ...base, aud: ['other', AUD], jti: 'j-aud' }, 'accept'],
    ['extra-claims', { ...base, jti: 'j-extra', name: 'ключ "q" \\ 🔑', roles: ['a', 'b'], meta: { z: 1, a: null, m: true } }, 'accept'],
    ['exp-edge-ok', { ...base, iat: NOW - 1000, exp: NOW - 59, jti: 'j-exp-ok' }, 'accept'],
    ['exp-edge-bad', { ...base, iat: NOW - 1000, exp: NOW - 60, jti: 'j-exp-bad' }, 'reject'],
    ['iat-edge-ok', { ...base, iat: NOW + 60, exp: NOW + 900, jti: 'j-iat-ok' }, 'accept'],
    ['iat-edge-bad', { ...base, iat: NOW + 61, exp: NOW + 900, jti: 'j-iat-bad' }, 'reject'],
    ['wrong-iss', { ...base, iss: 'https://other.test', jti: 'j-iss' }, 'reject'],
    ['wrong-aud', { ...base, aud: ['x', 'y'], jti: 'j-aud-bad' }, 'reject'],
  ];
  const tdir = path.join(work, 'tokens');
  fs.mkdirSync(tdir, { mode: 0o700 });
  const tks = { token_private: path.join(tdir, 'token_private.json'), token_public: path.join(tdir, 'token_public.json') };
  const tjob = path.join(tdir, 'issue.json');
  writeJSON(tjob, { keysets: tks, now: NOW, tokens: TOKENS.map(([n, claims]) => ({ claims, out: path.join(tdir, `${n}.jwt`) })) });
  console.log(`==> setup: ${PRODUCER} issues ${TOKENS.length} tokens`);
  await runDriver(PRODUCER, 'issue', tjob);
  for (const [n, , expect] of TOKENS) corpus.push({ op: 'check', suite: 'PQL-DEFAULT', text: true, label: `token.${n}`, data: fs.readFileSync(path.join(tdir, `${n}.jwt`)), expect });
  for (const [k, f] of Object.entries(tks)) loadEntry(f, 'PQL-DEFAULT', `token/${k}`);
  files.token = tks.token_public;
  return { corpus, files };
}

async function main() {
  const t0 = Date.now();
  console.log(`diff: seed ${SEED}, producer ${PRODUCER}, ${SECONDS !== null ? `${SECONDS}s` : 'no time box'}${ITERATIONS ? `, ${ITERATIONS} inputs` : ''}, batch ${BATCH}, ops ${[...ENABLED].join(',')}`);
  console.log(`diff: reproduce with: node conformance/diff.mjs --seed ${SEED}${opts.producer ? ` --producer ${PRODUCER}` : ''}${ITERATIONS ? ` --iterations ${ITERATIONS}` : ''}${opts.ops ? ` --ops ${opts.ops}` : ''}`);
  await buildGo();
  const R = makeRng(SEED);
  const { corpus: all, files } = await setup(R);
  const cfgPath = path.join(work, 'batch.json');
  writeJSON(cfgPath, { keysets: Object.fromEntries(Object.keys(SUITES).map((s) => [s, files[s]])), token: files.token, iss: ISS, aud: AUD, now: NOW });
  const drivers = Object.fromEntries(LANGS.map((l) => [l, new BatchDriver(l, cfgPath)]));
  const keysetFor = (x) => (x.op === 'open' ? { seal: files[x.suite]?.seal } : x.op === 'verify' ? { sign: files[x.suite]?.sign } : x.op === 'check' ? { token: files.token } : {});
  const meta = { seed: SEED, producer: PRODUCER };

  /** Run one batch on all three drivers; returns the failing inputs (saved to the crash dir). */
  async function round(inputs, n) {
    const reqs = inputs.map(reqOf);
    const settled = await Promise.allSettled(LANGS.map((l) => drivers[l].run(reqs)));
    const failed = [];
    const dead = settled.map((s, i) => [LANGS[i], s]).filter(([, s]) => s.status === 'rejected');
    if (dead.length) {
      // A driver died or hung: blame the input it was on (results come back in order).
      for (const [l, s] of dead) {
        const i = Math.min(s.reason.received ?? 0, inputs.length - 1);
        const rs = Object.fromEntries(LANGS.map((m) => [m, m === l ? { r: 'crash', e: 'other', msg: `${s.reason.message}; stderr: ${s.reason.stderr ?? ''}`.slice(-1500) } : { r: '?' }]));
        const why = `${l} driver failure on input ${i} of round ${n}`;
        printCase(inputs[i], rs, why);
        failed.push(saveCrash(inputs[i], rs, why, keysetFor(inputs[i]), { ...meta, round: n, index: i }));
      }
      return { failed, stats: null };
    }
    const res = Object.fromEntries(LANGS.map((l, i) => [l, settled[i].value]));
    const stats = { accept: 0, reject: 0, per: Object.fromEntries(OPS.map((o) => [o, { accept: 0, reject: 0 }])) };
    for (let i = 0; i < inputs.length; i++) {
      const rs = Object.fromEntries(LANGS.map((l) => [l, res[l][i]]));
      const why = disagreement(rs);
      if (why) {
        if (failed.length < 20) {
          printCase(inputs[i], rs, why);
          failed.push(saveCrash(inputs[i], rs, why, keysetFor(inputs[i]), { ...meta, round: n, index: i }));
        }
        continue;
      }
      stats[rs.ts.r] += 1;
      stats.per[inputs[i].op][rs.ts.r] += 1;
      if (inputs[i].expect && rs.ts.r !== inputs[i].expect) {
        // Round 0 self-check: an unmodified artifact must give its designed outcome in every SDK.
        const w = `self-check: ${inputs[i].label} should ${inputs[i].expect} but all SDKs said ${rs.ts.r}`;
        printCase(inputs[i], rs, w);
        failed.push(saveCrash(inputs[i], rs, w, keysetFor(inputs[i]), { ...meta, round: n, index: i }));
      }
    }
    return { failed, stats };
  }

  // Round 0: every artifact unmodified, with its expected outcome.
  const r0 = await round(all.map((x) => ({ ...x, mutations: ['identity'] })), 0);
  let failed = r0.failed;
  console.log(`==> round 0 (unmodified artifacts): ${all.length} inputs, ${r0.stats ? `${r0.stats.accept} accepted, ${r0.stats.reject} rejected` : 'driver failure'}`);

  const corpus = all.filter((x) => ENABLED.has(x.op));
  let done = 0;
  let rounds = 0;
  const per = Object.fromEntries(OPS.map((o) => [o, { accept: 0, reject: 0 }]));
  const tf = Date.now();
  const deadline = SECONDS !== null ? tf + SECONDS * 1000 : Infinity;
  while (!failed.length && Date.now() < deadline && (ITERATIONS === null || done < ITERATIONS)) {
    const n = ITERATIONS === null ? BATCH : Math.min(BATCH, ITERATIONS - done);
    const inputs = [];
    for (let i = 0; i < n; i++) inputs.push(mutate(R, R.pick(corpus), all));
    rounds += 1;
    const r = await round(inputs, rounds);
    failed = r.failed;
    if (r.stats) for (const [k, v] of Object.entries(r.stats.per)) { per[k].accept += v.accept; per[k].reject += v.reject; }
    done += n;
  }
  const secs = (Date.now() - tf) / 1000;
  for (const l of LANGS) drivers[l].close();
  console.log(`diff: ${done} mutated inputs in ${rounds} rounds, ${secs.toFixed(1)}s fuzzing (${(done / Math.max(secs, 0.001)).toFixed(0)} inputs/s, each run by 3 SDKs), ${((Date.now() - t0) / 1000).toFixed(1)}s total`);
  console.log(`diff: agreed per op: ${OPS.map((o) => `${o} ${per[o].accept} accept / ${per[o].reject} reject`).join(', ')}`);
  if (failed.length) {
    console.log(`diff: FAIL: ${failed.length} input(s) saved:`);
    for (const d of failed) console.log(`  ${d}`);
    console.log(`diff: seed ${SEED} (producer ${PRODUCER}); replay one with: node conformance/diff.mjs --replay DIR`);
    return 1;
  }
  console.log(`diff: PASS (seed ${SEED}, producer ${PRODUCER})`);
  return 0;
}

let code = 1;
try {
  code = opts.replay ? await replay(path.resolve(opts.replay)) : await main();
} catch (e) {
  console.error(`diff: error (seed ${SEED}): ${e.stack ?? e.message}`);
} finally {
  cleanup();
}
process.exit(code);
