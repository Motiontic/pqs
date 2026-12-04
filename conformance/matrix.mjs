// Cross-language conformance matrix (L04): every SDK seals and signs, every SDK opens and verifies.
//
//   node conformance/matrix.mjs [--report FILE] [--keep]
//
// For each producer P in {ts, py, go}: P generates a seal and a sign keyset (private + public files),
// seals every fixture plaintext with the PUBLIC seal keyset and signs every fixture message with the
// PRIVATE sign keyset, in binary and text form. For each consumer C in {ts, py, go}: C loads P's
// keyset files, opens every envelope with the private seal keyset and verifies every signature with
// the public sign keyset. That is 9 seal/open pairs and 9 sign/verify pairs per suite; the whole
// matrix runs once for each of PQL-DEFAULT, PQL-HIGH and PQL-CNSA (v0.1), 54 pairs in total.
//
// A pair passes only if:
//   - every envelope and signature has the exact length and header bytes of spec/envelope.md;
//   - every valid envelope opens (binary and text) to exactly the original plaintext;
//   - every valid signature verifies (binary and text);
//   - every tampered envelope (a bit flip in each field, truncation, trailing byte) fails open;
//   - every tampered signature (a bit flip in each field, truncation, wrong message) fails verify.
// The drivers only call the SDK; this file is the only judge. Keys are generated fresh in a temp
// directory on every run and deleted afterwards (unless --keep).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LANGS = ['ts', 'py', 'go'];

// Strict parsing: an unknown option, a stray argument or `--report` without a file name is a usage
// error (exit 2) before any key is generated. `--report --keep` must not write a file named --keep.
let opts;
try {
  ({ values: opts } = parseArgs({ options: { report: { type: 'string' }, keep: { type: 'boolean' } }, strict: true, allowPositionals: false }));
  if (opts.report !== undefined && (opts.report === '' || opts.report.startsWith('-'))) throw new Error(`--report needs a file name, got '${opts.report}'`);
} catch (e) {
  console.error(`matrix: usage: node conformance/matrix.mjs [--report FILE] [--keep]\nmatrix: ${e.message}`);
  process.exit(2);
}
const keep = opts.keep === true;
const reportPath = opts.report !== undefined ? path.resolve(opts.report) : null;

// spec/envelope.md §1 and §5, spec/suites.md §8. `classicKem`/`classicSig` are the offsets of the
// classical half (X25519 / P-384 point, Ed25519 / ECDSA), null for PQL-CNSA (PQ only).
const SUITES = {
  'PQL-DEFAULT': { id: 0x0001, kemCt: 1120, pqKemCt: 1088, sigLen: 3388, pqLig: 3309 },
  'PQL-HIGH': { id: 0x0002, kemCt: 1665, pqKemCt: 1568, sigLen: 4738, pqLig: 4627 },
  'PQL-CNSA': { id: 0x0003, kemCt: 1568, pqKemCt: null, sigLen: 4642, pqLig: 4627 },
};
function layout(name) {
  const s = SUITES[name];
  const headerLen = 15 + s.kemCt + 12;
  return {
    suite: s.id,
    SEAL: { magic: Buffer.from('PQL1'), headerLen, overhead: headerLen + 48, kid: 7, kem: 15, classicKem: s.pqKemCt === null ? null : 15 + s.pqKemCt, nonce: 15 + s.kemCt, aead: headerLen },
    SIG: { magic: Buffer.from('PQLG'), len: s.sigLen, kid: 7, mldsa: 15, classic: s.sigLen === 15 + s.pqLig ? null : 15 + s.pqLig },
  };
}
const VERSION = 0x00;
let SEAL, SIG, SUITE_ID; // set per suite in main()

// Fixture inputs: boundary sizes (empty, one byte, around the AES block size), UTF-8 text, and a
// large random buffer. Fresh random bytes on every run.
const FIXTURES = [
  ['empty', Buffer.alloc(0)],
  ['one', Buffer.from([0x00])],
  ['b15', crypto.randomBytes(15)],
  ['b16', crypto.randomBytes(16)],
  ['b17', crypto.randomBytes(17)],
  ['utf8', Buffer.from('PQL conformance — ключ 鍵 🔑\n', 'utf8')],
  ['k1', crypto.randomBytes(1024)],
  ['k64', crypto.randomBytes(65537)],
];
const TAMPER_FIXTURE = 'k1';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-conformance-'));
let cleaned = false;
function cleanup() {
  if (cleaned) return;
  cleaned = true;
  if (keep) console.log(`matrix: kept work dir ${work} (contains private test keysets; delete it)`);
  else fs.rmSync(work, { recursive: true, force: true });
}
// An interrupt must not leave private test keysets behind: stop the running driver, delete the work
// dir, exit 128+signo. Children run asynchronously so the handler fires at once, not after the run.
const children = new Set();
for (const [sig, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]]) {
  process.on(sig, () => {
    console.error(`matrix: interrupted (${sig})`);
    for (const c of children) c.kill('SIGKILL');
    cleanup();
    process.exit(code);
  });
}

/** Run a command to completion with inherited stdout/stderr; rejects on a non-zero exit. */
function exec(cmd, argv, opts) {
  return new Promise((resolve, reject) => {
    const c = spawn(cmd, argv, { ...opts, stdio: ['ignore', 'inherit', 'inherit'] });
    children.add(c);
    c.on('error', (e) => { children.delete(c); reject(e); });
    c.on('exit', (status, signal) => {
      children.delete(c);
      if (status === 0) resolve();
      else reject(new Error(`Command failed (${signal ?? `exit ${status}`}): ${[cmd, ...argv].join(' ')}`));
    });
  });
}
const writeJSON = (p, o) => fs.writeFileSync(p, JSON.stringify(o, null, 2));

function driver(lang) {
  if (lang === 'ts') return { cmd: process.execPath, pre: [path.join(ROOT, 'conformance/drivers/ts.ts')], env: {} };
  if (lang === 'py') return { cmd: 'python3', pre: [path.join(ROOT, 'conformance/drivers/py.py')], env: { PYTHONPATH: path.join(ROOT, 'packages/py') } };
  return { cmd: path.join(work, 'go-driver'), pre: [], env: {} };
}

function run(lang, verb, jobPath) {
  const d = driver(lang);
  return exec(d.cmd, [...d.pre, verb, jobPath], { cwd: ROOT, env: { ...process.env, ...d.env } });
}

const flip = (buf, i) => {
  const b = Buffer.from(buf);
  b[i] ^= 0x01;
  return b;
};

/** Header/length checks against the spec; returns a list of problems. */
function checkEnvelope(env, n, kid) {
  const p = [];
  if (env.length !== SEAL.overhead + n) p.push(`length ${env.length} != ${SEAL.overhead + n}`);
  if (!env.subarray(0, 4).equals(SEAL.magic)) p.push('magic');
  if (env[4] !== VERSION) p.push('version');
  if (env.readUInt16BE(5) !== SUITE_ID) p.push('suite');
  if (env.subarray(SEAL.kid, SEAL.kid + 8).toString('hex') !== kid) p.push('kid != primary seal kid');
  return p;
}

function checkSignature(sig, kid) {
  const p = [];
  if (sig.length !== SIG.len) p.push(`length ${sig.length} != ${SIG.len}`);
  if (!sig.subarray(0, 4).equals(SIG.magic)) p.push('magic');
  if (sig[4] !== VERSION) p.push('version');
  if (sig.readUInt16BE(5) !== SUITE_ID) p.push('suite');
  if (sig.subarray(SIG.kid, SIG.kid + 8).toString('hex') !== kid) p.push('kid != primary sign kid');
  return p;
}

const b64u = (b) => b.toString('base64url');
const primaryKid = (file) => JSON.parse(fs.readFileSync(file, 'utf8')).keys.find((k) => k.status === 'primary').kid;

async function main() {
  // Build the Go driver once.
  await exec('go', ['build', '-trimpath', '-o', path.join(work, 'go-driver'), '.'], {
    cwd: path.join(ROOT, 'conformance/drivers/go'),
    env: { ...process.env, CGO_ENABLED: '0' },
  });

  const inDir = path.join(work, 'in');
  fs.mkdirSync(inDir);
  for (const [name, data] of FIXTURES) fs.writeFileSync(path.join(inDir, name), data);
  const wrongMsg = path.join(inDir, 'wrong-message');
  fs.writeFileSync(wrongMsg, Buffer.concat([FIXTURES.find(([n]) => n === TAMPER_FIXTURE)[1], Buffer.from([0x00])]));

  const pairs = [];
  for (const suiteName of Object.keys(SUITES)) {
  ({ SEAL, SIG, suite: SUITE_ID } = layout(suiteName));
  for (const P of LANGS) {
    const dir = path.join(work, suiteName, P);
    fs.mkdirSync(path.join(dir, 'seal'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'sign'), { recursive: true });
    const keysets = {
      seal_private: path.join(dir, 'seal.private.json'),
      seal_public: path.join(dir, 'seal.public.json'),
      sign_private: path.join(dir, 'sign.private.json'),
      sign_public: path.join(dir, 'sign.public.json'),
    };
    const out = (kind, name, ext) => path.join(dir, kind, `${name}.${ext}`);
    const produceJob = path.join(dir, 'produce.json');
    writeJSON(produceJob, {
      suite: suiteName,
      keysets,
      seal: FIXTURES.map(([n]) => ({ input: path.join(inDir, n), out_bin: out('seal', n, 'bin'), out_text: out('seal', n, 'txt') })),
      sign: FIXTURES.map(([n]) => ({ input: path.join(inDir, n), out_bin: out('sign', n, 'bin'), out_text: out('sign', n, 'txt') })),
    });
    console.log(`==> produce: ${P} (${suiteName})`);
    await run(P, 'produce', produceJob);

    // Producer-side structural checks (the bytes P wrote, against the spec).
    const sealKid = primaryKid(keysets.seal_public);
    const signKid = primaryKid(keysets.sign_public);
    const structural = { seal: [], sign: [] };
    for (const [n, data] of FIXTURES) {
      const env = fs.readFileSync(out('seal', n, 'bin'));
      for (const e of checkEnvelope(env, data.length, sealKid)) structural.seal.push(`${n}: ${e}`);
      if (fs.readFileSync(out('seal', n, 'txt'), 'utf8') !== `pql1.${b64u(env)}`) structural.seal.push(`${n}: text form`);
      const sig = fs.readFileSync(out('sign', n, 'bin'));
      for (const e of checkSignature(sig, signKid)) structural.sign.push(`${n}: ${e}`);
      if (fs.readFileSync(out('sign', n, 'txt'), 'utf8') !== `pqlg.${b64u(sig)}`) structural.sign.push(`${n}: text form`);
    }

    // Tampered variants of the k1 envelope and signature.
    const env = fs.readFileSync(out('seal', TAMPER_FIXTURE, 'bin'));
    const n = env.length - SEAL.overhead;
    const sealTampers = {
      'magic': flip(env, 0),
      'version': flip(env, 4),
      'suite': flip(env, 6),
      'kid': flip(env, SEAL.kid),
      'kem-mlkem': flip(env, SEAL.kem + 100),
      ...(SEAL.classicKem === null ? {} : { 'kem-classical': flip(env, SEAL.classicKem + 5) }),
      'nonce': flip(env, SEAL.nonce),
      'aead-body': flip(env, SEAL.aead + 3),
      'aead-tag': flip(env, SEAL.aead + n + 2),
      'commitment': flip(env, env.length - 1),
      'truncated': env.subarray(0, env.length - 1),
      'trailing': Buffer.concat([env, Buffer.from([0x00])]),
      'header-only': env.subarray(0, SEAL.headerLen),
    };
    const sig = fs.readFileSync(out('sign', TAMPER_FIXTURE, 'bin'));
    const sigTampers = {
      'magic': flip(sig, 0),
      'suite': flip(sig, 6),
      'kid': flip(sig, SIG.kid),
      'mldsa': flip(sig, SIG.mldsa + 1000),
      'truncated': sig.subarray(0, sig.length - 1),
      'trailing': Buffer.concat([sig, Buffer.from([0x00])]),
      ...(SIG.classic === null ? {} : {
        'classical': flip(sig, SIG.classic + 10),
        'mldsa-stripped': Buffer.concat([sig.subarray(0, SIG.mldsa), sig.subarray(SIG.classic)]),
        'classical-stripped': sig.subarray(0, SIG.classic),
      }),
    };
    fs.mkdirSync(path.join(dir, 'tamper'));
    const tp = (kind, name) => path.join(dir, 'tamper', `${kind}.${name}.bin`);
    for (const [k, v] of Object.entries(sealTampers)) fs.writeFileSync(tp('seal', k), v);
    for (const [k, v] of Object.entries(sigTampers)) fs.writeFileSync(tp('sign', k), v);

    // Consumer tasks with expected outcomes (the expectations never leave this process).
    const openTasks = [];
    const verifyTasks = [];
    for (const [nm, data] of FIXTURES) {
      openTasks.push({ id: `${nm}.bin`, task: { envelope: out('seal', nm, 'bin'), text: false }, expect: data });
      openTasks.push({ id: `${nm}.txt`, task: { envelope: out('seal', nm, 'txt'), text: true }, expect: data });
      verifyTasks.push({ id: `${nm}.bin`, task: { signature: out('sign', nm, 'bin'), message: path.join(inDir, nm), text: false }, expect: true });
      verifyTasks.push({ id: `${nm}.txt`, task: { signature: out('sign', nm, 'txt'), message: path.join(inDir, nm), text: true }, expect: true });
    }
    for (const k of Object.keys(sealTampers)) openTasks.push({ id: `tamper:${k}`, task: { envelope: tp('seal', k), text: false }, expect: null });
    for (const k of Object.keys(sigTampers)) {
      verifyTasks.push({ id: `tamper:${k}`, task: { signature: tp('sign', k), message: path.join(inDir, TAMPER_FIXTURE), text: false }, expect: false });
    }
    verifyTasks.push({ id: 'wrong-message', task: { signature: out('sign', TAMPER_FIXTURE, 'bin'), message: wrongMsg, text: false }, expect: false });

    for (const C of LANGS) {
      const resultsPath = path.join(dir, `results.${C}.json`);
      const consumeJob = path.join(dir, `consume.${C}.json`);
      writeJSON(consumeJob, { keysets, open: openTasks.map((t) => t.task), verify: verifyTasks.map((t) => t.task), results: resultsPath });
      console.log(`==> consume: ${P} -> ${C} (${suiteName})`);
      await run(C, 'consume', consumeJob);
      const res = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));

      const sealFail = [...structural.seal];
      if (res.open.length !== openTasks.length) sealFail.push(`expected ${openTasks.length} open results, got ${res.open.length}`);
      openTasks.forEach((t, i) => {
        const r = res.open[i] ?? {};
        if (t.expect === null) {
          if (r.ok !== false) sealFail.push(`${t.id}: tampered envelope opened`);
        } else if (r.ok !== true) sealFail.push(`${t.id}: open failed (${r.error})`);
        else if (typeof r.plaintext !== 'string' || !Buffer.from(r.plaintext, 'base64').equals(t.expect)) sealFail.push(`${t.id}: plaintext mismatch`);
      });
      const signFail = [...structural.sign];
      if (res.verify.length !== verifyTasks.length) signFail.push(`expected ${verifyTasks.length} verify results, got ${res.verify.length}`);
      verifyTasks.forEach((t, i) => {
        const r = res.verify[i] ?? {};
        if (t.expect && r.ok !== true) signFail.push(`${t.id}: verify failed (${r.error})`);
        if (!t.expect && r.ok !== false) signFail.push(`${t.id}: bad signature verified`);
      });
      pairs.push({ suite: suiteName, op: 'seal/open', producer: P, consumer: C, checks: openTasks.length, pass: sealFail.length === 0, failures: sealFail });
      pairs.push({ suite: suiteName, op: 'sign/verify', producer: P, consumer: C, checks: verifyTasks.length, pass: signFail.length === 0, failures: signFail });
    }
  }
  }

  // Report.
  for (const suiteName of Object.keys(SUITES)) {
    console.log(`\n${suiteName}`);
    for (const op of ['seal/open', 'sign/verify']) {
      console.log(`${op.padEnd(12)} ${LANGS.map((c) => `-> ${c}`.padEnd(8)).join('')}`);
      for (const P of LANGS) {
        const row = LANGS.map((C) => (pairs.find((p) => p.suite === suiteName && p.op === op && p.producer === P && p.consumer === C).pass ? 'PASS' : 'FAIL').padEnd(8));
        console.log(`  ${P.padEnd(10)} ${row.join('')}`);
      }
    }
  }
  for (const p of pairs.filter((x) => !x.pass)) {
    console.log(`FAIL ${p.suite} ${p.op} ${p.producer} -> ${p.consumer}`);
    for (const f of p.failures) console.log(`  ${f}`);
  }
  const passed = pairs.filter((p) => p.pass).length;
  console.log(`matrix: ${passed}/${pairs.length} pairs pass`);
  if (reportPath) writeJSON(reportPath, { passed, total: pairs.length, pairs });
  return passed === pairs.length && pairs.length === 18 * Object.keys(SUITES).length ? 0 : 1;
}

let code = 1;
try {
  code = await main();
} catch (e) {
  console.error(`matrix: error: ${e.message}`);
} finally {
  cleanup();
}
process.exit(code);
