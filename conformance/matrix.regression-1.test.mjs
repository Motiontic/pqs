// Regression: ISSUE-001/002/003 — matrix.mjs option parsing and private-keyset cleanup
// Found by /qa on 2026-12-04
// Report: proof/qa/qa.md (run dir of loop pqs-l04-conformance)
//
// conformance/run.sh runs this file after the matrix. The option tests never reach key generation;
// the interrupt test needs node, python3 and go on PATH and is skipped without them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MATRIX = path.join(ROOT, 'conformance/matrix.mjs');

/** A fresh, empty TMPDIR for one matrix child, so leftovers are attributable to it. */
function freshTmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqs-matrix-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runMatrix(t, args) {
  const tmp = freshTmp(t);
  const cwd = freshTmp(t);
  const r = spawnSync(process.execPath, [MATRIX, ...args], { cwd, env: { ...process.env, TMPDIR: tmp }, encoding: 'utf8', timeout: 60_000 });
  return { ...r, tmpLeft: fs.readdirSync(tmp), cwdLeft: fs.readdirSync(cwd) };
}

for (const [name, args] of [
  ['--report with no value', ['--report']],
  ['--report followed by another option', ['--report', '--keep']],
  ['an unknown option (typo)', ['--reprot', 'out.json']],
  ['a stray positional argument', ['extra']],
]) {
  test(`usage error, no key generation: ${name}`, (t) => {
    const r = runMatrix(t, args);
    assert.equal(r.status, 2, `exit ${r.status}\n${r.stdout}\n${r.stderr}`);
    assert.match(r.stderr, /^matrix: usage: /m);
    assert.doesNotMatch(r.stderr, /\n\s+at /, 'no stack trace');
    assert.deepEqual(r.tmpLeft, [], 'no work dir created');
    assert.deepEqual(r.cwdLeft, [], 'no report file written');
  });
}

const have = (cmd) => spawnSync(cmd, ['--version'], { stdio: 'ignore' }).status === 0
  || spawnSync(cmd, ['version'], { stdio: 'ignore' }).status === 0;
const toolchain = have('python3') && have('go');

test('SIGINT mid-run removes the work dir with the private keysets', { skip: !toolchain && 'needs python3 and go', timeout: 300_000 }, async (t) => {
  const tmp = freshTmp(t);
  const child = spawn(process.execPath, [MATRIX], { cwd: ROOT, env: { ...process.env, TMPDIR: tmp }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  const sent = new Promise((resolve) => {
    child.stdout.on('data', (d) => {
      out += d;
      // Keysets exist once the first producer has finished; interrupt during the first consume.
      if (out.includes('==> consume:') && !child.killed) { child.kill('SIGINT'); resolve(); }
    });
  });
  child.stderr.on('data', (d) => { out += d; });
  const code = await new Promise((resolve) => child.on('exit', (c, s) => resolve(c ?? s)));
  await sent;
  assert.equal(code, 130, out);
  assert.deepEqual(fs.readdirSync(tmp).filter((f) => f.startsWith('pqs-conformance-')), [], 'work dir removed');
});
