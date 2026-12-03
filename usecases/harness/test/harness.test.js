import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { createHarness } from '../server.js';
import { discover, validateScenario, serviceEnvName, overall } from '../lib.js';

const USECASES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`)));
}
async function get(base, p, method = 'GET') {
  const r = await fetch(base + p, { method });
  return { code: r.status, body: method === 'HEAD' ? null : await r.json() };
}

test('the repo has exactly uc1..uc8, all valid (pending or active)', () => {
  const list = discover(USECASES);
  assert.deepEqual(list.map((u) => u.id), ['uc1', 'uc2', 'uc3', 'uc4', 'uc5', 'uc6', 'uc7', 'uc8']);
  for (const u of list) {
    assert.deepEqual(u.errors, [], u.name);
    assert.ok(u.status === 'pending' || u.status === 'active', u.name);
    assert.ok(u.services.length >= 1, u.name);
    assert.ok(fs.existsSync(path.join(u.dir, u.runner)), `${u.name} runner exists`);
  }
});

test('every scenario service is in the Witness config with a matching wiring variable', () => {
  const cfg = JSON.parse(fs.readFileSync(path.resolve(USECASES, '../witness/pqs.config.json'), 'utf8'));
  const names = new Set(cfg.services.map((s) => s.name));
  for (const u of discover(USECASES)) {
    for (const s of u.services) {
      assert.ok(names.has(s), `${s} missing from witness config`);
      assert.equal(cfg.wiring[serviceEnvName(s)], `{{internal:${s}}}`, `${serviceEnvName(s)} wiring`);
    }
  }
  for (const s of cfg.services) {
    if (s.name === 'harness') continue;
    const file = path.resolve(USECASES, '..', s.start.split(' ').pop());
    const isGo = !s.start.includes(' ');
    if (isGo) {
      const [, uc, , bin] = s.start.split('/');
      assert.ok(fs.existsSync(path.join(USECASES, uc, 'cmd', bin, 'main.go')), `${s.name}: go source for ${s.start}`);
    } else {
      assert.ok(fs.existsSync(file), `${s.name}: ${file}`);
    }
  }
});

test('HTTP API against the real use cases', async (t) => {
  const server = createHarness({ usecasesDir: USECASES, env: {} });
  const base = await listen(server);
  t.after(() => server.close());

  const h = await get(base, '/health');
  assert.equal(h.code, 200);
  assert.deepEqual(h.body, { ok: true, service: 'harness', usecases: 8 });

  const rep = await get(base, '/report');
  assert.equal(rep.code, 200);
  assert.equal(rep.body.usecases.length, 8);
  // Use cases go live one loop at a time: pending ones stay pending, active ones are not_run until
  // called, and with no wiring (env {}) an active one fails its "service wired" checks.
  const live = new Set(discover(USECASES).filter((u) => u.status === 'active').map((u) => u.id));
  for (const u of rep.body.usecases) assert.equal(u.status, live.has(u.id) ? 'not_run' : 'pending', u.id);
  assert.equal(rep.body.summary.pending, 8 - live.size);

  const one = await get(base, '/run/uc3');
  assert.equal(one.code, 200);
  assert.equal(one.body.status, live.has('uc3') ? 'fail' : 'pending');
  assert.equal((await get(base, '/run/uc3-backups')).body.id, 'uc3');

  const all = await get(base, '/run/all');
  assert.equal(all.body.status, live.size ? 'fail' : 'pending');
  assert.equal(all.body.results.length, 8);

  assert.equal((await get(base, '/run/uc99')).code, 404);
  assert.equal((await get(base, '/run/..%2F..%2Fetc')).code, 404);
  assert.equal((await get(base, '/run/harness')).code, 404);
  assert.equal((await get(base, '/nope')).code, 404);
  assert.equal((await fetch(base + '/run/all', { method: 'POST' })).status, 405);
  assert.equal((await get(base, '/health', 'HEAD')).code, 200);
});

function fixture(t, ucs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqs-harness-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [folder, scenario, runner] of ucs) {
    fs.mkdirSync(path.join(dir, folder));
    if (scenario !== undefined) fs.writeFileSync(path.join(dir, folder, 'scenario.json'), typeof scenario === 'string' ? scenario : JSON.stringify(scenario));
    if (runner) fs.writeFileSync(path.join(dir, folder, 'scenario.mjs'), runner);
  }
  return dir;
}
const sc = (id, extra = {}) => ({ id, title: id, status: 'active', services: [], runner: 'scenario.mjs', ...extra });

test('active scenarios: pass, fail, throw, timeout, no checks', async (t) => {
  const dir = fixture(t, [
    ['uc1-pass', sc('uc1'), "export async function run(ctx) { return { checks: [{ name: 'a', ok: true }, { name: 'b', ok: true, detail: ctx.id }] }; }"],
    ['uc2-fail', sc('uc2'), "export async function run() { return { checks: [{ name: 'a', ok: true }, { name: 'b', ok: 'yes' }] }; }"],
    ['uc3-throw', sc('uc3'), "export async function run() { throw new Error('boom'); }"],
    ['uc4-slow', sc('uc4'), 'export function run(ctx) { return new Promise((r) => ctx.signal.addEventListener("abort", () => r({ checks: [{ name: "late", ok: true }] }))); }'],
    ['uc5-empty', sc('uc5'), 'export async function run() { return {}; }'],
    ['uc6-noexport', sc('uc6'), 'export const x = 1;'],
  ]);
  const server = createHarness({ usecasesDir: dir, env: {}, timeoutMs: 300 });
  const base = await listen(server);
  t.after(() => server.close());
  const st = async (id) => (await get(base, '/run/' + id)).body;
  const p = await st('uc1');
  assert.equal(p.status, 'pass');
  assert.equal(p.checks[1].detail, 'uc1');
  assert.equal((await st('uc2')).status, 'fail', 'ok must be exactly true');
  const th = await st('uc3');
  assert.equal(th.status, 'fail');
  assert.match(th.checks.at(-1).detail, /boom/);
  assert.match((await st('uc4')).checks.at(-1).detail, /timed out/);
  assert.equal((await st('uc5')).status, 'fail');
  assert.equal((await st('uc6')).status, 'fail');
  const all = await get(base, '/run/all');
  assert.equal(all.body.status, 'fail');
  assert.equal(all.body.summary.pass, 1);
  const rep = (await get(base, '/report')).body;
  assert.equal(rep.usecases[0].status, 'pass');
  assert.equal(rep.usecases[0].last_run.status, 'pass');
});

test('active scenarios check their services first', async (t) => {
  const svc = http.createServer((req, res) => { res.writeHead(req.url === '/health' ? 200 : 404); res.end(); });
  const svcUrl = await listen(svc);
  t.after(() => svc.close());
  const runner = "export async function run(ctx) { const r = await ctx.fetch(ctx.urls['uc1-a'] + '/health'); return { checks: [{ name: 'reach', ok: r.ok }] }; }";
  const dir = fixture(t, [
    ['uc1-up', sc('uc1', { services: ['uc1-a'] }), runner],
    ['uc2-down', sc('uc2', { services: ['uc2-b'] }), runner],
    ['uc3-unwired', sc('uc3', { services: ['uc3-c'] }), runner],
  ]);
  const env = { PQS_UC1_A_URL: svcUrl, PQS_UC2_B_URL: 'http://127.0.0.1:1' };
  const server = createHarness({ usecasesDir: dir, env });
  const base = await listen(server);
  t.after(() => server.close());
  assert.equal((await get(base, '/run/uc1')).body.status, 'pass');
  const down = (await get(base, '/run/uc2')).body;
  assert.equal(down.status, 'fail');
  assert.deepEqual(down.checks, [{ name: 'service uc2-b healthy', ok: false }]);
  assert.match((await get(base, '/run/uc3')).body.checks[0].detail, /PQS_UC3_C_URL not set/);
});

test('invalid scenarios are reported as errors, never run', async (t) => {
  const dir = fixture(t, [
    ['uc1-badjson', '{nope', null],
    ['uc2-missing', undefined, null],
    ['uc3-wrongid', sc('uc4'), null],
    ['uc5-traversal', sc('uc5', { runner: '../../evil.mjs' }), null],
    ['uc6-badstatus', sc('uc6', { status: 'done' }), null],
    ['uc7-a', sc('uc7', { status: 'pending' }), null],
    ['uc7-b', sc('uc7', { status: 'pending' }), null],
  ]);
  const list = discover(dir);
  assert.ok(list.every((u) => u.status === 'error'), JSON.stringify(list.map((u) => [u.name, u.status])));
  assert.ok(list.find((u) => u.name === 'uc7-a').errors.some((e) => /duplicate/.test(e)));
  const server = createHarness({ usecasesDir: dir, env: {} });
  const base = await listen(server);
  t.after(() => server.close());
  const r = (await get(base, '/run/uc5')).body;
  assert.equal(r.status, 'error');
  assert.equal((await get(base, '/run/all')).body.status, 'fail');
});

test('validateScenario and overall', () => {
  assert.deepEqual(validateScenario('uc1-login', sc('uc1')), []);
  assert.ok(validateScenario('uc1-login', null).length);
  assert.ok(validateScenario('UC1', sc('uc1')).length);
  assert.ok(validateScenario('uc1-x', sc('uc1', { services: ['Bad Name'] })).length);
  assert.equal(overall(['pending', 'pass']), 'pass');
  assert.equal(overall(['pending']), 'pending');
  assert.equal(overall(['pass', 'error']), 'fail');
  assert.equal(serviceEnvName('uc6-tls-server'), 'PQS_UC6_TLS_SERVER_URL');
});
