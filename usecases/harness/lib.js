// Scenario discovery and execution for the PQS use-case harness.
//
// A use case is a folder usecases/ucN-<name>/ with a scenario.json. The harness never needs editing
// when a use case is added or goes live: it rediscovers folders on every request.
//
// scenario.json:
//   {
//     "id": "uc1",                      // must equal the folder's ucN prefix
//     "title": "...",
//     "owner": "L05-tokens-login",      // loop that implements it
//     "status": "pending" | "active",   // pending: not run; active: the runner is executed
//     "services": ["uc1-login", ...],   // Witness service names; health-checked before an active run
//     "runner": "scenario.mjs",         // file in the folder exporting `async run(ctx)`
//     "checks": ["..."]                 // planned checks, documentation only
//   }
//
// runner contract: `export async function run(ctx)` returns { checks: [{ name, ok, detail? }] }.
// ctx = { id, dir, urls: { <service>: <base url> }, signal, timeoutMs, fetch }.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const FOLDER_RE = /^(uc[1-9][0-9]*)-[a-z0-9]+(?:-[a-z0-9]+)*$/;
const RUNNER_RE = /^[a-z0-9][a-z0-9_-]*\.mjs$/;
const SERVICE_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const STATUSES = ['pending', 'active'];

export function serviceEnvName(service) {
  return 'PQS_' + service.toUpperCase().replace(/-/g, '_') + '_URL';
}

export function validateScenario(folder, s) {
  const errors = [];
  const m = FOLDER_RE.exec(folder);
  if (!m) errors.push('folder name must be ucN-<name>');
  if (s === null || typeof s !== 'object' || Array.isArray(s)) return ['scenario.json must be an object'];
  if (m && s.id !== m[1]) errors.push(`id must be "${m && m[1]}"`);
  if (typeof s.title !== 'string' || !s.title) errors.push('title must be a non-empty string');
  if (!STATUSES.includes(s.status)) errors.push(`status must be one of ${STATUSES.join(', ')}`);
  if (!Array.isArray(s.services) || !s.services.every((x) => typeof x === 'string' && SERVICE_RE.test(x))) {
    errors.push('services must be an array of service names');
  }
  if (typeof s.runner !== 'string' || !RUNNER_RE.test(s.runner)) errors.push('runner must be a .mjs file name in the folder');
  if (s.checks !== undefined && (!Array.isArray(s.checks) || !s.checks.every((x) => typeof x === 'string'))) {
    errors.push('checks must be an array of strings');
  }
  return errors;
}

export function discover(usecasesDir) {
  const out = [];
  for (const ent of fs.readdirSync(usecasesDir, { withFileTypes: true })) {
    if (!ent.isDirectory() || !/^uc[0-9]/.test(ent.name)) continue;
    const dir = path.join(usecasesDir, ent.name);
    const file = path.join(dir, 'scenario.json');
    let scenario = null;
    let errors = [];
    try {
      scenario = JSON.parse(fs.readFileSync(file, 'utf8'));
      errors = validateScenario(ent.name, scenario);
    } catch (e) {
      errors = [`cannot read scenario.json: ${e.code === 'ENOENT' ? 'missing' : e.message}`];
    }
    const m = FOLDER_RE.exec(ent.name);
    out.push({
      id: scenario && typeof scenario.id === 'string' && !errors.length ? scenario.id : (m ? m[1] : ent.name),
      name: ent.name,
      dir,
      title: scenario && typeof scenario.title === 'string' ? scenario.title : ent.name,
      owner: scenario && typeof scenario.owner === 'string' ? scenario.owner : undefined,
      status: errors.length ? 'error' : scenario.status,
      services: errors.length ? [] : scenario.services,
      runner: errors.length ? null : scenario.runner,
      checks: errors.length ? [] : (scenario.checks ?? []),
      errors,
    });
  }
  // Duplicate ids are an error for every folder that shares the id.
  const seen = new Map();
  for (const u of out) seen.set(u.id, (seen.get(u.id) ?? 0) + 1);
  for (const u of out) {
    if (seen.get(u.id) > 1) { u.status = 'error'; u.errors.push(`duplicate id ${u.id}`); }
  }
  out.sort((a, b) => Number(a.id.slice(2)) - Number(b.id.slice(2)) || a.name.localeCompare(b.name));
  return out;
}

export function find(list, key) {
  return list.find((u) => u.id === key || u.name === key) ?? null;
}

async function healthy(url, signal) {
  try {
    const r = await fetch(new URL('/health', url), { signal });
    return r.ok;
  } catch {
    return false;
  }
}

function withTimeout(promise, ms, controller) {
  let timer;
  const t = new Promise((_, reject) => {
    // Reject first: a runner that resolves on abort must not win the race.
    timer = setTimeout(() => { reject(new Error(`timed out after ${ms} ms`)); controller.abort(); }, ms);
  });
  return Promise.race([promise, t]).finally(() => clearTimeout(timer));
}

export async function runScenario(uc, { env = process.env, timeoutMs = 120000 } = {}) {
  const started = Date.now();
  const base = { id: uc.id, name: uc.name, title: uc.title, started_at: new Date(started).toISOString() };
  const done = (status, extra) => ({ ...base, status, duration_ms: Date.now() - started, ...extra });
  if (uc.status === 'error') return done('error', { checks: [], errors: uc.errors });
  if (uc.status === 'pending') return done('pending', { checks: [], planned: uc.checks });

  const controller = new AbortController();
  const urls = {};
  const checks = [];
  for (const s of uc.services) {
    const url = env[serviceEnvName(s)];
    if (!url) { checks.push({ name: `service ${s} wired`, ok: false, detail: `${serviceEnvName(s)} not set` }); continue; }
    urls[s] = url;
    checks.push({ name: `service ${s} healthy`, ok: await healthy(url, AbortSignal.timeout(5000)) });
  }
  if (checks.some((c) => !c.ok)) return done('fail', { checks });

  try {
    const runnerPath = path.join(uc.dir, uc.runner);
    const mod = await import(pathToFileURL(runnerPath).href);
    if (typeof mod.run !== 'function') throw new Error(`${uc.runner} does not export run()`);
    const ctx = { id: uc.id, dir: uc.dir, urls, signal: controller.signal, timeoutMs, fetch };
    const res = await withTimeout(Promise.resolve(mod.run(ctx)), timeoutMs, controller);
    const got = res && Array.isArray(res.checks) ? res.checks : null;
    if (!got || !got.length) throw new Error('runner returned no checks');
    for (const c of got) {
      checks.push({ name: String(c?.name ?? 'unnamed'), ok: c?.ok === true, ...(c?.detail !== undefined ? { detail: c.detail } : {}) });
    }
    return done(checks.every((c) => c.ok) ? 'pass' : 'fail', { checks });
  } catch (e) {
    checks.push({ name: 'runner completed', ok: false, detail: String(e?.message ?? e) });
    return done('fail', { checks });
  }
}

export function overall(statuses) {
  if (statuses.some((s) => s === 'fail' || s === 'error')) return 'fail';
  if (statuses.some((s) => s === 'pass')) return 'pass';
  return 'pending';
}

export function summarize(statuses) {
  const s = { total: statuses.length, pass: 0, fail: 0, pending: 0, error: 0, not_run: 0 };
  for (const x of statuses) s[x] = (s[x] ?? 0) + 1;
  return s;
}
