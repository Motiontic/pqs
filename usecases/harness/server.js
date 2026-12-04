// PQL use-case harness. The Witness primary service (port 8000).
//
//   GET /health      harness is up; how many use cases were discovered
//   GET /run/:uc     run one use case (id "uc1" or folder "uc1-login"); JSON result
//   GET /run/all     run every use case in order; JSON aggregate
//   GET /report      every use case with its last result (or pending / not_run)
//
// Results always come back as HTTP 200 with a "status" of pass | fail | pending | error; unknown use
// cases are 404. Results are kept in memory only.
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { discover, find, runScenario, overall, summarize } from './lib.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export function createHarness({ usecasesDir = path.resolve(HERE, '..'), env = process.env, timeoutMs } = {}) {
  const last = new Map(); // id -> last result
  const inflight = new Map(); // id -> promise
  const timeout = timeoutMs ?? (Number(env.PQL_HARNESS_TIMEOUT_MS) || 120000);

  function runOne(uc) {
    if (inflight.has(uc.id)) return inflight.get(uc.id);
    const p = runScenario(uc, { env, timeoutMs: timeout })
      .then((r) => { last.set(uc.id, r); return r; })
      .finally(() => inflight.delete(uc.id));
    inflight.set(uc.id, p);
    return p;
  }

  function send(res, code, body) {
    const s = JSON.stringify(body, null, 2) + '\n';
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(s);
  }

  async function handle(req, res) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method not allowed' });
    let pathname;
    try { pathname = new URL(req.url, 'http://harness').pathname; } catch { return send(res, 400, { error: 'bad url' }); }
    const list = discover(usecasesDir);

    if (pathname === '/health') return send(res, 200, { ok: true, service: 'harness', usecases: list.length });

    if (pathname === '/report') {
      const usecases = list.map((u) => {
        const r = last.get(u.id);
        const status = u.status === 'error' ? 'error' : r ? r.status : u.status === 'pending' ? 'pending' : 'not_run';
        return { id: u.id, name: u.name, title: u.title, owner: u.owner, status, ...(u.errors.length ? { errors: u.errors } : {}), ...(r ? { last_run: r } : {}) };
      });
      return send(res, 200, { generated_at: new Date().toISOString(), summary: summarize(usecases.map((u) => u.status)), usecases });
    }

    if (pathname === '/run/all') {
      const started = Date.now();
      const results = [];
      for (const u of list) results.push(await runOne(u));
      const statuses = results.map((r) => r.status);
      return send(res, 200, { status: overall(statuses), summary: summarize(statuses), duration_ms: Date.now() - started, results });
    }

    const m = /^\/run\/([A-Za-z0-9-]{1,64})$/.exec(pathname);
    if (m) {
      const u = find(list, m[1]);
      if (!u) return send(res, 404, { error: `unknown use case ${m[1]}`, known: list.map((x) => x.id) });
      return send(res, 200, await runOne(u));
    }

    return send(res, 404, { error: 'not found', routes: ['/health', '/run/:uc', '/run/all', '/report'] });
  }

  return http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      console.error('harness error', e);
      if (!res.headersSent) send(res, 500, { error: 'internal error' });
      else res.end();
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT) || 8000;
  createHarness().listen(port, '0.0.0.0', () => console.log(`harness listening on :${port}`));
}
