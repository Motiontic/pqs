// uc2-postgres: a real PostgreSQL server for uc2, run as its own Witness service.
//
// Binaries: .toolchain/infra/postgres (scripts/infra.py: pinned PostgreSQL release, sha256 checked).
// On start: initdb into a fresh temp dir (superuser `pql`, password from PGPASSWORD, a Witness
// secret; scram-sha-256 for every connection), then run `postgres` on 127.0.0.1:PQL_PG_PORT (5433).
// The data dir is thrown away on exit. Postgres does not speak HTTP, so this wrapper answers the
// Witness health check on PORT: GET /health is 200 once the server logged "ready to accept
// connections", and reports the server version.
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVICE = 'uc2-postgres';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BIN = path.join(ROOT, '.toolchain/infra/postgres/bin');
const PORT = Number(process.env.PORT || 8203);
const PG_PORT = Number(process.env.PQL_PG_PORT || 5433);
const STOP_GRACE_MS = 15000;

// initdb and postgres get only what they need: no Witness secrets in their environment.
const CHILD_ENV = { PATH: process.env.PATH, LANG: 'C', LC_ALL: 'C' };

const state = { ready: false, error: null, version: null };
const log = (m) => console.log(`${SERVICE}: ${m}`);

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== '/health' || (req.method !== 'GET' && req.method !== 'HEAD')) {
    res.writeHead(404).end();
    return;
  }
  const body = state.ready
    ? { ok: true, service: SERVICE, server: state.version, listen: `127.0.0.1:${PG_PORT}` }
    : { ok: false, service: SERVICE, error: state.error ? 'failed' : 'starting' };
  res.writeHead(state.ready ? 200 : 503, { 'content-type': 'application/json' });
  res.end(req.method === 'HEAD' ? undefined : JSON.stringify(body));
}).listen(PORT, '0.0.0.0', () => log(`health on :${PORT}`));

let child = null;
let dir = null;
let stopping = false;
function cleanup() {
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  dir = null;
}
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    if (stopping) return;
    stopping = true;
    if (child && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGINT'); // Postgres "fast shutdown"; the child's exit handler exits 0
      setTimeout(() => { log('postgres did not stop in time; killing it'); child.kill('SIGKILL'); }, STOP_GRACE_MS).unref();
    } else {
      cleanup();
      process.exit(0);
    }
  });
}

function fail(msg) {
  state.error = msg;
  log(`failed: ${msg}`);
}

// A postmaster left behind by a wrapper that was SIGKILLed still holds the port. Say so plainly
// instead of letting initdb + postgres fail with a less obvious error.
function portFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer().once('error', () => resolve(false)).once('listening', () => s.close(() => resolve(true)));
    s.listen(port, '127.0.0.1');
  });
}

// Temp dirs of earlier runs whose wrapper died without cleaning up.
function removeStaleDirs() {
  for (const name of fs.readdirSync(os.tmpdir())) {
    if (!name.startsWith('uc2-pg-')) continue;
    const d = path.join(os.tmpdir(), name);
    let pid = null;
    try { pid = Number(fs.readFileSync(path.join(d, 'data', 'postmaster.pid'), 'utf8').split('\n')[0]); } catch { /* none */ }
    if (pid) { try { process.kill(pid, 0); continue; } catch { /* not running */ } }
    fs.rmSync(d, { recursive: true, force: true });
  }
}

async function start() {
  const password = process.env.PGPASSWORD;
  if (!password) return fail('PGPASSWORD is not set (Witness secret)');
  if (!fs.existsSync(path.join(BIN, 'postgres'))) return fail(`no PostgreSQL binaries in ${BIN} (run scripts/infra.py)`);
  state.version = execFileSync(path.join(BIN, 'postgres'), ['--version'], { encoding: 'utf8', env: CHILD_ENV }).trim().replace(/^postgres \(PostgreSQL\) /, 'PostgreSQL ');
  removeStaleDirs();
  if (!(await portFree(PG_PORT))) return fail(`127.0.0.1:${PG_PORT} is already in use (a stale postgres from an earlier run?)`);

  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uc2-pg-'));
  const data = path.join(dir, 'data');
  const sock = path.join(dir, 'sock');
  fs.mkdirSync(sock, { mode: 0o700 });
  const pwfile = path.join(dir, 'pw');
  fs.writeFileSync(pwfile, password + '\n', { mode: 0o600 });
  try {
    execFileSync(path.join(BIN, 'initdb'), [
      '-D', data, '-U', 'pql', `--pwfile=${pwfile}`, '-E', 'UTF8', '--locale=C',
      '--auth-host=scram-sha-256', '--auth-local=scram-sha-256', '--no-instructions',
    ], { stdio: ['ignore', 'ignore', 'pipe'], env: CHILD_ENV });
  } catch (e) {
    return fail(`initdb: ${String(e.stderr || e.message).trim().split('\n').at(-1)}`);
  } finally {
    fs.rmSync(pwfile, { force: true });
  }

  child = spawn(path.join(BIN, 'postgres'), [
    '-D', data, '-p', String(PG_PORT),
    '-c', 'listen_addresses=127.0.0.1', '-c', `unix_socket_directories=${sock}`,
    '-c', 'max_connections=50', '-c', 'shared_buffers=64MB', '-c', 'fsync=off',
  ], { stdio: ['ignore', 'pipe', 'pipe'], env: CHILD_ENV });
  // Line-buffered, so a log line split across two chunks is still seen whole.
  const reader = () => {
    let buf = '';
    return (chunk) => {
      buf += String(chunk);
      const lines = buf.split('\n');
      buf = lines.pop();
      for (const line of lines) {
        if (!line) continue;
        console.log(`${SERVICE} | ${line}`);
        if (!state.ready && line.includes('database system is ready to accept connections')) {
          state.ready = true;
          log(`ready: ${state.version} (real server, pid ${child.pid}) on 127.0.0.1:${PG_PORT}`);
        }
      }
    };
  };
  child.stdout.on('data', reader());
  child.stderr.on('data', reader());
  child.on('error', (e) => {
    fail(`could not start postgres: ${e.message}`);
    cleanup();
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    state.ready = false;
    cleanup();
    if (stopping) {
      log(`postgres stopped (${signal || code})`);
      process.exit(0);
    }
    fail(`postgres exited (${signal || code})`);
    process.exit(1);
  });
}

start().catch((e) => fail(e.message));
