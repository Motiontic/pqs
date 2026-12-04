// uc3-minio: a real MinIO server (S3-compatible object storage) for uc3, run as its own Witness
// service.
//
// Binary: .toolchain/infra/minio (scripts/infra.py builds the pinned MinIO release from source).
// Credentials: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (Witness secrets) become MinIO's root
// user, so uc3's boto3 client and this server share them without any value in the repo.
// Listens on :PORT (internal-only service); MinIO itself answers the Witness health check at
// /minio/health/ready (200 once the object layer can serve requests).
// Data lives in a temp dir that is removed on exit. The web console is off.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVICE = 'uc3-minio';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BIN = path.join(ROOT, '.toolchain/infra/minio');
const PORT = Number(process.env.PORT || 8303);
const log = (m) => console.log(`${SERVICE}: ${m}`);

const user = process.env.AWS_ACCESS_KEY_ID;
const pass = process.env.AWS_SECRET_ACCESS_KEY;
if (!user || !pass) {
  log('failed: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are not set (Witness secrets)');
  process.exit(1);
}
if (!fs.existsSync(BIN)) {
  log(`failed: no MinIO binary at ${BIN} (run scripts/infra.py)`);
  process.exit(1);
}
let stamp = 'unknown release';
try {
  stamp = fs.readFileSync(path.join(ROOT, '.toolchain/infra/.minio.stamp'), 'utf8').trim().split(' ')[0];
} catch { /* binary without a stamp: an interrupted install; still the pinned source */ }
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uc3-minio-'));
const cleanup = () => fs.rmSync(dir, { recursive: true, force: true });

// MINIO_* only: the server gets no other secrets from this process's environment.
const env = {
  PATH: process.env.PATH,
  HOME: dir,
  MINIO_ROOT_USER: user,
  MINIO_ROOT_PASSWORD: pass,
  MINIO_BROWSER: 'off',
  MINIO_UPDATE: 'off',
};
log(`starting MinIO ${stamp} (real server, built from source) on :${PORT}`);
const child = spawn(BIN, ['server', path.join(dir, 'data'), '--address', `:${PORT}`, '--quiet'], {
  env,
  stdio: ['ignore', 'inherit', 'inherit'],
});
let stopping = false;
child.on('error', (e) => {
  log(`failed: could not start minio: ${e.message}`);
  cleanup();
  process.exit(1);
});
child.on('exit', (code, signal) => {
  log(`minio ${stopping ? 'stopped' : 'exited'} (${signal || code})`);
  cleanup();
  process.exit(stopping || code === 0 ? 0 : 1);
});
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    if (stopping) return;
    stopping = true;
    child.kill('SIGTERM');
    setTimeout(() => { log('minio did not stop in time; killing it'); child.kill('SIGKILL'); }, 15000).unref();
  });
}
