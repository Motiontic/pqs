// uc3 scenario: streamed, sealed backups (Python worker uc3-backup + a real MinIO server, uc3-minio).
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
//
// Checks: a 100 MB backup streams in and out; truncation, chunk reorder and chunk swap are
// detected; Node (this process, packages/ts) opens a file the Python worker sealed.
import crypto from 'node:crypto';
import * as pql from '../../packages/ts/index.ts';

const MiB = 1024 * 1024;
const BIG = 100 * MiB;
const SMALL = 2 * MiB + 123;

export async function run(ctx) {
  const state = { created: [] };
  try {
    return await scenario(ctx, state);
  } finally {
    // Never leave 200 MB of test backups behind in the object store per run.
    for (const name of state.created) {
      try { await ctx.fetch(new URL(`/backups/${name}`, ctx.urls['uc3-backup']), { method: 'DELETE', signal: AbortSignal.timeout(5000) }); } catch { /* best effort */ }
    }
  }
}

async function scenario(ctx, state) {
  const base = ctx.urls['uc3-backup'];
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok: ok === true, ...(detail !== undefined ? { detail } : {}) });
  const run = 'r' + crypto.randomBytes(5).toString('hex');
  const created = state.created;

  async function call(method, path, body) {
    const r = await ctx.fetch(new URL(path, base), {
      method,
      signal: ctx.signal,
      headers: body ? { 'content-type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    let json = null;
    try { json = await r.json(); } catch { /* empty */ }
    return { status: r.status, json };
  }
  const backup = (name, size, recipient) => (created.push(name), call('POST', '/backups', { name, size_bytes: size, ...(recipient ? { recipient } : {}) }));
  const restore = (name, body = {}) => call('POST', `/backups/${name}/restore`, body);
  const tamper = (name, op, into, other) => call('POST', `/backups/${name}/tamper`, { op, into, ...(other ? { other } : {}) });
  const wire = (n) => pql.stream.HEADER_LEN + Math.floor(n / pql.stream.CHUNK_SIZE) * (pql.stream.CHUNK_SIZE + 16) + (n % pql.stream.CHUNK_SIZE) + 16;

  // 0. a real S3-compatible server (the uc3-minio service), not an in-process stand-in ------------
  // The worker reports the S3 server's own Server header ("MinIO") and its endpoint, the uc3-minio
  // service. (MinIO has no /health route, so uc3-minio is not in scenario.json services.)
  // The endpoint must be the uc3-minio service itself (PQL_UC3_MINIO_URL), not any server that
  // happens to answer "Server: MinIO".
  const h = await call('GET', '/health');
  const minio = process.env.PQL_UC3_MINIO_URL;
  check('runs on a real MinIO server',
    h.status === 200 && Boolean(minio) && h.json?.storage === `MinIO at ${minio}`,
    { backup_storage: h.json?.storage, uc3_minio: minio ?? null });

  // 1. 100 MB streams in and out ------------------------------------------------------------------
  const big = `${run}-big`;
  const b = await backup(big, BIG);
  const r = b.status === 201 ? await restore(big) : { status: 0 };
  check('100 MB file streams',
    b.status === 201 && b.json.sealed_bytes === wire(BIG) && r.status === 200 && r.json.plaintext_bytes === BIG && r.json.sha256 === b.json.sha256,
    { backup: b.json, restore: r.json });

  // 2. truncation -------------------------------------------------------------------------------
  const small = `${run}-small`;
  const small2 = `${run}-small2`;
  const s1 = await backup(small, SMALL);
  const s2 = await backup(small2, SMALL);
  const control = await restore(small);
  const trunc = [];
  if (b.status === 201) {
    trunc.push(['100 MB cut at a chunk boundary (final chunk missing)', await restore(big, { truncate_to: b.json.sealed_bytes - 16 })]);
    trunc.push(['100 MB cut mid-chunk', await restore(big, { truncate_to: b.json.sealed_bytes - 1000 })]);
    trunc.push(['100 MB cut to the header', await restore(big, { truncate_to: pql.stream.HEADER_LEN })]);
  }
  const attack = async (op, other) => {
    const into = `${run}-${op}`;
    created.push(into);
    const t = await tamper(small, op, into, other);
    return [op, t.status === 200 ? await restore(into) : t];
  };
  trunc.push(await attack('truncate'));
  trunc.push(await attack('truncate_mid'));
  const rejected = (list) => list.length > 0 && list.every(([, x]) => x.status === 422);
  const summary = (list) => list.map(([n, x]) => ({ attack: n, status: x.status, ...(x.json?.verified_bytes_discarded !== undefined ? { verified_bytes_discarded: x.json.verified_bytes_discarded } : {}) }));
  check('truncation detected', s1.status === 201 && control.status === 200 && trunc.length === 5 && rejected(trunc),
    { attacks: summary(trunc), untampered_control: control.status });

  // 3. reorder ----------------------------------------------------------------------------------
  const reorder = [await attack('reorder'), await attack('drop')];
  check('chunk reorder detected', rejected(reorder), { attacks: summary(reorder) });

  // 4. swap -------------------------------------------------------------------------------------
  const swap = s2.status === 201 ? [await attack('swap', small2)] : [];
  check('chunk swap detected', rejected(swap), { attacks: summary(swap) });

  // 5. Node opens a Python-sealed file ------------------------------------------------------------
  const nodeKs = pql.keyset.create('seal');
  const forNode = `${run}-for-node`;
  const p = await backup(forNode, BIG, pql.keyset.toJSON(nodeKs));
  let nodeOk = false;
  const detail = { python_backup: p.json };
  if (p.status === 201) {
    const t0 = Date.now();
    const res = await ctx.fetch(new URL(`/backups/${forNode}/sealed`, base), { signal: ctx.signal });
    const h = crypto.createHash('sha256');
    let n = 0;
    try {
      for await (const chunk of pql.stream.openStream(nodeKs, res.body)) {
        h.update(chunk);
        n += chunk.length;
      }
      const sha = h.digest('hex');
      detail.node = { plaintext_bytes: n, sha256: sha, seconds: (Date.now() - t0) / 1000 };
      nodeOk = res.status === 200 && n === BIG && sha === p.json.sha256;
    } catch (e) {
      detail.node = { error: String(e?.name ?? e), plaintext_bytes_before_error: n };
    }
    // The worker's own keyset cannot open what was sealed to Node's key.
    const wrongKey = await restore(forNode);
    detail.python_restore_with_its_own_key = wrongKey.status;
    nodeOk = nodeOk && wrongKey.status === 422;
  }
  check('Node opens a Python-sealed file', nodeOk, detail);

  return { checks };
}
