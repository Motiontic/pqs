// uc8-legacy: the seeded legacy Node app (legacy-app/) behind HTTP, before and after the swap to
// PQS (migrated.js). Internal Witness service; the harness drives it from scenario.mjs.
//
//   GET  /health                       up, and which mode
//   GET  /status                       mode, record count, when the swap happened
//   POST /admin/reset                  back to a fresh legacy app (new keys, empty store)
//   POST /admin/swap                   migrate: new tokens ML-DSA-65, new records PQS1
//   POST /login        {sub}           issue a token (RS256 before the swap, ML-DSA-65 after)
//   GET  /me           Bearer TOKEN    who am I; RS256 tokens keep working after the swap
//   POST /records      {data}          store a record; returns {id, format}
//   GET  /records/:id                  decrypt a record (either format)
//   GET  /records/:id/raw              the stored ciphertext as is
//   POST /handshake    {publicKey}     legacy ECDH P-256 session; 410 Gone after the swap
//   GET  /.well-known/jwks.json        the legacy RS256 verification key
//
// All keys are generated in memory at start-up or reset; nothing is persisted.
import http from 'node:http';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { createMigrated, RECORD_PREFIX } from './migrated.js';

const require = createRequire(import.meta.url);
const { createAuth, ISSUER } = require('./legacy-app/auth.js');
const { createStore, FORMAT: LEGACY_FORMAT } = require('./legacy-app/store.js');
const { handshake } = require('./legacy-app/session.js');

const SERVICE = 'uc8-legacy';
const MAX_BODY = 64 * 1024;
const MAX_RECORDS = 10000;

let state;
function reset() {
  state = { mode: 'legacy', auth: createAuth(), store: createStore(), pqs: null, records: new Map(), swappedAt: null };
}
reset();

function tokenAlg(token) {
  try {
    const h = JSON.parse(Buffer.from(String(token).split('.')[0], 'base64url').toString('utf8'));
    return h && typeof h.alg === 'string' ? h.alg : null;
  } catch {
    return null;
  }
}

// Old RS256 tokens verify against the legacy key in both modes; ML-DSA-65 tokens only after the
// swap. The header alg only picks the verifier; each verifier checks alg again itself.
function verifyToken(token) {
  const alg = tokenAlg(token);
  if (alg === 'RS256') {
    const c = state.auth.verify(token);
    return c ? { sub: c.sub, alg } : null;
  }
  if (alg === 'ML-DSA-65' && state.pqs) {
    const c = state.pqs.verify(token);
    return c ? { sub: c.sub, alg } : null;
  }
  return null;
}

function send(res, code, body) {
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body) + '\n');
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('body too large'), { code: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const v = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('body must be a JSON object');
        resolve(v);
      } catch (e) {
        reject(Object.assign(e, { code: 400 }));
      }
    });
    req.on('error', reject);
  });
}

async function handle(req, res) {
  let url;
  try { url = new URL(req.url, 'http://uc8'); } catch { return send(res, 400, { error: 'bad url' }); }
  const p = url.pathname;
  const m = req.method;

  if (m === 'GET' && p === '/health') return send(res, 200, { ok: true, service: SERVICE, mode: state.mode });
  if (m === 'GET' && p === '/status') {
    return send(res, 200, { mode: state.mode, records: state.records.size, swappedAt: state.swappedAt });
  }
  if (m === 'GET' && p === '/.well-known/jwks.json') return send(res, 200, state.auth.jwks());
  if (m === 'POST' && p === '/admin/reset') { reset(); return send(res, 200, { mode: state.mode }); }
  if (m === 'POST' && p === '/admin/swap') {
    if (!state.pqs) {
      state.pqs = createMigrated({ issuer: ISSUER, audience: ISSUER });
      state.mode = 'pqs';
      state.swappedAt = new Date().toISOString();
    }
    return send(res, 200, { mode: state.mode });
  }
  if (m === 'POST' && p === '/login') {
    const body = await readJson(req);
    if (typeof body.sub !== 'string' || !/^[\w.@-]{1,64}$/.test(body.sub)) return send(res, 400, { error: 'sub must be 1-64 word characters' });
    const token = state.mode === 'pqs' ? state.pqs.issue(body.sub) : state.auth.issue(body.sub);
    return send(res, 200, { token, alg: tokenAlg(token) });
  }
  if (m === 'GET' && p === '/me') {
    const h = req.headers.authorization ?? '';
    const who = h.startsWith('Bearer ') ? verifyToken(h.slice(7).trim()) : null;
    return who ? send(res, 200, who) : send(res, 401, { error: 'invalid token' });
  }
  if (m === 'POST' && p === '/records') {
    const body = await readJson(req);
    if (typeof body.data !== 'string') return send(res, 400, { error: 'data must be a string' });
    if (state.records.size >= MAX_RECORDS) return send(res, 507, { error: 'store full' });
    const pt = Buffer.from(body.data, 'utf8');
    // After the swap every new record is a PQS1 envelope; the RSA-OAEP path is never used again.
    const blob = state.mode === 'pqs' ? state.pqs.encrypt(pt) : state.store.encrypt(pt);
    const id = crypto.randomUUID();
    state.records.set(id, blob);
    return send(res, 201, { id, format: blob.startsWith(RECORD_PREFIX) ? 'pqs1' : LEGACY_FORMAT });
  }
  const rec = /^\/records\/([0-9a-f-]{36})(\/raw)?$/.exec(p);
  if (m === 'GET' && rec) {
    const blob = state.records.get(rec[1]);
    if (blob === undefined) return send(res, 404, { error: 'no such record' });
    const format = blob.startsWith(RECORD_PREFIX) ? 'pqs1' : LEGACY_FORMAT;
    if (rec[2]) return send(res, 200, { format, blob });
    try {
      const pt = format === 'pqs1' ? state.pqs.decrypt(blob) : state.store.decrypt(blob);
      return send(res, 200, { format, data: pt.toString('utf8') });
    } catch {
      return send(res, 500, { error: 'record could not be opened' });
    }
  }
  if (m === 'POST' && p === '/handshake') {
    if (state.mode === 'pqs') return send(res, 410, { error: 'ECDH sessions are retired; data is sealed with PQS (X-Wing)' });
    const body = await readJson(req);
    let pub;
    try { pub = Buffer.from(String(body.publicKey ?? ''), 'base64'); } catch { pub = Buffer.alloc(0); }
    if (pub.length !== 65) return send(res, 400, { error: 'publicKey must be an uncompressed P-256 point (base64)' });
    let r;
    try { r = handshake(pub); } catch { return send(res, 400, { error: 'bad public key' }); }
    const confirm = crypto.createHmac('sha256', r.key).update('uc8 key confirmation').digest('base64');
    r.key.fill(0);
    return send(res, 200, { serverPublicKey: r.serverPublicKey.toString('base64'), confirm });
  }
  return send(res, 404, { error: 'not found' });
}

const port = Number(process.env.PORT) || 8801;
http
  .createServer((req, res) => {
    handle(req, res).catch((e) => send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code ? e.message : 'internal error' }));
  })
  .listen(port, '0.0.0.0', () => console.log(`${SERVICE} listening on :${port}`));
