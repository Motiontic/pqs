// uc1-login: the Node login service. Issues PQ login tokens with pql.tokens (ML-DSA-65 JWS):
//   - bearer mode: the token in the response body (~4.6 KB, for API clients)
//   - reference mode: a ~48-byte "pqlr.<id>" cookie; the signed token stays in this service's store
// It also plays the pre-migration identity provider (ES256, plain node:crypto, clearly separate
// from PQL) so uc1 can show the API accepting old tokens read-only during the migration window.
//
// Every key is generated at startup and lives only in memory. The demo user is test-only.
//
//   GET  /health
//   GET  /keys                     public token keyset (what the API verifies with)
//   POST /login                    {username, password, mode: "bearer" | "reference"}
//   POST /logout                   deletes the stored token for the session cookie
//   GET  /internal/ref/<sha256hex> stored token for a reference key (internal service-to-service)
//   GET  /legacy/jwks.json         the old IdP's ES256 public JWKS
//   POST /legacy/login             {username, password} -> ES256 JWT from the old IdP
//   POST /test/expired             an already-expired PQ token for the demo user (scenario fixture)
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { keyset, tokens } from '../../packages/ts/index.ts';

const SERVICE = 'uc1-login';
export const ISS = 'pql-uc1-login';
export const AUD = 'pql-uc1-api';
export const LEGACY_ISS = 'pql-uc1-legacy-idp';
export const COOKIE = 'pql_session';
const DEMO_USER = 'alice';
const DEMO_PASSWORD = process.env.PQL_UC1_DEMO_PASSWORD || 'uc1-demo-password'; // test-only demo account
const MAX_BODY = 4096;

// Demo password check, done the way a real service should: a slow, salted password hash (scrypt
// from node:crypto, async so it never blocks the event loop) and constant-time compares. Only the
// password is hashed slowly, once per attempt; the username is compared as a SHA-256 digest. The salt
// is random per process because the only account is the in-memory demo user. A real service also
// rate-limits login attempts (out of scope for this demo).
const SCRYPT_SALT = crypto.randomBytes(16);
const scrypt = (s) => new Promise((resolve, reject) =>
  crypto.scrypt(String(s), SCRYPT_SALT, 32, (err, key) => (err ? reject(err) : resolve(key))));
const digest = (s) => crypto.createHash('sha256').update(String(s)).digest();
const USER_DIGEST = digest(DEMO_USER);
const PASSWORD_HASH = scrypt(DEMO_PASSWORD);

async function credentialsOk(body) {
  if (!body || typeof body.username !== 'string' || typeof body.password !== 'string') return false;
  if (body.username.length > 256 || body.password.length > 256) return false;
  const pass = await scrypt(body.password);
  const userOk = crypto.timingSafeEqual(digest(body.username), USER_DIGEST);
  const passOk = crypto.timingSafeEqual(pass, await PASSWORD_HASH);
  return userOk && passOk;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return; // discard the rest so the 413 reply reaches the client
      size += c.length;
      if (size > MAX_BODY) {
        tooLarge = true;
        chunks.length = 0;
        reject(Object.assign(new Error('body too large'), { status: 413, close: true }));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) return;
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(Object.assign(new Error('bad json'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

function cookieValue(req, name) {
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

export function createLoginService() {
  const tokenKeys = keyset.create('token');
  const publicKeys = keyset.toJSON(keyset.toPublic(tokenKeys));
  const store = new tokens.MemoryStore();
  // The pre-migration IdP. Not PQL: it exists only to produce tokens a real old system would have.
  const legacyIdp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const legacyKid = 'legacy-es256-' + crypto.randomBytes(4).toString('hex');
  const legacyJwks = { keys: [{ ...legacyIdp.publicKey.export({ format: 'jwk' }), kid: legacyKid, alg: 'ES256', use: 'sig' }] };

  function legacyToken(sub) {
    const now = Math.floor(Date.now() / 1000);
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const input = enc({ alg: 'ES256', kid: legacyKid, typ: 'JWT' }) + '.' + enc({ iss: LEGACY_ISS, sub, aud: AUD, iat: now, exp: now + 600 });
    const sig = crypto.sign('sha256', Buffer.from(input), { key: legacyIdp.privateKey, dsaEncoding: 'ieee-p1363' });
    return input + '.' + sig.toString('base64url');
  }

  function send(res, code, body, headers = {}) {
    const s = JSON.stringify(body) + '\n';
    res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers });
    res.end(s);
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://uc1-login');
    const route = `${req.method} ${url.pathname}`;

    if (route === 'GET /health') return send(res, 200, { ok: true, service: SERVICE, kid: tokenKeys.primary.kid });
    if (route === 'GET /keys') return send(res, 200, publicKeys);
    if (route === 'GET /legacy/jwks.json') return send(res, 200, legacyJwks);

    if (route === 'POST /login') {
      const body = await readJson(req);
      if (!(await credentialsOk(body))) return send(res, 401, { error: 'bad credentials' });
      const claims = { iss: ISS, sub: DEMO_USER, aud: AUD };
      if (body.mode === 'reference') {
        const ref = await tokens.issueReference(tokenKeys, store, claims);
        const setCookie = tokens.setCookieHeader(COOKIE, ref);
        return send(res, 200, { mode: 'reference', cookie_bytes: Buffer.byteLength(setCookie), token_bytes: ref.token.length }, { 'set-cookie': setCookie });
      }
      if (body.mode !== undefined && body.mode !== 'bearer') return send(res, 400, { error: 'mode must be bearer or reference' });
      const token = tokens.issue(tokenKeys, claims);
      return send(res, 200, { mode: 'bearer', token, token_bytes: token.length });
    }

    if (route === 'POST /logout') {
      await tokens.revokeReference(store, cookieValue(req, COOKIE));
      return send(res, 200, { ok: true }, { 'set-cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` });
    }

    const ref = /^\/internal\/ref\/([0-9a-f]{64})$/.exec(url.pathname);
    if (req.method === 'GET' && ref) {
      const token = await store.get(ref[1]);
      return token ? send(res, 200, { token }) : send(res, 404, { error: 'not found' });
    }

    if (route === 'POST /legacy/login') {
      const body = await readJson(req);
      if (!(await credentialsOk(body))) return send(res, 401, { error: 'bad credentials' });
      return send(res, 200, { token: legacyToken(DEMO_USER), alg: 'ES256' });
    }

    if (route === 'POST /test/expired') {
      // Harmless fixture: a correctly signed token whose exp is an hour in the past.
      const now = Math.floor(Date.now() / 1000);
      return send(res, 200, { token: tokens.issue(tokenKeys, { iss: ISS, sub: DEMO_USER, aud: AUD, iat: now - 4500, exp: now - 3600 }) });
    }

    return send(res, 404, { error: 'not found' });
  }

  return http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      if (!res.headersSent) send(res, e?.status ?? 500, { error: e?.status ? e.message : 'internal error' }, e?.close ? { connection: 'close' } : {});
      else res.end();
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === import.meta.filename) {
  const port = Number(process.env.PORT) || 8101;
  createLoginService().listen(port, '0.0.0.0', () => console.log(`${SERVICE} listening on :${port}`));
}
