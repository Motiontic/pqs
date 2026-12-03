// uc1 scenario: PQ login tokens. The Node login service issues, the Python API verifies.
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
//
// Every attack uses only what an outsider has: the public keys, a token it was given, and its own
// freshly generated keys (the PQS SDK and node:crypto). Nothing here can mint a real token.
import crypto from 'node:crypto';
import { keyset, tokens } from '../../packages/ts/index.ts';

const DEMO = { username: 'alice', password: process.env.PQS_UC1_DEMO_PASSWORD || 'uc1-demo-password' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));

export async function run(ctx) {
  const login = ctx.urls['uc1-login'];
  const api = ctx.urls['uc1-api'];
  const f = ctx.fetch ?? fetch;
  const signal = ctx.signal;

  async function call(base, path, { method = 'GET', body, headers = {} } = {}) {
    const r = await f(new URL(path, base), {
      method,
      signal,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, json, headers: r.headers };
  }
  const me = (token) => call(api, '/me', { headers: { authorization: `Bearer ${token}` } });
  const write = (headers) => call(api, '/notes', { method: 'POST', body: { text: 'hi' }, headers });

  const checks = [];
  async function check(name, fn) {
    try {
      const detail = await fn();
      checks.push({ name, ok: true, ...(detail !== undefined ? { detail } : {}) });
    } catch (e) {
      checks.push({ name, ok: false, detail: String(e?.message ?? e) });
    }
  }
  const expect = (cond, msg) => { if (!cond) throw new Error(msg); };

  // A real bearer token, reused by the attack checks.
  const issued = await call(login, '/login', { method: 'POST', body: { ...DEMO, mode: 'bearer' } });
  const token = issued.json?.token;

  await check('login ok', async () => {
    expect(issued.status === 200 && typeof token === 'string', `login returned ${issued.status}`);
    const [h] = token.split('.');
    expect(unb64(h).alg === 'ML-DSA-65', `alg is ${unb64(h).alg}`);
    const r = await me(token);
    expect(r.status === 200 && r.json?.sub === 'alice' && r.json?.auth === 'pq-bearer', `GET /me -> ${r.status} ${JSON.stringify(r.json)}`);
    const w = await write({ authorization: `Bearer ${token}` });
    expect(w.status === 201, `POST /notes -> ${w.status}`);
    const wrong = await call(login, '/login', { method: 'POST', body: { ...DEMO, password: 'wrong' } });
    expect(wrong.status === 401, `wrong password -> ${wrong.status}`);
    const none = await call(api, '/me');
    expect(none.status === 401, `no credentials -> ${none.status}`);
    return `alg ML-DSA-65, ${token.length}-byte bearer token verified by the Python API; wrong password and no credentials rejected`;
  });

  await check('forged token fails', async () => {
    expect(typeof token === 'string', 'no token to forge from');
    const [h, p] = token.split('.');
    const realKid = unb64(h).kid;
    const attacker = keyset.create('token');
    const claims = unb64(p);
    const ownKey = tokens.issue(attacker, claims);
    // same header (real kid), payload signed with the attacker's key
    const [, , attackerSig] = tokens.issue(attacker, claims).split('.');
    const kidSwapped = `${h}.${p}.${attackerSig}`;
    const algNone = `${b64({ alg: 'none', kid: realKid, typ: 'JWT' })}.${p}.`;
    const hsInput = `${b64({ alg: 'HS256', kid: realKid, typ: 'JWT' })}.${p}`;
    const keysJson = JSON.stringify((await call(login, '/keys')).json);
    const hs256 = `${hsInput}.${crypto.createHmac('sha256', keysJson).update(hsInput).digest('base64url')}`;
    const es = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const esInput = `${b64({ alg: 'ES256', kid: realKid, typ: 'JWT' })}.${p}`;
    const es256 = `${esInput}.${crypto.sign('sha256', Buffer.from(esInput), { key: es.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
    const cases = { 'attacker keyset (own kid)': ownKey, 'attacker signature under the real kid': kidSwapped, 'alg none': algNone, 'HS256 with the public keyset as secret': hs256, 'ES256 by an unknown key': es256 };
    const out = [];
    for (const [name, t] of Object.entries(cases)) {
      const r = await me(t);
      expect(r.status === 401, `${name} -> ${r.status}`);
      out.push(name);
    }
    const w = await write({ authorization: `Bearer ${ownKey}` });
    expect(w.status === 401, `forged write -> ${w.status}`);
    return `401 for: ${out.join('; ')}`;
  });

  await check('edited token fails', async () => {
    expect(typeof token === 'string', 'no token to edit');
    const [h, p, s] = token.split('.');
    const edits = {
      'sub -> admin': `${h}.${b64({ ...unb64(p), sub: 'admin' })}.${s}`,
      'exp + 1 day': `${h}.${b64({ ...unb64(p), exp: unb64(p).exp + 86400 })}.${s}`,
      'signature bit flip': `${h}.${p}.${Buffer.from(s, 'base64url').map((b, i) => (i === 100 ? b ^ 1 : b)).toString('base64url')}`,
      'signature truncated': `${h}.${p}.${s.slice(0, 200)}`,
      'header typ changed': `${b64({ ...unb64(h), typ: 'at+jwt' })}.${p}.${s}`,
    };
    for (const [name, t] of Object.entries(edits)) {
      const r = await me(t);
      expect(r.status === 401, `${name} -> ${r.status}`);
    }
    return `401 for: ${Object.keys(edits).join('; ')}`;
  });

  await check('expired token fails', async () => {
    const r = await call(login, '/test/expired', { method: 'POST' });
    expect(r.status === 200 && typeof r.json?.token === 'string', `fixture -> ${r.status}`);
    const exp = unb64(r.json.token.split('.')[1]).exp;
    expect(exp < Date.now() / 1000 - 60, 'fixture token is not expired');
    const m = await me(r.json.token);
    expect(m.status === 401, `expired -> ${m.status}`);
    return `validly signed token with exp ${Math.round(Date.now() / 1000 - exp)} s ago -> 401`;
  });

  await check('cookie < 4 KB (reference mode)', async () => {
    const r = await call(login, '/login', { method: 'POST', body: { ...DEMO, mode: 'reference' } });
    const setCookie = r.headers.get('set-cookie') ?? '';
    expect(r.status === 200, `reference login -> ${r.status}`);
    const m = /^pqs_session=(pqsr\.[A-Za-z0-9_-]{43});/.exec(setCookie);
    expect(m, `unexpected Set-Cookie: ${setCookie.slice(0, 80)}`);
    expect(Buffer.from(m[1].slice(5), 'base64url').length === 32, 'cookie id is not 32 bytes');
    expect(/; HttpOnly/.test(setCookie) && /; Secure/.test(setCookie) && /; SameSite=Lax/.test(setCookie), 'cookie flags missing');
    const bytes = Buffer.byteLength(setCookie);
    expect(bytes < 4096, `Set-Cookie is ${bytes} bytes`);
    const cookie = `pqs_session=${m[1]}`;
    const ok = await call(api, '/me', { headers: { cookie } });
    expect(ok.status === 200 && ok.json?.auth === 'pq-reference' && ok.json?.sub === 'alice', `cookie /me -> ${ok.status} ${JSON.stringify(ok.json)}`);
    const w = await write({ cookie });
    expect(w.status === 201, `cookie write -> ${w.status}`);
    const guessed = await call(api, '/me', { headers: { cookie: `pqs_session=pqsr.${crypto.randomBytes(32).toString('base64url')}` } });
    expect(guessed.status === 401, `guessed id -> ${guessed.status}`);
    const asCookie = await call(api, '/me', { headers: { cookie: `pqs_session=${token}` } });
    expect(asCookie.status === 401, `bearer token as cookie -> ${asCookie.status}`);
    await call(login, '/logout', { method: 'POST', headers: { cookie } });
    const after = await call(api, '/me', { headers: { cookie } });
    expect(after.status === 401, `after logout -> ${after.status}`);
    return `Set-Cookie ${bytes} bytes (bearer token would be ${token?.length} bytes); guessed id, bearer-as-cookie and post-logout -> 401`;
  });

  await check('legacy ES256 accepted read-only', async () => {
    const r = await call(login, '/legacy/login', { method: 'POST', body: DEMO });
    expect(r.status === 200 && typeof r.json?.token === 'string', `legacy login -> ${r.status}`);
    const t = r.json.token;
    expect(unb64(t.split('.')[0]).alg === 'ES256', 'legacy token is not ES256');
    const m = await me(t);
    expect(m.status === 200 && m.json?.auth === 'legacy-es256' && m.json?.read_only === true, `legacy /me -> ${m.status} ${JSON.stringify(m.json)}`);
    const w = await write({ authorization: `Bearer ${t}` });
    expect(w.status === 403, `legacy write -> ${w.status}`);
    const [h, p, s] = t.split('.');
    const edited = await me(`${h}.${b64({ ...unb64(p), sub: 'admin' })}.${s}`);
    expect(edited.status === 401, `edited legacy -> ${edited.status}`);
    const none = await me(`${b64({ ...unb64(h), alg: 'none' })}.${p}.`);
    expect(none.status === 401, `legacy alg none -> ${none.status}`);
    return 'ES256 token: GET /me 200 read_only, POST /notes 403; edited and alg:none -> 401';
  });

  return { checks };
}
