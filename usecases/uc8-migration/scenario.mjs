// uc8 scenario: scan the seeded legacy Node app, write and validate its CBOM, then swap it to PQL
// and check that old and new tokens both work, new data is PQ-only, and token attacks fail.
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
//
// Needs bin/pql-scan (built by `make build` from cmd/pql-scan) and python3 with jsonschema
// (installed by `make ci` from requirements.txt) for cli/cbom/validate.py.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const b64u = (b) => Buffer.from(b).toString('base64url');

export async function run(ctx) {
  const base = ctx.urls['uc8-legacy'];
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok: ok === true, ...(detail !== undefined ? { detail } : {}) });
  const bin = path.join(ctx.dir, 'bin', 'pql-scan');
  const validator = path.resolve(ctx.dir, '..', '..', 'cli', 'cbom', 'validate.py');

  async function call(method, p, { body, token } = {}) {
    const headers = {};
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (token !== undefined) headers.authorization = `Bearer ${token}`;
    const r = await ctx.fetch(new URL(p, base), { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctx.signal });
    let json = null;
    try { json = await r.json(); } catch { /* not JSON */ }
    return { status: r.status, body: json };
  }
  const pqlScan = (args) => exec(bin, args, { timeout: 60000, maxBuffer: 64 << 20, signal: ctx.signal });

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-uc8-'));
  try {
    const reset = await call('POST', '/admin/reset');
    if (reset.status !== 200) throw new Error(`reset: HTTP ${reset.status}`);

    // ---- 1. scan the seeded app (plus its live JWKS) and measure recall ----
    const app = path.join(tmp, 'legacy-app');
    fs.cpSync(path.join(ctx.dir, 'legacy-app'), app, { recursive: true });
    const jwks = await call('GET', '/.well-known/jwks.json');
    fs.mkdirSync(path.join(app, 'public'));
    fs.writeFileSync(path.join(app, 'public', 'jwks.json'), JSON.stringify(jwks.body, null, 2) + '\n');
    if (!fs.existsSync(bin)) throw new Error(`${bin} is missing (make build)`);
    const scan = JSON.parse((await pqlScan(['scan', '--format', 'json', app])).stdout);
    const seeds = JSON.parse(fs.readFileSync(path.join(ctx.dir, 'seeded.json'), 'utf8')).seeds;
    const missing = [];
    for (const s of seeds) {
      const lines = fs.readFileSync(path.join(app, s.file), 'utf8').split('\n');
      const line = lines.findIndex((l) => l.includes(s.match)) + 1;
      const hit = line > 0 && scan.findings.some((f) => f.file === s.file && f.line === line && f.quantumVulnerable === true && f.use === s.use &&
        (s.library ? f.library?.name === s.library : f.algorithm === s.algorithm) && (s.param === undefined || f.param === s.param));
      if (!hit) missing.push(`${s.file}:${line} ${s.library ?? s.algorithm} ${s.use}`);
    }
    const found = seeds.length - missing.length;
    add('scan recall 100% on seeded list', missing.length === 0 && seeds.length > 0,
      `${found}/${seeds.length} seeded findings (${scan.summary.findings} findings, ${scan.summary.quantumVulnerable} quantum-vulnerable)` + (missing.length ? `; missing: ${missing.join('; ')}` : ''));
    const leaked = JSON.stringify(scan).includes(jwks.body.keys[0].n);
    add('scan output carries no key material', !leaked);

    // ---- 2. the migrated code scans quantum-safe ----
    const mig = JSON.parse((await pqlScan(['scan', '--format', 'json', path.join(ctx.dir, 'migrated.js')])).stdout);
    const migAlgs = mig.findings.map((f) => `${f.algorithm}${f.quantumVulnerable ? '!' : ''}`);
    add('scan classifies the migrated code as quantum-safe',
      mig.findings.length > 0 && mig.findings.every((f) => f.quantumVulnerable === false) && migAlgs.includes('ML-DSA-65') && migAlgs.includes('X-Wing'),
      migAlgs.join(', '));

    // ---- 3. CBOM: CycloneDX 1.7, official schema ----
    const bomPath = path.join(tmp, 'legacy-shop.cdx.json');
    await pqlScan(['cbom', '--name', 'legacy-shop', '-o', bomPath, app]);
    let schemaOk = false;
    let schemaDetail;
    try {
      const v = await exec('python3', [validator, bomPath], { timeout: 60000, signal: ctx.signal });
      schemaOk = true;
      schemaDetail = v.stdout.trim().replace(bomPath, 'legacy-shop.cdx.json');
    } catch (e) {
      schemaDetail = String(e.stderr || e.message).slice(0, 600);
    }
    const bom = JSON.parse(fs.readFileSync(bomPath, 'utf8'));
    add('cbom validates against the official CycloneDX 1.7 schema', schemaOk && bom.specVersion === '1.7', schemaDetail);
    const qv = (name) => bom.components.find((c) => c.name === name)?.properties?.find((p) => p.name === 'pql:quantumVulnerable')?.value;
    add('cbom marks RS256, RSA-OAEP and ECDH-P256 quantum-vulnerable', qv('RS256') === 'true' && qv('RSA-OAEP') === 'true' && qv('ECDH-P256') === 'true',
      `RS256=${qv('RS256')} RSA-OAEP=${qv('RSA-OAEP')} ECDH-P256=${qv('ECDH-P256')}`);

    // ---- 4. the legacy app before the swap ----
    const oldLogin = await call('POST', '/login', { body: { sub: 'alice' } });
    const oldToken = oldLogin.body?.token;
    const oldMe = await call('GET', '/me', { token: oldToken });
    const oldRec = await call('POST', '/records', { body: { data: 'legacy order 1001' } });
    const ecdh = crypto.createECDH('prime256v1');
    const hs = await call('POST', '/handshake', { body: { publicKey: ecdh.generateKeys().toString('base64') } });
    let hsOk = false;
    if (hs.status === 200) {
      const key = Buffer.from(crypto.hkdfSync('sha256', ecdh.computeSecret(Buffer.from(hs.body.serverPublicKey, 'base64')), Buffer.alloc(0), 'legacy-shop session', 32));
      hsOk = crypto.createHmac('sha256', key).update('uc8 key confirmation').digest('base64') === hs.body.confirm;
    }
    add('legacy app works before the swap (RS256 login, RSA-OAEP record, ECDH session)',
      oldLogin.body?.alg === 'RS256' && oldMe.status === 200 && oldMe.body?.sub === 'alice' && oldRec.status === 201 && oldRec.body?.format === 'legacy-rsa-oaep' && hsOk,
      `login alg ${oldLogin.body?.alg}, /me ${oldMe.status}, record ${oldRec.body?.format}, handshake ${hs.status}${hsOk ? ' key confirmed' : ''}`);

    // ---- 5. swap ----
    const swap = await call('POST', '/admin/swap');
    add('swap to PQL', swap.status === 200 && swap.body?.mode === 'pql');

    // ---- 6. old tokens and old data after the swap ----
    const me1 = await call('GET', '/me', { token: oldToken });
    add('old tokens still work after swap', me1.status === 200 && me1.body?.sub === 'alice' && me1.body?.alg === 'RS256', `HTTP ${me1.status} ${JSON.stringify(me1.body)}`);
    const oldRead = await call('GET', `/records/${oldRec.body?.id}`);
    add('old records still readable after swap', oldRead.status === 200 && oldRead.body?.data === 'legacy order 1001' && oldRead.body?.format === 'legacy-rsa-oaep');

    // ---- 7. new tokens ----
    const newLogin = await call('POST', '/login', { body: { sub: 'bob' } });
    const newToken = newLogin.body?.token;
    let hdrAlg = null;
    try { hdrAlg = JSON.parse(Buffer.from(newToken.split('.')[0], 'base64url').toString()).alg; } catch { /* checked below */ }
    const me2 = await call('GET', '/me', { token: newToken });
    add('new tokens work', hdrAlg === 'ML-DSA-65' && me2.status === 200 && me2.body?.sub === 'bob' && me2.body?.alg === 'ML-DSA-65', `header alg ${hdrAlg}, /me ${me2.status}`);

    // ---- 8. new data is PQ-only ----
    const problems = [];
    for (const data of ['new order 2001', 'new order 2002', '']) {
      const w = await call('POST', '/records', { body: { data } });
      const raw = await call('GET', `/records/${w.body?.id}/raw`);
      const blob = raw.body?.blob ?? '';
      const env = blob.startsWith('pql1.') ? Buffer.from(blob.slice(5), 'base64url') : Buffer.alloc(0);
      const envOk = env.length === 1195 + Buffer.byteLength(data) && env.subarray(0, 4).toString('latin1') === 'PQL1' && env[4] === 0 && env.readUInt16BE(5) === 0x0001;
      const back = await call('GET', `/records/${w.body?.id}`);
      if (w.body?.format !== 'pql1' || raw.body?.format !== 'pql1' || !envOk || back.body?.data !== data) problems.push(`record ${JSON.stringify(data)}: format ${raw.body?.format}, envelope ${envOk ? 'ok' : 'bad'}`);
      if (blob.includes('"ek"') || blob.includes('legacy-rsa-oaep')) problems.push('legacy RSA-OAEP material in a new record');
    }
    const hs2 = await call('POST', '/handshake', { body: { publicKey: crypto.createECDH('prime256v1').generateKeys().toString('base64') } });
    if (hs2.status !== 410) problems.push(`ECDH handshake still served (HTTP ${hs2.status})`);
    if (newLogin.body?.alg === 'RS256') problems.push('new login issued RS256');
    add('new data is PQ-only', problems.length === 0,
      problems.length ? problems.join('; ') : 'new records are PQL1 envelopes (suite 0x0001 PQL-DEFAULT, X-Wing); ECDH handshake 410; new tokens ML-DSA-65');

    // ---- 9. attacks ----
    const rejected = async (name, token) => {
      const r = await call('GET', '/me', { token });
      add(`attack: ${name} rejected`, r.status === 401, `HTTP ${r.status}`);
    };
    const [h0, c0] = oldToken.split('.');
    const claims = JSON.parse(Buffer.from(c0, 'base64url').toString());
    const header = JSON.parse(Buffer.from(h0, 'base64url').toString());
    await rejected('alg=none token', `${b64u(JSON.stringify({ ...header, alg: 'none' }))}.${c0}.`);
    const rsaPem = crypto.createPublicKey({ key: jwks.body.keys[0], format: 'jwk' }).export({ type: 'spki', format: 'pem' });
    const hsInput = `${b64u(JSON.stringify({ ...header, alg: 'HS256' }))}.${b64u(JSON.stringify({ ...claims, sub: 'mallory' }))}`;
    await rejected('HS256 key confusion with the RSA public key', `${hsInput}.${crypto.createHmac('sha256', rsaPem).update(hsInput).digest('base64url')}`);
    const parts = oldToken.split('.');
    await rejected('RS256 token with edited claims', `${parts[0]}.${b64u(JSON.stringify({ ...claims, sub: 'mallory' }))}.${parts[2]}`);
    const { privateKey: evil } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const forgedInput = `${h0}.${b64u(JSON.stringify({ ...claims, sub: 'mallory' }))}`;
    await rejected('RS256 token signed by another key', `${forgedInput}.${crypto.sign('sha256', Buffer.from(forgedInput), evil).toString('base64url')}`);
    const np = newToken.split('.');
    const sig = Buffer.from(np[2], 'base64url');
    sig[100] ^= 0x01;
    await rejected('ML-DSA-65 token with a flipped signature bit', `${np[0]}.${np[1]}.${b64u(sig)}`);
    const relabel = JSON.parse(Buffer.from(np[0], 'base64url').toString());
    await rejected('ML-DSA-65 token relabelled RS256', `${b64u(JSON.stringify({ ...relabel, alg: 'RS256' }))}.${np[1]}.${np[2]}`);
  } catch (e) {
    add('scenario completed', false, String(e?.message ?? e).slice(0, 600));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return { checks };
}
