// uc4-installer: release signing end to end.
//
// At start the "release pipeline" (the pql CLI, usecases/uc4-release-signing/bin/pql) creates a
// sign keyset inside the sandbox, builds a release artifact and runs `pql sign --release`, which
// writes the detached ARTIFACT.pqlsig. A second, untrusted keyset signs the same artifact (an
// attacker with a valid key of their own). The private keysets never leave the publisher folder.
//
// The installer side pins only the PUBLIC keyset and verifies every install with the Node SDK
// (packages/ts sign.verify) before writing anything.
//
//   GET  /health   ready once the release is signed
//   GET  /release  { name, artifact (base64), signature (.pqlsig text), wrong_key_signature }
//   POST /install  { name, artifact (base64), signature (.pqlsig text) }
//                  200 { installed: true, name, sha256 } | 400 { installed: false, error }
'use strict';
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const SERVICE = 'uc4-installer';
const ROOT = path.resolve(__dirname, '..', '..');
const PQL_BIN = process.env.PQL_BIN || path.join(__dirname, 'bin', 'pql');
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_BODY = 4 << 20; // 4 MiB request bodies

function pql(...args) {
  // execFile, never a shell: arguments are passed as-is.
  return execFileSync(PQL_BIN, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function publish(work) {
  const pub = path.join(work, 'publisher');
  const attacker = path.join(work, 'attacker');
  fs.mkdirSync(pub, { mode: 0o700 });
  fs.mkdirSync(attacker, { mode: 0o700 });
  const priv = path.join(pub, 'release.key');
  const pubKs = path.join(pub, 'release.pub.json');
  const wrong = path.join(attacker, 'wrong.key');
  pql('keys', 'new', '--purpose', 'sign', '--out', priv, '--public-out', pubKs);
  pql('keys', 'new', '--purpose', 'sign', '--out', wrong);

  const name = 'app-1.0.0.tar.gz';
  const artifactPath = path.join(pub, name);
  const artifact = Buffer.concat([Buffer.from('PQL uc4 release artifact\n'), crypto.randomBytes(64 * 1024)]);
  fs.writeFileSync(artifactPath, artifact);
  pql('sign', '--release', '-k', priv, artifactPath); // writes app-1.0.0.tar.gz.pqlsig
  const wrongSig = path.join(attacker, name + '.pqlsig');
  pql('sign', '--release', '-k', wrong, '-o', wrongSig, artifactPath);
  // Sanity: the CLI verifies its own output.
  pql('verify', '--release', '-k', pubKs, artifactPath);

  return {
    name,
    artifact,
    signature: fs.readFileSync(artifactPath + '.pqlsig', 'utf8'),
    wrongSignature: fs.readFileSync(wrongSig, 'utf8'),
    publicKeyset: fs.readFileSync(pubKs, 'utf8'),
  };
}

async function main() {
  const sdk = await import(pathToFileURL(path.join(ROOT, 'packages', 'ts', 'index.ts')).href);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-uc4-'));
  const release = publish(work);

  // The installer pins only the public keyset: it can verify, never sign.
  const trusted = sdk.keyset.load(release.publicKeyset);
  if (trusted.purpose !== 'sign') throw new Error('trusted keyset must have purpose sign');
  if (trusted.keys.some((k) => k.hasSecret)) throw new Error('the installer must pin a public keyset');
  const installDir = path.join(work, 'installed');
  fs.mkdirSync(installDir, { mode: 0o700 });

  function install(name, artifact, signature) {
    if (typeof name !== 'string' || !NAME_RE.test(name)) return { ok: false, error: 'bad release name' };
    let text = signature;
    if (typeof text !== 'string') return { ok: false, error: 'signature must be the .pqlsig text' };
    if (text.endsWith('\n')) text = text.slice(0, -1);
    try {
      sdk.sign.verify(trusted, artifact, text);
    } catch {
      return { ok: false, error: 'signature verification failed' };
    }
    // Only verified bytes are ever written.
    fs.writeFileSync(path.join(installDir, name), artifact, { mode: 0o644 });
    return { ok: true, sha256: crypto.createHash('sha256').update(artifact).digest('hex') };
  }

  function send(res, code, body) {
    const s = JSON.stringify(body) + '\n';
    res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(s);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let n = 0;
      req.on('data', (c) => {
        n += c.length;
        if (n > MAX_BODY) { reject(new Error('body too large')); req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  function strictBase64(s) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
    const b = Buffer.from(s, 'base64');
    return b.toString('base64') === s ? b : null;
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://uc4');
    if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true, service: SERVICE });
    if (req.method === 'GET' && url.pathname === '/release') {
      return send(res, 200, {
        name: release.name,
        artifact: release.artifact.toString('base64'),
        signature: release.signature,
        wrong_key_signature: release.wrongSignature,
        trusted_kids: trusted.keys.map((k) => k.kid),
      });
    }
    if (req.method === 'POST' && url.pathname === '/install') {
      let body;
      try {
        body = JSON.parse((await readBody(req)).toString('utf8'));
      } catch {
        return send(res, 400, { installed: false, error: 'bad request' });
      }
      const artifact = strictBase64(body && body.artifact);
      if (!artifact) return send(res, 400, { installed: false, error: 'artifact must be base64' });
      const r = install(body.name, artifact, body.signature);
      return r.ok
        ? send(res, 200, { installed: true, name: body.name, sha256: r.sha256 })
        : send(res, 400, { installed: false, error: r.error });
    }
    return send(res, 404, { error: 'not found', service: SERVICE });
  }

  const port = Number(process.env.PORT) || 8401;
  http
    .createServer((req, res) => {
      handle(req, res).catch(() => { if (!res.headersSent) send(res, 500, { error: 'internal error' }); else res.end(); });
    })
    .listen(port, '0.0.0.0', () => console.log(`${SERVICE} listening on :${port} (release ${release.name} signed)`));
}

main().catch((e) => {
  console.error(`${SERVICE}: startup failed:`, e && e.message ? e.message : e);
  process.exit(1);
});
