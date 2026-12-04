// uc6-tls-server: Node TLS server using pql.tls (X25519MLKEM768), port PORT (default 8601).
//
// One port carries both plain HTTP and TLS: the first byte of each connection decides (0x16 is a
// TLS handshake record). Witness health-checks the plain side.
//
// Plain HTTP:
//   GET /health   service is up
//   GET /cert     the server's self-signed certificate (PEM): the demo's trust bootstrap, see README
// TLS (HTTP/1.1 inside):
//   GET /whoami   { group, mode, protocol, cipher, servername }: the negotiated key-exchange group
//
// The TLS server name picks the policy:
//   uc6-tls-server            strict:   pql.tls.serverOptions()                  X25519MLKEM768 only
//   fallback.uc6-tls-server   fallback: pql.tls.serverOptions({fallback: true})  also X25519
// Any other or missing name gets strict, unless PQL_TLS_FALLBACK=1 makes the default fallback.
'use strict';
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { pathToFileURL } = require('node:url');

const SERVICE = 'uc6-tls-server';
const STRICT_NAME = 'uc6-tls-server';
const FALLBACK_NAME = 'fallback.uc6-tls-server';
const MAX_HELLO = 16 * 1024 + 5; // one TLS record
const SNIFF_TIMEOUT_MS = 10000;

const sdk = (p) => import(pathToFileURL(path.resolve(__dirname, '../../packages/ts', p)).href);

// Server name from a ClientHello record (RFC 8446 4.1.2, RFC 6066 3). null when absent or malformed.
function sniOf(rec) {
  try {
    if (rec[0] !== 0x16 || rec.length < 9 || rec[5] !== 0x01) return null;
    let p = 9 + 2 + 32; // record hdr, hs hdr, legacy_version, random
    p += 1 + rec[p]; // session id
    p += 2 + rec.readUInt16BE(p); // cipher suites
    p += 1 + rec[p]; // compression methods
    const end = p + 2 + rec.readUInt16BE(p);
    p += 2;
    if (end > rec.length) return null;
    while (p + 4 <= end) {
      const type = rec.readUInt16BE(p);
      const len = rec.readUInt16BE(p + 2);
      if (type === 0x0000) {
        let q = p + 4 + 2; // server_name_list length
        if (rec[q] !== 0) return null; // host_name
        const n = rec.readUInt16BE(q + 1);
        q += 3;
        if (q + n > p + 4 + len) return null;
        return rec.subarray(q, q + n).toString('ascii').toLowerCase();
      }
      p += 4 + len;
    }
  } catch {
    // out of range: malformed
  }
  return null;
}

// Reads the first bytes of a connection: one byte for plain HTTP, the whole first record for TLS.
function sniff(raw) {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => finish(null), SNIFF_TIMEOUT_MS);
    function finish(v) {
      clearTimeout(timer);
      raw.off('data', onData);
      raw.off('end', onEnd);
      raw.off('error', onEnd);
      raw.pause();
      resolve(v);
    }
    function onEnd() { finish(null); }
    function onData(d) {
      buf = Buffer.concat([buf, d]);
      if (buf[0] !== 0x16) return finish({ tls: false, head: buf });
      if (buf.length < 5) return;
      const need = 5 + buf.readUInt16BE(3);
      if (need > MAX_HELLO) return finish(null);
      if (buf.length >= need) finish({ tls: true, head: buf, sni: sniOf(buf.subarray(0, need)) });
    }
    raw.on('data', onData);
    raw.once('end', onEnd);
    raw.once('error', onEnd);
  });
}

// A Duplex over `raw` that replays `head` first, so http.Server sees the bytes the sniffer read.
function replay(raw, head) {
  const { Duplex } = require('node:stream');
  const d = new Duplex({
    read() { raw.resume(); },
    write(chunk, enc, cb) { raw.write(chunk, cb); },
    final(cb) { raw.end(cb); },
    destroy(err, cb) { raw.destroy(); cb(err); },
  });
  d.remoteAddress = raw.remoteAddress;
  d.push(head);
  raw.on('data', (c) => { if (!d.push(c)) raw.pause(); });
  raw.on('end', () => d.push(null));
  raw.on('error', (e) => d.destroy(e));
  raw.on('close', () => { if (!d.destroyed) d.destroy(); });
  d.setTimeout = (ms, cb) => { raw.setTimeout(ms, cb); return d; };
  return d;
}

function send(res, code, body) {
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body) + '\n');
}

async function main() {
  const pqltls = await sdk('tls/index.ts');
  const { selfSigned } = await sdk('tls/selfsigned.ts');
  const port = Number(process.env.PORT) || 8601;
  const defaultFallback = process.env.PQL_TLS_FALLBACK === '1';

  // Throwaway identity, made at start-up and never written to disk.
  const id = selfSigned([STRICT_NAME, FALLBACK_NAME, 'localhost', '127.0.0.1']);
  const contexts = {
    strict: tls.createSecureContext(pqltls.serverOptions({ key: id.key, cert: id.cert })),
    fallback: tls.createSecureContext(pqltls.serverOptions({ key: id.key, cert: id.cert, fallback: true })),
  };
  const modeFor = (sni) => (sni === FALLBACK_NAME ? 'fallback' : sni === STRICT_NAME ? 'strict' : defaultFallback ? 'fallback' : 'strict');

  const plain = http.createServer((req, res) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method not allowed' });
    const url = req.url.split('?')[0];
    if (url === '/health') return send(res, 200, { ok: true, service: SERVICE, groups: { strict: pqltls.groups(), fallback: pqltls.groups({ fallback: true }) }, default_mode: defaultFallback ? 'fallback' : 'strict' });
    if (url === '/cert') {
      res.writeHead(200, { 'content-type': 'application/x-pem-file', 'cache-control': 'no-store', 'x-fingerprint-sha256': id.fingerprint256 });
      return res.end(id.cert);
    }
    if (url === '/whoami') return send(res, 200, { tls: false, group: null });
    return send(res, 404, { error: 'not found', routes: ['/health', '/cert', '/whoami (TLS)'] });
  });

  const secure = http.createServer((req, res) => {
    const s = req.socket;
    if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' });
    if (req.url.split('?')[0] !== '/whoami') return send(res, 404, { error: 'not found', routes: ['/whoami'] });
    const c = s.getCipher();
    return send(res, 200, {
      tls: true,
      group: pqltls.negotiatedGroup(s),
      mode: s.pqlMode,
      protocol: s.getProtocol(),
      cipher: c && c.name,
      servername: s.servername || null,
    });
  });
  for (const srv of [plain, secure]) {
    srv.headersTimeout = 10000;
    srv.requestTimeout = 15000;
    srv.keepAliveTimeout = 5000;
  }

  net
    .createServer(async (raw) => {
      raw.on('error', () => {});
      const first = await sniff(raw);
      if (!first) return raw.destroy();
      if (!first.tls) return plain.emit('connection', replay(raw, first.head));
      const mode = modeFor(first.sni);
      const sock = pqltls.accept(raw, { secureContext: contexts[mode] }, first.head);
      sock.pqlMode = mode;
      sock.on('error', (e) => {
        console.log(`${SERVICE}: handshake refused (${mode}, sni=${first.sni || '-'}): ${e.code || e.message}`);
        sock.destroy();
      });
      sock.once('secure', () => {
        console.log(`${SERVICE}: ${mode} handshake, group=${pqltls.negotiatedGroup(sock)}`);
        secure.emit('connection', sock);
      });
    })
    .listen(port, '0.0.0.0', () => console.log(`${SERVICE} listening on :${port} (http + tls, default ${defaultFallback ? 'fallback' : 'strict'})`));
}

module.exports = { sniOf };

if (require.main === module) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
