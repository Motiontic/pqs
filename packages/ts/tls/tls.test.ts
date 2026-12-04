import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { PQLError } from '../errors.ts';
import * as pql from '../index.ts';
import { selfSigned } from './selfsigned.ts';
import { serverOptions, clientConfig, groups, negotiatedGroup, accept, ServerHelloObserver, parseServerHello } from './index.ts';

const { key, cert } = selfSigned(['localhost', '127.0.0.1']);

test('exported from the entry point', () => {
  assert.equal(pql.tls.serverOptions, serverOptions);
  assert.equal(pql.tls.clientConfig, clientConfig);
});

test('hybrid only by default; fallback flag adds X25519', () => {
  assert.equal(groups(), 'X25519MLKEM768');
  assert.equal(groups({ fallback: false }), 'X25519MLKEM768');
  assert.equal(groups({ fallback: true }), 'X25519MLKEM768/X25519');
  const s = serverOptions({ key, cert });
  assert.equal(s.ecdhCurve, 'X25519MLKEM768');
  assert.equal(s.minVersion, 'TLSv1.3');
  assert.equal('fallback' in s, false);
  assert.equal(clientConfig({ fallback: true }).ecdhCurve, 'X25519MLKEM768/X25519');
});

test('rejects options that would weaken or bypass the hybrid group', () => {
  assert.throws(() => serverOptions({ ecdhCurve: 'X25519' }), PQLError);
  assert.throws(() => serverOptions({ minVersion: 'TLSv1.2' }), PQLError);
  assert.throws(() => clientConfig({ maxVersion: 'TLSv1.2' }), PQLError);
  assert.throws(() => clientConfig({ rejectUnauthorized: false }), PQLError);
  assert.throws(() => serverOptions({ fallback: 'yes' as unknown as boolean }), PQLError);
  assert.throws(() => clientConfig(null as unknown as object), PQLError);
});

test('refuses a prebuilt secureContext or SNICallback, which would make Node ignore ecdhCurve', () => {
  const ctx = tls.createSecureContext({ key, cert });
  assert.throws(() => serverOptions({ secureContext: ctx }), PQLError);
  assert.throws(() => clientConfig({ secureContext: ctx }), PQLError);
  assert.throws(() => serverOptions({ key, cert, SNICallback: (_n, cb) => cb(null, ctx) }), PQLError);
});

test('a secureContext built from serverOptions() still refuses a classical-only client', async (t) => {
  const ctx = tls.createSecureContext(serverOptions({ key, cert }));
  const srv = net.createServer((raw) => {
    const s = accept(raw, { secureContext: ctx });
    s.on('error', () => {});
    s.on('secure', () => s.end(negotiatedGroup(s) ?? 'none'));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  t.after(() => srv.close());
  const port = (srv.address() as net.AddressInfo).port;
  await assert.rejects(connect(port, { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }));
  assert.deepEqual(await connect(port, clientConfig({})), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
});

// A server built from serverOptions + accept(), reporting what negotiatedGroup() sees.
async function server(fallback: boolean) {
  const opts = serverOptions({ key, cert, fallback });
  const seen: Array<string | null> = [];
  const errors: string[] = [];
  const srv = net.createServer((raw) => {
    const s = accept(raw, opts);
    s.on('error', (e: NodeJS.ErrnoException) => errors.push(String(e.code ?? e.message)));
    s.on('secure', () => { seen.push(negotiatedGroup(s)); s.end(negotiatedGroup(s) ?? 'none'); });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  return { srv, port: (srv.address() as net.AddressInfo).port, seen, errors };
}

function connect(port: number, o: tls.ConnectionOptions): Promise<{ client: string | null; server: string }> {
  return new Promise((resolve, reject) => {
    const c = tls.connect({ ca: cert, ...o, port, host: '127.0.0.1', servername: 'localhost' });
    let body = '';
    c.on('data', (d) => { body += d; });
    c.on('end', () => resolve({ client: negotiatedGroup(c), server: body }));
    c.on('error', reject);
  });
}

test('strict server + pql client negotiate X25519MLKEM768, seen on both ends', async (t) => {
  const s = await server(false);
  t.after(() => s.srv.close());
  assert.deepEqual(await connect(s.port, clientConfig()), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
  assert.deepEqual(await connect(s.port, clientConfig({ fallback: true })), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
});

test('fallback off: a classical-only client is refused', async (t) => {
  const s = await server(false);
  t.after(() => s.srv.close());
  await assert.rejects(connect(s.port, { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }));
  assert.equal(s.seen.length, 0);
});

test('fallback on: a classical-only client gets X25519; a hybrid client still gets the hybrid', async (t) => {
  const s = await server(true);
  t.after(() => s.srv.close());
  assert.deepEqual(await connect(s.port, { ecdhCurve: 'X25519' }), { client: 'X25519', server: 'X25519' });
  assert.deepEqual(await connect(s.port, clientConfig()), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
});

test('fallback on: a client that lists X25519 first but supports the hybrid still gets the hybrid', async (t) => {
  // The client sends a key share for X25519 only; the fallback server must still prefer
  // X25519MLKEM768 (via HelloRetryRequest) rather than accept the classical share.
  const s = await server(true);
  t.after(() => s.srv.close());
  assert.deepEqual(await connect(s.port, { ecdhCurve: 'X25519:X25519MLKEM768' }), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
  assert.deepEqual(await connect(s.port, { ecdhCurve: 'X25519' }), { client: 'X25519', server: 'X25519' });
});

test('fallback client: hybrid against a hybrid server, X25519 against a classical-only server', async (t) => {
  const s = await server(true);
  t.after(() => s.srv.close());
  assert.deepEqual(await connect(s.port, clientConfig({ fallback: true })), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
  const classical = tls.createServer({ key, cert, ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }, (c) => c.end('ok'));
  await new Promise<void>((r) => classical.listen(0, '127.0.0.1', () => r()));
  t.after(() => classical.close());
  const r = await connect((classical.address() as net.AddressInfo).port, clientConfig({ fallback: true }));
  assert.deepEqual(r, { client: 'X25519', server: 'ok' });
});

test('a HelloRetryRequest is followed to the real ServerHello', async (t) => {
  // Client offers a key share only for X25519, but lists the hybrid first: the strict server must
  // ask again (HRR) for X25519MLKEM768.
  const s = await server(false);
  t.after(() => s.srv.close());
  // OpenSSL sends a key share for the first listed group only.
  assert.deepEqual(await connect(s.port, { ecdhCurve: 'X25519:X25519MLKEM768' }), { client: 'X25519MLKEM768', server: 'X25519MLKEM768' });
});

test('client cert check stays on: an untrusted server is refused', async (t) => {
  const s = await server(false);
  t.after(() => s.srv.close());
  const other = selfSigned(['localhost']).cert;
  await assert.rejects(connect(s.port, clientConfig({ ca: other })));
});

test('observer: malformed or non-TLS bytes yield no group, never a throw', () => {
  for (const junk of [Buffer.from('HTTP/1.1 200 OK\r\n\r\n'), crypto.randomBytes(300), Buffer.from([0x16, 3, 3, 0, 4, 2, 0, 0, 9])]) {
    const o = new ServerHelloObserver();
    o.feed(junk);
    assert.equal(o.group, null);
  }
  assert.equal(parseServerHello(Buffer.alloc(10)), null);
});

test('observer: a byte-at-a-time ServerHello is parsed', () => {
  // Minimal TLS 1.3 ServerHello: version, random, empty session id, cipher, compression,
  // supported_versions=0x0304, key_share group 0x11ec with a 4-byte dummy share.
  const exts = Buffer.from([0x00, 0x2b, 0, 2, 3, 4, 0x00, 0x33, 0, 8, 0x11, 0xec, 0, 4, 1, 2, 3, 4]);
  const body = Buffer.concat([Buffer.from([3, 3]), crypto.randomBytes(32), Buffer.from([0, 0x13, 0x01, 0, 0, exts.length]), exts]);
  const hs = Buffer.concat([Buffer.from([2, 0, 0, body.length]), body]);
  const rec = Buffer.concat([Buffer.from([0x16, 3, 3, 0, hs.length]), hs]);
  const o = new ServerHelloObserver();
  for (const b of rec) o.feed(Buffer.from([b]));
  assert.equal(o.group, 'X25519MLKEM768');
  assert.equal(o.done, true);
});
