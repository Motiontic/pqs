// pql.fips: FIPS mode. CI engines have no FIPS provider, so these tests drive the restriction
// logic through the test-only engine-state hook in fips/internal.ts (not exported by the package).
import { afterEach, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { PQLError, PQLOpenError } from '../errors.ts';
import * as pql from '../index.ts';
import { setEngineFipsForTest } from './internal.ts';

// The engine-state hook is gated, as in Python; this test file opts in.
process.env.PQL_TEST_HOOKS = '1';
import { selfSigned } from '../tls/selfsigned.ts';

const { fips, keyset, seal, sign, tokens, webhooks, audit, legacy, stream, rotate, sealBatch, policy } = pql;

// Keys and envelopes made before FIPS mode, as an app would have them on disk.
const defaultKs = keyset.create('seal');
const highKs = keyset.create('seal', { suite: 'PQL-HIGH' });
const cnsaKs = keyset.create('seal', { suite: 'PQL-CNSA' });
const defaultEnv = seal.seal(defaultKs, Buffer.from('old'));
const highEnv = seal.seal(highKs, Buffer.from('old'));
const ctx = { table: 't', column: 'c', row: '1' };
const batch = sealBatch.sealBatch(defaultKs, [{ context: ctx, plaintext: Buffer.from('f') }]);
const record = rotate.newDataKey(defaultKs, rotate.KIND_STREAM).record;
const FIPS = /FIPS mode/;

beforeEach(() => setEngineFipsForTest(false));
afterEach(() => setEngineFipsForTest(undefined));

const fipsOn = () => {
  setEngineFipsForTest(true);
  fips.enable();
  assert.equal(fips.enabled(), true);
};

async function drain(it: AsyncIterable<Buffer>): Promise<Buffer> {
  const out: Buffer[] = [];
  for await (const b of it) out.push(b);
  return Buffer.concat(out);
}

test('exported from the entry point as enable/enabled only (no way to turn it off)', () => {
  assert.deepEqual(Object.keys(fips).sort(), ['enable', 'enabled']);
  assert.equal('setEngineFipsForTest' in pql, false);
});

test('enable fails unless the engine runs a FIPS provider; the real engine state is honoured', () => {
  setEngineFipsForTest(undefined);
  if (crypto.getFips() === 1) {
    assert.equal(fips.enabled(), true);
  } else {
    assert.throws(() => fips.enable(), (e: unknown) => e instanceof PQLError && FIPS.test((e as Error).message));
    assert.equal(fips.enabled(), false);
  }
  setEngineFipsForTest(false);
  assert.throws(() => fips.enable(), PQLError);
  assert.equal(fips.enabled(), false);
  assert.throws(() => policy.parse('fips: true'), FIPS);
  assert.equal(fips.enabled(), false);
});

test('turns on by itself when the engine is already in FIPS mode, and stays on', () => {
  setEngineFipsForTest(true);
  assert.equal(fips.enabled(), true); // first use, no enable() call
  assert.throws(() => keyset.create('seal'), FIPS);
  setEngineFipsForTest(false, true); // even if the engine state changed afterwards
  assert.equal(fips.enabled(), true);
  assert.throws(() => seal.seal(defaultKs, Buffer.from('x')), FIPS);
});

test('enable() is idempotent and one-way', () => {
  fipsOn();
  fips.enable();
  setEngineFipsForTest(false, true);
  assert.equal(fips.enabled(), true);
  assert.throws(() => keyset.create('seal'), FIPS);
});

test('a policy with fips: true turns FIPS mode on', () => {
  assert.equal(policy.parse('fips: false').fips, false);
  assert.equal(fips.enabled(), false);
  setEngineFipsForTest(true);
  const p = policy.parse('suite: PQL-CNSA\nfips: true\n');
  assert.equal(p.fips, true);
  assert.equal(fips.enabled(), true);
});

test('keyset: seal keys must be PQL-CNSA; sign and token keys of every suite are allowed', () => {
  fipsOn();
  for (const suite of [undefined, 'PQL-DEFAULT', 'PQL-HIGH'] as const) {
    assert.throws(() => keyset.create('seal', suite ? { suite } : {}), (e: unknown) => e instanceof PQLError && FIPS.test((e as Error).message));
    assert.throws(() => keyset.add(keyset.create('seal', { suite: 'PQL-CNSA' }), suite ? { suite } : { suite: 'PQL-DEFAULT' }), FIPS);
  }
  const ks = keyset.add(keyset.create('seal', { suite: 'PQL-CNSA' }));
  assert.deepEqual(ks.keys.map((k) => k.suite), ['PQL-CNSA', 'PQL-CNSA']);
  // A keyset made earlier with an unapproved suite still gets no new unapproved keys.
  assert.throws(() => keyset.add(defaultKs), FIPS);
  for (const suite of ['PQL-DEFAULT', 'PQL-HIGH', 'PQL-CNSA'] as const) keyset.add(keyset.create('sign', { suite }));
  keyset.create('token');
});

test('seal/open: PQL-CNSA works; other suites are refused with the usual error types', () => {
  const cnsaEnv = seal.seal(cnsaKs, Buffer.from('ok'));
  fipsOn();
  assert.equal(seal.open(cnsaKs, cnsaEnv).toString(), 'ok');
  assert.equal(seal.open(cnsaKs, seal.seal(keyset.toPublic(cnsaKs), Buffer.from('new'))).toString(), 'new');
  for (const ks of [defaultKs, highKs, keyset.toPublic(defaultKs)]) {
    assert.throws(() => seal.seal(ks, Buffer.from('x')), (e: unknown) => e instanceof PQLError && !(e instanceof PQLOpenError) && FIPS.test((e as Error).message));
  }
  for (const [ks, env] of [[defaultKs, defaultEnv], [highKs, highEnv], [cnsaKs, defaultEnv]] as const) {
    assert.throws(() => seal.open(ks, env), (e: unknown) => e instanceof PQLOpenError && FIPS.test((e as Error).message));
    assert.throws(() => seal.open(ks, seal.toText(env)), (e: unknown) => e instanceof PQLOpenError && FIPS.test((e as Error).message));
  }
  // Other failures keep the single generic message.
  assert.throws(() => seal.open(cnsaKs, Buffer.from('junk')), { message: 'pql: open failed' });
});

test('sealBatch, stream and rotate (v0 records are PQL-DEFAULT) are refused', async () => {
  fipsOn();
  for (const ks of [defaultKs, cnsaKs]) {
    assert.throws(() => sealBatch.sealBatch(ks, [{ context: ctx, plaintext: Buffer.from('f') }]), FIPS);
    assert.throws(() => new sealBatch.Sealer(ks), FIPS);
    assert.throws(() => rotate.newDataKey(ks, rotate.KIND_BATCH), FIPS);
    await assert.rejects(drain(stream.sealStream(ks, [Buffer.from('x')])), FIPS);
  }
  const openErr = (e: unknown) => e instanceof PQLOpenError && FIPS.test((e as Error).message);
  assert.throws(() => sealBatch.openBatch(defaultKs, batch.record, [ctx], batch.fields), openErr);
  assert.throws(() => new sealBatch.Opener(defaultKs, batch.record), openErr);
  assert.throws(() => rotate.openDataKey(defaultKs, record, rotate.KIND_STREAM), openErr);
  assert.throws(() => rotate.rewrap(defaultKs, record), openErr);
  await assert.rejects(rotate.rewrapAll(defaultKs, [record], () => {}), FIPS);
  await assert.rejects(drain(stream.openStream(defaultKs, [record])), openErr);
});

test('signatures (every suite), tokens, webhooks, audit and legacy verify are allowed', async () => {
  const signers = (['PQL-DEFAULT', 'PQL-HIGH', 'PQL-CNSA'] as const).map((suite) => keyset.create('sign', { suite }));
  const tokenKs = keyset.create('token');
  fipsOn();
  for (const ks of [...signers, keyset.create('sign', { suite: 'PQL-HIGH' })]) {
    assert.equal(sign.verify(keyset.toPublic(ks), Buffer.from('m'), sign.sign(ks, Buffer.from('m'))), true);
  }
  const o = { iss: 'https://login.test', aud: 'api.test' };
  assert.equal(tokens.check(tokenKs, tokens.issue(tokenKs, { ...o, sub: 'u' }), o).sub, 'u');
  const wk = webhooks.generateKey();
  assert.equal(webhooks.verify([wk.public], webhooks.sign(wk, Buffer.from('b')), Buffer.from('b'), { cache: new webhooks.ReplayCache() }), wk.kid);
  const call = audit.signCall(signers[0], { agent: 'a', tool: 't', args: '1' });
  audit.verifyCall(call, { keysFor: () => signers[0], replay: new audit.ReplayCache() });
  const log = new audit.AuditLog(signers[0]);
  log.append('e');
  assert.equal(audit.verify(signers[0], log.text(), { length: 1, head: log.head }).ok, true);
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwks = legacy.loadJwks({ keys: [{ ...ec.publicKey.export({ format: 'jwk' }), kid: 'k', alg: 'ES256' }] });
  const now = Math.floor(Date.now() / 1000);
  const b64 = (x: unknown) => Buffer.from(JSON.stringify(x)).toString('base64url');
  const input = `${b64({ alg: 'ES256', kid: 'k' })}.${b64({ ...o, sub: 'u', iat: now, exp: now + 60 })}`;
  const jwt = `${input}.${crypto.sign('sha256', Buffer.from(input), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
  assert.equal(legacy.verifyJwt(jwt, jwks, { ...o, policy: pql.policy.parse('legacy: verify-only\n') }).sub, 'u');
});

test('tls: FIPS mode swaps X25519 groups for SecP256r1MLKEM768 / secp256r1', () => {
  assert.equal(pql.tls.groups(), 'X25519MLKEM768');
  fipsOn();
  assert.equal(pql.tls.groups(), 'SecP256r1MLKEM768');
  assert.equal(pql.tls.groups({ fallback: true }), 'SecP256r1MLKEM768/secp256r1');
  assert.equal(pql.tls.serverOptions({}).ecdhCurve, 'SecP256r1MLKEM768');
  assert.equal(pql.tls.clientConfig({}).ecdhCurve, 'SecP256r1MLKEM768');
  assert.ok(!pql.tls.clientConfig({ fallback: true }).ecdhCurve?.includes('X25519'));
});

test('tls: a FIPS-mode server negotiates SecP256r1MLKEM768 and refuses an X25519MLKEM768-only client', async (t) => {
  const { key, cert } = selfSigned(['localhost']);
  fipsOn();
  const opts = pql.tls.serverOptions({ key, cert });
  const srv = net.createServer((raw) => {
    const s = pql.tls.accept(raw, opts);
    s.on('error', () => {});
    s.on('secure', () => s.end(pql.tls.negotiatedGroup(s) ?? 'none'));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  t.after(() => srv.close());
  const port = (srv.address() as net.AddressInfo).port;
  const connect = (o: tls.ConnectionOptions) => new Promise<{ client: string | null; server: string }>((resolve, reject) => {
    const c = tls.connect({ ca: cert, ...o, port, host: '127.0.0.1', servername: 'localhost' });
    let body = '';
    c.on('data', (d) => { body += d; });
    c.on('end', () => resolve({ client: pql.tls.negotiatedGroup(c), server: body }));
    c.on('error', reject);
  });
  assert.deepEqual(await connect(pql.tls.clientConfig({})), { client: 'SecP256r1MLKEM768', server: 'SecP256r1MLKEM768' });
  await assert.rejects(connect({ ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' }));
});

test('the test hook refuses to run without PQL_TEST_HOOKS=1', () => {
  process.env.PQL_TEST_HOOKS = '0';
  try {
    assert.throws(() => setEngineFipsForTest(false), /test-only hook/);
  } finally {
    process.env.PQL_TEST_HOOKS = '1';
  }
});

test('FIPS mode refuses to seal once the engine leaves its FIPS provider', () => {
  setEngineFipsForTest(true);
  pql.fips.enable();
  const cnsa = pql.keyset.create('seal', { suite: 'PQL-CNSA' });
  const env = pql.seal.seal(cnsa, Buffer.from('x'));
  setEngineFipsForTest(false, true); // the app calls crypto.setFips(false); FIPS mode stays on
  assert.equal(pql.fips.enabled(), true);
  assert.throws(() => pql.seal.seal(cnsa, Buffer.from('x')), /no longer runs a FIPS provider/);
  assert.throws(() => pql.seal.open(cnsa, env), PQLOpenError);
});
