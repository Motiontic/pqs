// Time-boxed mutation fuzzing of the TypeScript SDK's parsers and openers.
//
//   node fuzz/ts/fuzz.mjs [--seconds N] [--seed HEX] [--only a,b]
//   (env: PQL_FUZZ_SECONDS, PQL_FUZZ_SEED, PQL_FUZZ_ONLY, PQL_FUZZ_CRASH_DIR)
//
// Seeds: fuzz/corpus/<target>/, the committed vectors, and inputs generated in memory at start
// (webhook ML-DSA-44 key, legacy P-256 / RSA-2048 keys, audit calls and logs, data-key records,
// batch fields, streams). Keys: the labelled test keys in spec/vectors plus those in-memory keys;
// no private key is committed. Each target asserts its module's single-error contract: the call
// throws only the documented error class (anything else is a crash), never hangs past the time box,
// and succeeds only for an unmodified known-valid input (or, where the format has equivalent
// encodings such as JSON whitespace, only with the known content):
//   envelope / envelope-text  seal.open                    PQLOpenError
//   signature                 sign.verify                  PQLVerifyError
//   token                     tokens.check                 PQLVerifyError
//   keyset                    keyset.load                  PQLError; a loaded keyset re-serializes stably
//   webhook                   webhooks.Verifier.verify     WebhookError (header and body mutated)
//   legacy-jwks               legacy.loadJwks              PQLError
//   legacy-jwt                legacy.verifyJwt             PQLVerifyError
//   audit-call                audit.verifyCall (parseCall) CallError
//   audit-log                 audit.verify                 never throws; ok only for (a prefix of) the known chain
//   policy                    policy.parse                 PQLError
//   batch-field               sealBatch.Opener.open        PQLOpenError
//   rotate-record             rotate.openDataKey, rewrap, new sealBatch.Opener   PQLOpenError
//   stream                    stream.openStream (random piece sizes)            PQLOpenError
//   base64url                 the decoder vs an independent reference: round trip of random bytes,
//                             non-canonical / padded / foreign-alphabet text rejected, same result
//                             through seal.fromText (PQLOpenError) and sign.fromText (PQLVerifyError)
// "Grow past the limit": for every target with a spec/limits.md limit, the driver now and then pads
// a valid input to limit+1..limit+16 (the SDK's own constants) and asserts the module error. Where
// padding keeps the input otherwise valid (JSON or YAML whitespace: keyset, JWKS, audit, policy), a
// missing limit check shows up as an acceptance. For signed or authenticated inputs (envelopes,
// tokens, JWTs, webhook headers, batch fields) the padded input is invalid anyway, so these show
// only that a huge input is refused cleanly; the SDK unit tests pin each limit's exact boundary.
// 64 MiB-class limits are grown once per run.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  keyset, seal, sign, tokens, webhooks, legacy, audit, policy, sealBatch, rotate, stream,
  PQLError, PQLOpenError, PQLVerifyError, MAX_PLAINTEXT,
} from '../../packages/ts/index.ts';
import * as L from '../../packages/ts/internal/limits.ts';
import { b64u, fromB64uOrNull } from '../../packages/ts/internal/bytes.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const { values: args } = parseArgs({ options: { seconds: { type: 'string' }, seed: { type: 'string' }, only: { type: 'string' } } });
const SECONDS = Number(args.seconds ?? process.env.PQL_FUZZ_SECONDS ?? 6);
const SEED = args.seed ?? process.env.PQL_FUZZ_SEED ?? crypto.randomBytes(8).toString('hex');
const ONLY = (args.only ?? process.env.PQL_FUZZ_ONLY ?? '').split(',').filter(Boolean);
const CRASH_DIR = process.env.PQL_FUZZ_CRASH_DIR ?? path.join(os.tmpdir(), 'pql-fuzz-crashers');

// ---- deterministic PRNG (xorshift64*), so a crash reproduces with --seed ----
// Each target gets its own stream, seed XOR SHA-256(name), so `--seed S --only X` replays target X
// exactly however long the earlier targets ran. That replays a crash exactly for targets whose seeds
// come only from committed vectors and the corpus (envelope, envelope-text, signature, token,
// keyset, policy, base64url). The others start from keys generated fresh each run (webhook, legacy,
// audit, batch, rotate, stream: the engines take no seed for RSA/EC key generation), so for them the
// printed input and message are the record of the failure.
const M64 = (1n << 64n) - 1n;
let st = 1n;
const reseed = (name) => {
  st = (BigInt('0x' + SEED.padStart(16, '0').slice(-16)) ^ BigInt('0x' + crypto.createHash('sha256').update(name).digest('hex').slice(0, 16))) || 1n;
};
function rnd32() {
  st ^= st >> 12n; st ^= (st << 25n) & M64; st ^= st >> 27n;
  return Number(((st * 0x2545f4914f6cdd1dn) & M64) >> 32n);
}
const rint = (n) => (n <= 0 ? 0 : rnd32() % n);
const rbytes = (n) => Buffer.from(Array.from({ length: n }, () => rint(256)));

// ---- keys and seeds from the committed vectors ----
const V = (n) => JSON.parse(fs.readFileSync(path.join(ROOT, 'spec/vectors', n), 'utf8'));
const H = (s) => Buffer.from(s, 'hex');
const allKeys = [...V('keys.json').keys.map((k) => ({ ...k })), ...V('suites.json').keys];
// The key labelled `primary` (default: the first of the purpose) is the keyset's primary.
const keysetOf = (purpose, primary) => {
  const ks = allKeys.filter((k) => k.purpose === purpose);
  const p = primary ?? ks[0].label;
  ks.sort((a, b) => (b.label === p) - (a.label === p));
  return keyset.load({
    pql_keyset: 0, purpose,
    keys: ks.map((k, i) => ({ kid: k.kid, suite: k.suite, status: i === 0 ? 'primary' : 'active', created: '2026-12-03T16:00:00Z', public: H(k.public).toString('base64url'), secret: H(k.seed).toString('base64url') })),
  });
};
const SEAL_KS = keysetOf('seal'), SIGN_KS = keysetOf('sign'), TOKEN_KS = keysetOf('token');
const REWRAP_KS = keysetOf('seal', 'seal-b'); // rewrap re-seals records wrapped to seal-a
const corpus = (t) => { const d = path.join(ROOT, 'fuzz/corpus', t); return fs.existsSync(d) ? fs.readdirSync(d).sort().map((f) => fs.readFileSync(path.join(d, f))) : []; };

const S = V('suites.json');
const validEnvelopes = new Map(); // hex -> plaintext hex
for (const v of [...V('seal.json').vectors, ...S.seal]) validEnvelopes.set(v.envelope, v.plaintext);
const validSigs = new Set([...V('sign.json').vectors, ...S.sign].map((v) => v.message + ':' + v.signature));
const sigPairs = [...V('sign.json').vectors, ...S.sign].map((v) => [H(v.message), H(v.signature)]);
const TOK = V('tokens.json').valid[0];

// ---- inputs generated in memory (fresh keys and randomness each run) ----
const T0 = 1_800_000_000; // seconds; the fixed clock of every generated input

const WH_KEY = webhooks.generateKey();
const WH_BODY = Buffer.from('{"event":"invoice.paid","id":42}');
const WH_HEADER = webhooks.sign(WH_KEY, WH_BODY, T0);
const whInput = (h, b) => Buffer.concat([Buffer.from(h, 'utf8'), Buffer.from('\n'), b]);

const LG = { iss: 'https://legacy.example', aud: 'pql-fuzz', now: T0, policy: policy.parse('legacy: verify-only\n') };
const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecJwk = { ...ecPair.publicKey.export({ format: 'jwk' }), kid: 'ec-1', alg: 'ES256', use: 'sig' };
const rsaJwk = { ...rsaPair.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256' };
const JWKS = [{ keys: [ecJwk, rsaJwk] }, { keys: [ecJwk] }, { keys: [rsaJwk] }].map((j) => JSON.stringify(j));
const LG_KEYS = legacy.loadJwks(JWKS[0]);
const b64json = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const lgClaims = b64json({ iss: LG.iss, aud: ['other', LG.aud], exp: T0 + 3600, iat: T0, sub: 'user-7' });
const JWTS = ['ES256', 'RS256'].map((alg) => {
  const head = b64json({ alg, kid: alg === 'ES256' ? 'ec-1' : 'rsa-1', typ: 'JWT' });
  const data = Buffer.from(`${head}.${lgClaims}`);
  const sig = alg === 'ES256'
    ? crypto.sign('sha256', data, { key: ecPair.privateKey, dsaEncoding: 'ieee-p1363' })
    : crypto.sign('sha256', data, rsaPair.privateKey);
  return `${head}.${lgClaims}.${sig.toString('base64url')}`;
});

const CALL = audit.signCall(SIGN_KS, { agent: 'agent-1', tool: 'db.query', args: '{"sql":"select 1","limit":10}', now: T0 * 1000 });
const CALL_JSON = JSON.stringify(CALL);
const CALL_BASE = { keysFor: (a) => (a === 'agent-1' ? SIGN_KS : null), now: T0 * 1000 };
// A fresh replay cache per call, so the known call is accepted on every input.
const callOpts = () => ({ ...CALL_BASE, replay: new audit.ReplayCache() });
const auditLog = new audit.AuditLog(SIGN_KS);
const HEADS = [audit.ZERO_HASH];
for (const [i, ev] of ['{"op":"login","user":"u1"}', '{"op":"read","rows":[1,2,3]}', 'plain text évent'].entries()) HEADS.push(auditLog.append(ev, T0 * 1000 + i * 1000).hash);
const LOG = Buffer.from(auditLog.text());

const POLICY_SEEDS = [
  '', 'suite: PQL-HIGH\nfips: false\nlegacy: verify-only\nrotate_every: 90d\ncbom: out/cbom.json\n',
  '# comment\nsuite: "PQL-CNSA" # trailing\r\nlegacy: \'deny\'\n', 'rotate_every: 12h\n', 'suite: PQL-DEFAULT\nsuite: PQL-HIGH\n',
  '  suite: PQL-HIGH\n', 'unknown: 1\n',
];

const BATCH_CTX = [{ table: 'users', column: 'email', row: '42' }, { table: 'users', column: 'ssn', row: '42' }, { table: 'orders', column: 'note', row: '7' }];
const BATCH_PTS = [Buffer.from('alice@example.com'), Buffer.alloc(0), Buffer.from('0123456789'.repeat(100))];
const sealer = new sealBatch.Sealer(SEAL_KS);
const BATCH_FIELDS = BATCH_CTX.map((c, i) => sealer.seal(c, BATCH_PTS[i]));
const OPENER = new sealBatch.Opener(SEAL_KS, sealer.record);

const RECORDS = new Map(); // hex -> { kind, dataKey }
for (const kind of [rotate.KIND_BATCH, rotate.KIND_STREAM]) {
  const { record, dataKey } = rotate.newDataKey(SEAL_KS, kind);
  const re = rotate.rewrap(REWRAP_KS, record);
  if (!re.changed) throw new Error('setup: rewrap did not change the record');
  for (const r of [record, re.record]) RECORDS.set(r.toString('hex'), { kind, dataKey });
}
const REWRAP_PRIMARY = REWRAP_KS.primary.kid;

const collect = async (gen) => { const out = []; for await (const c of gen) out.push(c); return Buffer.concat(out); };
const STREAMS = new Map(); // hex -> plaintext
for (const n of [0, 100, stream.CHUNK_SIZE, stream.CHUNK_SIZE + 7]) {
  const pt = Buffer.from(Array.from({ length: n }, (_, i) => (i * 7) & 0xff));
  STREAMS.set((await collect(stream.sealStream(SEAL_KS, [pt]))).toString('hex'), pt);
}

// Keep the contracts honest: every known-valid input really is accepted, so the "accepted only for
// the known input" branches are reachable.
{
  const check = (what, ok) => { if (!ok) throw new Error(`setup: known ${what} was not accepted`); };
  check('webhook', new webhooks.Verifier([WH_KEY.public], { clock: () => T0 * 1000, cache: new webhooks.ReplayCache() }).verify(WH_HEADER, WH_BODY) === WH_KEY.kid);
  for (const t of JWTS) check('legacy token', legacy.verifyJwt(t, LG_KEYS, LG).sub === 'user-7');
  check('audit call', audit.verifyCall(CALL_JSON, callOpts()).nonce === CALL.nonce);
  check('audit log', audit.verify(SIGN_KS, LOG, { length: HEADS.length - 1, head: HEADS.at(-1) }).ok);
  BATCH_FIELDS.forEach((f, i) => check('batch field', OPENER.open(BATCH_CTX[i], f).equals(BATCH_PTS[i])));
  for (const [h, k] of RECORDS) check('record', rotate.openDataKey(SEAL_KS, H(h), k.kind).dataKey.equals(k.dataKey));
  for (const [h, pt] of STREAMS) check('stream', (await collect(stream.openStream(SEAL_KS, [H(h)]))).equals(pt));
  for (const p of POLICY_SEEDS.slice(0, 4)) policy.parse(p);
  // A stale committed corpus (regenerate with node fuzz/make-corpus.mjs) fails here, not silently.
  for (const k of corpus('keyset')) keyset.load(String(k));
  check('corpus token', tokens.check(TOKEN_KS, fs.readFileSync(path.join(ROOT, 'fuzz/corpus/token/valid.txt'), 'utf8'), { iss: TOK.iss, aud: TOK.aud, now: TOK.now }) !== null);
}

// ---- mutators ----
function mutate(buf, pool) {
  let b = Buffer.from(buf);
  const rounds = 1 + rint(4);
  for (let r = 0; r < rounds; r++) {
    switch (rint(9)) {
      case 0: if (b.length) b[rint(b.length)] ^= 1 << rint(8); break; // bit flip
      case 1: if (b.length) b[rint(b.length)] = rint(256); break; // byte set
      case 2: b = b.subarray(0, rint(b.length + 1)); break; // truncate
      case 3: b = Buffer.concat([b, rbytes(1 + rint(16))]); break; // extend
      case 4: { const i = rint(b.length + 1); b = Buffer.concat([b.subarray(0, i), rbytes(1 + rint(8)), b.subarray(i)]); break; } // insert
      case 5: { const i = rint(b.length); b = Buffer.concat([b.subarray(0, i), b.subarray(i + 1 + rint(8))]); break; } // delete
      case 6: if (b.length >= 7) b.writeUInt16BE([0, 1, 2, 3, 0xff, rint(65536)][rint(6)], 5); break; // suite id
      case 7: { const o = pool[rint(pool.length)]; const i = rint(b.length + 1); b = Buffer.concat([b.subarray(0, i), o.subarray(rint(o.length + 1))]); break; } // splice
      default: if (b.length > 1) { const i = rint(b.length - 1); const t = b[i]; b[i] = b[i + 1]; b[i + 1] = t; } // swap
    }
  }
  return b;
}
function mutateText(s, pool) {
  const ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \n{}":,[]0';
  let t = s;
  const rounds = 1 + rint(3);
  for (let r = 0; r < rounds; r++) {
    switch (rint(6)) {
      case 0: { const i = rint(t.length + 1); t = t.slice(0, i) + ALPH[rint(ALPH.length)] + t.slice(i); break; }
      case 1: { const i = rint(t.length); t = t.slice(0, i) + t.slice(i + 1 + rint(4)); break; }
      case 2: { const i = rint(t.length); t = t.slice(0, i) + ALPH[rint(ALPH.length)] + t.slice(i + 1); break; }
      case 3: t = t.slice(0, rint(t.length + 1)); break;
      case 4: { const o = pool[rint(pool.length)]; const i = rint(t.length + 1); t = t.slice(0, i) + o.slice(rint(o.length + 1)); break; }
      default: t = mutate(Buffer.from(t, 'utf8'), pool.map((x) => Buffer.from(x, 'utf8'))).toString('utf8');
    }
  }
  return t;
}
// Keep a fixed-length format (rotate records) at its length half the time, so mutations reach past
// the length check.
const atLength = (b, n) => (b.length === n || rint(2) ? b : b.length > n ? b.subarray(0, n) : Buffer.concat([b, rbytes(n - b.length)]));
// base64url-specific edits: padding, whitespace, foreign alphabets, length % 4 == 1, trailing bits.
function mutateB64(s) {
  const FOREIGN = ['=', '==', '+', '/', ' ', '\n', '\r\n', '\t', '.', 'é', '\u0000', 'Ａ', '%3D'];
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let t = s;
  for (let r = 1 + rint(2); r > 0; r--) {
    const i = rint(t.length + 1);
    switch (rint(6)) {
      case 0: t += FOREIGN[rint(2)]; break; // padding
      case 1: t = t.slice(0, i) + FOREIGN[rint(FOREIGN.length)] + t.slice(i); break;
      case 2: if (t.length) t = t.slice(0, -1) + A[rint(64)]; break; // last char: often non-canonical bits
      case 3: t += A[rint(64)]; break; // may make length % 4 == 1
      case 4: t = t.slice(0, i) + t.slice(i + 1); break;
      default: t = t.slice(0, i) + A[rint(64)] + t.slice(i + 1);
    }
  }
  return t;
}

// Independent reference decoder for canonical unpadded base64url (RFC 4648 §5, envelope.md §4).
function refB64(s) {
  if (s.length % 4 === 1) return null;
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const out = [];
  let acc = 0, bits = 0;
  for (const ch of s) {
    const v = A.indexOf(ch);
    if (ch.length !== 1 || v < 0) return null;
    acc = (acc << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); acc &= (1 << bits) - 1; }
  }
  return acc === 0 ? Buffer.from(out) : null;
}

// ---- contract helpers ----
class Crash extends Error {}
const isErr = (e, Err) => e instanceof Err;
const expectOnly = (fn, Err) => {
  try { return { ok: true, value: fn() }; } catch (e) {
    if (isErr(e, Err)) return { ok: false };
    throw new Crash(`unexpected ${e?.name}: ${e?.message}`);
  }
};
const expectOnlyAsync = async (fn, Err) => {
  try { return { ok: true, value: await fn() }; } catch (e) {
    if (isErr(e, Err)) return { ok: false };
    throw new Crash(`unexpected ${e?.name}: ${e?.message}`);
  }
};
// A grown (over-the-limit) input must be rejected with the module error.
const mustReject = (fn, Err) => { if (expectOnly(fn, Err).ok) throw new Crash('an input over its limit was accepted'); };
// Pad JSON text to n UTF-8 bytes with spaces before its final '}' (still valid JSON).
const padJson = (s, n) => { const t = s.trimEnd(); return t.slice(0, -1) + ' '.repeat(n - Buffer.byteLength(t)) + '}'; };
const padWith = (s, n, ch) => s + ch.repeat(Math.max(0, n - Buffer.byteLength(s)));

// ---- targets ----
const TARGETS = {
  envelope: {
    seeds: [...corpus('envelope'), ...[...validEnvelopes.keys()].map(H)],
    run(input) {
      const r = expectOnly(() => seal.open(SEAL_KS, input), PQLOpenError);
      if (r.ok && validEnvelopes.get(input.toString('hex')) !== r.value.toString('hex')) throw new Crash('modified envelope opened');
    },
    // Limit: the suite's minimum length + MAX_PLAINTEXT; a known envelope tells us the minimum.
    grow: (() => {
      const [envHex, ptHex] = [...validEnvelopes.entries()][0];
      const min = envHex.length / 2 - ptHex.length / 2;
      return { limit: min + MAX_PLAINTEXT, once: true, make: (n) => Buffer.concat([H(envHex), Buffer.alloc(n - envHex.length / 2)]), check: (b) => mustReject(() => seal.open(SEAL_KS, b), PQLOpenError) };
    })(),
  },
  'envelope-text': {
    text: true,
    seeds: [...corpus('envelope-text').map(String), ...[...validEnvelopes.keys()].slice(0, 3).map((h) => seal.toText(H(h)))],
    run(input) {
      const r = expectOnly(() => seal.open(SEAL_KS, input), PQLOpenError);
      if (r.ok) {
        const bin = seal.fromText(input).toString('hex');
        if (validEnvelopes.get(bin) !== r.value.toString('hex')) throw new Crash('modified text envelope opened');
      }
    },
    grow: { limit: L.MAX_SEAL_TEXT, once: true, make: (n) => 'pql1.' + 'A'.repeat(n - 5), check: (t) => mustReject(() => seal.open(SEAL_KS, t), PQLOpenError) },
  },
  signature: {
    seeds: [...corpus('signature'), ...sigPairs.map(([, s]) => s)],
    run(input) {
      // Half the time the message is also mutated.
      const [m0] = sigPairs[rint(sigPairs.length)];
      const msg = rint(2) ? m0 : mutate(m0, [m0]);
      const r = expectOnly(() => sign.verify(SIGN_KS, msg, input), PQLVerifyError);
      if (r.ok && !validSigs.has(msg.toString('hex') + ':' + input.toString('hex'))) throw new Crash('forged signature verified');
    },
  },
  token: {
    text: true,
    seeds: [...corpus('token').map(String), TOK.token],
    run(input) {
      const r = expectOnly(() => tokens.check(TOKEN_KS, input, { iss: TOK.iss, aud: TOK.aud, now: TOK.now }), PQLVerifyError);
      if (r.ok && input !== TOK.token) throw new Crash('modified token checked');
    },
    grow: { limit: L.MAX_TOKEN_BYTES, make: (n) => padWith(TOK.token, n, 'A'), check: (t) => mustReject(() => tokens.check(TOKEN_KS, t, { iss: TOK.iss, aud: TOK.aud, now: TOK.now }), PQLVerifyError) },
  },
  keyset: {
    text: true,
    seeds: corpus('keyset').map(String),
    run(input) {
      const r = expectOnly(() => keyset.load(input), PQLError);
      if (r.ok) {
        // A keyset is all public or all private (spec/keyset.md §4); round-trip it in its own form.
        const secret = r.value.isPrivate;
        const once = keyset.serialize(r.value, { secret });
        if (keyset.serialize(keyset.load(once), { secret }) !== once) throw new Crash('keyset round trip unstable');
      }
    },
    grow: { limit: L.MAX_KEYSET_BYTES, make: (n) => padJson(String(corpus('keyset')[0]), n), check: (t) => mustReject(() => keyset.load(t), PQLError) },
  },
  webhook: {
    // Input: header "\n" body.
    seeds: [whInput(WH_HEADER, WH_BODY), whInput(WH_HEADER, Buffer.concat([WH_BODY, Buffer.from(' ')])), whInput('t=1,kid=0000000000000000,sig=AAAA', Buffer.alloc(0))],
    run(input) {
      const i = input.indexOf(0x0a);
      const header = (i < 0 ? input : input.subarray(0, i)).toString(rint(2) ? 'utf8' : 'latin1');
      const body = i < 0 ? Buffer.alloc(0) : input.subarray(i + 1);
      const v = new webhooks.Verifier([WH_KEY.public], { clock: () => T0 * 1000, cache: new webhooks.ReplayCache() });
      const r = expectOnly(() => v.verify(header, body), webhooks.WebhookError);
      if (r.ok && (header !== WH_HEADER || !body.equals(WH_BODY) || r.value !== WH_KEY.kid)) throw new Crash('modified delivery verified');
    },
    grow: {
      limit: L.MAX_WEBHOOK_HEADER_BYTES, make: (n) => padWith(WH_HEADER, n, 'A'),
      check: (h) => mustReject(() => new webhooks.Verifier([WH_KEY.public], { clock: () => T0 * 1000, cache: new webhooks.ReplayCache() }).verify(h, WH_BODY), webhooks.WebhookError),
    },
  },
  'legacy-jwks': {
    text: true,
    seeds: [...JWKS, '{"keys":[{"kty":"EC","crv":"P-256","x":"","y":"","d":"AA"}]}'],
    run(input) {
      const r = expectOnly(() => legacy.loadJwks(input), PQLError);
      if (r.ok && !(r.value instanceof legacy.LegacyKeys)) throw new Crash('loadJwks returned something else');
    },
    grow: { limit: L.MAX_JWKS_BYTES, make: (n) => padJson(JWKS[0], n), check: (t) => mustReject(() => legacy.loadJwks(t), PQLError) },
  },
  'legacy-jwt': {
    text: true,
    seeds: [...JWTS, 'eyJhbGciOiJub25lIn0.e30.'],
    run(input) {
      const r = expectOnly(() => legacy.verifyJwt(input, LG_KEYS, LG), PQLVerifyError);
      if (r.ok && !JWTS.includes(input)) throw new Crash('modified legacy token verified');
    },
    grow: { limit: L.MAX_JWT_BYTES, make: (n) => padWith(JWTS[0], n, 'A'), check: (t) => mustReject(() => legacy.verifyJwt(t, LG_KEYS, LG), PQLVerifyError) },
  },
  'audit-call': {
    text: true,
    seeds: [CALL_JSON, CALL_JSON.replaceAll('","', '", "'), '{"v":"pql-call/v0"}'],
    run(input) {
      const r = expectOnly(() => audit.verifyCall(input, callOpts()), audit.CallError);
      // JSON spacing, escapes and member order may differ; the content may not.
      if (r.ok && Object.keys(CALL).some((k) => r.value[k] !== CALL[k])) throw new Crash('modified call verified');
    },
    grow: { limit: L.MAX_AUDIT_CALL_BYTES, make: (n) => padJson(CALL_JSON, n), check: (t) => mustReject(() => audit.parseCall(t), audit.CallError) },
  },
  'audit-log': {
    seeds: [LOG, LOG.subarray(0, LOG.length - 1), Buffer.from(LOG.toString().replaceAll('","', '" , "'))],
    run(input) {
      const anchored = rint(2) === 1;
      const n = HEADS.length - 1;
      let r;
      try { r = audit.verify(SIGN_KS, input, anchored ? { length: n, head: HEADS[n] } : { unanchored: true }); } catch (e) { throw new Crash(`verify threw ${e?.name}: ${e?.message}`); }
      // Accepted: the known chain (anchored) or a prefix of it (only an anchor detects truncation).
      if (r.ok && (r.entries > n || r.head !== HEADS[r.entries] || (anchored && r.entries !== n))) throw new Crash('modified log verified');
      if (!r.ok && !['malformed', 'seq', 'chain', 'ts', 'hash', 'signature', 'length', 'head'].includes(r.reason)) throw new Crash(`unknown reason ${r.reason}`);
    },
    grow: {
      limit: L.MAX_AUDIT_LINE_BYTES,
      make: (n) => { const lines = LOG.toString().split('\n'); lines[0] = padJson(lines[0], n); return lines.join('\n'); },
      check: (t) => { const r = audit.verify(SIGN_KS, t, { unanchored: true }); if (r.ok || r.firstBad !== 0 || r.reason !== 'malformed') throw new Crash('a log line over its limit was not malformed'); },
    },
  },
  policy: {
    text: true,
    seeds: POLICY_SEEDS,
    run(input) {
      const r = expectOnly(() => policy.parse(input), PQLError);
      if (r.ok && (!['PQL-DEFAULT', 'PQL-HIGH', 'PQL-CNSA'].includes(r.value.suite) || !['deny', 'verify-only'].includes(r.value.legacy))) throw new Crash(`policy loaded unknown values ${JSON.stringify(r.value)}`);
    },
    grow: { limit: L.MAX_POLICY_BYTES, make: (n) => padWith(POLICY_SEEDS[1], n, '\n'), check: (t) => mustReject(() => policy.parse(t), PQLError) },
  },
  'batch-field': {
    seeds: BATCH_FIELDS,
    run(input) {
      const i = rint(BATCH_CTX.length);
      const ctx = rint(8) ? BATCH_CTX[i] : { ...BATCH_CTX[i], row: BATCH_CTX[i].row + 'x' };
      const r = expectOnly(() => OPENER.open(ctx, input), PQLOpenError);
      if (r.ok && (ctx !== BATCH_CTX[i] || !input.equals(BATCH_FIELDS[i]) || !r.value.equals(BATCH_PTS[i]))) throw new Crash('modified field opened');
    },
    grow: { limit: sealBatch.MAX_FIELD_LEN, once: true, make: (n) => Buffer.concat([BATCH_FIELDS[0], Buffer.alloc(n - BATCH_FIELDS[0].length)]), check: (b) => mustReject(() => OPENER.open(BATCH_CTX[0], b), PQLOpenError) },
  },
  'rotate-record': {
    seeds: [...RECORDS.keys()].map(H),
    fixedLength: rotate.RECORD_LEN,
    run(input) {
      const known = RECORDS.get(input.toString('hex'));
      const kind = rint(2) ? rotate.KIND_BATCH : rotate.KIND_STREAM;
      const r = expectOnly(() => rotate.openDataKey(SEAL_KS, input, kind), PQLOpenError);
      if (r.ok && (!known || known.kind !== kind || !r.value.dataKey.equals(known.dataKey) || !r.value.id.equals(input.subarray(6, rotate.PREFIX_LEN)))) throw new Crash('modified record opened');
      const o = expectOnly(() => new sealBatch.Opener(SEAL_KS, input), PQLOpenError);
      if (o.ok && (!known || known.kind !== rotate.KIND_BATCH)) throw new Crash('modified batch record opened');
      if (rint(4)) return;
      const w = expectOnly(() => rotate.rewrap(REWRAP_KS, input), PQLOpenError);
      if (!w.ok) return;
      if (!known) throw new Crash('modified record rewrapped');
      const underPrimary = rotate.recordKid(input) === REWRAP_PRIMARY;
      if (w.value.changed === underPrimary || w.value.record.length !== rotate.RECORD_LEN || (!w.value.changed && !w.value.record.equals(input))) throw new Crash('rewrap changed flag wrong');
      if (!rotate.openDataKey(REWRAP_KS, w.value.record, known.kind).dataKey.equals(known.dataKey)) throw new Crash('rewrapped record lost its data key');
    },
  },
  stream: {
    seeds: [...STREAMS.keys()].map(H),
    async run(input) {
      const pieces = [];
      for (let i = 0; i < input.length;) { const n = 1 + rint(rint(2) ? 70000 : 64); pieces.push(input.subarray(i, i + n)); i += n; }
      const r = await expectOnlyAsync(() => collect(stream.openStream(SEAL_KS, pieces)), PQLOpenError);
      if (r.ok && !(STREAMS.get(input.toString('hex'))?.equals(r.value))) throw new Crash('modified stream opened');
    },
  },
  base64url: {
    text: true,
    seeds: ['', 'aGVsbG8', 'aGVsbG9', 'aGVsbG8=', 'aGVs bG8', 'aGVs\nbG8', 'a+/b', 'A', 'AA', 'AB', 'AAA', 'AAB', '_-_-'],
    mutate: () => mutateB64(b64u(rbytes(rint(48)))),
    run(input) {
      // Round trip of random bytes.
      const raw = rbytes(rint(64));
      const enc = b64u(raw);
      if (!fromB64uOrNull(enc)?.equals(raw)) throw new Crash(`round trip of ${raw.toString('hex')} failed`);
      // Arbitrary text: accepted exactly when the reference accepts it, with the same bytes.
      const want = refB64(input);
      const got = fromB64uOrNull(input);
      if ((want === null) !== (got === null) || (want && !want.equals(got))) throw new Crash(`decoder disagrees with the reference on ${JSON.stringify(input)}`);
      const viaSeal = expectOnly(() => seal.fromText('pql1.' + input), PQLOpenError);
      if (viaSeal.ok !== (want !== null) || (want && !want.equals(viaSeal.value))) throw new Crash(`seal.fromText disagrees on ${JSON.stringify(input)}`);
      if (input.length + 5 <= L.MAX_SIG_TEXT) {
        const viaSign = expectOnly(() => sign.fromText('pqlg.' + input), PQLVerifyError);
        if (viaSign.ok !== (want !== null) || (want && !want.equals(viaSign.value))) throw new Crash(`sign.fromText disagrees on ${JSON.stringify(input)}`);
      }
    },
  },
};

// ---- driver ----
let failed = 0;
const crash = (name, input, e) => {
  fs.mkdirSync(CRASH_DIR, { recursive: true });
  const raw = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  const f = path.join(CRASH_DIR, `ts-${name}-${crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16)}`);
  fs.writeFileSync(f, raw);
  // The log must be enough to reproduce: the seed, the target and the input itself (base64).
  console.log(`CRASH ${name}: ${e.message}\n  replay: node fuzz/ts/fuzz.mjs --seed ${SEED} --seconds ${SECONDS} --only ${name.replace(/-grow$/, '')}\n  input (${raw.length} bytes, saved to ${f}): ${raw.subarray(0, 4096).toString('base64')}${raw.length > 4096 ? '…' : ''}`);
  failed++;
};
console.log(`fuzz ts: seed=${SEED} seconds/target=${SECONDS}`);
for (const [name, t] of Object.entries(TARGETS)) {
  if (ONLY.length && !ONLY.includes(name)) continue;
  reseed(name);
  const pool = t.seeds;
  if (pool.length === 0) throw new Error(`no seeds for ${name}`);
  const deadline = Date.now() + SECONDS * 1000;
  // Grow cadence: once per run for the 64 MiB-class limits, else every ~limit/1024 executions.
  const every = t.grow && !t.grow.once ? Math.max(16, t.grow.limit >>> 10) : Infinity;
  let n = 0, grown = 0;
  const next = (base) => {
    if (t.mutate) return t.mutate(base);
    const m = t.text ? mutateText(base, pool) : mutate(base, pool);
    return t.fixedLength ? atLength(m, t.fixedLength) : m;
  };
  // Seeds first, unmodified, then mutations until the deadline.
  const inputs = function* () { yield* pool; for (;;) yield next(pool[rint(pool.length)]); };
  for (const input of inputs()) {
    if (Date.now() > deadline) break;
    n++;
    try {
      const p = t.run(input);
      if (p instanceof Promise) await p;
      if (t.grow && n > pool.length && ((t.grow.once && grown === 0) || n % every === 0)) {
        const g = t.grow.make(t.grow.limit + 1 + rint(16));
        grown++;
        try { t.grow.check(g); } catch (e) { if (e instanceof Crash) { crash(name + '-grow', g, e); break; } throw e; }
      }
    } catch (e) {
      if (!(e instanceof Crash)) throw e;
      crash(name, input, e);
      break;
    }
  }
  console.log(`  ${name.padEnd(14)} ${String(n).padStart(8)} execs${t.grow ? `  ${grown} grown past ${t.grow.limit}` : ''}`);
}
console.log(failed ? `fuzz ts: ${failed} target(s) crashed` : 'fuzz ts: 0 crashes');
process.exit(failed ? 1 : 0);
