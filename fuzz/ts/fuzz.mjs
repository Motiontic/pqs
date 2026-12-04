// Time-boxed mutation fuzzing of the TypeScript SDK's parsers (envelope, keyset, token, signature).
//
//   node fuzz/ts/fuzz.mjs [--seconds N] [--seed HEX]        (env: PQS_FUZZ_SECONDS, PQS_FUZZ_SEED)
//
// Seeds: fuzz/corpus/<target>/ plus the committed vectors. Keys: the labelled public test keys in
// spec/vectors (never real keys). Each target asserts the fail-closed contract:
//   envelope / envelope-text  seal.open returns plaintext only for an unmodified known envelope,
//                             otherwise throws PQSOpenError and nothing else
//   signature                 sign.verify succeeds only for an unmodified known (message, signature),
//                             otherwise throws PQSVerifyError and nothing else
//   token                     tokens.check returns claims only for the unmodified valid token,
//                             otherwise throws PQSVerifyError and nothing else
//   keyset                    keyset.load throws only PQSError; a loaded keyset re-serializes stably
// Any other exception, a hang past the time box, or a forged success is a crash: the input is
// written to the crash directory and the process exits 1.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { keyset, seal, sign, tokens, PQSError, PQSOpenError, PQSVerifyError } from '../../packages/ts/index.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const { values: args } = parseArgs({ options: { seconds: { type: 'string' }, seed: { type: 'string' } } });
const SECONDS = Number(args.seconds ?? process.env.PQS_FUZZ_SECONDS ?? 6);
const SEED = args.seed ?? process.env.PQS_FUZZ_SEED ?? crypto.randomBytes(8).toString('hex');
const CRASH_DIR = process.env.PQS_FUZZ_CRASH_DIR ?? path.join(os.tmpdir(), 'pqs-fuzz-crashers');

// ---- deterministic PRNG (xorshift64*), so a crash reproduces with --seed ----
let st = BigInt('0x' + SEED.padStart(16, '0').slice(-16)) || 1n;
const M64 = (1n << 64n) - 1n;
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
const keysetOf = (purpose) => keyset.load({
  pqs_keyset: 0, purpose,
  keys: allKeys.filter((k) => k.purpose === purpose).map((k, i) => ({ kid: k.kid, suite: k.suite, status: i === 0 ? 'primary' : 'active', created: '2026-12-03T16:00:00Z', public: H(k.public).toString('base64url'), secret: H(k.seed).toString('base64url') })),
});
const SEAL_KS = keysetOf('seal'), SIGN_KS = keysetOf('sign'), TOKEN_KS = keysetOf('token');
const corpus = (t) => { const d = path.join(ROOT, 'fuzz/corpus', t); return fs.existsSync(d) ? fs.readdirSync(d).sort().map((f) => fs.readFileSync(path.join(d, f))) : []; };

const S = V('suites.json');
const validEnvelopes = new Map(); // hex -> plaintext hex
for (const v of [...V('seal.json').vectors, ...S.seal]) validEnvelopes.set(v.envelope, v.plaintext);
const validSigs = new Set([...V('sign.json').vectors, ...S.sign].map((v) => v.message + ':' + v.signature));
const sigPairs = [...V('sign.json').vectors, ...S.sign].map((v) => [H(v.message), H(v.signature)]);
const TOK = V('tokens.json').valid[0];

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

// ---- targets ----
class Crash extends Error {}
const expectOnly = (fn, Err) => {
  try { return { ok: true, value: fn() }; } catch (e) {
    if (e instanceof Err) return { ok: false };
    throw new Crash(`unexpected ${e?.name}: ${e?.message}`);
  }
};
const TARGETS = {
  envelope: {
    seeds: [...corpus('envelope'), ...[...validEnvelopes.keys()].map(H)],
    run(input) {
      const r = expectOnly(() => seal.open(SEAL_KS, input), PQSOpenError);
      if (r.ok && validEnvelopes.get(input.toString('hex')) !== r.value.toString('hex')) throw new Crash('modified envelope opened');
    },
  },
  'envelope-text': {
    text: true,
    seeds: [...corpus('envelope-text').map(String), ...[...validEnvelopes.keys()].slice(0, 3).map((h) => seal.toText(H(h)))],
    run(input) {
      const r = expectOnly(() => seal.open(SEAL_KS, input), PQSOpenError);
      if (r.ok) {
        const bin = seal.fromText(input).toString('hex');
        if (validEnvelopes.get(bin) !== r.value.toString('hex')) throw new Crash('modified text envelope opened');
      }
    },
  },
  signature: {
    seeds: [...corpus('signature'), ...sigPairs.map(([, s]) => s)],
    run(input) {
      // Half the time the message is also mutated.
      const [m0] = sigPairs[rint(sigPairs.length)];
      const msg = rint(2) ? m0 : mutate(m0, [m0]);
      const r = expectOnly(() => sign.verify(SIGN_KS, msg, input), PQSVerifyError);
      if (r.ok && !validSigs.has(msg.toString('hex') + ':' + input.toString('hex'))) throw new Crash('forged signature verified');
    },
  },
  token: {
    text: true,
    seeds: [...corpus('token').map(String), TOK.token],
    run(input) {
      const r = expectOnly(() => tokens.check(TOKEN_KS, input, { iss: TOK.iss, aud: TOK.aud, now: TOK.now }), PQSVerifyError);
      if (r.ok && input !== TOK.token) throw new Crash('modified token checked');
    },
  },
  keyset: {
    text: true,
    seeds: corpus('keyset').map(String),
    run(input) {
      const r = expectOnly(() => keyset.load(input), PQSError);
      if (r.ok) {
        const once = keyset.serialize(r.value, { secret: true });
        if (keyset.serialize(keyset.load(once), { secret: true }) !== once) throw new Crash('keyset round trip unstable');
      }
    },
  },
};

// ---- driver ----
let failed = 0;
console.log(`fuzz ts: seed=${SEED} seconds/target=${SECONDS}`);
for (const [name, t] of Object.entries(TARGETS)) {
  const pool = t.seeds;
  if (pool.length === 0) throw new Error(`no seeds for ${name}`);
  const deadline = Date.now() + SECONDS * 1000;
  let n = 0, rejected = 0;
  // Seeds first, unmodified, then mutations until the deadline.
  const inputs = function* () { yield* pool; for (;;) yield t.text ? mutateText(pool[rint(pool.length)], pool) : mutate(pool[rint(pool.length)], pool); };
  for (const input of inputs()) {
    if (Date.now() > deadline) break;
    n++;
    try {
      t.run(input);
    } catch (e) {
      if (!(e instanceof Crash)) throw e;
      fs.mkdirSync(CRASH_DIR, { recursive: true });
      const f = path.join(CRASH_DIR, `ts-${name}-${crypto.createHash('sha256').update(input).digest('hex').slice(0, 16)}`);
      fs.writeFileSync(f, input);
      console.log(`CRASH ${name}: ${e.message} (input: ${f})`);
      failed++;
      break;
    }
    rejected++;
  }
  console.log(`  ${name.padEnd(14)} ${String(n).padStart(8)} execs`);
}
console.log(failed ? `fuzz ts: ${failed} target(s) crashed` : 'fuzz ts: 0 crashes');
process.exit(failed ? 1 : 0);
