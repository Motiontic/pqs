// Wycheproof runner for the TS SDK (vectors/wycheproof, C2SP/wycheproof testvectors_v1, pinned).
// Each test group goes through PQL's own wrapper where one exists, so a wrong flag, encoding or check
// there fails here. Where PQL inlines the node:crypto call (inside the composite, seal or key
// schedule), the runner repeats that call with PQL's algorithm and parameters: that tests the
// engine, not PQL's copy of the call, which the spec vectors and the three-SDK conformance matrix
// pin instead. Per primitive:
//   ML-KEM-1024           cnsaKemFromSecret / cnsaKemEncaps / cnsaKemDecaps (PQL-CNSA)
//   ML-KEM-768            xwingEncaps / xwingDecaps (X-Wing is PQL's only ML-KEM-768 use)
//   ML-DSA-44             the webhooks Verifier's key import and verify call (context as given)
//   ML-DSA-65             mldsa65Public + the tokens call (empty ctx) / composite call (ctx)
//   ML-DSA-87             mldsa87Public + mldsa87Verify (PQL-CNSA)
//   X25519                xwingDecaps with the vector's private key and ct_X = vector public key
//   Ed25519               the composite's Ed25519 key import and verify call
//   AES-256-GCM           the seal/open cipher calls (seal/core.ts, seal/index.ts)
//   ECDH P-384            highKemFromSecret + highKemDecaps (PQL-HIGH), ct_E = vector point
//   ECDSA P-384 SHA-512   p384Public + the composite87 ECDSA call (IEEE P1363)
//   ECDSA P-256 (ES256)   legacy.loadJwks + the legacy verify call
//   RSA PKCS#1 v1.5       legacy.loadJwks + the legacy verify call (RS256)
//   HKDF-SHA256 / 384     hkdfSha256 / the seal key schedule's hkdfSync('sha384')
// valid must pass, invalid must be rejected, acceptable must match ALLOW below; skips are counted
// and printed by reason. The manifest hash of every file is checked before it is used.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { hkdfSha256, sha3_256 } from '../internal/bytes.ts';
import { ed25519SmallOrder, mldsa65Public } from '../internal/composite.ts';
import {
  HIGH_KEM_LABEL, cnsaKemDecaps, cnsaKemEncaps, cnsaKemFromSecret, highKemDecaps, highKemFromSecret, mldsa87Public, mldsa87Verify, p384Public,
} from '../internal/suites_v01.ts';
import { MLDSA65_SIG_LEN, MLKEM1024_CT_LEN, P384_SIG_LEN } from '../internal/suite.ts';
import { xwingCombiner, xwingDecaps, xwingEncaps, xwingFromSeed } from '../internal/xwing.ts';
import type { XWingPrivate } from '../internal/xwing.ts';
import * as legacy from '../legacy/index.ts';

const DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../vectors/wycheproof');
const H = (s: string | undefined): Buffer => Buffer.from(s ?? '', 'hex');

// ---- loading: gunzip, check the manifest SHA-256 of the uncompressed file, parse ----------------
const MANIFEST = JSON.parse(fs.readFileSync(path.join(DIR, 'MANIFEST.json'), 'utf8')) as { commit: string; files: Record<string, string> };
assert.match(MANIFEST.commit, /^[0-9a-f]{40}$/, 'wycheproof: MANIFEST.json has no pinned commit');

type Json = any;
interface Case { tcId: number; result: 'valid' | 'invalid' | 'acceptable'; flags?: string[]; [k: string]: Json }

function load(name: string): { numberOfTests: number; testGroups: Json[] } {
  const want = MANIFEST.files[name];
  assert.ok(want, `wycheproof: ${name} is not in MANIFEST.json`);
  const raw = zlib.gunzipSync(fs.readFileSync(path.join(DIR, `${name}.json.gz`)));
  const got = crypto.createHash('sha256').update(raw).digest('hex');
  assert.equal(got, want, `wycheproof: ${name}.json does not match its MANIFEST.json hash; run vectors/wycheproof/fetch.sh`);
  return JSON.parse(raw.toString('utf8'));
}

// ---- outcome bookkeeping ------------------------------------------------------------------------
interface Outcome { accepted: boolean; correct: boolean }
/** A skip: the reason is printed with its count. */
class Skip {
  readonly reason: string;
  constructor(reason: string) {
    this.reason = reason;
  }
}
type Result = Outcome | Skip;

/** For verify calls: true/false, and any throw is a rejection. */
function verdict(fn: () => boolean): Outcome {
  try {
    return { accepted: fn() === true, correct: true };
  } catch {
    return { accepted: false, correct: true };
  }
}
/** For calls that compute bytes: accepted when no throw, correct when the bytes equal `want`. */
function computes(fn: () => Buffer, want: Buffer): Outcome {
  let out: Buffer;
  try {
    out = fn();
  } catch {
    return { accepted: false, correct: true };
  }
  return { accepted: true, correct: out.equals(want) };
}

/** Acceptable cases: the first listed flag present on a case decides what this SDK must do. */
type Allow = readonly (readonly [flag: string, expect: 'accept' | 'reject', why: string])[];

const COVERED = new Set<string>();
test.after(() => {
  // Every vendored file has a runner here (this hook runs after all the per-file tests).
  assert.deepEqual([...COVERED].sort(), Object.keys(MANIFEST.files).sort(), 'wycheproof: runner and MANIFEST.json disagree');
});

function runFile(name: string, allow: Allow, run: (group: Json, tc: Case) => Result, notes: Record<string, (g: Json, tc: Case) => boolean> = {}): void {
  COVERED.add(name);
  const data = load(name);
  let passed = 0;
  let rejected = 0;
  let total = 0;
  const acceptable = new Map<string, number>();
  const skipped = new Map<string, number>();
  const noted = new Map<string, number>();
  const failures: string[] = [];
  for (const g of data.testGroups) {
    for (const tc of g.tests as Case[]) {
      total++;
      const flags = tc.flags ?? [];
      const r = run(g, tc);
      if (r instanceof Skip) {
        skipped.set(r.reason, (skipped.get(r.reason) ?? 0) + 1);
        continue;
      }
      for (const [note, when] of Object.entries(notes)) if (when(g, tc)) noted.set(note, (noted.get(note) ?? 0) + 1);
      const what = `tcId ${tc.tcId} (${tc.result}${flags.length ? ' ' + flags.join(',') : ''}${tc.comment ? ': ' + tc.comment : ''})`;
      if (r.accepted && !r.correct) {
        failures.push(`${what}: accepted with a WRONG output`);
      } else if (tc.result === 'valid') {
        if (r.accepted) passed++;
        else failures.push(`${what}: valid case REJECTED`);
      } else if (tc.result === 'invalid') {
        if (!r.accepted) rejected++;
        else failures.push(`${what}: invalid case ACCEPTED`);
      } else {
        const rule = allow.find(([f]) => flags.includes(f));
        const got = r.accepted ? 'accept' : 'reject';
        if (!rule) failures.push(`${what}: acceptable case (${got}) has no allow-list entry`);
        else if (rule[1] !== got) failures.push(`${what}: allow-list says ${rule[1]} for ${rule[0]}, got ${got}`);
        else acceptable.set(`${rule[0]}:${got}`, (acceptable.get(`${rule[0]}:${got}`) ?? 0) + 1);
      }
    }
  }
  const sum = (m: Map<string, number>) => [...m.values()].reduce((a, b) => a + b, 0);
  const fmt = (m: Map<string, number>) => (m.size ? ` [${[...m].map(([k, v]) => `${k}: ${v}`).join('; ')}]` : '');
  console.log(
    `wycheproof ts ${name}: passed ${passed}, rejected-as-expected ${rejected}, acceptable ${sum(acceptable)}${fmt(acceptable)}, ` +
      `skipped ${sum(skipped)}${fmt(skipped)}${noted.size ? `, notes${fmt(noted)}` : ''}`,
  );
  assert.equal(total, data.numberOfTests, `${name}: numberOfTests mismatch`);
  assert.equal(passed + rejected + sum(acceptable) + sum(skipped) + failures.length, total);
  assert.deepEqual(failures, [], `${name}: ${failures.length} real failure(s)`);
}

// ---- fixed keys for routing a primitive through a composed wrapper -------------------------------
const x25519Priv = (sk: Buffer) => crypto.createPrivateKey({ key: sk, format: 'raw-private', asymmetricKeyType: 'x25519' } as never);
const x25519Pub = (pk: Buffer) => crypto.createPublicKey({ key: pk, format: 'raw-public', asymmetricKeyType: 'x25519' } as never);
const rawPublic = (k: crypto.KeyObject): Buffer => k.export({ format: 'raw-public' } as never) as Buffer;
const kemApi = crypto as unknown as { encapsulate(k: crypto.KeyObject): { sharedKey: Buffer; ciphertext: Buffer } };

// X-Wing: a fixed X25519 half for ML-KEM-768 cases, and a fixed ML-KEM-768 half for X25519 cases.
const FIXED_X_SK = x25519Priv(Buffer.alloc(32, 0x42));
const FIXED_X_PK = rawPublic(crypto.createPublicKey(FIXED_X_SK));
const FIXED_CT_X = rawPublic(crypto.createPublicKey(x25519Priv(Buffer.alloc(32, 0x24))));
const FIXED_SS_X = crypto.diffieHellman({ privateKey: FIXED_X_SK, publicKey: x25519Pub(FIXED_CT_X) });
const FIXED_XWING = xwingFromSeed(Buffer.alloc(32, 7));
const FIXED_M768 = kemApi.encapsulate(crypto.createPublicKey(FIXED_XWING.skM)); // ct_M, ss_M under FIXED_XWING
// PQL-HIGH: a fixed ML-KEM-1024 seed for P-384 cases.
const FIXED_M1024_SEED = Buffer.from(Array.from({ length: 64 }, (_, i) => i));
const FIXED_M1024 = cnsaKemEncaps(cnsaKemFromSecret(FIXED_M1024_SEED).publicKey);

const mlkem768FromSeed = (seed: Buffer) => crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' } as never);

// ---- ML-KEM ------------------------------------------------------------------------------------
const EXPANDED_DK = 'MLKEMDecapsValidationTest with an expanded dk: PQL keys are 64-byte seeds, there is no expanded-key import';
const FIXED_M_NOTE = 'valid MLKEMEncapsTest: ek import + randomized encaps checked; K/c with the fixed m not expressible (no derandomized encaps API)';
const DK_NOTE = 'dk (expanded) not compared: PQL keeps only the seed';

for (const bits of [768, 1024] as const) {
  test(`wycheproof mlkem_${bits}_test (seed keygen + decaps)`, () => {
    runFile(`mlkem_${bits}_test`, [], (_g, tc) => {
      const seed = H(tc.seed);
      if (bits === 1024) {
        return computes(() => {
          const sk = cnsaKemFromSecret(seed);
          if (!sk.publicKey.equals(H(tc.ek))) return Buffer.from('ek mismatch');
          return cnsaKemDecaps(sk, H(tc.c));
        }, H(tc.K));
      }
      // X-Wing decaps with the vector's ML-KEM-768 key and a fixed X25519 half.
      return computes(() => {
        const skM = mlkem768FromSeed(seed);
        if (!rawPublic(crypto.createPublicKey(skM)).equals(H(tc.ek))) return Buffer.from('ek mismatch');
        const sk: XWingPrivate = { skM, skX: FIXED_X_SK, pkX: FIXED_X_PK, publicKey: Buffer.concat([H(tc.ek), FIXED_X_PK]) };
        return xwingDecaps(sk, Buffer.concat([H(tc.c), FIXED_CT_X]));
      }, xwingCombiner(H(tc.K), FIXED_SS_X, FIXED_CT_X, FIXED_X_PK));
    });
  });

  test(`wycheproof mlkem_${bits}_encaps_test (encapsulation key import)`, () => {
    runFile(`mlkem_${bits}_encaps_test`, [], (_g, tc) => {
      const ek = H(tc.ek);
      // Encaps through PQL's wrapper: a bad ek (length, non-reduced coefficient) must throw there.
      return computes(() => {
        const e = bits === 1024 ? cnsaKemEncaps(ek) : xwingEncaps(Buffer.concat([ek, FIXED_X_PK]));
        const ok = e.ciphertext.length === (bits === 1024 ? MLKEM1024_CT_LEN : 1120) && e.sharedSecret.length === 32;
        return Buffer.from([ok ? 1 : 0]);
      }, Buffer.from([1]));
    }, { [FIXED_M_NOTE]: (_g, tc) => tc.result === 'valid' });
  });

  test(`wycheproof mlkem_${bits}_keygen_seed_test`, () => {
    runFile(`mlkem_${bits}_keygen_seed_test`, [], (_g, tc) => {
      const seed = H(tc.seed);
      return computes(() => (bits === 1024 ? cnsaKemFromSecret(seed).publicKey : rawPublic(crypto.createPublicKey(mlkem768FromSeed(seed)))), H(tc.ek));
    }, { [DK_NOTE]: () => true });
  });

  test(`wycheproof mlkem_${bits}_semi_expanded_decaps_test`, () => {
    runFile(`mlkem_${bits}_semi_expanded_decaps_test`, [], (_g, tc) => {
      // Only the ciphertext-length cases are expressible: PQL's decaps must reject them with any key.
      if (!(tc.flags ?? []).includes('IncorrectCiphertextLength')) return new Skip(EXPANDED_DK);
      const c = H(tc.c);
      return computes(() => (bits === 1024
        ? cnsaKemDecaps(cnsaKemFromSecret(FIXED_M1024_SEED), c)
        : xwingDecaps(FIXED_XWING, Buffer.concat([c, FIXED_CT_X]))), Buffer.alloc(0));
    });
  });
}

// ---- ML-DSA ------------------------------------------------------------------------------------
test('wycheproof mldsa_44_verify_test (webhooks verify call)', () => {
  runFile('mldsa_44_verify_test', [], (g, tc) => verdict(() => {
    const pk = crypto.createPublicKey({ key: H(g.publicKey), format: 'raw-public', asymmetricKeyType: 'ml-dsa-44' } as never);
    const sig = H(tc.sig);
    if (sig.length !== 2420) return false; // webhooks: SIGNATURE_LEN, checked before the engine
    return crypto.verify(null, H(tc.msg), { key: pk, context: H(tc.ctx) } as never, sig);
  }));
});

test('wycheproof mldsa_65_verify_test (tokens / composite verify call)', () => {
  runFile('mldsa_65_verify_test', [], (g, tc) => verdict(() => {
    const pk = mldsa65Public(H(g.publicKey));
    const sig = H(tc.sig);
    if (sig.length !== MLDSA65_SIG_LEN) return false; // tokens and composite check the length first
    const ctx = H(tc.ctx);
    // tokens: no context; composite: context = label. Both are this engine call.
    return ctx.length === 0 ? crypto.verify(null, H(tc.msg), pk, sig) : crypto.verify(null, H(tc.msg), { key: pk, context: ctx } as never, sig);
  }));
});

test('wycheproof mldsa_87_verify_test (mldsa87Verify)', () => {
  runFile('mldsa_87_verify_test', [], (g, tc) => verdict(() => mldsa87Verify(mldsa87Public(H(g.publicKey)), H(tc.msg), H(tc.ctx), H(tc.sig))));
});

// ---- X25519 through X-Wing decaps ----------------------------------------------------------------
// node:crypto (OpenSSL) refuses an all-zero X25519 output, so X-Wing decaps throws; spec/suites.md §2
// allows that ("an engine that rejects an all-zero X25519 output makes open fail"). Every other
// acceptable class is computed per RFC 7748 (the vector's shared value is checked through the combiner).
const X25519_ALLOW: Allow = [
  ['ZeroSharedSecret', 'reject', 'all-zero output refused by OpenSSL; X-Wing open fails (spec/suites.md §2)'],
  ['LowOrderPublic', 'reject', 'low-order points give the all-zero output above'],
  ['Twist', 'accept', 'RFC 7748 X25519 is defined on the twist; no validation is required'],
  ['NonCanonicalPublic', 'accept', 'RFC 7748: the top bit is masked, non-canonical u is reduced'],
  ['SmallPublicKey', 'accept', 'computed per RFC 7748'],
  ['SpecialPublicKey', 'accept', 'computed per RFC 7748'],
  ['EdgeCaseShared', 'accept', 'computed per RFC 7748'],
  ['EdgeCaseMultiplication', 'accept', 'computed per RFC 7748'],
  ['Ktv', 'accept', 'known test vector'],
];
test('wycheproof x25519_test (X-Wing decaps)', () => {
  runFile('x25519_test', X25519_ALLOW, (g, tc) => {
    if (g.curve !== 'curve25519') return new Skip(`curve ${g.curve}`);
    const pub = H(tc.public);
    return computes(() => {
      const skX = x25519Priv(H(tc.private));
      const pkX = rawPublic(crypto.createPublicKey(skX));
      const sk: XWingPrivate = { skM: FIXED_XWING.skM, skX, pkX, publicKey: Buffer.concat([FIXED_XWING.publicKey.subarray(0, 1184), pkX]) };
      const out = xwingDecaps(sk, Buffer.concat([FIXED_M768.ciphertext, pub]));
      return out.equals(xwingCombiner(FIXED_M768.sharedKey, H(tc.shared), pub, pkX)) ? Buffer.from([1]) : Buffer.from([0]);
    }, Buffer.from([1]));
  });
});

// ---- Ed25519 (composite second half) ---------------------------------------------------------------
// RFC 8032 leaves small- and mixed-order public keys to the verifier. PQL refuses small-order public
// keys itself at import (a constant table, the same in every SDK), so the answer does not depend on
// the engine. Otherwise OpenSSL verifies cofactorless, so a signature under a mixed-order key that
// satisfies the cofactorless equation is accepted.
const ED25519_ALLOW: Allow = [
  ['SmallOrderPublicKey', 'reject', 'PQL refuses small-order public keys at import, in every SDK'],
  ['MixedOrderPublicKey', 'accept', 'OpenSSL accepts mixed-order public keys; cofactorless verification'],
];
test('wycheproof ed25519_test (composite Ed25519 call)', () => {
  runFile('ed25519_test', ED25519_ALLOW, (g, tc) => verdict(() => {
    if (ed25519SmallOrder(H(g.publicKey.pk))) return false; // compositePublic's import check
    const pk = crypto.createPublicKey({ key: H(g.publicKey.pk), format: 'raw-public', asymmetricKeyType: 'ed25519' } as never);
    const sig = H(tc.sig);
    if (sig.length !== 64) return false; // the composite signature is split at a fixed offset
    return crypto.verify(null, H(tc.msg), pk, sig);
  }));
});

// ---- AES-256-GCM (seal/open) ----------------------------------------------------------------------
test('wycheproof aes_gcm_test (seal/open cipher calls)', () => {
  runFile('aes_gcm_test', [], (g, tc) => {
    if (g.keySize !== 256 || g.ivSize !== 96 || g.tagSize !== 128) {
      return new Skip(`${g.keySize === 256 ? `iv ${g.ivSize === 96 ? 96 : 'not 96'}/tag ${g.tagSize}` : `AES-${g.keySize}`}: PQL uses only AES-256, 96-bit nonce, 128-bit tag`);
    }
    const key = H(tc.key);
    const iv = H(tc.iv);
    const aad = H(tc.aad);
    return computes(() => {
      // open(): decrypt and verify the tag before returning anything
      const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
      d.setAAD(aad);
      d.setAuthTag(H(tc.tag));
      const pt = Buffer.concat([d.update(H(tc.ct)), d.final()]);
      // sealWith(): the same key/nonce/aad must reproduce ct || tag
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      c.setAAD(aad);
      const body = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
      return body.equals(Buffer.concat([H(tc.ct), H(tc.tag)])) ? pt : Buffer.from('encrypt mismatch');
    }, H(tc.msg));
  });
});

// ---- P-384 ECDH through PQL-HIGH decaps -------------------------------------------------------------
const P384_SPKI_ALG = Buffer.from('301006072a8648ce3d020106052b81040022', 'hex'); // ecPublicKey, secp384r1

/** The BIT STRING of a DER SubjectPublicKeyInfo whose algorithm is P-384 named-curve, else null. */
function p384PointFromSpki(der: Buffer): Buffer | null {
  const tlv = (b: Buffer, o: number): [tag: number, start: number, end: number] | null => {
    if (o + 2 > b.length) return null;
    let len = b[o + 1];
    let start = o + 2;
    if (len === 0x81) [len, start] = [b[o + 2], o + 3];
    else if (len === 0x82) [len, start] = [b.readUInt16BE(o + 2), o + 4];
    else if (len > 0x7f) return null;
    return start + len <= b.length ? [b[o], start, start + len] : null;
  };
  const outer = tlv(der, 0);
  if (!outer || outer[0] !== 0x30 || outer[2] !== der.length) return null;
  const alg = tlv(der, outer[1]);
  if (!alg || !der.subarray(outer[1], alg[2]).equals(P384_SPKI_ALG)) return null;
  const bits = tlv(der, alg[2]);
  if (!bits || bits[0] !== 0x03 || bits[2] !== outer[2] || bits[2] - bits[1] < 1 || der[bits[1]] !== 0) return null;
  return der.subarray(bits[1] + 1, bits[2]);
}

/** The vector's private integer as PQL's 48-byte big-endian scalar, or null if it does not fit. */
function p384Scalar(hex: string): Buffer | null {
  let b = H(hex);
  while (b.length > 48 && b[0] === 0) b = b.subarray(1);
  return b.length > 48 ? null : Buffer.concat([Buffer.alloc(48 - b.length), b]);
}

// PQL carries P-384 points as raw SEC1 bytes with the curve fixed by the suite, so SPKI-level cases
// (ASN.1 encoding, explicit or other curves) are not expressible and are skipped by flag. A compressed
// point reaches PQL's decoder and is refused there (spec/suites.md §6.1: uncompressed only).
const ECDH_ALLOW: Allow = [
  ['CompressedPublic', 'reject', 'PQL accepts only the 97-byte uncompressed SEC1 form (spec/suites.md §6.1)'],
];
test('wycheproof ecdh_secp384r1_test (PQL-HIGH decaps)', () => {
  runFile('ecdh_secp384r1_test', ECDH_ALLOW, (g, tc) => {
    if (g.curve !== 'secp384r1' || g.encoding !== 'asn') return new Skip(`curve ${g.curve}/${g.encoding}`);
    const flags = tc.flags ?? [];
    if (flags.includes('InvalidAsn')) return new Skip('InvalidAsn: SPKI ASN.1 parsing; PQL carries raw SEC1 points');
    const point = p384PointFromSpki(H(tc.public));
    if (point === null) {
      const why = ['UnnamedCurve', 'WrongCurve', 'ModifiedGroup'].find((f) => flags.includes(f)) ?? flags.join(',');
      return new Skip(`${why}: not a P-384 named-curve SPKI; PQL's encoding has no curve parameters`);
    }
    const scalar = p384Scalar(tc.private);
    if (scalar === null) return { accepted: false, correct: true };
    return computes(() => {
      const sk = highKemFromSecret(Buffer.concat([FIXED_M1024_SEED, scalar]));
      const out = highKemDecaps(sk, Buffer.concat([FIXED_M1024.ciphertext, point]));
      const want = sha3_256(Buffer.concat([FIXED_M1024.sharedSecret, H(tc.shared), point, sk.pkE, HIGH_KEM_LABEL]));
      return Buffer.from([out.equals(want) ? 1 : 0]);
    }, Buffer.from([1]));
  });
});

// ---- ECDSA ---------------------------------------------------------------------------------------
test('wycheproof ecdsa_secp384r1_sha512_p1363_test (composite87 ECDSA call)', () => {
  runFile('ecdsa_secp384r1_sha512_p1363_test', [], (g, tc) => {
    if (g.publicKey.curve !== 'secp384r1' || g.sha !== 'SHA-512') return new Skip(`${g.publicKey.curve}/${g.sha}`);
    return verdict(() => {
      const pk = p384Public(H(g.publicKey.uncompressed));
      const sig = H(tc.sig);
      if (sig.length !== P384_SIG_LEN) return false; // the composite signature is split at a fixed offset
      return crypto.verify('sha512', H(tc.msg), { key: pk, dsaEncoding: 'ieee-p1363' }, sig);
    });
  });
});

/** The legacy module's key (its own JWK import and limits) and its verify call. */
function legacyVerify(jwk: object, alg: 'RS256' | 'ES256', msg: Buffer, sig: Buffer): boolean {
  const [k] = legacy.LegacyKeys.keysOf(legacy.loadJwks({ keys: [jwk] }));
  if (k.alg !== alg || sig.length !== k.sigLen) return false;
  return alg === 'ES256'
    ? crypto.verify('sha256', msg, { key: k.key, dsaEncoding: 'ieee-p1363' }, sig)
    : crypto.verify('sha256', msg, { key: k.key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
}

test('wycheproof ecdsa_secp256r1_sha256_p1363_test (legacy ES256)', () => {
  runFile('ecdsa_secp256r1_sha256_p1363_test', [], (g, tc) => {
    if (g.publicKey.curve !== 'secp256r1' || g.sha !== 'SHA-256') return new Skip(`${g.publicKey.curve}/${g.sha}`);
    // The JWK is built from the uncompressed point: some groups carry no publicKeyJwk.
    const pt = H(g.publicKey.uncompressed);
    const jwk = { kty: 'EC', crv: 'P-256', x: pt.subarray(1, 33).toString('base64url'), y: pt.subarray(33).toString('base64url') };
    return verdict(() => legacyVerify(jwk, 'ES256', H(tc.msg), H(tc.sig)));
  });
});

// OpenSSL compares the full DigestInfo encoding; a DigestInfo without the NULL parameter is refused.
const RSA_ALLOW: Allow = [['MissingNull', 'reject', 'OpenSSL requires the DER DigestInfo with the NULL parameter']];
for (const bits of [2048, 3072, 4096, 8192]) {
  test(`wycheproof rsa_signature_${bits}_sha256_test (legacy RS256)`, () => {
    runFile(`rsa_signature_${bits}_sha256_test`, RSA_ALLOW, (g, tc) => {
      if (g.sha !== 'SHA-256') return new Skip(g.sha);
      return verdict(() => legacyVerify(g.keyJwk, 'RS256', H(tc.msg), H(tc.sig)));
    });
  });
}

// ---- HKDF ------------------------------------------------------------------------------------------
test('wycheproof hkdf_sha256_test (hkdfSha256)', () => {
  runFile('hkdf_sha256_test', [], (_g, tc) => computes(() => hkdfSha256(H(tc.ikm), H(tc.salt), H(tc.info), tc.size), H(tc.okm)));
});
test('wycheproof hkdf_sha384_test (seal key schedule hkdfSync sha384)', () => {
  runFile('hkdf_sha384_test', [], (_g, tc) => computes(() => Buffer.from(crypto.hkdfSync('sha384', H(tc.ikm), H(tc.salt), H(tc.info), tc.size)), H(tc.okm)));
});
