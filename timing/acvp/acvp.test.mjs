// NIST ACVP vectors (FIPS 203 ML-KEM, FIPS 204 ML-DSA) through node:crypto, the Node engine PQL
// wraps. Vendored subset: timing/acvp/acvp-subset.json (source URL inside). Run: node --test.
//
// Engine coverage (what node:crypto can be driven with; gaps in timing/acvp/README.md):
//   ML-KEM keyGen (d || z -> ek)              yes ('raw-seed')
//   ML-KEM encapsulationKeyCheck             yes (import accepts / rejects ek)
//   ML-KEM decapsulation (expanded dk, c -> k) yes (dk wrapped as PKCS#8 expandedKey, an encoding only)
//   ML-KEM encapsulation (ek, m -> c, k)      no derandomized encapsulate; checked as a round trip:
//                                             engine encapsulates to the ACVP ek, the ACVP dk decapsulates
//   ML-DSA keyGen (seed -> pk)                yes
//   ML-DSA sigVer, external / pure, context  yes
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const A = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'acvp-subset.json'), 'utf8'));
const H = (s) => Buffer.from(s, 'hex');
const alg = (set) => set.toLowerCase(); // ML-KEM-768 -> ml-kem-768

// PKCS#8 PrivateKeyInfo with ML-KEM-PrivateKey = expandedKey OCTET STRING (draft-ietf-lamps-kyber-certificates).
const derLen = (n) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (t, b) => Buffer.concat([Buffer.from([t]), derLen(b.length), b]);
const KEM_OID = { 'ML-KEM-768': '0609608648016503040402', 'ML-KEM-1024': '0609608648016503040403' };
const expandedDk = (set, dk) => crypto.createPrivateKey({
  key: tlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'), tlv(0x30, H(KEM_OID[set])), tlv(0x04, tlv(0x04, dk))])),
  format: 'der', type: 'pkcs8',
});

test('ACVP ML-KEM keyGen: d || z -> ek', () => {
  for (const t of A.mlkem_keygen) {
    const sk = crypto.createPrivateKey({ key: H(t.d + t.z), format: 'raw-seed', asymmetricKeyType: alg(t.set) });
    assert.equal(crypto.createPublicKey(sk).export({ format: 'raw-public' }).toString('hex'), t.ek.toLowerCase(), `${t.set} tc${t.tcId}`);
  }
});

test('ACVP ML-KEM encapsulationKeyCheck: import accepts exactly the valid keys', () => {
  for (const t of A.mlkem_ek_check) {
    let ok = true;
    try { crypto.createPublicKey({ key: H(t.ek), format: 'raw-public', asymmetricKeyType: alg(t.set) }); } catch { ok = false; }
    assert.equal(ok, t.testPassed, `${t.set} tc${t.tcId} (${t.reason})`);
  }
});

test('ACVP ML-KEM decapsulation: expanded dk, c -> k (implicit rejection included)', () => {
  for (const t of A.mlkem_decap) {
    const k = crypto.decapsulate(expandedDk(t.set, H(t.dk)), H(t.c));
    // testPassed=false vectors carry a modified c; k is then the implicit-rejection value.
    assert.equal(k.toString('hex'), t.k.toLowerCase(), `${t.set} tc${t.tcId} (${t.reason})`);
  }
  for (const t of A.mlkem_encap) {
    assert.equal(crypto.decapsulate(expandedDk(t.set, H(t.dk)), H(t.c)).toString('hex'), t.k.toLowerCase(), `${t.set} tc${t.tcId}`);
  }
});

test('ACVP ML-KEM encapsulation: engine encaps to the ACVP ek, the ACVP dk recovers the key', () => {
  for (const t of A.mlkem_encap) {
    const ek = crypto.createPublicKey({ key: H(t.ek), format: 'raw-public', asymmetricKeyType: alg(t.set) });
    const { sharedKey, ciphertext } = crypto.encapsulate(ek);
    assert.ok(crypto.decapsulate(expandedDk(t.set, H(t.dk)), ciphertext).equals(sharedKey), `${t.set} tc${t.tcId}`);
  }
});

test('ACVP ML-DSA keyGen: seed -> pk', () => {
  for (const t of A.mldsa_keygen) {
    const sk = crypto.createPrivateKey({ key: H(t.seed), format: 'raw-seed', asymmetricKeyType: alg(t.set) });
    assert.equal(crypto.createPublicKey(sk).export({ format: 'raw-public' }).toString('hex'), t.pk.toLowerCase(), `${t.set} tc${t.tcId}`);
  }
});

test('ACVP ML-DSA sigVer (external, pure, with context)', () => {
  for (const t of A.mldsa_sigver) {
    const pk = crypto.createPublicKey({ key: H(t.pk), format: 'raw-public', asymmetricKeyType: alg(t.set) });
    let ok;
    try { ok = crypto.verify(null, H(t.message), { key: pk, context: H(t.context) }, H(t.signature)); } catch { ok = false; }
    assert.equal(ok, t.testPassed, `${t.set} tc${t.tcId} (${t.reason})`);
  }
});
