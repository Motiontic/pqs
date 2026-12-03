// Write the committed seed corpus fuzz/corpus/<target>/ from spec/vectors (public test vectors only).
//
//   node fuzz/make-corpus.mjs
//
// Targets: envelope (PQS1 bytes), envelope-text (pqs1. text), signature (PQSG bytes), keyset (keyset
// JSON text), token (JWS text). The fuzzers in fuzz/{ts,py,go} start from these seeds and also load
// the vectors themselves for the keys.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const V = (n) => JSON.parse(fs.readFileSync(path.join(ROOT, 'spec/vectors', n), 'utf8'));
const OUT = path.join(ROOT, 'fuzz/corpus');
const put = (target, name, data) => {
  fs.mkdirSync(path.join(OUT, target), { recursive: true });
  fs.writeFileSync(path.join(OUT, target, name), data);
};
const H = (s) => Buffer.from(s, 'hex');
const seal = V('seal.json'), sign = V('sign.json'), tok = V('tokens.json'), keys = V('keys.json'), S = V('suites.json');

put('envelope', 'default-empty.bin', H(seal.vectors[0].envelope));
put('envelope', 'default-hello.bin', H(seal.vectors[2].envelope));
put('envelope', 'high-hello.bin', H(S.seal.find((v) => v.name === 'high-hello').envelope));
put('envelope', 'cnsa-empty.bin', H(S.seal.find((v) => v.name === 'cnsa-empty').envelope));
put('envelope', 'suite-legacy.bin', H(V('seal-negative.json').vectors.find((v) => v.name === 'wrong-suite-legacy').envelope));
put('envelope-text', 'default-one-byte.txt', seal.vectors[1].text);
put('envelope-text', 'cnsa-hello.txt', S.seal.find((v) => v.name === 'cnsa-hello').text);
put('signature', 'default-hello.bin', H(sign.vectors[1].signature));
put('signature', 'high-empty.bin', H(S.sign.find((v) => v.name === 'high-empty').signature));
put('signature', 'cnsa-empty.bin', H(S.sign.find((v) => v.name === 'cnsa-empty').signature));
put('token', 'valid.txt', tok.valid[0].token);
put('token', 'alg-none.txt', tok.negative.find((v) => v.name === 'alg-none').token);
// Keyset files: public keysets built from the labelled public test keys (no secrets in the corpus).
const pubKeyset = (purpose, ks) => JSON.stringify({ pqs_keyset: 0, purpose, keys: ks.map((k, i) => ({ kid: k.kid, suite: k.suite, status: i === 0 ? 'primary' : 'active', created: '2026-12-03T16:00:00Z', public: H(k.public).toString('base64url') })) }, null, 2) + '\n';
put('keyset', 'default-seal-public.json', pubKeyset('seal', keys.keys.filter((k) => k.purpose === 'seal')));
put('keyset', 'high-cnsa-sign-public.json', pubKeyset('sign', S.keys.filter((k) => k.purpose === 'sign')));
put('keyset', 'token-public.json', pubKeyset('token', keys.keys.filter((k) => k.purpose === 'token')));
console.log('wrote', OUT);
