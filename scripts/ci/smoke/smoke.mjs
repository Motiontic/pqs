// Release smoke test for the npm package: run from a scratch project that installed the packed
// pqlock tarball, so it imports `pqlock` exactly as a user would (compiled dist/, not the sources).
import assert from 'node:assert/strict';
import { keyset, seal, sign, tokens, PQLOpenError } from 'pqlock';

const sk = keyset.create('seal');
const pub = keyset.load(keyset.serialize(keyset.toPublic(sk)));
const env = seal.toText(seal.seal(pub, Buffer.from('smoke')));
assert.equal(seal.open(keyset.load(keyset.serialize(sk, { secret: true })), env).toString(), 'smoke');
assert.throws(() => seal.open(sk, env.slice(0, -4) + 'AAAA'), PQLOpenError);

const gk = keyset.create('sign');
const sig = sign.sign(gk, Buffer.from('release'));
assert.equal(sign.verify(keyset.toPublic(gk), Buffer.from('release'), sig), true);

const tk = keyset.create('token');
const t = tokens.issue(tk, { iss: 'https://login.example', sub: 'u1', aud: 'api' });
assert.equal(tokens.check(keyset.toPublic(tk), t, { iss: 'https://login.example', aud: 'api' }).sub, 'u1');
console.log('npm smoke: ok (seal/open, sign/verify, tokens)');
