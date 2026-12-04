// docs/quickstart/typescript.md, runnable: node docs/examples/quickstart.mts
import { keyset, seal, sign, tokens, PQLOpenError } from '../../packages/ts/index.ts'; // in an app: from '@motiontic/pql'

// 1. Keys. One keyset per purpose. A private keyset is a secret: store it like a password.
const sealKeys = keyset.create('seal'); // PQL-DEFAULT: X-Wing (ML-KEM-768 + X25519) + AES-256-GCM
const privateJson = keyset.serialize(sealKeys, { secret: true }); // goes to your secret store
const publicJson = keyset.serialize(keyset.toPublic(sealKeys)); // safe to ship to senders

// 2. Seal with the public keyset, open with the private one.
const sender = keyset.load(publicJson);
const envelope = seal.seal(sender, Buffer.from('card 4242 4242 4242 4242'));
const text = seal.toText(envelope); // "pql1.…", fits in a TEXT column or JSON
const receiver = keyset.load(privateJson);
console.log('opened:', seal.open(receiver, text).toString());

// Tampering fails closed with one error type and no partial plaintext.
const bad = Buffer.from(envelope);
bad[bad.length - 1] ^= 1;
try { seal.open(receiver, bad); } catch (e) { console.log('tampered:', e instanceof PQLOpenError); }

// 3. Detached signatures (composite ML-DSA-65 + Ed25519).
const signKeys = keyset.create('sign');
const sig = sign.sign(signKeys, Buffer.from('release v0.1.0'));
console.log('verified:', sign.verify(keyset.toPublic(signKeys), Buffer.from('release v0.1.0'), sig));

// 4. Login tokens (ML-DSA-65 JWS).
const tokenKeys = keyset.create('token');
const token = tokens.issue(tokenKeys, { iss: 'https://login.example', sub: 'user-1', aud: 'api' });
console.log('claims.sub:', tokens.check(keyset.toPublic(tokenKeys), token, { iss: 'https://login.example', aud: 'api' }).sub);

// 5. Higher security level: PQL-HIGH (ML-KEM-1024 + P-384, ML-DSA-87 + ECDSA P-384) or PQL-CNSA.
const high = keyset.create('seal', { suite: 'PQL-HIGH' });
console.log('PQL-HIGH envelope bytes:', seal.seal(high, Buffer.from('x')).length);
