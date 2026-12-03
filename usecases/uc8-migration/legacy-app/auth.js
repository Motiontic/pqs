// legacy-shop login tokens: RS256 JWTs signed with an RSA-2048 key (node:crypto only).
// The key pair is generated at start-up; nothing is read from or written to disk.
'use strict';
const crypto = require('node:crypto');

const ISSUER = 'legacy-shop';
const TTL = 900; // seconds

const b64u = (b) => Buffer.from(b).toString('base64url');

function createAuth() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('base64url').slice(0, 16);

  function issue(sub, now = Math.floor(Date.now() / 1000)) {
    const header = { alg: 'RS256', typ: 'JWT', kid };
    const claims = { iss: ISSUER, sub, iat: now, exp: now + TTL, jti: b64u(crypto.randomBytes(12)) };
    const input = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(claims));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(input);
    return input + '.' + signer.sign(privateKey, 'base64url');
  }

  // verify returns the claims or null. Only RS256 with this key is accepted: "none", HS256 (key
  // confusion) and any other alg are rejected before the signature is looked at.
  function verify(token, now = Math.floor(Date.now() / 1000)) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    let header, claims;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (!header || header.alg !== 'RS256' || header.kid !== kid) return null;
    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(parts[0] + '.' + parts[1]);
    if (!verifier.verify(publicKey, Buffer.from(parts[2], 'base64url'))) return null;
    if (!claims || claims.iss !== ISSUER || typeof claims.sub !== 'string') return null;
    if (!Number.isSafeInteger(claims.exp) || now >= claims.exp + 60) return null;
    return claims;
  }

  function jwks() {
    return { keys: [{ ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' }] };
  }

  return { issue, verify, jwks, kid };
}

module.exports = { createAuth, ISSUER };
