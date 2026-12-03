// legacy-shop session handshake: ephemeral ECDH on P-256, session key = HKDF-SHA256 of the
// shared secret (node:crypto only).
'use strict';
const crypto = require('node:crypto');

function handshake(clientPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  const serverPublicKey = ecdh.generateKeys();
  const shared = ecdh.computeSecret(clientPublicKey);
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), 'legacy-shop session', 32));
  shared.fill(0);
  return { serverPublicKey, key };
}

module.exports = { handshake };
