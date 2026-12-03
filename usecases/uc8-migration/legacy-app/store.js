// legacy-shop record store: each record's AES-256-GCM data key is wrapped with RSA-OAEP
// (node:crypto only). Records live in memory.
'use strict';
const crypto = require('node:crypto');

const FORMAT = 'legacy-rsa-oaep';

function createStore() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  function encrypt(plaintext) {
    const dek = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', dek, iv);
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    const wrapped = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, dek);
    dek.fill(0);
    return JSON.stringify({ v: FORMAT, ek: wrapped.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64') });
  }

  function decrypt(blob) {
    const r = JSON.parse(blob);
    if (r.v !== FORMAT) throw new Error('not a legacy record');
    const dek = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(r.ek, 'base64'));
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(r.iv, 'base64'));
      d.setAuthTag(Buffer.from(r.tag, 'base64'));
      return Buffer.concat([d.update(Buffer.from(r.ct, 'base64')), d.final()]);
    } finally {
      dek.fill(0);
    }
  }

  return { encrypt, decrypt, FORMAT };
}

module.exports = { createStore, FORMAT };
