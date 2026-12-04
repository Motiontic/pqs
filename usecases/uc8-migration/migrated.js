// The swap: legacy-shop's token and record code after migration to PQL (packages/ts).
// New tokens are ML-DSA-65 JWS (pql tokens), new records are PQL1 envelopes (X-Wing ML-KEM-768 +
// X25519, AES-256-GCM, key commitment). Old RS256 tokens and RSA-OAEP records stay readable
// through legacy-app/ (verify and decrypt only); nothing new is written with them.
import { keyset, seal, tokens } from '../../packages/ts/index.ts';

export const NEW_TOKEN_ALG = 'ML-DSA-65';
export const NEW_SUITE = 'PQL-DEFAULT';
export const RECORD_PREFIX = 'pql1.';
if (tokens.ALG !== NEW_TOKEN_ALG) throw new Error('pql tokens.ALG changed');

export function createMigrated({ issuer, audience }) {
  const tokenKs = keyset.create('token');
  const sealKs = keyset.create('seal');
  return {
    issue: (sub) => tokens.issue(tokenKs, { iss: issuer, sub, aud: audience }),
    // Returns the claims or null; tokens.check fails closed with one error.
    verify(token) {
      try {
        return tokens.check(tokenKs, token, { iss: issuer, aud: audience });
      } catch {
        return null;
      }
    },
    encrypt: (plaintext) => seal.toText(seal.seal(sealKs, plaintext)),
    decrypt: (text) => seal.open(sealKs, text),
  };
}
