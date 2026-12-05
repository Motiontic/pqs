// pql.fips: restrict PQL to FIPS-approved algorithms running inside node:crypto's FIPS provider.
//
//   pql.fips.enable();     // throws PQLError unless crypto.getFips() === 1
//   pql.fips.enabled();    // true once on; it cannot be turned off
//
// FIPS mode also turns on by itself when node:crypto already runs a FIPS provider, and when a
// policy with `fips: true` is loaded. In FIPS mode:
//   - sealing (keyset.create/add for purpose seal, seal/open, sealBatch, stream, rotate) accepts
//     only PQL-CNSA keys (ML-KEM-1024, AES-256-GCM, HKDF-SHA384);
//   - TLS helpers use SecP256r1MLKEM768 (and secp256r1 as the fallback) instead of X25519 groups;
//   - sign/verify (every suite), tokens, webhooks, audit and legacy verify are unchanged.
// Refusals throw the module's usual error with a message containing "FIPS mode".
//
// PQL is not itself a validated module: FIPS 140-3 validation belongs to the engine (OpenSSL's
// FIPS provider). FIPS mode makes PQL use only approved algorithms and refuse to run outside it.
import { isOn, turnOn } from './internal.ts';

/** Turn FIPS mode on for this process. Throws PQLError unless node:crypto runs a FIPS provider. */
export function enable(): void {
  turnOn();
}

/** True when FIPS mode is on. */
export function enabled(): boolean {
  return isOn();
}
