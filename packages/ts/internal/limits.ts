// Input limits (spec/limits.md). One place for every number; each module checks its input against
// these before any decode, parse, sized allocation or crypto. MAX_PLAINTEXT is re-exported from the
// package entry point; the rest are reachable through the module that enforces them.
import fs from 'node:fs';

const KiB = 1024;
const MiB = 1024 * KiB;

/** seal / sealBatch plaintext, bytes. Larger data uses pql.stream. */
export const MAX_PLAINTEXT = 64 * MiB;
/** `pql1.` text, characters: 5 + ceil(4 * (1740 + MAX_PLAINTEXT) / 3). */
export const MAX_SEAL_TEXT = 89_480_811;
/** `pqlg.` text, characters: 5 + ceil(4 * 4738 / 3) (the largest suite). */
export const MAX_SIG_TEXT = 6_323;
/** keyset JSON, UTF-8 bytes. */
export const MAX_KEYSET_BYTES = 1 * MiB;
/** token (compact JWS), UTF-8 bytes. */
export const MAX_TOKEN_BYTES = 64 * KiB;
/** webhook signature header, UTF-8 bytes. */
export const MAX_WEBHOOK_HEADER_BYTES = 8 * KiB;
/** legacy JWKS JSON, UTF-8 bytes. */
export const MAX_JWKS_BYTES = 1 * MiB;
/** legacy JWT, UTF-8 bytes. */
export const MAX_JWT_BYTES = 64 * KiB;
/** legacy RSA modulus, bits. */
export const MIN_RSA_BITS = 2048;
export const MAX_RSA_BITS = 8192;
/** audit call JSON, UTF-8 bytes. */
export const MAX_AUDIT_CALL_BYTES = 512 * KiB;
/** one audit log line, UTF-8 bytes. */
export const MAX_AUDIT_LINE_BYTES = 1 * MiB;
/** policy YAML, UTF-8 bytes. */
export const MAX_POLICY_BYTES = 64 * KiB;

/**
 * True when `s` is longer than `max` UTF-8 bytes. The UTF-16 length is checked first (a string
 * already over the limit in UTF-16 code units is over it in UTF-8 bytes too), so an oversized
 * string is never walked.
 */
export function overBytes(s: string, max: number): boolean {
  return s.length > max || Buffer.byteLength(s, 'utf8') > max;
}

/**
 * Read at most `limit` + 1 bytes of a file. Returns the bytes, or null when the file holds more
 * than `limit` bytes. Never reads the whole file first. Throws the fs error if it cannot be read.
 */
export function readFileBounded(path: string, limit: number): Buffer | null {
  const fd = fs.openSync(path, 'r');
  try {
    const buf = Buffer.alloc(limit + 1);
    let n = 0;
    while (n < buf.length) {
      const r = fs.readSync(fd, buf, n, buf.length - n, null);
      if (r === 0) break;
      n += r;
    }
    return n > limit ? null : buf.subarray(0, n);
  } finally {
    fs.closeSync(fd);
  }
}
