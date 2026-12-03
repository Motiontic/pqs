// pqs.policy: loader for pqs.policy.yaml, the one file that sets the app's crypto policy.
//
// Fields (from the PQS PRD, section 8 "Developer experience"):
//   suite: PQS-DEFAULT        # the only suite available in v0; PQS-HIGH / PQS-CNSA are reserved
//   fips: false               # true = refuse to run unless node:crypto is in FIPS mode
//   legacy: verify-only       # verify-only (old classical data readable, never created) | deny
//   rotate_every: 90d         # optional; <n>s|m|h|d
//   cbom: ./cbom.json         # optional; where the CBOM is written
//
// The parser accepts a deliberately small YAML subset: one `key: scalar` per line, `#` comments,
// blank lines, optional single/double quotes. Nesting, lists, anchors, tags, multi-documents,
// duplicate keys and unknown keys are errors, so a typo never silently weakens the policy.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { PQSError } from '../errors.ts';

export const DEFAULT_PATH = 'pqs.policy.yaml';

export type Legacy = 'verify-only' | 'deny';

export interface Policy {
  readonly suite: 'PQS-DEFAULT';
  readonly fips: boolean;
  readonly legacy: Legacy;
  readonly rotateEvery: number | null; // seconds
  readonly cbom: string | null;
}

export const DEFAULTS: Policy = Object.freeze({ suite: 'PQS-DEFAULT', fips: false, legacy: 'deny', rotateEvery: null, cbom: null });

const FIELDS = new Set(['suite', 'fips', 'legacy', 'rotate_every', 'cbom']);
const MAX_BYTES = 64 * 1024;

/** Read and parse a policy file (default `./pqs.policy.yaml`). */
export function load(path: string = DEFAULT_PATH): Policy {
  if (typeof path !== 'string' || path.length === 0) throw new PQSError('pqs: policy path must be a string');
  let text: string;
  try {
    text = fs.readFileSync(path, 'utf8');
  } catch (e) {
    throw new PQSError(`pqs: cannot read policy file ${JSON.stringify(path)}: ${(e as Error).message}`);
  }
  return parse(text);
}

/** Parse policy YAML text. Missing fields take DEFAULTS. */
export function parse(text: string): Policy {
  if (typeof text !== 'string') throw new PQSError('pqs: policy must be text');
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) throw new PQSError('pqs: policy file too large');
  const raw = new Map<string, string>();
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  lines.forEach((line, i) => {
    const where = `policy line ${i + 1}`;
    if (/^\s*(#.*)?$/.test(line)) return;
    if (/^\s/.test(line)) throw new PQSError(`pqs: ${where}: nested or indented values are not supported`);
    if (line === '---' || line === '...') throw new PQSError(`pqs: ${where}: multi-document YAML is not supported`);
    const m = /^([A-Za-z_][A-Za-z0-9_]*):(?:[ \t]+(.*))?$/.exec(line);
    if (!m) throw new PQSError(`pqs: ${where}: expected "key: value"`);
    const key = m[1];
    if (!FIELDS.has(key)) throw new PQSError(`pqs: ${where}: unknown policy field ${JSON.stringify(key)}`);
    if (raw.has(key)) throw new PQSError(`pqs: ${where}: duplicate policy field ${JSON.stringify(key)}`);
    raw.set(key, scalar(m[2] ?? '', where));
  });

  const suite = raw.get('suite') ?? DEFAULTS.suite;
  if (suite === 'PQS-HIGH' || suite === 'PQS-CNSA') throw new PQSError(`pqs: policy suite ${suite} is reserved and not available in v0`);
  if (suite !== 'PQS-DEFAULT') throw new PQSError(`pqs: unknown policy suite ${JSON.stringify(suite)}`);

  let fips = DEFAULTS.fips;
  if (raw.has('fips')) {
    const v = raw.get('fips');
    if (v !== 'true' && v !== 'false') throw new PQSError('pqs: policy fips must be true or false');
    fips = v === 'true';
  }
  if (fips && crypto.getFips() !== 1) {
    throw new PQSError('pqs: policy requires FIPS mode but node:crypto is not running with a FIPS provider');
  }

  const legacy = raw.get('legacy') ?? DEFAULTS.legacy;
  if (legacy !== 'verify-only' && legacy !== 'deny') throw new PQSError('pqs: policy legacy must be verify-only or deny');

  let rotateEvery: number | null = DEFAULTS.rotateEvery;
  if (raw.has('rotate_every')) {
    const m = /^([1-9][0-9]{0,8})([smhd])$/.exec(raw.get('rotate_every') as string);
    if (!m) throw new PQSError('pqs: policy rotate_every must look like 90d, 12h, 30m or 3600s');
    rotateEvery = Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2] as 's' | 'm' | 'h' | 'd'];
  }

  let cbom: string | null = DEFAULTS.cbom;
  if (raw.has('cbom')) {
    cbom = raw.get('cbom') as string;
    if (cbom.length === 0 || cbom.includes('\0')) throw new PQSError('pqs: policy cbom must be a non-empty path');
  }

  return Object.freeze({ suite: 'PQS-DEFAULT', fips, legacy, rotateEvery, cbom });
}

/** One scalar: quoted string, or a plain word with an optional trailing ` # comment`. */
function scalar(v: string, where: string): string {
  const s = v.trim();
  const dq = /^"([^"\\]*)"(?:\s+#.*)?$/.exec(s);
  if (dq) return dq[1];
  const sq = /^'([^']*)'(?:\s+#.*)?$/.exec(s);
  if (sq) return sq[1];
  const plain = s.replace(/\s+#.*$/, '').trim();
  if (plain === '' || /^[\[{&*!|>"'%@`]/.test(plain)) throw new PQSError(`pqs: ${where}: unsupported value`);
  return plain;
}
