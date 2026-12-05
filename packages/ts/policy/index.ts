// pql.policy: loader for pql.policy.yaml, the one file that sets the app's crypto policy.
//
// Fields (from the PQL PRD, section 8 "Developer experience"):
//   suite: PQL-DEFAULT        # PQL-DEFAULT | PQL-HIGH | PQL-CNSA (spec/suites.md)
//   fips: false               # true = turn on pql.fips (FIPS mode); fails unless node:crypto is in FIPS mode
//   legacy: deny              # deny (default) | verify-only: legacy.verifyJwt may read old classical tokens
//   rotate_every: 90d         # optional; <n>s|m|h|d
//   cbom: ./cbom.json         # optional; where the CBOM is written
//
// The parser accepts a deliberately small YAML subset: one `key: scalar` per line, `#` comments,
// blank lines, optional single/double quotes. Nesting, lists, anchors, tags, multi-documents,
// duplicate keys and unknown keys are errors, so a typo never silently weakens the policy.
import { PQLError } from '../errors.ts';
import * as fipsMode from '../fips/index.ts';
import { MAX_POLICY_BYTES, overBytes, readFileBounded } from '../internal/limits.ts';

export const DEFAULT_PATH = 'pql.policy.yaml';

export type Legacy = 'verify-only' | 'deny';

export interface Policy {
  readonly suite: 'PQL-DEFAULT' | 'PQL-HIGH' | 'PQL-CNSA';
  readonly fips: boolean;
  readonly legacy: Legacy;
  readonly rotateEvery: number | null; // seconds
  readonly cbom: string | null;
}

export const DEFAULTS: Policy = Object.freeze({ suite: 'PQL-DEFAULT', fips: false, legacy: 'deny', rotateEvery: null, cbom: null });

// Policies made by parse()/load() (and DEFAULTS). legacy.verifyJwt trusts only these, so a plain object
// literal or a polluted Object.prototype can never turn legacy verification on.
const LOADED = new WeakSet<object>([DEFAULTS]);

/** True for a policy returned by parse() or load() (or DEFAULTS); false for any other object. */
export function isLoaded(p: unknown): p is Policy {
  return typeof p === 'object' && p !== null && LOADED.has(p);
}

const FIELDS = new Set(['suite', 'fips', 'legacy', 'rotate_every', 'cbom']);
export { MAX_POLICY_BYTES };

/** Read and parse a policy file (default `./pql.policy.yaml`). Reads at most MAX_POLICY_BYTES + 1 bytes. */
export function load(path: string = DEFAULT_PATH): Policy {
  if (typeof path !== 'string' || path.length === 0) throw new PQLError('pql: policy path must be a string');
  let raw: Buffer | null;
  try {
    raw = readFileBounded(path, MAX_POLICY_BYTES);
  } catch (e) {
    throw new PQLError(`pql: cannot read policy file ${JSON.stringify(path)}: ${(e as Error).message}`);
  }
  if (raw === null) throw new PQLError('pql: policy file too large');
  return parse(raw.toString('utf8'));
}

/**
 * Parse policy YAML text. Missing fields take DEFAULTS. `fips: true` turns on FIPS mode
 * (pql.fips.enable(), process-wide and permanent) and throws unless node:crypto runs a FIPS provider.
 */
export function parse(text: string): Policy {
  if (typeof text !== 'string') throw new PQLError('pql: policy must be text');
  if (overBytes(text, MAX_POLICY_BYTES)) throw new PQLError('pql: policy file too large');
  const raw = new Map<string, string>();
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  lines.forEach((line, i) => {
    const where = `policy line ${i + 1}`;
    if (/^\s*(#.*)?$/.test(line)) return;
    if (/^\s/.test(line)) throw new PQLError(`pql: ${where}: nested or indented values are not supported`);
    if (line === '---' || line === '...') throw new PQLError(`pql: ${where}: multi-document YAML is not supported`);
    const m = /^([A-Za-z_][A-Za-z0-9_]*):(?:[ \t]+(.*))?$/.exec(line);
    if (!m) throw new PQLError(`pql: ${where}: expected "key: value"`);
    const key = m[1];
    if (!FIELDS.has(key)) throw new PQLError(`pql: ${where}: unknown policy field ${JSON.stringify(key)}`);
    if (raw.has(key)) throw new PQLError(`pql: ${where}: duplicate policy field ${JSON.stringify(key)}`);
    raw.set(key, scalar(m[2] ?? '', where));
  });

  const suite = raw.get('suite') ?? DEFAULTS.suite;
  if (suite !== 'PQL-DEFAULT' && suite !== 'PQL-HIGH' && suite !== 'PQL-CNSA') throw new PQLError(`pql: unknown policy suite ${JSON.stringify(suite)}`);

  let fips = DEFAULTS.fips;
  if (raw.has('fips')) {
    const v = raw.get('fips');
    if (v !== 'true' && v !== 'false') throw new PQLError('pql: policy fips must be true or false');
    fips = v === 'true';
  }

  const legacy = raw.get('legacy') ?? DEFAULTS.legacy;
  if (legacy !== 'verify-only' && legacy !== 'deny') throw new PQLError('pql: policy legacy must be verify-only or deny');

  let rotateEvery: number | null = DEFAULTS.rotateEvery;
  if (raw.has('rotate_every')) {
    const m = /^([1-9][0-9]{0,8})([smhd])$/.exec(raw.get('rotate_every') as string);
    if (!m) throw new PQLError('pql: policy rotate_every must look like 90d, 12h, 30m or 3600s');
    rotateEvery = Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2] as 's' | 'm' | 'h' | 'd'];
  }

  let cbom: string | null = DEFAULTS.cbom;
  if (raw.has('cbom')) {
    cbom = raw.get('cbom') as string;
    if (cbom.length === 0 || cbom.includes('\0')) throw new PQLError('pql: policy cbom must be a non-empty path');
  }

  // Last, so a policy that fails to parse never changes process state.
  if (fips) fipsMode.enable();
  const p: Policy = Object.freeze({ suite, fips, legacy, rotateEvery, cbom });
  LOADED.add(p);
  return p;
}

/** One scalar: quoted string, or a plain word with an optional trailing ` # comment`. */
function scalar(v: string, where: string): string {
  const s = v.trim();
  const dq = /^"([^"\\]*)"(?:\s+#.*)?$/.exec(s);
  if (dq) return dq[1];
  const sq = /^'([^']*)'(?:\s+#.*)?$/.exec(s);
  if (sq) return sq[1];
  const plain = s.replace(/\s+#.*$/, '').trim();
  if (plain === '' || /^[\[{&*!|>"'%@`]/.test(plain)) throw new PQLError(`pql: ${where}: unsupported value`);
  return plain;
}
