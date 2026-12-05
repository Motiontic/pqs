import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PQLError } from '../errors.ts';
import * as policy from './index.ts';

const EXAMPLE = `# pql.policy.yaml: one file controls the whole app
suite: PQL-DEFAULT       # hybrid: X25519+ML-KEM-768, Ed25519+ML-DSA-65, AES-256-GCM
fips: false              # true = only the FIPS-validated engine may run
legacy: verify-only      # old RSA/ECC data can be read, never created
rotate_every: 90d
cbom: ./cbom.json        # every key and algorithm in use, CycloneDX 1.7
`;

test('parses the documented example', () => {
  assert.deepEqual({ ...policy.parse(EXAMPLE) }, { suite: 'PQL-DEFAULT', fips: false, legacy: 'verify-only', rotateEvery: 90 * 86400, cbom: './cbom.json' });
});

test('empty file gives safe defaults; quoted values and CRLF work', () => {
  assert.deepEqual({ ...policy.parse('') }, { ...policy.DEFAULTS });
  assert.equal(policy.DEFAULTS.legacy, 'deny');
  const p = policy.parse('suite: "PQL-DEFAULT"\r\ncbom: \'out/c bom.json\' # c\r\nrotate_every: 12h\r\n');
  assert.equal(p.cbom, 'out/c bom.json');
  assert.equal(p.rotateEvery, 43200);
  assert.ok(Object.isFrozen(p));
});

test('suite: PQL-HIGH and PQL-CNSA are accepted (v0.1)', () => {
  assert.equal(policy.parse('suite: PQL-HIGH').suite, 'PQL-HIGH');
  assert.equal(policy.parse('suite: PQL-CNSA').suite, 'PQL-CNSA');
});

test('rejects anything that could silently weaken the policy', () => {
  const bad = [
    'suite: PQL-LEGACY', 'suite: pql-high', 'suite: PQL-CNSA2', 'suite: pql-default', 'suite:',
    'fips: yes', 'fips: 1', 'legacy: allow', 'rotate_every: 0d', 'rotate_every: 90', 'rotate_every: -1d', 'rotate_every: 1w',
    'suit: PQL-DEFAULT', 'suite: PQL-DEFAULT\nsuite: PQL-DEFAULT', '  suite: PQL-DEFAULT', 'suite:\n  name: x',
    '- suite', '---', 'suite: [PQL-DEFAULT]', 'suite: &a PQL-DEFAULT', 'cbom: ""', 'just text',
  ];
  for (const b of bad) assert.throws(() => policy.parse(b), PQLError, JSON.stringify(b));
  assert.throws(() => policy.parse('# x\n'.repeat(20000)), /too large/);
});

test('fips: true fails closed unless node:crypto runs a FIPS provider', async () => {
  const crypto = await import('node:crypto');
  if (crypto.getFips() === 1) assert.equal(policy.parse('fips: true').fips, true);
  else assert.throws(() => policy.parse('fips: true'), /FIPS/);
});

test('load reads pql.policy.yaml from a path and reports unreadable files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-policy-'));
  try {
    const f = path.join(dir, 'pql.policy.yaml');
    fs.writeFileSync(f, EXAMPLE);
    assert.equal(policy.load(f).legacy, 'verify-only');
    assert.throws(() => policy.load(path.join(dir, 'missing.yaml')), PQLError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('policy: MAX_POLICY_BYTES accepted, one byte more rejected; files are read bounded', () => {
  const head = 'suite: PQL-HIGH\n';
  const at = head + '#'.repeat(policy.MAX_POLICY_BYTES - head.length);
  assert.equal(Buffer.byteLength(at), policy.MAX_POLICY_BYTES);
  assert.equal(policy.parse(at).suite, 'PQL-HIGH');
  assert.throws(() => policy.parse(at + '#'), /too large/);
  assert.throws(() => policy.parse(head + '#' + 'é'.repeat(policy.MAX_POLICY_BYTES / 2)), /too large/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pql-policy-'));
  try {
    const f = path.join(dir, 'pql.policy.yaml');
    fs.writeFileSync(f, at);
    assert.equal(policy.load(f).suite, 'PQL-HIGH');
    fs.writeFileSync(f, at + '#');
    assert.throws(() => policy.load(f), { name: 'PQLError', message: /too large/ });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
