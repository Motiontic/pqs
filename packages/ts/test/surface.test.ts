// Export surface: every module is reachable from the entry point. Behaviour is tested per module.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as pql from '../index.ts';

const MODULES = ["seal", "sign", "keyset", "policy", "tokens", "tls", "audit", "legacy", "stream", "rotate", "webhooks", "sealBatch"];

test('every module is exported from the entry point', () => {
  for (const mod of MODULES) assert.equal(typeof (pql as Record<string, unknown>)[mod], 'object', mod);
});

test('error classes', () => {
  const e = new pql.NotImplementedError('x.y');
  assert.ok(e instanceof pql.PQLError);
  assert.equal(e.name, 'NotImplementedError');
  assert.ok(new pql.PQLOpenError('o') instanceof pql.PQLError);
  assert.ok(new pql.PQLVerifyError('v') instanceof pql.PQLError);
});
