// Export surface: every module is reachable from the entry point. Behaviour is tested per module.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as pqs from '../index.ts';

const MODULES = ["seal", "sign", "keyset", "policy", "tokens", "tls", "audit", "legacy", "stream", "rotate", "webhooks", "sealBatch"];

test('every module is exported from the entry point', () => {
  for (const mod of MODULES) assert.equal(typeof (pqs as Record<string, unknown>)[mod], 'object', mod);
});

test('error classes', () => {
  const e = new pqs.NotImplementedError('x.y');
  assert.ok(e instanceof pqs.PQSError);
  assert.equal(e.name, 'NotImplementedError');
  assert.ok(new pqs.PQSOpenError('o') instanceof pqs.PQSError);
  assert.ok(new pqs.PQSVerifyError('v') instanceof pqs.PQSError);
});
