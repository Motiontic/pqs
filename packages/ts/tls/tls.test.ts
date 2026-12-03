// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('tls.serverOptions is a stub', () => {
  assert.throws(() => mod.serverOptions(), NotImplementedError);
});

test('tls.clientConfig is a stub', () => {
  assert.throws(() => mod.clientConfig(), NotImplementedError);
});
