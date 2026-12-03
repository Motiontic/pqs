// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('sealBatch.sealBatch is a stub', () => {
  assert.throws(() => mod.sealBatch(), NotImplementedError);
});

test('sealBatch.openBatch is a stub', () => {
  assert.throws(() => mod.openBatch(), NotImplementedError);
});
