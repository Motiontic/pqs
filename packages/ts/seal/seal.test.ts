// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('seal.seal is a stub', () => {
  assert.throws(() => mod.seal(), NotImplementedError);
});

test('seal.open is a stub', () => {
  assert.throws(() => mod.open(), NotImplementedError);
});
