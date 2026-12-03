// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('sign.sign is a stub', () => {
  assert.throws(() => mod.sign(), NotImplementedError);
});

test('sign.verify is a stub', () => {
  assert.throws(() => mod.verify(), NotImplementedError);
});
