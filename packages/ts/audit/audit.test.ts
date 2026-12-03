// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('audit.append is a stub', () => {
  assert.throws(() => mod.append(), NotImplementedError);
});

test('audit.verify is a stub', () => {
  assert.throws(() => mod.verify(), NotImplementedError);
});
