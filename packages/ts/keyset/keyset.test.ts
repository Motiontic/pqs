// Stub test. The loop that implements this module replaces this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NotImplementedError } from '../errors.ts';
import * as mod from './index.ts';

test('keyset.create is a stub', () => {
  assert.throws(() => mod.create(), NotImplementedError);
});

test('keyset.load is a stub', () => {
  assert.throws(() => mod.load(), NotImplementedError);
});

test('keyset.add is a stub', () => {
  assert.throws(() => mod.add(), NotImplementedError);
});

test('keyset.promote is a stub', () => {
  assert.throws(() => mod.promote(), NotImplementedError);
});

test('keyset.retire is a stub', () => {
  assert.throws(() => mod.retire(), NotImplementedError);
});
