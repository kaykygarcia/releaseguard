import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decide } from '../src/gate.mjs';

test('any failed check rejects, any unfinished check is an error', () => {
  assert.equal(decide({ a: { status: 'pass' }, b: { status: 'pass' } }), 'APPROVED');
  assert.equal(decide({ a: { status: 'fail' }, b: { status: 'error' } }), 'REJECTED');
  assert.equal(decide({ a: { status: 'pass' }, b: { status: 'error' } }), 'ERROR');
  assert.equal(decide({ a: { status: 'pass' }, b: {} }), 'ERROR');
});
