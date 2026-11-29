import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseImageRef } from '../src/image.mjs';
import { DIGEST } from './helpers.mjs';

test('accepts a digest reference', () => {
  const image = parseImageRef(`ghcr.io/kaykygarcia/releaseguard-demo@${DIGEST}`);
  assert.equal(image.repository, 'ghcr.io/kaykygarcia/releaseguard-demo');
  assert.equal(image.digest, DIGEST);
});

test('rejects tags, tag plus digest and short digests', () => {
  for (const ref of [
    'ghcr.io/kaykygarcia/releaseguard-demo:latest',
    `ghcr.io/kaykygarcia/releaseguard-demo:latest@${DIGEST}`,
    'ghcr.io/kaykygarcia/releaseguard-demo@sha256:abc',
    undefined,
  ]) {
    assert.throws(() => parseImageRef(ref), /must be referenced by digest/);
  }
});
