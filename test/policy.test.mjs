import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadPolicy, validatePolicy } from '../src/policy.mjs';
import { POLICY } from './helpers.mjs';

test('the repository policy is valid', async () => {
  const { policy, sha256 } = await loadPolicy(new URL('../policy/policy.json', import.meta.url));
  assert.equal(policy.provenance.repository, 'kaykygarcia/releaseguard');
  assert.match(sha256, /^[a-f0-9]{64}$/);
});

test('rejects incomplete policies', () => {
  assert.throws(() => validatePolicy({}), /invalid policy/);
  assert.throws(() => validatePolicy({ ...POLICY, provenance: { ...POLICY.provenance, sourceRef: 'main' } }), /sourceRef/);
  assert.throws(
    () => validatePolicy({ ...POLICY, vulnerabilities: { ...POLICY.vulnerabilities, blockSeverities: ['SEVERE'] } }),
    /blockSeverities/,
  );
});

test('exceptions must carry a reason and an expiry date', () => {
  const vulnerabilities = { ...POLICY.vulnerabilities, exceptions: [{ id: 'CVE-2021-23337' }] };
  assert.throws(() => validatePolicy({ ...POLICY, vulnerabilities }), /exceptions\[0\]/);
});
