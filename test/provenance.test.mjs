import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkProvenance, evaluateProvenance } from '../src/provenance.mjs';
import { IMAGE, OTHER_DIGEST, POLICY, attestation } from './helpers.mjs';

test('passes for the authorized repository, workflow and ref', () => {
  const result = evaluateProvenance([attestation()], IMAGE, POLICY);
  assert.equal(result.status, 'pass');
  assert.equal(result.identity.sourceCommit, 'c0ffee');
});

test('fails when the attestation covers another digest', () => {
  assert.equal(evaluateProvenance([attestation(OTHER_DIGEST)], IMAGE, POLICY).status, 'fail');
});

test('fails for a valid signature from the wrong identity', () => {
  const cases = [
    { sourceRepositoryURI: 'https://github.com/someone/fork' },
    { buildSignerURI: 'https://github.com/kaykygarcia/releaseguard/.github/workflows/ci.yml@refs/heads/main' },
    { sourceRepositoryRef: 'refs/heads/feature' },
    { runnerEnvironment: 'self-hosted' },
    { issuer: 'https://example.com' },
  ];
  for (const certificate of cases) {
    const result = evaluateProvenance([attestation(undefined, certificate)], IMAGE, POLICY);
    assert.equal(result.status, 'fail', JSON.stringify(certificate));
  }
});

test('fails when nothing was verified and errors on malformed output', () => {
  assert.equal(evaluateProvenance([], IMAGE, POLICY).status, 'fail');
  assert.equal(evaluateProvenance({}, IMAGE, POLICY).status, 'error');
});

test('distinguishes a rejected verification from a tool failure', async () => {
  const fakeRun = (stderr) => async () => ({ ok: false, failure: 'gh exited with code 1', stdout: '', stderr });
  const options = (stderr) => ({ run: fakeRun(stderr), bin: 'gh', timeoutMs: 1000 });

  assert.equal((await checkProvenance(IMAGE, POLICY, options('Error: no attestations found'))).status, 'fail');
  const notFound = 'Error: HTTP 404: Not Found (https://api.github.com/repos/kaykygarcia/releaseguard/attestations/sha256:abc?per_page=30)';
  assert.equal((await checkProvenance(IMAGE, POLICY, options(notFound))).status, 'fail');
  assert.equal((await checkProvenance(IMAGE, POLICY, options('Error: HTTP 404: Not Found (https://ghcr.io/v2/x/manifests/y)'))).status, 'error');
  assert.equal((await checkProvenance(IMAGE, POLICY, options('dial tcp: i/o timeout'))).status, 'error');
});
