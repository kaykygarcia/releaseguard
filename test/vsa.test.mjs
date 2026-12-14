import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildVsa, checkApproval, evaluateVsas, listArgs, signerRepository, vsaArgs, vsaBundles } from '../src/vsa.mjs';
import { DIGEST, GATE_SIGNER, IMAGE, OTHER_DIGEST, vsa } from './helpers.mjs';

const OPTIONS = { attestationsRepo: 'kaykygarcia/releaseguard', signer: GATE_SIGNER };
const REPORT = {
  version: '0.2.0',
  decision: 'APPROVED',
  image: IMAGE,
  policy: { version: '1', sha256: 'f'.repeat(64) },
  tools: { gh: '2.89.0', trivy: '0.76.2' },
  evaluatedAt: '2026-12-14T10:00:00.000Z',
};
const BUILD = { verifierId: GATE_SIGNER, policyUri: 'https://github.com/kaykygarcia/releaseguard/blob/c0ffee/policy/policy.json' };

test('an approval becomes a PASSED VSA bound to the digest and the policy hash', () => {
  const predicate = buildVsa(REPORT, BUILD);
  assert.equal(predicate.verificationResult, 'PASSED');
  assert.deepEqual(predicate.verifiedLevels, ['SLSA_BUILD_LEVEL_2']);
  assert.equal(predicate.resourceUri, IMAGE.ref);
  assert.equal(predicate.policy.digest.sha256, 'f'.repeat(64));
  assert.equal(predicate.verifier.id, GATE_SIGNER);
  assert.deepEqual(predicate.verifier.version, { releaseguard: '0.2.0', gh: '2.89.0', trivy: '0.76.2' });
});

test('a rejection is signed as FAILED, an error is not signed at all', () => {
  const failed = buildVsa({ ...REPORT, decision: 'REJECTED' }, BUILD);
  assert.equal(failed.verificationResult, 'FAILED');
  assert.deepEqual(failed.verifiedLevels, ['FAILED']);
  assert.equal(buildVsa({ ...REPORT, decision: 'ERROR' }, BUILD), null);
});

test('only the trusted signer counts, and the newest VSA wins', () => {
  assert.equal(evaluateVsas([vsa()], IMAGE, OPTIONS).verdict, 'ALLOW');

  const forged = vsa(DIGEST, { signer: 'https://github.com/kaykygarcia/releaseguard/.github/workflows/gate.yml@refs/heads/feature' });
  const result = evaluateVsas([forged], IMAGE, OPTIONS);
  assert.equal(result.verdict, 'DENY');
  assert.equal(result.ignored, 1);

  const revoked = evaluateVsas([vsa(), vsa(DIGEST, { result: 'FAILED', timeVerified: '2026-12-15T10:00:00.000Z' })], IMAGE, OPTIONS);
  assert.equal(revoked.verdict, 'DENY');
  assert.match(revoked.reasons[0], /revoked/);

  const reinstated = [vsa(DIGEST, { result: 'FAILED' }), vsa(DIGEST, { timeVerified: '2026-12-16T10:00:00.000Z' })];
  assert.equal(evaluateVsas(reinstated, IMAGE, OPTIONS).verdict, 'ALLOW');
});

test('a VSA for another digest does not approve this one', () => {
  assert.equal(evaluateVsas([vsa(OTHER_DIGEST)], IMAGE, OPTIONS).verdict, 'DENY');
});

test('policy name and maximum age are enforced when requested', () => {
  assert.equal(evaluateVsas([vsa()], IMAGE, { ...OPTIONS, policyName: 'policy' }).verdict, 'ALLOW');
  assert.equal(evaluateVsas([vsa()], IMAGE, { ...OPTIONS, policyName: 'academy-preview-api' }).verdict, 'DENY');

  const now = new Date('2026-12-20T10:00:00.000Z');
  assert.equal(evaluateVsas([vsa()], IMAGE, { ...OPTIONS, maxAgeDays: 7, now }).verdict, 'ALLOW');
  assert.equal(evaluateVsas([vsa()], IMAGE, { ...OPTIONS, maxAgeDays: 3, now }).verdict, 'DENY');
});

test('gh lists attestations unfiltered and verifies only the VSA bundles', () => {
  assert.deepEqual(listArgs(IMAGE, OPTIONS), ['api', `repos/kaykygarcia/releaseguard/attestations/${IMAGE.digest}?per_page=100`]);

  const args = vsaArgs(IMAGE, { ...OPTIONS, bundlePath: '/tmp/vsa.jsonl' });
  assert.deepEqual(args.slice(args.indexOf('--signer-repo'), args.indexOf('--signer-repo') + 2), ['--signer-repo', 'kaykygarcia/releaseguard']);
  assert.deepEqual(args.slice(args.indexOf('--bundle'), args.indexOf('--bundle') + 2), ['--bundle', '/tmp/vsa.jsonl']);
  assert.ok(args.includes('https://slsa.dev/verification_summary/v1'));
  assert.equal(signerRepository(GATE_SIGNER), 'kaykygarcia/releaseguard');
  assert.throws(() => signerRepository('kaykygarcia/releaseguard'));

  const encode = (predicateType) => ({ bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify({ predicateType })).toString('base64') } } });
  const listing = { attestations: [encode('https://slsa.dev/provenance/v1'), encode('https://slsa.dev/verification_summary/v1'), { bundle: null }] };
  assert.equal(vsaBundles(listing).length, 1);
});

test('a missing VSA denies, a broken lookup is an error', async () => {
  const fakeRun = (listing) => async (_bin, args) => {
    if (args[0] !== 'api') return { ok: true, stdout: JSON.stringify([vsa()]), stderr: '' };
    return listing;
  };
  const options = (listing) => ({ run: fakeRun(listing), bin: 'gh' });
  const failed = (stderr) => ({ ok: false, failure: 'gh exited with code 1', stdout: '', stderr });
  const listed = (attestations) => ({ ok: true, stdout: JSON.stringify({ attestations }), stderr: '' });
  const vsaBundle = { bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify(vsa().verificationResult.statement)).toString('base64') } } };

  assert.equal((await checkApproval(IMAGE, OPTIONS, options(failed('gh: Not Found (HTTP 404)')))).verdict, 'DENY');
  assert.equal((await checkApproval(IMAGE, OPTIONS, options(listed([])))).verdict, 'DENY');
  assert.equal((await checkApproval(IMAGE, OPTIONS, options(failed('dial tcp: i/o timeout')))).verdict, 'ERROR');
  assert.equal((await checkApproval(IMAGE, OPTIONS, options({ ok: true, stdout: 'not json', stderr: '' }))).verdict, 'ERROR');
  assert.equal((await checkApproval(IMAGE, OPTIONS, options(listed([vsaBundle])))).verdict, 'ALLOW');
});
