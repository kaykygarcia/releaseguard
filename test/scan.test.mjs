import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluateScan } from '../src/scan.mjs';
import { IMAGE, LODASH_HIGH, LODASH_MEDIUM, OTHER_DIGEST, POLICY, trivyReport } from './helpers.mjs';

const NOW = new Date('2026-11-28T12:00:00Z');
const withVulnerabilityPolicy = (changes) => ({ ...POLICY, vulnerabilities: { ...POLICY.vulnerabilities, ...changes } });

test('passes a clean image and counts non-blocking findings', () => {
  const result = evaluateScan(trivyReport(undefined, [LODASH_MEDIUM]), IMAGE, POLICY, NOW);
  assert.equal(result.status, 'pass');
  assert.deepEqual(result.counts, { MEDIUM: 1 });
});

test('fails on a blocking severity', () => {
  const result = evaluateScan(trivyReport(undefined, [LODASH_HIGH, LODASH_MEDIUM]), IMAGE, POLICY, NOW);
  assert.equal(result.status, 'fail');
  assert.equal(result.blocking[0].id, 'CVE-2021-23337');
});

test('errors when the report is about another digest', () => {
  assert.equal(evaluateScan(trivyReport(OTHER_DIGEST), IMAGE, POLICY, NOW).status, 'error');
  assert.equal(evaluateScan({}, IMAGE, POLICY, NOW).status, 'error');
});

test('an active exception suppresses a finding until it expires', () => {
  const exception = { id: 'CVE-2021-23337', reason: 'not reachable in this image', expires: '2026-11-30' };
  const policy = withVulnerabilityPolicy({ exceptions: [exception] });
  const report = trivyReport(undefined, [LODASH_HIGH]);

  const active = evaluateScan(report, IMAGE, policy, NOW);
  assert.equal(active.status, 'pass');
  assert.equal(active.excepted.length, 1);

  assert.equal(evaluateScan(report, IMAGE, policy, new Date('2026-12-01T00:00:00Z')).status, 'fail');
});

test('ignoreUnfixed only skips findings without a fix', () => {
  const unfixed = { ...LODASH_HIGH, FixedVersion: undefined };
  const policy = withVulnerabilityPolicy({ ignoreUnfixed: true });
  assert.equal(evaluateScan(trivyReport(undefined, [unfixed]), IMAGE, policy, NOW).status, 'pass');
  assert.equal(evaluateScan(trivyReport(undefined, [LODASH_HIGH]), IMAGE, policy, NOW).status, 'fail');
});
