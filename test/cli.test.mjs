import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { DIGEST, OTHER_DIGEST } from './helpers.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const fakeTools = join(root, 'test/fixtures/fake-tools');
const IMAGE = `ghcr.io/kaykygarcia/releaseguard-demo@${DIGEST}`;

function exec(file, args, env = {}) {
  return new Promise((resolve) => {
    execFile(file, args, { env: { ...process.env, ...env } }, (error, stdout, stderr) => {
      resolve({ code: error ? error.code : 0, stdout, stderr });
    });
  });
}

async function verify({ image = IMAGE, gh = 'pass', trivy = 'clean', trivyBin = join(fakeTools, 'trivy') } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'releaseguard-'));
  const reportPath = join(dir, 'report.json');
  const result = await exec(
    process.execPath,
    [join(root, 'bin/releaseguard.mjs'), 'verify', '--image', image, '--policy', join(root, 'policy/policy.json'),
      '--report', reportPath, '--sbom', join(dir, 'sbom.cdx.json')],
    { RELEASEGUARD_GH_BIN: join(fakeTools, 'gh'), RELEASEGUARD_TRIVY_BIN: trivyBin, FAKE_GH: gh, FAKE_TRIVY: trivy },
  );
  return { ...result, reportPath, report: JSON.parse(await readFile(reportPath, 'utf8')) };
}

test('exit 0 and a complete report when every check passes', async () => {
  const { code, report } = await verify();
  assert.equal(code, 0);
  assert.equal(report.decision, 'APPROVED');
  assert.equal(report.image.digest, DIGEST);
  assert.equal(report.checks.sbom.components, 1);
  assert.match(report.policy.sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(report.tools, { gh: '0.0.0-fake', trivy: '0.0.0-fake' });
});

test('exit 1 for missing provenance or a blocking vulnerability', async () => {
  const unattested = await verify({ gh: 'reject' });
  assert.equal(unattested.code, 1);
  assert.equal(unattested.report.checks.provenance.status, 'fail');

  const vulnerable = await verify({ trivy: 'vulnerable' });
  assert.equal(vulnerable.code, 1);
  assert.equal(vulnerable.report.checks.vulnerabilities.blocking[0].id, 'CVE-2021-23337');
});

test('exit 2 when a tool fails, returns garbage or is missing', async () => {
  for (const options of [{ gh: 'error' }, { trivy: 'error' }, { trivy: 'badjson' }, { trivyBin: '/nonexistent/trivy' }]) {
    const { code, report } = await verify(options);
    assert.equal(code, 2, JSON.stringify(options));
    assert.equal(report.decision, 'ERROR');
  }
});

test('exit 2 for a tag reference', async () => {
  const { code, report } = await verify({ image: 'ghcr.io/kaykygarcia/releaseguard-demo:latest' });
  assert.equal(code, 2);
  assert.match(report.reasons[0], /digest/);
});

test('promotion is refused for rejected reports and for a different digest', async () => {
  const assertApproved = (reportPath, digest) => exec(process.execPath, [join(root, 'scripts/assert-approved.mjs'), reportPath, digest]);

  const approved = await verify();
  assert.equal((await assertApproved(approved.reportPath, DIGEST)).code, 0);
  assert.equal((await assertApproved(approved.reportPath, OTHER_DIGEST)).code, 1);

  const rejected = await verify({ trivy: 'vulnerable' });
  assert.equal((await assertApproved(rejected.reportPath, DIGEST)).code, 1);
});
