import { checkProvenance } from './provenance.mjs';
import { checkVulnerabilities } from './scan.mjs';
import { generateSbom } from './sbom.mjs';

export const EXIT_CODES = { APPROVED: 0, REJECTED: 1, ERROR: 2 };

export function decide(checks) {
  const statuses = Object.values(checks).map((c) => c.status);
  if (statuses.includes('fail')) return 'REJECTED';
  if (statuses.every((s) => s === 'pass')) return 'APPROVED';
  return 'ERROR';
}

async function toolVersions(run, bins) {
  const [gh, trivy] = await Promise.all([
    run(bins.gh, ['--version'], { timeoutMs: 10_000 }),
    run(bins.trivy, ['--version', '--format', 'json'], { timeoutMs: 10_000 }),
  ]);
  let trivyInfo = {};
  try {
    trivyInfo = JSON.parse(trivy.stdout);
  } catch {}
  return {
    gh: gh.ok ? (/gh version (\S+)/.exec(gh.stdout)?.[1] ?? null) : null,
    trivy: trivy.ok ? (trivyInfo.Version ?? null) : null,
    // The same digest can pass today and fail tomorrow: the database snapshot explains why.
    trivyDb: trivy.ok ? (trivyInfo.VulnerabilityDB?.UpdatedAt ?? null) : null,
  };
}

export async function evaluate({ image, policy, policySha256, sbomPath, run, bins, version = null, now = new Date() }) {
  // Trivy runs sequentially: concurrent runs contend for the same cache lock.
  const trivyChecks = async () => {
    const vulnerabilities = await checkVulnerabilities(image, policy, { run, bin: bins.trivy, timeoutMs: 660_000, now });
    const sbom = await generateSbom(image, sbomPath, { run, bin: bins.trivy, timeoutMs: 660_000 });
    return { vulnerabilities, sbom };
  };
  const [provenance, { vulnerabilities, sbom }] = await Promise.all([
    checkProvenance(image, policy, { run, bin: bins.gh, timeoutMs: 120_000 }),
    trivyChecks(),
  ]);
  // After the scans, so the database Trivy reports is the one it just used.
  const tools = await toolVersions(run, bins);
  const checks = { provenance, vulnerabilities, sbom };

  return {
    schemaVersion: 1,
    version,
    decision: decide(checks),
    image,
    policy: { version: policy.version, sha256: policySha256 },
    checks,
    tools,
    evaluatedAt: now.toISOString(),
  };
}
