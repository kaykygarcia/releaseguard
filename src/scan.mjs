const MAX_LISTED = 50;

export function scanArgs(image) {
  return ['image', '--quiet', '--scanners', 'vuln', '--format', 'json', '--timeout', '10m', image.ref];
}

function activeException(exceptions, id, now) {
  return exceptions.find((e) => e.id === id && now <= new Date(`${e.expires}T23:59:59Z`));
}

export function evaluateScan(report, image, policy, now = new Date()) {
  const digests = report?.Metadata?.RepoDigests;
  if (!Array.isArray(digests) || !digests.some((d) => d.endsWith(`@${image.digest}`))) {
    return { status: 'error', reasons: ['scan report does not reference the evaluated digest'] };
  }
  if (report.Results !== undefined && !Array.isArray(report.Results)) {
    return { status: 'error', reasons: ['scan report has an unexpected format'] };
  }

  const { blockSeverities, ignoreUnfixed, exceptions } = policy.vulnerabilities;
  const counts = {};
  const blocking = [];
  const excepted = [];

  for (const target of report.Results ?? []) {
    for (const v of target.Vulnerabilities ?? []) {
      counts[v.Severity] = (counts[v.Severity] ?? 0) + 1;
      if (!blockSeverities.includes(v.Severity)) continue;
      if (ignoreUnfixed && !v.FixedVersion) continue;

      const finding = {
        id: v.VulnerabilityID,
        severity: v.Severity,
        package: v.PkgName,
        installed: v.InstalledVersion,
        fixed: v.FixedVersion ?? null,
        target: target.Target,
      };
      const exception = activeException(exceptions, v.VulnerabilityID, now);
      if (exception) excepted.push({ ...finding, reason: exception.reason, expires: exception.expires });
      else blocking.push(finding);
    }
  }

  return {
    status: blocking.length > 0 ? 'fail' : 'pass',
    reasons: blocking.length > 0 ? [`${blocking.length} finding(s) at ${blockSeverities.join('/')} severity`] : [],
    counts,
    blocking: blocking.slice(0, MAX_LISTED),
    excepted,
  };
}

export async function checkVulnerabilities(image, policy, { run, bin, timeoutMs, now }) {
  const result = await run(bin, scanArgs(image), { timeoutMs });
  if (!result.ok) return { status: 'error', reasons: [`${result.failure}: ${result.stderr.trim().slice(-300)}`.trim()] };

  try {
    return evaluateScan(JSON.parse(result.stdout), image, policy, now);
  } catch {
    return { status: 'error', reasons: ['could not parse trivy output'] };
  }
}
