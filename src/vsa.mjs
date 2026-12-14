// Verification Summary Attestation (SLSA VSA v1): the gate's decision, signed and bound to the digest.
// https://slsa.dev/spec/v1.0/verification_summary

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const VSA_PREDICATE = 'https://slsa.dev/verification_summary/v1';

const ISSUER = 'https://token.actions.githubusercontent.com';
const NOT_FOUND = /no attestations? (were )?found|HTTP 404: Not Found \(\S+\/attestations\//i;
const VERIFY_FAILED = /verification failed|failed to verify/i;

// ERROR is not signed: a check that could not finish is not a verification result.
export function buildVsa(report, { verifierId, policyUri }) {
  if (report.decision !== 'APPROVED' && report.decision !== 'REJECTED') return null;
  const passed = report.decision === 'APPROVED';

  return {
    verifier: {
      id: verifierId,
      version: {
        releaseguard: report.version ?? 'unknown',
        ...withoutNulls({ gh: report.tools?.gh, trivy: report.tools?.trivy, 'trivy-db': report.tools?.trivyDb }),
      },
    },
    timeVerified: report.evaluatedAt,
    resourceUri: report.image.ref,
    policy: { uri: policyUri, digest: { sha256: report.policy.sha256 } },
    verificationResult: passed ? 'PASSED' : 'FAILED',
    verifiedLevels: passed ? ['SLSA_BUILD_LEVEL_2'] : ['FAILED'],
    slsaVersion: '1.0',
  };
}

function withoutNulls(object = {}) {
  return Object.fromEntries(Object.entries(object).filter(([, value]) => typeof value === 'string'));
}

// GitHub's attestations API only filters by the predicate types it knows, and the VSA is not one of
// them (HTTP 422). So the attestations are listed unfiltered, the VSA bundles are picked out here,
// and gh verifies those bundles: signature, certificate identity and predicate type.
export function listArgs(image, { attestationsRepo }) {
  return ['api', `repos/${attestationsRepo}/attestations/${image.digest}?per_page=100`];
}

export function vsaArgs(image, { attestationsRepo, signer, bundlePath }) {
  return [
    'attestation', 'verify', `oci://${image.ref}`,
    '--bundle', bundlePath,
    '--repo', attestationsRepo,
    '--signer-repo', signerRepository(signer),
    '--cert-oidc-issuer', ISSUER,
    '--predicate-type', VSA_PREDICATE,
    '--deny-self-hosted-runners',
    '--format', 'json',
  ];
}

export function vsaBundles(listing) {
  return (listing?.attestations ?? [])
    .map((attestation) => attestation?.bundle)
    .filter((bundle) => bundle && predicateTypeOf(bundle) === VSA_PREDICATE);
}

function predicateTypeOf(bundle) {
  try {
    return JSON.parse(Buffer.from(bundle.dsseEnvelope?.payload ?? '', 'base64').toString('utf8')).predicateType ?? null;
  } catch {
    return null;
  }
}

// "https://github.com/owner/repo/.github/workflows/gate.yml@refs/heads/main" -> "owner/repo"
export function signerRepository(signer) {
  const match = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/\.github\/workflows\/[\w.-]+\.ya?ml@\S+$/.exec(signer ?? '');
  if (!match) throw new Error(`signer must be https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@<ref>, got "${signer}"`);
  return match[1];
}

// The newest VSA from the trusted verifier wins. A later FAILED revokes an earlier PASSED.
export function evaluateVsas(results, image, { signer, policyName, maxAgeDays, now = new Date() }) {
  if (!Array.isArray(results)) return { verdict: 'ERROR', reasons: ['gh attestation output is not a JSON array'] };

  const trusted = results
    .filter((r) => r?.verificationResult?.signature?.certificate?.buildSignerURI === signer)
    .map((r) => r.verificationResult.statement)
    .filter((s) => s?.predicateType === VSA_PREDICATE)
    .filter((s) => s.subject?.some((x) => `sha256:${x?.digest?.sha256}` === image.digest))
    .filter((s) => s.predicate?.resourceUri?.endsWith(`@${image.digest}`))
    .map((s) => s.predicate)
    .sort((a, b) => Date.parse(b.timeVerified) - Date.parse(a.timeVerified));

  const ignored = results.length - trusted.length;
  if (trusted.length === 0) {
    return { verdict: 'DENY', reasons: [`no VSA from ${signer} for this digest`], ignored };
  }

  const latest = trusted[0];
  const summary = {
    result: latest.verificationResult,
    timeVerified: latest.timeVerified,
    policy: latest.policy?.uri,
    verifier: latest.verifier?.id,
  };
  const deny = (reason) => ({ verdict: 'DENY', reasons: [reason], latest: summary, history: trusted.length, ignored });

  if (latest.verificationResult !== 'PASSED') {
    const revoked = trusted.some((p) => p.verificationResult === 'PASSED');
    return deny(`${revoked ? 'revoked' : 'rejected'} by ReleaseGuard at ${latest.timeVerified}`);
  }
  if (policyName && !latest.policy?.uri?.endsWith(`/policy/${policyName}.json`)) {
    return deny(`approved under ${latest.policy?.uri}, expected policy "${policyName}"`);
  }
  if (maxAgeDays !== undefined) {
    const ageDays = (now - Date.parse(latest.timeVerified)) / 86_400_000;
    if (!(ageDays <= maxAgeDays)) return deny(`approval from ${latest.timeVerified} is older than ${maxAgeDays} day(s)`);
  }

  return { verdict: 'ALLOW', reasons: [], latest: summary, history: trusted.length, ignored };
}

export async function checkApproval(image, options, { run, bin, timeoutMs = 120_000 }) {
  const listed = await run(bin, listArgs(image, options), { timeoutMs });
  if (!listed.ok) {
    if (/HTTP 404/.test(listed.stderr)) return { verdict: 'DENY', reasons: ['no attestations found for this digest'] };
    return { verdict: 'ERROR', reasons: [`${listed.failure}: ${lastLines(listed.stderr)}`.trim()] };
  }

  let bundles;
  try {
    bundles = vsaBundles(JSON.parse(listed.stdout));
  } catch {
    return { verdict: 'ERROR', reasons: ['could not parse the attestations listing'] };
  }
  if (bundles.length === 0) return { verdict: 'DENY', reasons: ['no VSA found for this digest'] };

  const dir = await mkdtemp(join(tmpdir(), 'releaseguard-'));
  let result;
  try {
    const bundlePath = join(dir, 'vsa.jsonl');
    await writeFile(bundlePath, `${bundles.map((bundle) => JSON.stringify(bundle)).join('\n')}\n`);
    result = await run(bin, vsaArgs(image, { ...options, bundlePath }), { timeoutMs });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  if (!result.ok) {
    if (NOT_FOUND.test(result.stderr)) return { verdict: 'DENY', reasons: ['no VSA found for this digest'] };
    if (VERIFY_FAILED.test(result.stderr)) return { verdict: 'DENY', reasons: [`VSA signature did not verify: ${lastLines(result.stderr)}`] };
    return { verdict: 'ERROR', reasons: [`${result.failure}: ${lastLines(result.stderr)}`.trim()] };
  }

  try {
    return evaluateVsas(JSON.parse(result.stdout), image, options);
  } catch {
    return { verdict: 'ERROR', reasons: ['could not parse gh attestation output'] };
  }
}

function lastLines(text) {
  return text.trim().split('\n').slice(-3).join(' ');
}
