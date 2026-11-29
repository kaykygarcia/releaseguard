const ISSUER = 'https://token.actions.githubusercontent.com';
const SLSA_PROVENANCE = 'https://slsa.dev/provenance/v1';
const REJECTION = /no attestations? (were )?found|HTTP 404: Not Found \(\S+\/attestations\/|verification failed|failed to verify|policy/i;

export function provenanceArgs(image, policy) {
  const { repository, signerWorkflow, sourceRef } = policy.provenance;
  return [
    'attestation', 'verify', `oci://${image.ref}`,
    '--repo', repository,
    '--signer-workflow', signerWorkflow,
    '--source-ref', sourceRef,
    '--cert-oidc-issuer', ISSUER,
    '--predicate-type', SLSA_PROVENANCE,
    '--deny-self-hosted-runners',
    '--format', 'json',
  ];
}

export function evaluateProvenance(results, image, policy) {
  if (!Array.isArray(results)) {
    return { status: 'error', reasons: ['gh attestation output is not a JSON array'] };
  }

  const { repository, signerWorkflow, sourceRef } = policy.provenance;
  const expected = {
    issuer: ISSUER,
    sourceRepositoryURI: `https://github.com/${repository}`,
    sourceRepositoryRef: sourceRef,
    runnerEnvironment: 'github-hosted',
  };
  const signerPrefix = `https://github.com/${signerWorkflow}@`;
  const reasons = [];

  for (const result of results) {
    const statement = result?.verificationResult?.statement;
    const cert = result?.verificationResult?.signature?.certificate ?? {};

    const coversDigest = statement?.subject?.some((s) => `sha256:${s?.digest?.sha256}` === image.digest);
    if (!coversDigest) {
      reasons.push('attestation subject does not match the image digest');
      continue;
    }
    if (statement.predicateType !== SLSA_PROVENANCE) {
      reasons.push(`unexpected predicate type ${statement.predicateType}`);
      continue;
    }

    const mismatches = Object.entries(expected)
      .filter(([field, value]) => cert[field] !== value)
      .map(([field, value]) => `${field} is "${cert[field]}", expected "${value}"`);
    if (!cert.buildSignerURI?.startsWith(signerPrefix)) {
      mismatches.push(`buildSignerURI is "${cert.buildSignerURI}", expected ${signerPrefix}<ref>`);
    }
    if (mismatches.length > 0) {
      reasons.push(...mismatches);
      continue;
    }

    return {
      status: 'pass',
      reasons: [],
      identity: {
        sourceRepository: cert.sourceRepositoryURI,
        sourceRef: cert.sourceRepositoryRef,
        sourceCommit: cert.sourceRepositoryDigest,
        signerWorkflow: cert.buildSignerURI,
        runnerEnvironment: cert.runnerEnvironment,
        runInvocation: cert.runInvocationURI,
      },
    };
  }

  return { status: 'fail', reasons: reasons.length > 0 ? reasons : ['no verified attestation returned'] };
}

export async function checkProvenance(image, policy, { run, bin, timeoutMs }) {
  const result = await run(bin, provenanceArgs(image, policy), { timeoutMs });

  if (!result.ok) {
    const detail = result.stderr.trim().split('\n').slice(-3).join(' ');
    const status = REJECTION.test(result.stderr) ? 'fail' : 'error';
    return { status, reasons: [`${result.failure}: ${detail}`.trim()] };
  }

  try {
    return evaluateProvenance(JSON.parse(result.stdout), image, policy);
  } catch {
    return { status: 'error', reasons: ['could not parse gh attestation output'] };
  }
}
