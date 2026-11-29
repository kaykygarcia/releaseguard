export const DIGEST = `sha256:${'a'.repeat(64)}`;
export const OTHER_DIGEST = `sha256:${'b'.repeat(64)}`;
export const IMAGE = { ref: `ghcr.io/kaykygarcia/releaseguard-demo@${DIGEST}`, repository: 'ghcr.io/kaykygarcia/releaseguard-demo', digest: DIGEST };

export const POLICY = {
  version: 'test',
  provenance: {
    repository: 'kaykygarcia/releaseguard',
    signerWorkflow: 'kaykygarcia/releaseguard/.github/workflows/release.yml',
    sourceRef: 'refs/heads/main',
  },
  vulnerabilities: { blockSeverities: ['CRITICAL', 'HIGH'], ignoreUnfixed: false, exceptions: [] },
};

export function attestation(digest = DIGEST, certificate = {}) {
  return {
    verificationResult: {
      statement: {
        subject: [{ name: 'ghcr.io/kaykygarcia/releaseguard-demo', digest: { sha256: digest.replace('sha256:', '') } }],
        predicateType: 'https://slsa.dev/provenance/v1',
      },
      signature: {
        certificate: {
          issuer: 'https://token.actions.githubusercontent.com',
          sourceRepositoryURI: 'https://github.com/kaykygarcia/releaseguard',
          sourceRepositoryRef: 'refs/heads/main',
          sourceRepositoryDigest: 'c0ffee',
          buildSignerURI: 'https://github.com/kaykygarcia/releaseguard/.github/workflows/release.yml@refs/heads/main',
          runnerEnvironment: 'github-hosted',
          runInvocationURI: 'https://github.com/kaykygarcia/releaseguard/actions/runs/1/attempts/1',
          ...certificate,
        },
      },
    },
  };
}

export function trivyReport(digest = DIGEST, vulnerabilities = []) {
  return {
    SchemaVersion: 2,
    Metadata: { RepoDigests: [`ghcr.io/kaykygarcia/releaseguard-demo@${digest}`] },
    Results: [{ Target: 'Node.js', Type: 'node-pkg', Vulnerabilities: vulnerabilities }],
  };
}

export const LODASH_HIGH = {
  VulnerabilityID: 'CVE-2021-23337',
  PkgName: 'lodash',
  InstalledVersion: '4.17.20',
  FixedVersion: '4.17.21',
  Severity: 'HIGH',
};

export const LODASH_MEDIUM = { ...LODASH_HIGH, VulnerabilityID: 'CVE-2020-28500', Severity: 'MEDIUM' };
