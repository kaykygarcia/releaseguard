# ReleaseGuard

A security gate for OCI container images. Before an image is promoted, ReleaseGuard checks that it was built by an authorized GitHub Actions workflow, scans it for known vulnerabilities, generates an SBOM and evaluates the results against a versioned policy. Only an approved digest is copied to the release registry.

## How it works

1. The release workflow builds candidate images, pushes them to GHCR and creates a signed build provenance attestation for each attested image using GitHub Artifact Attestations (Sigstore).
2. The gate job runs `releaseguard verify` against the candidate **digest**. Tags are refused because a tag can be moved after a check.
3. ReleaseGuard verifies the attestation with `gh attestation verify` and then checks the certificate identity itself: source repository, signer workflow, source ref, OIDC issuer, GitHub-hosted runner and the attested digest.
4. Trivy scans the image and generates a CycloneDX SBOM. The scan result must reference the same digest that was verified.
5. The policy decides. The report is written to `report.json` and the exit code is `0` (APPROVED), `1` (REJECTED) or `2` (ERROR).
6. A separate promotion job, which is the only job with write access to the release package, checks that the report approved this exact digest, copies it with `skopeo copy --preserve-digests` and confirms the digest at the destination.

```bash
releaseguard verify \
  --image ghcr.io/kaykygarcia/releaseguard-demo@sha256:<digest> \
  --policy policy/policy.json \
  --report report.json \
  --sbom sbom.cdx.json
```

## Policy

[`policy/policy.json`](policy/policy.json) defines the allowed repository, signer workflow and source ref, the severities that block a release, whether unfixed findings are ignored, and vulnerability exceptions. An exception requires an `id`, a `reason` and an `expires` date; once it expires the finding blocks again.

The report records the policy version and the SHA-256 of the policy file, so a decision can be traced to the exact rules that produced it.

## Decisions and failure handling

- Any failed check rejects the image.
- A check that could not finish is an error, not an approval: missing tool, timeout, network failure, malformed JSON, or a scan report that refers to a different digest.
- REJECTED and ERROR are kept separate so a broken pipeline is not confused with a bad image. Both stop promotion.

## Scenarios

The `Negative scenarios` job runs on every release and fails if any case behaves differently from the table. Its reports and logs are uploaded as the `scenario-evidence` artifact.

| Scenario | Expected |
|---|---|
| Attested image from the release workflow, no blocking findings | APPROVED, same digest found in the release package |
| Attested image with a vulnerable dependency (lodash 4.17.20) | REJECTED by the vulnerability check |
| Same content pushed without an attestation | REJECTED by the provenance check |
| Reference by tag instead of digest | ERROR |
| Scanner failure | ERROR |
| Promotion with a rejected report, or with a digest other than the approved one | Refused |
| Rejected digests in the release package | Not present |

The vulnerable image only contains lodash's `package.json`; nothing executable was added. Findings depend on Trivy's vulnerability database at scan time.

## Security decisions

- Each job gets only the permissions it needs. Only the build job can request an OIDC token and write attestations; only the promotion job can write to the release package; the gate has read access.
- Candidate images are never executed. Trivy reads their layers.
- The gate runs on pushes to `main` and manual dispatch, never on pull requests. Pull requests only run unit tests without write permissions.
- Third-party actions are pinned to commit SHAs. Trivy is downloaded directly and checked against a pinned SHA-256 instead of using `trivy-action` or `setup-trivy`, whose tags were hijacked in March 2026 ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
- The CLI has no npm dependencies.

## Limitations

This is a learning project. Provenance shows which workflow built an image, not that the code it built is safe. A vulnerability scan only finds known vulnerabilities in packages Trivy can identify, and an SBOM is an inventory, not a security assessment.

The gate does not control who can push to `main` or change the policy: branch protection is what makes the policy trustworthy. Anyone with write access to the release package outside this workflow can bypass the gate. Promotion copies the image only; attestations and signatures are not copied to the release package. Images are single-platform (`linux/amd64`) and there is no retention policy for old candidate tags.

The release target is GHCR. Promotion to Amazon ECR through AWS OIDC is planned as the next step.

## Local use

Run the tests with `npm test`. They use fake `gh` and `trivy` executables to cover approval, rejection, tool failures and exit codes without network access.

To check a real image, install `gh` (authenticated) and Trivy, then run the command above. `RELEASEGUARD_GH_BIN` and `RELEASEGUARD_TRIVY_BIN` override the executables.

## Implementation references

- [Release workflow](.github/workflows/release.yml)
- [CLI](bin/releaseguard.mjs) and [checks](src)
- [Negative scenarios](scripts/scenarios.sh)
- [Demo images](demo/Dockerfile)
