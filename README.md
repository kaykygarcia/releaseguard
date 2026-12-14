# ReleaseGuard

A gate for container images. Before an image is promoted or deployed, ReleaseGuard checks that it was built by the GitHub Actions workflow it claims, scans it with Trivy, generates an SBOM and decides against a versioned policy.

Since v0.2 the decision is not just an exit code. It is signed as a [SLSA Verification Summary](https://slsa.dev/spec/v1.1/verification_summary) (VSA), so whoever deploys the image can check it later without trusting the pipeline that ran before. A daily job re-scans approved images and revokes the ones that became vulnerable.

## Flow

1. The release workflow builds candidate images, pushes them to GHCR and attests their build provenance with GitHub Artifact Attestations (Sigstore).
2. The gate ([`gate.yml`](.github/workflows/gate.yml), a reusable workflow) runs `releaseguard verify` on the candidate **digest**. Tags are refused because a tag can move after the check.
3. ReleaseGuard verifies the provenance attestation and then checks the certificate fields itself: source repository, signer workflow, source ref, OIDC issuer, GitHub-hosted runner and digest.
4. Trivy scans the image and writes a CycloneDX SBOM. The scan must refer to the same digest that was verified.
5. The policy decides: `0` APPROVED, `1` REJECTED, `2` ERROR.
6. APPROVED and REJECTED are written as a VSA (`PASSED` or `FAILED`) and signed. ERROR is never signed.
7. Promotion copies only an approved digest to the release package. Deploys call `releaseguard check` and refuse a digest without a valid approval.

```bash
releaseguard verify \
  --image ghcr.io/kaykygarcia/releaseguard-demo@sha256:<digest> \
  --policy policy/policy.json \
  --report report.json --sbom sbom.cdx.json \
  --vsa vsa.json --verifier-id <workflow ref> --policy-uri <policy url>
```

## The signed decision

The VSA records the image digest, the result, the policy file (URL at the gate's commit and its SHA-256), and the versions of ReleaseGuard, `gh`, Trivy and the Trivy database used.

It is signed in the gate's own job, so the Sigstore certificate carries the gate workflow's identity (`job_workflow_ref`), not the caller's. That is why the gate is a reusable workflow: any repository can call it, but none can produce a VSA that looks like it came from `gate.yml@refs/heads/main` without going through it. A workflow that writes its own `vsa.json` and signs it shows up as a different signer and is ignored.

The verifier step runs with the OIDC token variables removed. Only the separate `attest` job can sign.

## Checking before a deploy

```bash
releaseguard check \
  --image <registry>/<name>@sha256:<digest> \
  --attestations-repo kaykygarcia/releaseguard \
  --signer https://github.com/kaykygarcia/releaseguard/.github/workflows/gate.yml@refs/heads/main \
  --policy-name academy-preview-api
```

Exit codes: `0` ALLOW, `1` DENY, `2` ERROR. The rules:

- Only VSAs whose certificate signer matches `--signer` exactly count. Everything else is listed as ignored.
- The newest trusted VSA wins. A FAILED after a PASSED means revoked; a PASSED after that reinstates it.
- `--policy-name` refuses an approval made under another policy, so an approval for the demo images cannot be used to deploy something else.
- `--max-age-days` is optional and refuses old approvals.
- No VSA found is DENY. A `gh` failure or unreadable output is ERROR, never ALLOW.

[academy-preview-api](https://github.com/kaykygarcia/academy-preview-api) runs this before every preview deploy. It also has an audit mode (`RELEASEGUARD_MODE=audit`) that logs a denial without blocking, which is how I turn it on before enforcing.

## Daily re-evaluation

An approval is only as good as the vulnerability database it was checked against. [`reevaluate.yml`](.github/workflows/reevaluate.yml) runs every day on each digest in the approved package and calls the same gate with `sign: changed`, which signs only when the verdict differs from the newest VSA. A digest that now fails gets a FAILED VSA and `check` starts denying it. Denied digests go into one issue, rewritten on every run and closed when the list is empty.

Nothing is deleted from the registry. Revoking is a newer signed statement, not a cleanup.

## Policy

[`policy/policy.json`](policy/policy.json) sets the allowed repository, signer workflow and source ref, which severities block, whether unfixed findings are ignored, and exceptions. An exception needs an `id`, a `reason` and an `expires` date. After it expires the finding blocks again.

There is one file per consumer. [`policy/academy-preview-api.json`](policy/academy-preview-api.json) expects images attested by that repository's preview workflow.

## Failure handling

- Any failed check rejects the image.
- A check that could not finish is ERROR: missing tool, timeout, network failure, malformed JSON, a scan for a different digest.
- REJECTED and ERROR stay separate so a broken pipeline is not confused with a bad image. Both stop promotion. Only REJECTED is signed.

## Scenarios

The `Negative scenarios` job runs on every release and fails if any case behaves differently from the table. Reports and logs are uploaded as `scenario-evidence`.

| Scenario | Expected |
|---|---|
| Attested image from the release workflow, no blocking findings | APPROVED, same digest in the release package |
| Attested image with a vulnerable dependency (lodash 4.17.20) | REJECTED by the vulnerability check |
| Same content pushed without an attestation | REJECTED by the provenance check |
| Reference by tag instead of digest | ERROR |
| Scanner failure | ERROR |
| Promotion with a rejected report or another digest | Refused |
| Rejected digests in the release package | Not present |
| `check` on the approved digest | ALLOW |
| `check` on the rejected digest | DENY |
| `check` on a digest that was never gated | DENY |
| `check` expecting another signer | DENY |

The vulnerable image only contains lodash's `package.json`; nothing executable was added. Findings depend on Trivy's database at scan time.

## Security decisions

- Each job gets only the permissions it needs. Only the build job and the gate's `attest` job can sign. Only the promotion job can write to the release package.
- Candidate images are never executed. Trivy reads their layers.
- Pull requests only run unit tests, without write permissions. The gate runs on pushes to `main`, manual dispatch, the daily schedule and calls from consumers.
- Third-party actions are pinned to commit SHAs. Trivy is downloaded directly and checked against a pinned SHA-256 instead of using `trivy-action` or `setup-trivy`, whose tags were hijacked in March 2026 ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
- The CLI has no npm dependencies.

## Limitations

This is a study project. These are the parts I know are weak:

- Provenance says which workflow built the image, not that the code is safe. Trivy only finds known vulnerabilities in packages it can identify. An SBOM is an inventory, not an assessment.
- Branch protection on `main` is what makes the policy and the gate trustworthy. The gate cannot stop someone with write access from changing either.
- Anyone with write access to the release package can push outside the gate. `check` catches that only where a deploy actually calls it.
- VSAs live in GitHub's attestation store, found by digest. They are not copied to the registry as OCI referrers, so a consumer needs GitHub API access to check.
- With `sign: changed`, an image that keeps passing is not re-signed, so `--max-age-days` and the daily re-evaluation do not combine well yet.
- In academy-preview-api only previews are gated; deploys from `main` are not yet. Preview images are not re-evaluated because they only live as long as a pull request.
- Single platform (`linux/amd64`), no retention policy for old candidate tags.

## Local use

`npm test` runs the tests with fake `gh` and `trivy` executables: approval, rejection, tool failures, VSA evaluation and exit codes, without network access.

For a real image, install `gh` (authenticated) and Trivy. `RELEASEGUARD_GH_BIN` and `RELEASEGUARD_TRIVY_BIN` override the executables.

## Files

- [Gate](.github/workflows/gate.yml), [release](.github/workflows/release.yml) and [re-evaluation](.github/workflows/reevaluate.yml) workflows
- [CLI](bin/releaseguard.mjs), [checks](src) and [VSA handling](src/vsa.mjs)
- [Negative scenarios](scripts/scenarios.sh)
- [Demo images](demo/Dockerfile)
