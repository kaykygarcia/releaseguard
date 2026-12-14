#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import pkg from '../package.json' with { type: 'json' };
import { EXIT_CODES, evaluate } from '../src/gate.mjs';
import { parseImageRef } from '../src/image.mjs';
import { loadPolicy } from '../src/policy.mjs';
import { run } from '../src/run.mjs';
import { buildVsa, checkApproval, signerRepository } from '../src/vsa.mjs';

const USAGE = `usage:
  releaseguard verify --image <registry/name@sha256:...> --policy <policy.json> [--report report.json] [--sbom sbom.cdx.json]
                      [--vsa vsa.json --verifier-id <uri> --policy-uri <uri>]
  releaseguard check  --image <registry/name@sha256:...> --attestations-repo <owner/repo> --signer <workflow uri@ref>
                      [--policy-name <name>] [--max-age-days <n>] [--output check.json]`;

const CHECK_EXIT = { ALLOW: 0, DENY: 1, ERROR: 2 };

const bins = () => ({
  gh: process.env.RELEASEGUARD_GH_BIN ?? 'gh',
  trivy: process.env.RELEASEGUARD_TRIVY_BIN ?? 'trivy',
});

async function verify(values) {
  if (!values.image || !values.policy) return usage();
  const vsaOptions = [values.vsa, values['verifier-id'], values['policy-uri']];
  if (vsaOptions.some(Boolean) && !vsaOptions.every(Boolean)) {
    console.error('--vsa needs --verifier-id and --policy-uri');
    return EXIT_CODES.ERROR;
  }

  let report;
  try {
    const image = parseImageRef(values.image);
    const { policy, sha256 } = await loadPolicy(values.policy);
    report = await evaluate({ image, policy, policySha256: sha256, sbomPath: values.sbom, run, bins: bins(), version: pkg.version });
  } catch (error) {
    report = { schemaVersion: 1, decision: 'ERROR', image: { ref: values.image }, reasons: [error.message], evaluatedAt: new Date().toISOString() };
  }

  await writeFile(values.report, `${JSON.stringify(report, null, 2)}\n`);
  if (values.vsa) {
    const vsa = buildVsa(report, { verifierId: values['verifier-id'], policyUri: values['policy-uri'] });
    if (vsa) await writeFile(values.vsa, `${JSON.stringify(vsa, null, 2)}\n`);
  }

  console.log(`${report.decision}  ${report.image.ref}`);
  for (const reason of report.reasons ?? []) console.log(`  ${reason}`);
  for (const [name, check] of Object.entries(report.checks ?? {})) {
    console.log(`  ${name}: ${check.status}${check.reasons.length ? ` - ${check.reasons.join('; ')}` : ''}`);
  }
  return EXIT_CODES[report.decision];
}

async function check(values) {
  if (!values.image || !values['attestations-repo'] || !values.signer) return usage();

  let result;
  try {
    const image = parseImageRef(values.image);
    signerRepository(values.signer);
    const maxAgeDays = values['max-age-days'] === undefined ? undefined : Number(values['max-age-days']);
    if (maxAgeDays !== undefined && !(maxAgeDays > 0)) throw new Error('--max-age-days must be a positive number');

    const verdict = await checkApproval(
      image,
      { attestationsRepo: values['attestations-repo'], signer: values.signer, policyName: values['policy-name'], maxAgeDays },
      { run, bin: bins().gh },
    );
    result = { image: image.ref, digest: image.digest, ...verdict, checkedAt: new Date().toISOString() };
  } catch (error) {
    result = { image: values.image, verdict: 'ERROR', reasons: [error.message], checkedAt: new Date().toISOString() };
  }

  if (values.output) await writeFile(values.output, `${JSON.stringify(result, null, 2)}\n`);
  console.log(`${result.verdict}  ${result.image}`);
  for (const reason of result.reasons) console.log(`  ${reason}`);
  if (result.latest) console.log(`  latest VSA: ${result.latest.result} at ${result.latest.timeVerified}`);
  return CHECK_EXIT[result.verdict];
}

function usage() {
  console.error(USAGE);
  return EXIT_CODES.ERROR;
}

async function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      image: { type: 'string' },
      policy: { type: 'string' },
      report: { type: 'string', default: 'releaseguard-report.json' },
      sbom: { type: 'string', default: 'sbom.cdx.json' },
      vsa: { type: 'string' },
      'verifier-id': { type: 'string' },
      'policy-uri': { type: 'string' },
      'attestations-repo': { type: 'string' },
      signer: { type: 'string' },
      'policy-name': { type: 'string' },
      'max-age-days': { type: 'string' },
      output: { type: 'string' },
    },
  });

  if (positionals[0] === 'verify') return verify(values);
  if (positionals[0] === 'check') return check(values);
  return usage();
}

process.exitCode = await main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  return EXIT_CODES.ERROR;
});
