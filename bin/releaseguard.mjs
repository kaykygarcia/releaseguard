#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { EXIT_CODES, evaluate } from '../src/gate.mjs';
import { parseImageRef } from '../src/image.mjs';
import { loadPolicy } from '../src/policy.mjs';
import { run } from '../src/run.mjs';

const USAGE = 'usage: releaseguard verify --image <registry/name@sha256:...> --policy <policy.json> [--report report.json] [--sbom sbom.cdx.json]';

async function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      image: { type: 'string' },
      policy: { type: 'string' },
      report: { type: 'string', default: 'releaseguard-report.json' },
      sbom: { type: 'string', default: 'sbom.cdx.json' },
    },
  });

  if (positionals[0] !== 'verify' || !values.image || !values.policy) {
    console.error(USAGE);
    return EXIT_CODES.ERROR;
  }

  let report;
  try {
    const image = parseImageRef(values.image);
    const { policy, sha256 } = await loadPolicy(values.policy);
    report = await evaluate({
      image,
      policy,
      policySha256: sha256,
      sbomPath: values.sbom,
      run,
      bins: {
        gh: process.env.RELEASEGUARD_GH_BIN ?? 'gh',
        trivy: process.env.RELEASEGUARD_TRIVY_BIN ?? 'trivy',
      },
    });
  } catch (error) {
    report = { schemaVersion: 1, decision: 'ERROR', image: { ref: values.image }, reasons: [error.message], evaluatedAt: new Date().toISOString() };
  }

  await writeFile(values.report, `${JSON.stringify(report, null, 2)}\n`);
  printSummary(report);
  return EXIT_CODES[report.decision];
}

function printSummary(report) {
  console.log(`${report.decision}  ${report.image.ref}`);
  for (const reason of report.reasons ?? []) console.log(`  ${reason}`);
  for (const [name, check] of Object.entries(report.checks ?? {})) {
    console.log(`  ${name}: ${check.status}${check.reasons.length ? ` - ${check.reasons.join('; ')}` : ''}`);
  }
}

process.exitCode = await main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  return EXIT_CODES.ERROR;
});
