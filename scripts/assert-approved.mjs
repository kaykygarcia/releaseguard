#!/usr/bin/env node
import { readFile } from 'node:fs/promises';

const [reportPath, digest] = process.argv.slice(2);
if (!reportPath || !digest) {
  console.error('usage: assert-approved.mjs <report.json> <sha256:digest>');
  process.exit(2);
}

const report = JSON.parse(await readFile(reportPath, 'utf8'));

if (report.decision !== 'APPROVED') {
  console.error(`refusing to promote: decision is ${report.decision}`);
  process.exit(1);
}
if (report.image?.digest !== digest) {
  console.error(`refusing to promote: report approved ${report.image?.digest}, promotion requested ${digest}`);
  process.exit(1);
}

console.log(`approved digest confirmed: ${digest}`);
