import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export async function loadPolicy(path) {
  const raw = await readFile(path, 'utf8');
  const policy = JSON.parse(raw);
  validatePolicy(policy);
  return { policy, sha256: createHash('sha256').update(raw).digest('hex') };
}

export function validatePolicy(policy) {
  const problems = [];
  const text = (value) => typeof value === 'string' && value.length > 0;

  if (!text(policy?.version)) problems.push('version is required');

  const provenance = policy?.provenance;
  if (!/^[\w.-]+\/[\w.-]+$/.test(provenance?.repository ?? '')) problems.push('provenance.repository must be owner/repo');
  if (!/^[\w.-]+\/[\w.-]+\/\.github\/workflows\/[\w.-]+\.ya?ml$/.test(provenance?.signerWorkflow ?? '')) {
    problems.push('provenance.signerWorkflow must be owner/repo/.github/workflows/<file>.yml');
  }
  if (!/^refs\/(heads|tags)\/.+/.test(provenance?.sourceRef ?? '')) problems.push('provenance.sourceRef must be a full git ref');

  const vulnerabilities = policy?.vulnerabilities;
  const block = vulnerabilities?.blockSeverities;
  if (!Array.isArray(block) || block.length === 0 || !block.every((s) => SEVERITIES.includes(s))) {
    problems.push(`vulnerabilities.blockSeverities must list values from ${SEVERITIES.join(', ')}`);
  }
  if (typeof vulnerabilities?.ignoreUnfixed !== 'boolean') problems.push('vulnerabilities.ignoreUnfixed must be a boolean');

  const exceptions = vulnerabilities?.exceptions;
  if (!Array.isArray(exceptions)) {
    problems.push('vulnerabilities.exceptions must be an array');
  } else {
    exceptions.forEach((e, i) => {
      if (!text(e?.id) || !text(e?.reason) || !DATE.test(e?.expires ?? '')) {
        problems.push(`vulnerabilities.exceptions[${i}] needs id, reason and expires (YYYY-MM-DD)`);
      }
    });
  }

  if (problems.length > 0) throw new Error(`invalid policy: ${problems.join('; ')}`);
}
