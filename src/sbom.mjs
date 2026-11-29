import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

export async function generateSbom(image, path, { run, bin, timeoutMs }) {
  const args = ['image', '--quiet', '--format', 'cyclonedx', '--output', path, '--timeout', '10m', image.ref];
  const result = await run(bin, args, { timeoutMs });
  if (!result.ok) return { status: 'error', reasons: [`${result.failure}: ${result.stderr.trim().slice(-300)}`.trim()] };

  try {
    const raw = await readFile(path);
    const sbom = JSON.parse(raw);
    if (sbom.bomFormat !== 'CycloneDX') throw new Error('not CycloneDX');
    return {
      status: 'pass',
      reasons: [],
      path,
      format: `CycloneDX ${sbom.specVersion}`,
      components: sbom.components?.length ?? 0,
      sha256: createHash('sha256').update(raw).digest('hex'),
    };
  } catch {
    return { status: 'error', reasons: ['SBOM was not written or is not valid CycloneDX JSON'] };
  }
}
