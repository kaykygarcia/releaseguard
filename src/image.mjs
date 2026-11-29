const DIGEST_REF = /^([a-z0-9.-]+(?::\d+)?(?:\/[a-z0-9._-]+)+)@(sha256:[a-f0-9]{64})$/;

export function parseImageRef(ref) {
  const match = DIGEST_REF.exec(ref ?? '');
  if (!match) {
    throw new Error(`image must be referenced by digest (registry/name@sha256:<64 hex>), got "${ref}"`);
  }
  return { ref, repository: match[1], digest: match[2] };
}
