#!/usr/bin/env bash
set -euo pipefail

# Downloaded directly and checked against a pinned hash: trivy-action and setup-trivy
# tags were hijacked in March 2026 (GHSA-69fq-xp46-6x23).
VERSION=0.76.2
SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARCHIVE="trivy_${VERSION}_Linux-64bit.tar.gz"

dir="${RUNNER_TEMP:-/tmp}/trivy"
mkdir -p "$dir"
curl -fsSL -o "$dir/$ARCHIVE" "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/${ARCHIVE}"
echo "${SHA256}  $dir/$ARCHIVE" | sha256sum --check --strict
tar -xzf "$dir/$ARCHIVE" -C "$dir" trivy

echo "$dir" >> "${GITHUB_PATH:-/dev/null}"
"$dir/trivy" --version
