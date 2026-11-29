#!/usr/bin/env bash
set -euo pipefail

: "${CANDIDATE:?}" "${APPROVED:?}" "${GOOD:?}" "${VULNERABLE:?}" "${UNATTESTED:?}" "${GITHUB_SHA:?}"

mkdir -p evidence
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
printf '| Scenario | Expected | Exit code | Result |\n|---|---|---|---|\n' >> "$summary"
failures=0

expect() {
  local name=$1 expected=$2
  shift 2
  set +e
  "$@" > "evidence/$name.log" 2>&1
  local code=$?
  set -e
  local result=ok
  if [ "$code" -ne "$expected" ]; then
    result=UNEXPECTED
    failures=$((failures + 1))
  fi
  printf '| %s | %s | %s | %s |\n' "$name" "$expected" "$code" "$result" >> "$summary"
  cat "evidence/$name.log"
}

gate() {
  local name=$1 image=$2
  node bin/releaseguard.mjs verify --image "$image" --policy policy/policy.json \
    --report "evidence/$name.json" --sbom "evidence/$name.cdx.json"
}

absent_from_approved() {
  local output
  if output=$(skopeo inspect --raw "docker://$APPROVED@$1" 2>&1); then
    return 1
  fi
  grep -qiE 'manifest unknown|not found' <<< "$output"
}

check_reason() {
  local report=$1 check=$2
  test "$(jq -r ".checks.$check.status" "$report")" = fail
}

expect approved-candidate 0 gate good "$CANDIDATE@$GOOD"
expect vulnerable-image 1 gate vulnerable "$CANDIDATE@$VULNERABLE"
expect vulnerable-rejected-by-scan 0 check_reason evidence/vulnerable.json vulnerabilities
expect unattested-image 1 gate unattested "$CANDIDATE@$UNATTESTED"
expect unattested-rejected-by-provenance 0 check_reason evidence/unattested.json provenance
expect tag-reference 2 gate tag "$CANDIDATE:good-$GITHUB_SHA"
expect scanner-failure 2 env RELEASEGUARD_TRIVY_BIN=/bin/false node bin/releaseguard.mjs verify \
  --image "$CANDIDATE@$GOOD" --policy policy/policy.json --report evidence/scanner-failure.json --sbom evidence/scanner-failure.cdx.json

expect promote-rejected-report 1 node scripts/assert-approved.mjs evidence/vulnerable.json "$VULNERABLE"
expect promote-swapped-digest 1 node scripts/assert-approved.mjs evidence/good.json "$VULNERABLE"

expect approved-registry-has-good 0 test "$(skopeo inspect --format '{{.Digest}}' "docker://$APPROVED:${GITHUB_SHA::12}")" = "$GOOD"
expect approved-registry-lacks-vulnerable 0 absent_from_approved "$VULNERABLE"
expect approved-registry-lacks-unattested 0 absent_from_approved "$UNATTESTED"

if [ "$failures" -gt 0 ]; then
  echo "$failures scenario(s) did not behave as expected"
  exit 1
fi
