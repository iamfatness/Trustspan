#!/usr/bin/env bash
set -euo pipefail

root=artifacts/release-check
baseline="$root/baseline/release-check.json"
node src/release-check.mjs --output-dir "$root/baseline"

check() {
  local name="$1" expected="$2" decision="$3" case_id="$4"
  local status=0
  node src/release-check.mjs --fixture "$name" --require-baseline --baseline "$baseline" \
    --output-dir "$root/$name" || status=$?
  test "$status" -eq "$expected"
  jq -e --arg decision "$decision" --arg case_id "$case_id" \
    '.verdict == $decision and .comparison.status == "compatible" and
      any(.rules[]; .id == $case_id and .verdict == $decision)' "$root/$name/release-check.json"
}
check reference 0 pass rotation.retry-committed-once
jq -e '.comparison.differences | length == 0' "$root/reference/release-check.json"

check retired-credential-accepted 1 fail rotation.retired-credential-denied
jq -e 'any(.comparison.differences[]; .id == "rotation.retired-credential-denied" and
  .previous.observed.status == 403 and .current.observed.status == 201 and
  .previous.observed.commits == 0 and .current.observed.commits == 1)' "$root/retired-credential-accepted/release-check.json"

check missing-origin-evidence 2 unknown https.hybrid

status=0
jq '.targetId = "different-target"' "$baseline" > "$root/incompatible.json"
node src/release-check.mjs --require-baseline --baseline "$root/incompatible.json" \
  --output-dir "$root/incompatible" || status=$?
test "$status" -eq 2
jq -e '.comparison.status == "incompatible" and .comparison.reason == "baseline-identity-mismatch"' \
  "$root/incompatible/release-check.json"
