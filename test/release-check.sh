#!/usr/bin/env bash
set -euo pipefail

check() {
  local name="$1" expected="$2" decision="$3" case_id="$4"
  local status=0
  node src/release-check.mjs --fixture "$name" --output-dir "artifacts/release-check/$name" || status=$?
  test "$status" -eq "$expected"
  jq -e --arg decision "$decision" --arg case_id "$case_id" \
    '.verdict == $decision and any(.rules[]; .id == $case_id and .verdict == $decision)' \
    "artifacts/release-check/$name/release-check.json"
}
check reference 0 pass rotation.retry-committed-once
check retired-credential-accepted 1 fail rotation.retired-credential-denied
check missing-origin-evidence 2 unknown https.hybrid
