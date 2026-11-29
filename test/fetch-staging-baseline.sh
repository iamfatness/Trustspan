#!/usr/bin/env bash
set -euo pipefail

run_id="$1"
profile="$2"
destination="$3"
case "$profile" in
  envoy-trust-chain-cutover) evidence_profile=trust-chain-cutover ;;
  upload-rotation|payment-signing-cutover) evidence_profile="$profile" ;;
  *) exit 2 ;;
esac
[[ "$run_id" =~ ^[0-9]+$ && "$run_id" != "${GITHUB_RUN_ID:-}" ]]
run=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id")
jq -e --arg repo "$GITHUB_REPOSITORY" '
  (.path | split("@")[0]) == ".github/workflows/staging-release.yml" and
  .head_repository.full_name == $repo and .event == "push" and .head_branch == "main" and
  .conclusion == "success"' <<< "$run" >/dev/null
gh run download "$run_id" --name "staging-baseline-$profile" --dir "$destination"
jq -e --arg profile "$evidence_profile" --arg commit "$(jq -r .head_sha <<< "$run")" '
  .sourceCommit == $commit and .profile == $profile and .fixture == "reference" and
  .verdict == "pass" and (.rules | length > 0) and all(.rules[]; .verdict == "pass")' \
  "$destination/release-check.json" >/dev/null
