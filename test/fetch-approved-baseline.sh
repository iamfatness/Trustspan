#!/usr/bin/env bash
set -euo pipefail

run_id="$1"
destination="$2"
profile="${3:-upload-rotation}"
case "$profile" in
  upload-rotation) artifact=trustspan-known-good ;;
  trust-chain-cutover) artifact=trustspan-cutover-known-good ;;
  *) exit 2 ;;
esac
[[ "$run_id" =~ ^[0-9]+$ ]]
metadata="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id")"
jq -e --arg repo "$GITHUB_REPOSITORY" '
  (.path | split("@")[0]) == ".github/workflows/release-check.yml" and .head_repository.full_name == $repo and
  .event == "push" and .head_branch == "main" and .conclusion == "success"' <<< "$metadata"
gh run download "$run_id" --name "$artifact" --dir "$destination"
jq -e --arg profile "$profile" --arg commit "$(jq -r .head_sha <<< "$metadata")" '
  .sourceCommit == $commit and .profile == $profile and .fixture == "reference" and .verdict == "pass"' \
  "$destination/release-check.json"
