#!/usr/bin/env bash
set -euo pipefail

run_id="$1"
destination="$2"
[[ "$run_id" =~ ^[0-9]+$ ]]
metadata="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id")"
jq -e --arg repo "$GITHUB_REPOSITORY" '
  (.path | split("@")[0]) == ".github/workflows/release-check.yml" and .head_repository.full_name == $repo and
  .event == "push" and .head_branch == "main" and .conclusion == "success"' <<< "$metadata"
gh run download "$run_id" --name trustspan-known-good --dir "$destination"
jq -e --arg commit "$(jq -r .head_sha <<< "$metadata")" '
  .sourceCommit == $commit and .fixture == "reference" and .verdict == "pass"' \
  "$destination/release-check.json"
