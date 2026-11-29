#!/usr/bin/env bash
set -euo pipefail
profile="$1"
out="$2"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$out"
case "$profile" in
  upload-rotation) policy=policies/upload-rotation.v1.json; failure=retired-credential-accepted ;;
  payment-signing) policy=policies/payment-signing-cutover.v1.json; failure=retired-key-accepted ;;
  *) exit 2 ;;
esac
source_commit="${GITHUB_SHA:-$(git rev-parse HEAD)}"
node test/operator-setup.mjs prepare "$scratch" operator-runner "$profile" "$policy"
collect() {
  local name="$1" phase="$2" fixture="$3"
  shift 3
  local args=(--policy "$policy" --fixture "$fixture" --source-commit "$source_commit")
  revision=$(node src/operator-native.mjs "${args[@]}" --show-revision)
  local adapter=(--adapter "$(command -v node)" --adapter-arg "$PWD/src/operator-native.mjs")
  for arg in "${args[@]}" "$@"; do adapter+=("--adapter-arg=$arg"); done
  node src/operator-stage.mjs collect --manifest "$scratch/target.json" --policy "$policy" --source-commit "$source_commit" \
    --revision "$revision" --phase "$phase" --key "$scratch/publisher.key" --out "$scratch/$name.json" "${adapter[@]}"
}
gate() {
  local name="$1" expected="$2" status=0
  node src/operator-stage.mjs gate --manifest "$scratch/target.json" --trust "$scratch/trust.json" \
    --baseline "$scratch/baseline.json" --approval "$scratch/approval.json" --candidate "$scratch/$name.json" \
    --revision "$revision" --phase promotion --enforce || status=$?
  test "$status" -eq "$expected"
}
collect baseline baseline reference
node src/operator-stage.mjs approve --manifest "$scratch/target.json" --trust "$scratch/trust.json" \
  --baseline "$scratch/baseline.json" --key "$scratch/reviewer.key" --out "$scratch/approval.json"
collect candidate promotion reference
gate candidate 0
collect blocked promotion "$failure"
gate blocked 1
collect unknown promotion reference --omit-required
gate unknown 2
jq -n --slurpfile baseline "$scratch/baseline.json" --slurpfile approval "$scratch/approval.json" \
  --slurpfile candidate "$scratch/candidate.json" --slurpfile blocked "$scratch/blocked.json" --slurpfile unknown "$scratch/unknown.json" \
  '{schemaVersion:1,kind:"profile-matrix",baseline:$baseline[0],approval:$approval[0],candidate:$candidate[0],blocked:$blocked[0],unknown:$unknown[0]}' \
  > "$out/bundle.json"
cp "$scratch"/{target,trust}.json "$out/"
node src/operator-stage.mjs verify --manifest "$out/target.json" --trust "$out/trust.json" --bundle "$out/bundle.json" --out "$out/verification.json"
