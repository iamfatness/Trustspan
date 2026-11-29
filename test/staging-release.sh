#!/usr/bin/env bash
set -euo pipefail

profile="$1"
out="$2"
case "$profile" in
  envoy-trust-chain-cutover)
    failure=stale-origin-trust
    unknown=missing-upstream-evidence
    failure_rule=trust-chain.cutover-b.proxy-to-origin
    unknown_rule=trust-chain.cutover-b.proxy-to-origin
    ;;
  upload-rotation)
    failure=retired-credential-accepted
    unknown=missing-origin-evidence
    failure_rule=rotation.retired-credential-denied
    unknown_rule=https.hybrid
    ;;
  payment-signing-cutover)
    failure=retired-key-accepted
    unknown=missing-payment-evidence
    failure_rule=payment.openssl.retired.old-key-rejected
    unknown_rule=payment.bouncy-castle.restart.replay-rejected
    ;;
  *) echo 'Unknown staging release profile' >&2; exit 2 ;;
esac

command=(node src/release-check.mjs --policy "policies/$profile.v1.json")
baseline="$out/baseline/release-check.json"
"${command[@]}" --output-dir "$out/baseline"
jq -e '.verdict == "pass" and all(.rules[]; .verdict == "pass")' "$baseline" >/dev/null || { cat "$out/baseline/summary.md" >&2; exit 1; }
baseline="${TRUSTSPAN_APPROVED_BASELINE:-$baseline}"

check() {
  local label="$1" fixture="$2" expected="$3" decision="$4" rule="$5" status=0
  "${command[@]}" --fixture "$fixture" --require-baseline --baseline "$baseline" \
    --output-dir "$out/$label" || status=$?
  if [[ "$status" != "$expected" ]]; then
    cat "$out/$label/summary.md" >&2
    return 1
  fi
  jq -e --arg decision "$decision" --arg rule "$rule" '
    .verdict == $decision and .comparison.status == "compatible" and
    ($rule == "" or any(.rules[]; .id == $rule and .verdict == $decision))' "$out/$label/release-check.json" >/dev/null
}
check candidate reference 0 pass ''
check failure "$failure" 1 fail "$failure_rule"
check unknown "$unknown" 2 unknown "$unknown_rule"
jq -e '.comparison.differences == []' "$out/candidate/release-check.json" >/dev/null
jq -e --arg id "$failure_rule" 'any(.comparison.differences[]; .id == $id and .previous.verdict == "pass" and .current.verdict == "fail")' \
  "$out/failure/release-check.json" >/dev/null

if [[ "$profile" == envoy-trust-chain-cutover ]]; then
  check recovery approved-origin-trust 0 pass trust-chain.cutover-b.recovery
  jq -e '.firstFinding.reason == "untrusted-chain" and
    any(.rules[]; .id == "trust-chain.cutover-b.client-to-proxy" and .verdict == "pass") and
    any(.rules[]; .id == "trust-chain.cutover-b.workload" and .observed.outcome == "gateway-error")' \
    "$out/failure/release-check.json" >/dev/null
fi

echo "$profile reproduced baseline comparison and the expected pass, failure, and unknown cases."
