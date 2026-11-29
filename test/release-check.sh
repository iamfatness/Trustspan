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

policy=policies/trust-chain-cutover.v1.json
cutover="$root/cutover"
node src/release-check.mjs --policy "$policy" --output-dir "$cutover/baseline"
baseline="$cutover/baseline/release-check.json"
jq -e '.verdict == "pass" and (.rules | length) == 40 and all(.rules[]; .verdict == "pass") and
  any(.rules[]; .id == "trust-chain.retired-a.proxy-to-origin" and .observed.outcome == "untrusted-chain") and
  any(.rules[]; .id == "trust-chain.wrong-name.proxy-to-origin" and .observed.outcome == "identity-mismatch") and
  any(.rules[]; .id == "trust-chain.disallowed-group.proxy-to-origin" and .observed.group == "X25519")' "$baseline"

cutover_case() {
  local name="$1" expected="$2" decision="$3"
  local status=0
  node src/release-check.mjs --policy "$policy" --fixture "$name" \
    --require-baseline --baseline "$baseline" --output-dir "$cutover/$name" || status=$?
  test "$status" -eq "$expected"
  jq -e --arg decision "$decision" '.verdict == $decision and .comparison.status == "compatible" and
    any(.rules[]; .id == "trust-chain.cutover-b.client-to-proxy" and .verdict == "pass") and
    any(.rules[]; .id == "trust-chain.cutover-b.proxy-to-origin" and .verdict == $decision)' \
    "$cutover/$name/release-check.json"
}

cutover_case stale-origin-trust 1 fail
jq -e '.firstFinding.id == "trust-chain.cutover-b.proxy-to-origin" and .firstFinding.reason == "untrusted-chain" and
  any(.rules[]; .id == "trust-chain.cutover-b.workload" and .observed.outcome == "gateway-error" and .observed.receiptVerified == false)' \
  "$cutover/stale-origin-trust/release-check.json"
cutover_case approved-origin-trust 0 pass
jq -e '(.comparison.differences | length == 0) and any(.rules[]; .id == "trust-chain.cutover-b.recovery" and .verdict == "pass")' \
  "$cutover/approved-origin-trust/release-check.json"
cutover_case missing-upstream-evidence 2 unknown
jq -e 'any(.rules[]; .id == "trust-chain.cutover-b.workload" and .verdict == "pass")' \
  "$cutover/missing-upstream-evidence/release-check.json"

status=0
node src/release-check.mjs --policy "$policy" --fixture stale-origin-trust \
  --require-baseline --output-dir "$cutover/failure-without-baseline" || status=$?
test "$status" -eq 1
jq -e '.verdict == "fail" and .comparison.reason == "baseline-missing-or-unreadable"' \
  "$cutover/failure-without-baseline/release-check.json"

node --input-type=module - "$policy" "$cutover/baseline/cutover.json" <<'NODE'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cutoverEvidence, cutoverRules } from './src/release-cutover.mjs';
const [policy, baseline] = process.argv.slice(2).map(file => JSON.parse(readFileSync(file)));
const check = observations => cutoverRules(cutoverEvidence(observations, policy), policy, 'reference')
  .filter(rule => rule.scenarioId === 'cutover-b');
const repeat = [...baseline, baseline.find(row => row.scenarioId === 'cutover-b')];
assert.ok(check(repeat).every(rule => rule.verdict === 'unknown'));
const changed = structuredClone(baseline);
const cutover = changed.find(row => row.scenarioId === 'cutover-b');
cutover.proxyToOrigin.attemptId = '0'.repeat(32);
cutover.workload.sha256 = 'a'.repeat(64);
const rules = check(changed);
assert.equal(rules.find(rule => rule.id.endsWith('proxy-to-origin')).verdict, 'unknown');
assert.equal(rules.find(rule => rule.id.endsWith('workload')).verdict, 'fail');

const timed = structuredClone(baseline);
const sample = timed.find(row => row.scenarioId === 'cutover-b').workload;
const timingRule = elapsedMs => {
  sample.elapsedMs = elapsedMs;
  const timedPolicy = { ...policy, timingBudgetMs: 250 };
  return cutoverRules(cutoverEvidence(timed, timedPolicy), timedPolicy, 'reference')
    .find(rule => rule.id === 'trust-chain.cutover-b.workload-timing');
};
assert.equal(timingRule(250).verdict, 'pass');
assert.equal(timingRule(251).reason, 'workload-timing-budget-exceeded');
assert.equal(timingRule(null).verdict, 'unknown');
assert.equal(timingRule(null).timing.samples, 0);
NODE

jq '.timingBudgetMs = 60000' "$policy" > "$cutover/timed-policy.json"
node src/release-check.mjs --policy "$cutover/timed-policy.json" --output-dir "$cutover/timed"
jq -e '(.tools.go | startswith("go")) and
  ([.rules[] | select(.timing != null)] | length == 5 and
    all(.[]; .verdict == "pass" and .timing.samples == 1 and .timing.maxElapsedMs == 60000))' \
  "$cutover/timed/release-check.json"
