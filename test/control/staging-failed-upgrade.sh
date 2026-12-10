#!/usr/bin/env bash
set -euo pipefail
umask 077

state="$1"
chart="$2"
image="$3"
context=kind-trustspan-package
namespace=trustspan-install
name=coordinator-rollback
kube=(kubectl --context "$context" -n "$namespace")
helm_scope=(--kube-context "$context" --namespace "$namespace")
acceptance="$(mktemp -d "$state/rollback.XXXXXX")"
for file in ca.pem config.json observer-signing.key application-signing.key fixture-operator.token fixture-reviewer.token; do
  cp "$state/$file" "$acceptance/$file"
done
jq '.oidc.jwksCacheSeconds = 0' "$state/config.json" > "$acceptance/invalid-config.json"
"${kube[@]}" create secret generic coordinator-rollback-invalid \
  --from-file="config.json=$acceptance/invalid-config.json" --from-file="$state/coordinator-signing.key"

chart_values=(--set "image=$image" --set configSecret=coordinator-config --set tlsSecret=coordinator-tls --set issuerCAConfigMap=issuer-ca)
helm install "$name" "$chart" "${helm_scope[@]}" "${chart_values[@]}"

forward=
stop_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
    forward=
  fi
}
trap stop_forward EXIT
start_forward() {
  "${kube[@]}" rollout status "deployment/$name" --timeout=120s
  "${kube[@]}" port-forward --address 127.0.0.1 "deployment/$name" 28789:8788 > "$acceptance/forward.log" 2>&1 &
  forward=$!
  curl --silent --show-error --max-time 10 --cacert "$acceptance/ca.pem" --fail --retry 8 --retry-delay 1 \
    --retry-connrefused https://localhost:28789/health | jq -e '.status == "ready"'
}
claim() {
  "${kube[@]}" get pvc "$name" -o json | jq -er 'select(.status.phase == "Bound") | .metadata.uid'
}
pod() {
  "${kube[@]}" get pods -l "app.kubernetes.io/instance=$name" -o json |
    jq -cer '[.items[] | select(.metadata.deletionTimestamp == null)] | select(length == 1) | .[0]'
}

start_forward
before_claim="$(claim)"
before_pod="$(pod | jq -er '.metadata.uid')"
NODE_EXTRA_CA_CERTS="$acceptance/ca.pem" node test/control/coordinator-upgrade.mjs seed "$acceptance" "$GITHUB_SHA" \
  > "$acceptance/rollback-release-before.json"
"${kube[@]}" exec -i "deployment/$name" -- node --input-type=module < test/control/seed-upgrade-workflow.mjs \
  > "$acceptance/workflow-binding.json"
NODE_EXTRA_CA_CERTS="$acceptance/ca.pem" node test/control/workflow-upgrade.mjs open "$acceptance"
release_id="$(node --input-type=module -e 'import { readFileSync } from "node:fs"; const bundle = JSON.parse(readFileSync(process.argv[1])); console.log(JSON.parse(Buffer.from(bundle.checkpoint.payload, "base64url")).releaseId)' "$acceptance/rollback-release-before.json")"
stop_forward

if helm upgrade "$name" "$chart" "${helm_scope[@]}" "${chart_values[@]}" --set configSecret=coordinator-rollback-invalid \
  --wait --timeout 25s > "$acceptance/failed-upgrade.log" 2>&1; then
  echo 'The coordinator unexpectedly accepted the invalid OIDC configuration' >&2
  exit 1
fi
pod > "$acceptance/failed-pod.json"
failed_pod="$(jq -er '.metadata.uid' "$acceptance/failed-pod.json")"
failed_name="$(jq -er '.metadata.name' "$acceptance/failed-pod.json")"
jq -e 'all(.status.containerStatuses[]; .ready == false)' "$acceptance/failed-pod.json"
{
  "${kube[@]}" logs "$failed_name" --tail=30 || true
  "${kube[@]}" logs "$failed_name" --previous --tail=30 || true
} > "$acceptance/failure.log" 2>&1
grep -Fq 'Set the key cache to' "$acceptance/failure.log"
helm rollback "$name" 1 "${helm_scope[@]}" --wait --timeout 90s
start_forward
after_claim="$(claim)"
after_pod="$(pod | jq -er '.metadata.uid')"
printf 'Authorization: Bearer %s\n' "$(cat "$acceptance/fixture-reviewer.token")" > "$acceptance/auth-header"
curl --silent --show-error --fail --max-time 10 --cacert "$acceptance/ca.pem" -H "@$acceptance/auth-header" \
  "https://localhost:28789/api/v1/releases/$release_id/export" > "$acceptance/rollback-release-after.json"
NODE_EXTRA_CA_CERTS="$acceptance/ca.pem" node test/control/workflow-upgrade.mjs recover "$acceptance"
helm history "$name" "${helm_scope[@]}" -o json |
  jq -e --arg beforeClaim "$before_claim" --arg afterClaim "$after_claim" \
    --arg originalPod "$before_pod" --arg failedPod "$failed_pod" --arg restoredPod "$after_pod" '
    map({revision, status}) | select(length == 3) |
    {failure:"invalid-oidc-cache",$beforeClaim,$afterClaim,$originalPod,$failedPod,$restoredPod,
      originalRelease:.[0],failedRelease:.[1],restoredRelease:.[2]}' > "$acceptance/rollback-observation.json"
node test/control/coordinator-upgrade.mjs record-rollback "$acceptance" "$GITHUB_SHA" > "$TRUSTSPAN_FAILED_UPGRADE_EVIDENCE"
