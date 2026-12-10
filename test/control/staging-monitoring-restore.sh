#!/usr/bin/env bash
set -euo pipefail
umask 077

config_state="$1"
chart="$2"
image="$3"
context=kind-trustspan-package
namespace=trustspan-install
primary=coordinator-restore-primary
standby=coordinator-restore-standby
loader=coordinator-restore-loader
kube=(kubectl --context "$context" -n "$namespace")
helm_scope=(--kube-context "$context" --namespace "$namespace")
state="$(mktemp -d "$config_state/monitoring-restore.XXXXXX")"
node test/control/staging-monitoring-restore.mjs prepare "$state" "$config_state"
"${kube[@]}" create secret generic coordinator-monitoring-restore-config --from-file="$state/config.json" \
  --from-file="$state/coordinator-signing.key" --from-file="$state/peer-coordinator-signing.key"
chart_values=(--set "image=$image" --set configSecret=coordinator-monitoring-restore-config \
  --set tlsSecret=coordinator-tls --set issuerCAConfigMap=issuer-ca)
helm install "$primary" "$chart" "${helm_scope[@]}" "${chart_values[@]}"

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
  "${kube[@]}" rollout status "deployment/$1" --timeout=120s
  "${kube[@]}" port-forward --address 127.0.0.1 "deployment/$1" 28789:8788 > "$state/forward.log" 2>&1 &
  forward=$!
  curl --silent --show-error --max-time 10 --cacert "$state/ca.pem" --fail --retry 8 --retry-delay 1 \
    --retry-connrefused https://localhost:28789/health | jq -e --arg status "$2" '.status == $status'
}
claim() {
  "${kube[@]}" get pvc "$1" -o json | jq -er 'select(.status.phase == "Bound") | .metadata.uid'
}
stage() {
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-monitoring-restore.mjs "$1" "$state" "$2"
}
footprint() {
  "${kube[@]}" exec "deployment/$1" -- node src/trust-retention.mjs profile --target fixture --workflow "$2" \
    --config /etc/trustspan/config/config.json --snapshot "$3" --sha256 "$4" --before "$cutoff"
}

start_forward "$primary" ready
source_claim="$(claim "$primary")"
source_pod="$("${kube[@]}" get pod -l "app.kubernetes.io/instance=$primary" -o json |
  jq -er '.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name')"
"${kube[@]}" exec -i "deployment/$primary" -- node --input-type=module - --monitoring-restore \
  < test/control/seed-upgrade-workflow.mjs > "$state/bindings.json"
jq -e '.checkout' "$state/bindings.json" > "$state/workflow-binding.json"
NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs open "$state"
stage notification-health source
"${kube[@]}" exec "deployment/$primary" -- node src/backup.mjs snapshot --database /var/lib/trustspan/release.sqlite \
  --output /tmp/source.sqlite --config /etc/trustspan/config/config.json --target fixture > "$state/snapshot.json"
jq -e '.capture' "$state/snapshot.json" > "$state/source-capture.json"
snapshot_sha="$(jq -er 'select(.releases == 0) | .sha256' "$state/snapshot.json")"
cutoff="$(node -p 'new Date().toISOString()')"
footprint "$primary" checkout /tmp/source.sqlite "$snapshot_sha" > "$state/checkout-before.json"
footprint "$primary" restore-canary /tmp/source.sqlite "$snapshot_sha" > "$state/canary-before.json"
"${kube[@]}" exec "deployment/$primary" -- cat /tmp/source.sqlite > "$state/source.sqlite"
mkdir -p "$state/archive"
node src/backup.mjs archive --snapshot "$state/source.sqlite" --sha256 "$snapshot_sha" --directory "$state/archive" > "$state/archive.json"
snapshot="$(jq -er '.path' "$state/archive.json")"
stop_forward
"${kube[@]}" scale "deployment/$primary" --replicas=0
"${kube[@]}" wait --for=delete "pod/$source_pod" --timeout=90s
source_stopped_at="$(node -p 'new Date().toISOString()')"

"${kube[@]}" apply -f - <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $standby}
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests: {storage: 2Gi}
---
apiVersion: v1
kind: Pod
metadata: {name: $loader}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000}
  containers:
    - name: loader
      image: "$image"
      imagePullPolicy: IfNotPresent
      command: ["sleep", "300"]
      volumeMounts:
        - {name: data, mountPath: /var/lib/trustspan}
        - {name: temp, mountPath: /tmp}
  volumes:
    - {name: data, persistentVolumeClaim: {claimName: $standby}}
    - {name: temp, emptyDir: {}}
YAML
"${kube[@]}" wait --for=condition=Ready "pod/$loader" --timeout=90s
standby_claim="$(claim "$standby")"
"${kube[@]}" exec -i "$loader" -- sh -ec 'umask 077; cat >/tmp/archive.sqlite' < "$snapshot"
"${kube[@]}" exec "$loader" -- node src/backup.mjs restore --snapshot /tmp/archive.sqlite --sha256 "$snapshot_sha" \
  --output /var/lib/trustspan/release.sqlite > "$state/restored.json"
"${kube[@]}" delete "pod/$loader" --wait=true --timeout=90s

helm install "$standby" "$chart" "${helm_scope[@]}" "${chart_values[@]}" --set "storage.existingClaim=$standby"
start_forward "$standby" reconcile-only
test "$(claim "$standby")" = "$standby_claim"
stage held "$GITHUB_SHA"

restore() {
  local operation="$1"
  shift
  "${kube[@]}" exec -i "deployment/$standby" -- node src/restore.mjs "$operation" \
    --config /etc/trustspan/config/config.json --database /var/lib/trustspan/release.sqlite "$@"
}
for target in fixture fixture-peer; do
  stage canary "$target" > "$state/$target-canary.json"
  restore request --target "$target" --observation /dev/stdin < "$state/$target-canary.json" > "$state/$target-request.json"
  node src/restore.mjs sign --request "$state/$target-request.json" --key "$state/$target-approver.key" > "$state/$target-approval.json"
  jq -n --arg target "$target" --slurpfile observation "$state/$target-canary.json" --slurpfile approval "$state/$target-approval.json" \
    '{$target,observation:$observation[0],approval:$approval[0]}' > "$state/$target-confirmation.json"
done
if jq -s '.' "$state/fixture-confirmation.json" |
  restore resume --evidence /dev/stdin > "$state/incomplete-approval.log" 2>&1; then
  echo 'The standby resumed without both required approvals' >&2
  exit 1
fi
grep -Fq 'Supply one signed canary confirmation per monitoring target' "$state/incomplete-approval.log"
restore status | jq -e '.status == "reconcile-only"'
jq -s '.' "$state/fixture-confirmation.json" "$state/fixture-peer-confirmation.json" | restore resume --evidence /dev/stdin
restore monitoring-reports > "$state/restore-reports.json"
NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs recover "$state"
stage notification-health recovered
"${kube[@]}" exec "deployment/$standby" -- node src/backup.mjs snapshot --database /var/lib/trustspan/release.sqlite \
  --output /tmp/recovered.sqlite --config /etc/trustspan/config/config.json --target fixture > "$state/recovered-snapshot.json"
jq -e '.capture' "$state/recovered-snapshot.json" > "$state/recovered-capture.json"
recovered_sha="$(jq -er 'select(.releases == 0) | .sha256' "$state/recovered-snapshot.json")"
footprint "$standby" checkout /tmp/recovered.sqlite "$recovered_sha" > "$state/checkout-after.json"
"${kube[@]}" exec "deployment/$standby" -- cat /tmp/recovered.sqlite > "$state/recovered.sqlite"
jq -n --arg sourceClaim "$source_claim" --arg standbyClaim "$standby_claim" --arg snapshotSha256 "$snapshot_sha" \
  --arg recoveredSnapshotSha256 "$recovered_sha" \
  --arg sourceStoppedAt "$source_stopped_at" --slurpfile heldWriteStatus "$state/held-write-status.json" \
  '{$sourceClaim,$standbyClaim,$snapshotSha256,$recoveredSnapshotSha256,$sourceStoppedAt,heldWriteStatus:$heldWriteStatus[0],incompleteApprovalRejected:true}' \
  > "$state/storage.json"
node test/control/staging-monitoring-restore.mjs record "$state" "$GITHUB_SHA" "$snapshot" > "$TRUSTSPAN_PVC_RESTORE_EVIDENCE/restore.json"
cp "$snapshot" "$TRUSTSPAN_PVC_RESTORE_EVIDENCE/snapshot.sqlite"
cp "$state/"{recovered.sqlite,checkout-before.json,checkout-after.json,canary-before.json,source-capture.json,recovered-capture.json} "$TRUSTSPAN_PVC_RESTORE_EVIDENCE/"
chmod 755 "$TRUSTSPAN_PVC_RESTORE_EVIDENCE"
chmod 644 "$TRUSTSPAN_PVC_RESTORE_EVIDENCE/"{restore.json,snapshot.sqlite,recovered.sqlite,checkout-before.json,checkout-after.json,canary-before.json,source-capture.json,recovered-capture.json}
node test/control/staging-monitoring-restore.mjs verify-footprint "$TRUSTSPAN_PVC_RESTORE_EVIDENCE" "$GITHUB_SHA" --require-captures --require-notification-health
