#!/usr/bin/env bash
set -euo pipefail
umask 077

state="$(realpath -m "$1")"
mkdir -p "$state"
node test/staged-upload-client.mjs credentials "$state"
name=trustspan-upload
kind create cluster --name "$name" --wait 120s
context="kind-$name"
namespace=upload-staging
kubectl --context "$context" create namespace "$namespace"
kube=(kubectl --context "$context" -n "$namespace")

"${kube[@]}" create configmap receiver-code \
  --from-file=src/staged-upload-receiver.mjs --from-file=src/transfer-fixture.mjs --from-file=src/tls-observation.mjs
"${kube[@]}" create configmap receiver-policy --from-file="policy.json=$state/a.json"
"${kube[@]}" create secret generic receiver-tls --from-file="$state/server.crt" --from-file="$state/server.key" --from-file="$state/ca.crt"
"${kube[@]}" apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: upload
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 128Mi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: upload
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector:
    matchLabels: {app: upload}
  template:
    metadata:
      labels: {app: upload}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: upload
          image: node:24.22.3-bookworm-slim
          command: ["node", "/fixture/staged-upload-receiver.mjs"]
          args: ["/policy/policy.json", "/data/upload.sqlite", "/tls"]
          readinessProbe:
            tcpSocket: {port: 8443}
            periodSeconds: 2
          ports: [{containerPort: 8443}]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: code, mountPath: /fixture, readOnly: true}
            - {name: policy, mountPath: /policy, readOnly: true}
            - {name: tls, mountPath: /tls, readOnly: true}
            - {name: data, mountPath: /data}
      volumes:
        - {name: code, configMap: {name: receiver-code}}
        - {name: policy, configMap: {name: receiver-policy}}
        - {name: tls, secret: {secretName: receiver-tls}}
        - {name: data, persistentVolumeClaim: {claimName: upload}}
YAML

forward=
stop_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
    forward=
  fi
}
trap stop_forward EXIT

probe() {
  "${kube[@]}" rollout status deployment/upload --timeout=120s
  local pod role
  role=a
  [[ "$1" != rotated ]] || role=b
  pod="$("${kube[@]}" get pods -l app=upload -o json | jq -er '
    [.items[] | select(.metadata.deletionTimestamp == null and any(.status.conditions[]; .type == "Ready" and .status == "True"))]
    | select(length == 1) | .[0].metadata.name')"
  "${kube[@]}" port-forward --address 127.0.0.1 "pod/$pod" 28446:8443 > "$state/port-forward.log" 2>&1 &
  forward=$!
  for _ in {1..30}; do
    if grep -q 'Forwarding from 127.0.0.1:28446' "$state/port-forward.log"; then
      if node test/staged-upload-client.mjs "ready-$role" "$state" > "$state/readiness.log" 2>&1; then
        if ! node test/staged-upload-client.mjs "$1" "$state"; then
          cat "$state/port-forward.log" >&2
          "${kube[@]}" logs "$pod" --tail=30 >&2
          return 1
        fi
        stop_forward
        return
      fi
    fi
    kill -0 "$forward"
    sleep 1
  done
  cat "$state/port-forward.log" >&2
  cat "$state/readiness.log" >&2 || true
  "${kube[@]}" logs "$pod" --tail=30 >&2
  return 1
}
policy() {
  "${kube[@]}" create configmap receiver-policy --from-file="policy.json=$state/$1.json" --dry-run=client -o yaml | "${kube[@]}" apply -f -
  "${kube[@]}" rollout restart deployment/upload
}

probe interruption
policy b
probe rotated
policy a
probe recovered
