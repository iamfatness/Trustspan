#!/usr/bin/env bash
set -euo pipefail

state="$(realpath -m "$1")"
mkdir -p "$state"
chmod 700 "$state"
name=trustspan-certificate-inventory
context="kind-$name"
kind create cluster --name "$name" --wait 120s
kube=(kubectl --context "$context")
ns=inventory-staging
fixture=inventory-tls
credential=inventory-observer
port=28445
forward=
stop_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
    forward=
  fi
}
trap stop_forward EXIT

"${kube[@]}" apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.21.2/cert-manager.yaml
"${kube[@]}" -n cert-manager rollout status deployment/cert-manager-webhook --timeout=180s
"${kube[@]}" -n cert-manager rollout status deployment/cert-manager --timeout=120s
helm upgrade --install trust-manager oci://quay.io/jetstack/charts/trust-manager \
  --kube-context "$context" --namespace cert-manager --version v0.26.0 --wait --timeout 180s

"${kube[@]}" create namespace "$ns"
"${kube[@]}" label namespace "$ns" trustspan-inventory=enabled
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 2 \
  -subj '/CN=Trustspan Inventory Fixture CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$state/root.key" -out "$state/root.pem"
"${kube[@]}" -n "$ns" create secret tls fixture-ca --cert "$state/root.pem" --key "$state/root.key"
"${kube[@]}" -n "$ns" create serviceaccount "$credential"

"${kube[@]}" -n cert-manager create configmap inventory-ca-source --from-file="ca.pem=$state/root.pem"
jq -n '{
  apiVersion: "trust.cert-manager.io/v1alpha1",
  kind: "Bundle",
  metadata: {name: "inventory-ca"},
  spec: {sources: [{configMap: {name: "inventory-ca-source", key: "ca.pem"}}], target: {
    configMap: {key: "ca.pem"},
    namespaceSelector: {matchLabels: {"trustspan-inventory": "enabled"}}
  }}
}' > "$state/bundle.json"
for attempt in {1..30}; do
  if "${kube[@]}" apply -f "$state/bundle.json" > "$state/admission.log" 2>&1; then
    cat "$state/admission.log"
    break
  fi
  if [[ "$attempt" == 30 ]] || ! grep -q 'failed calling webhook' "$state/admission.log"; then
    cat "$state/admission.log" >&2
    exit 1
  fi
  sleep 2
done

"${kube[@]}" -n "$ns" apply -f - <<'YAML'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: fixture-ca
spec:
  ca:
    secretName: fixture-ca
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: inventory-tls
spec:
  secretName: inventory-tls
  dnsNames: [localhost]
  issuerRef:
    name: fixture-ca
  privateKey:
    algorithm: RSA
    size: 2048
    rotationPolicy: Always
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: inventory-tls
spec:
  replicas: 1
  selector:
    matchLabels: {app: inventory-tls}
  template:
    metadata:
      labels: {app: inventory-tls}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: https
          image: node:24.22.3-bookworm-slim
          command: ["node", "-e"]
          args:
            - |
              const { readFileSync } = require('node:fs');
              require('node:https').createServer({
                cert: readFileSync('/tls/tls.crt'),
                key: readFileSync('/tls/tls.key'),
                minVersion: 'TLSv1.3',
                ecdhCurve: 'X25519MLKEM768:X25519'
              }, (_req, res) => res.writeHead(200).end()).listen(8443, '0.0.0.0');
          ports: [{containerPort: 8443}]
          readinessProbe:
            tcpSocket: {port: 8443}
            periodSeconds: 1
          volumeMounts:
            - {name: tls, mountPath: /tls, readOnly: true}
      volumes:
        - {name: tls, secret: {secretName: inventory-tls}}
YAML

"${kube[@]}" -n "$ns" wait --for=condition=Ready certificate/"$fixture" --timeout=120s
"${kube[@]}" wait --for=condition=Synced bundle/inventory-ca --timeout=120s
"${kube[@]}" -n "$ns" rollout status deployment/"$fixture" --timeout=120s
"${kube[@]}" create clusterrole trustspan-inventory-bundle --verb=get --resource=bundles.trust.cert-manager.io --resource-name=inventory-ca
"${kube[@]}" create clusterrolebinding trustspan-inventory-bundle --clusterrole=trustspan-inventory-bundle --serviceaccount="$ns:$credential"
token="$("${kube[@]}" -n "$ns" create token "$credential" --duration=15m)"
(
  umask 077
  "${kube[@]}" config view --minify --flatten --raw -o json |
    jq --arg token "$token" '
      .contexts[0].context.user = "inventory-observer" |
      .users = [{name:"inventory-observer",user:{token:$token}}]
    ' > "$state/observer-kubeconfig"
)
unset token

start_forward() {
  "${kube[@]}" -n "$ns" port-forward --address 127.0.0.1 "deployment/$fixture" "$port:8443" > "$state/port-forward.log" 2>&1 &
  forward=$!
  for _ in {1..45}; do
    if curl --fail --silent --head --cacert "$state/root.pem" "https://localhost:$port/" >/dev/null; then return; fi
    if ! kill -0 "$forward" 2>/dev/null; then break; fi
    sleep 1
  done
  cat "$state/port-forward.log" >&2
  return 1
}

enroll_revision() {
  local revision="$1" request
  request="$("${kube[@]}" -n "$ns" get certificaterequests.cert-manager.io -o json | jq -er --arg revision "$revision" '
    .items[] | select(.metadata.annotations["cert-manager.io/certificate-revision"] == $revision)
    | select(any(.metadata.ownerReferences[]; .name == "inventory-tls" and .kind == "Certificate"))
    | .metadata.name')"
  "${kube[@]}" -n "$ns" apply -f - <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: inventory-observer
rules:
  - apiGroups: [cert-manager.io]
    resources: [certificates]
    resourceNames: [$fixture]
    verbs: [get]
  - apiGroups: [cert-manager.io]
    resources: [certificaterequests]
    resourceNames: [$request]
    verbs: [get]
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: [inventory-ca]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: inventory-observer
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: inventory-observer}
subjects:
  - {kind: ServiceAccount, name: $credential, namespace: $ns}
YAML
  jq -n --arg context "$context" --arg ns "$ns" --arg request "$request" --arg port "$port" '{
    schemaVersion: 1,
    targets: [{
      id: "inventory-tls", environment: "staging", owner: "platform",
      endpoint: {url: ("https://localhost:" + $port + "/"), policy: "dual-compatible", caFile: "./root.pem"},
      certificate: {context: $context, namespace: $ns, name: "inventory-tls", request: $request},
      bundle: {context: $context, namespace: $ns, name: "inventory-ca", key: "ca.pem"}
    }]
  }' > "$state/enrollment.json"
}

capture() {
  KUBECONFIG="$state/observer-kubeconfig" node src/inventory.mjs --config "$state/enrollment.json" "$@" >/dev/null
}
limited=(kubectl --kubeconfig "$state/observer-kubeconfig" --context "$context" -n "$ns")
enroll_revision 1
if "${limited[@]}" auth can-i --quiet get secrets || "${limited[@]}" auth can-i --quiet list certificaterequests.cert-manager.io; then
  echo 'Inventory observer has more than named read permissions' >&2
  exit 1
fi
start_forward
capture --output "$state/before.json"
jq -e '.targets[0] | .issued.revision == 1 and .issued.certificate.rsaBits == 2048 and
  .active.hybrid.leafComparison == "matched" and .active.hybrid.anchorComparison == "matched"' "$state/before.json"

"${kube[@]}" -n "$ns" patch certificate "$fixture" --type=merge -p '{"spec":{"privateKey":{"algorithm":"ECDSA","size":256}}}'
"${kube[@]}" -n "$ns" wait --for=jsonpath='{.status.revision}'=2 certificate/"$fixture" --timeout=120s
enroll_revision 2
capture --previous "$state/before.json" --output "$state/drift.json"
jq -e '.targets[0] | .issued.revision == 2 and .issued.certificate.keyType == "ec" and
  .issuanceChange == "changed" and .active.hybrid.leafComparison == "different"' "$state/drift.json"
stop_forward
"${kube[@]}" -n "$ns" rollout restart deployment/"$fixture"
"${kube[@]}" -n "$ns" rollout status deployment/"$fixture" --timeout=120s
start_forward
capture --previous "$state/before.json" --output "$state/verified.json"
jq -e '.targets[0] | .active.hybrid.leafComparison == "matched" and .active.hybrid.anchorComparison == "matched" and
  .active.hybrid.transport.serverAuthentication.status == "no-rsa-observed"' "$state/verified.json"
echo 'Observed RSA issuance, detected the renewed certificate had not reached TLS, and verified the replacement and CA after rollout.'
