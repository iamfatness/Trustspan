#!/usr/bin/env bash
set -euo pipefail
umask 077
state="$1"
context="$2"
ns="$3"
image="$4"
chart="$5"
evidence="$6"
dir="$state/artifact-signer"
mkdir -p "$dir"
kube=(kubectl --context "$context" --namespace "$ns")
node test/control/staging-artifact-signer.mjs prepare "$dir" "$ns" "$state"
repo_url="$(jq -r '.targets[0].argo.repoURL' "$dir/config.json")"
application=artifact-checkout
source test/control/argo-fixture.sh
argo_fixture_install "$dir" rollout
"${kube[@]}" create configmap artifact-workload --from-file=server.mjs=test/control/staging-artifact-workload.mjs
"${kube[@]}" create secret generic artifact-observer --from-file="$dir/verification.json" --from-file="$dir/deployment.key"
"${kube[@]}" create secret generic artifact-coordinator --from-file="$dir/config.json" --from-file="$dir/coordinator-signing.key"
cat > "$dir/kubeconfig" <<'YAML'
apiVersion: v1
kind: Config
clusters:
  - name: installed-artifact
    cluster:
      server: https://kubernetes.default.svc
      certificate-authority: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
users:
  - name: coordinator
    user:
      tokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
contexts:
  - name: installed-artifact
    context:
      cluster: installed-artifact
      user: coordinator
current-context: installed-artifact
YAML
"${kube[@]}" create secret generic artifact-coordinator-kube --from-file="config=$dir/kubeconfig"

render() {
  local workload="$1" release="$2" file="$3"
  "${kube[@]}" create configmap "$workload-$release" --from-file="checkout.bin=$file" --dry-run=client -o yaml
  cat <<YAML
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: $workload
spec:
  replicas: 1
  strategy: { type: Recreate }
  selector: { matchLabels: { app: $workload } }
  template:
    metadata:
      labels: { app: $workload }
      annotations: { trustspan.iamfatness.us/artifact-stage: "$release" }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: checkout
          image: $image
          command: [node, /workload/server.mjs]
          readinessProbe: { tcpSocket: { port: 8443 }, periodSeconds: 1 }
          volumeMounts:
            - { name: workload, mountPath: /workload, readOnly: true }
            - { name: artifact, mountPath: /artifact, readOnly: true }
            - { name: tls, mountPath: /tls, readOnly: true }
            - { name: ca, mountPath: /ca, readOnly: true }
            - { name: ledger, mountPath: /ledger }
        - name: deployment-observer
          image: $image
          command: [node, -e, 'setInterval(() => {}, 60000)']
          volumeMounts:
            - { name: artifact, mountPath: /artifact, readOnly: true }
            - { name: observer, mountPath: /observer, readOnly: true }
      securityContext: { fsGroup: 1000 }
      volumes:
        - { name: workload, configMap: { name: artifact-workload } }
        - { name: artifact, configMap: { name: $workload-$release } }
        - { name: tls, secret: { secretName: coordinator-tls } }
        - { name: ca, configMap: { name: issuer-ca } }
        - { name: observer, secret: { secretName: artifact-observer } }
        - { name: ledger, emptyDir: {} }
YAML
}
gitroot="$dir/source-git"
git init -q -b main "$gitroot"
git -C "$gitroot" config user.name 'Trustspan staging fixture'
git -C "$gitroot" config user.email 'fixture@trustspan.test'
mkdir "$gitroot/checkout"
for stage in bootstrap predecessor successor; do
  asset=predecessor
  if [[ "$stage" == successor ]]; then asset=successor; fi
  render "$application" "$stage" "$dir/$asset.bin" > "$gitroot/checkout/workload.yaml"
  git -C "$gitroot" add checkout/workload.yaml
  git -C "$gitroot" commit -qm "$stage"
  git -C "$gitroot" rev-parse HEAD > "$dir/$stage.git"
done
argo_fixture_publish_git "$dir" "$gitroot"
baseline="$(cat "$dir/bootstrap.git")"
"${kube[@]}" -n argocd apply -f - <<YAML
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: { name: artifact-staging }
spec:
  sourceRepos: ["$repo_url"]
  destinations:
    - { server: "https://kubernetes.default.svc", namespace: "$ns" }
  namespaceResourceWhitelist:
    - { group: "", kind: ConfigMap }
    - { group: apps, kind: Deployment }
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: { name: $application }
spec:
  project: artifact-staging
  source: { repoURL: "$repo_url", targetRevision: "$baseline", path: checkout }
  destination: { server: "https://kubernetes.default.svc", namespace: "$ns" }
operation:
  initiatedBy: { username: artifact-fixture }
  sync: { revision: "$baseline" }
YAML
"${kube[@]}" -n argocd wait "application/$application" --for=jsonpath='{.status.operationState.phase}'=Succeeded --timeout=150s
"${kube[@]}" rollout status "deployment/$application" --timeout=100s
render artifact-preview successor "$dir/successor.bin" | "${kube[@]}" apply -f -
"${kube[@]}" rollout status deployment/artifact-preview --timeout=100s

helm install coordinator-artifact "$chart" --kube-context "$context" --namespace "$ns" \
  --set "image=$image" --set configSecret=artifact-coordinator --set tlsSecret=coordinator-tls \
  --set issuerCAConfigMap=issuer-ca --set kubeconfigSecret=artifact-coordinator-kube \
  --set 'argo.applications={artifact-checkout}'
"${kube[@]}" rollout status deployment/coordinator-artifact --timeout=100s
test "$("${kube[@]}" exec deployment/coordinator-artifact -- cat /app/SOURCE_COMMIT)" = "$GITHUB_SHA"
"${kube[@]}" exec -i deployment/coordinator-artifact -- node --input-type=module \
  < test/control/seed-artifact-signer-workflow.mjs > "$dir/workflow.json"
"${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-artifact 28806:8788 > "$dir/coordinator-forward.log" 2>&1 &
forward=$!
trap 'kill "$forward" 2>/dev/null || true; wait "$forward" 2>/dev/null || true' EXIT
curl --silent --show-error --fail --retry 8 --retry-delay 1 --retry-connrefused --max-time 10 \
  --cacert "$state/ca.pem" https://localhost:28806/health | jq -e '.status == "ready"'
cp "$state/ca.pem" "$dir/ca.pem"
NODE_EXTRA_CA_CERTS="$dir/ca.pem" node test/control/staging-artifact-signer.mjs capture "$dir" "$GITHUB_SHA" "$context" > "$evidence"
chmod 644 "$evidence"
