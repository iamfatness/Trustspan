#!/usr/bin/env bash
set -euo pipefail
umask 077

state="$(realpath -m "$1")"
mkdir -p "$state"
node test/staged-upload-client.mjs credentials "$state"
name=trustspan-upload
kind create cluster --name "$name" --wait 120s --config - <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30446
        hostPort: 28446
        listenAddress: "127.0.0.1"
YAML
context="kind-$name"
namespace=upload-staging
kube=(kubectl --context "$context")
source test/control/argo-fixture.sh
argo_fixture_install "$state"
"${kube[@]}" create namespace "$namespace"
upload=(kubectl --context "$context" -n "$namespace")

"${upload[@]}" create configmap receiver-code \
  --from-file=src/staged-upload-receiver.mjs --from-file=src/transfer-fixture.mjs --from-file=src/tls-observation.mjs
"${upload[@]}" create secret generic receiver-tls --from-file="$state/server.crt" --from-file="$state/server.key" --from-file="$state/ca.crt"
"${upload[@]}" apply -f - <<'YAML'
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
apiVersion: v1
kind: Service
metadata:
  name: upload
spec:
  type: NodePort
  selector: {app: upload}
  ports:
    - {port: 8443, targetPort: 8443, nodePort: 30446}
YAML

gitroot="$state/gitsource"
git init -q -b main "$gitroot"
git -C "$gitroot" config user.name 'Trustspan upload staging'
git -C "$gitroot" config user.email 'fixture@trustspan.test'
mkdir "$gitroot/upload"
for role in a b; do
  "${upload[@]}" create configmap "receiver-policy-$role" --from-file="policy.json=$state/$role.json" \
    --dry-run=client -o yaml > "$gitroot/upload/policy.yaml"
  cat > "$gitroot/upload/deployment.yaml" <<YAML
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
        - {name: policy, configMap: {name: receiver-policy-$role}}
        - {name: tls, secret: {secretName: receiver-tls}}
        - {name: data, persistentVolumeClaim: {claimName: upload}}
YAML

  git -C "$gitroot" add upload
  git -C "$gitroot" commit -qm "Policy $role"
  git -C "$gitroot" rev-parse HEAD > "$state/$role.git"
done
argo_fixture_publish_git "$state" "$gitroot"
giturl=http://git-fixture.trustspan-infra.svc:8080/repo.git
baseline="$(cat "$state/a.git")"
candidate="$(cat "$state/b.git")"
"${kube[@]}" -n argocd apply -f - <<YAML
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: trustspan-upload
spec:
  sourceRepos: ["$giturl"]
  destinations:
    - {server: "https://kubernetes.default.svc", namespace: "$namespace"}
  namespaceResourceWhitelist:
    - {group: "", kind: ConfigMap}
    - {group: apps, kind: Deployment}
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: trustspan-upload
spec:
  project: trustspan-upload
  source: {repoURL: "$giturl", targetRevision: "$baseline", path: upload}
  destination: {server: "https://kubernetes.default.svc", namespace: "$namespace"}
operation:
  sync: {revision: "$baseline", prune: true}
YAML
"${kube[@]}" -n argocd wait application trustspan-upload --for=jsonpath='{.status.operationState.phase}'=Succeeded --timeout=150s
"${kube[@]}" -n argocd wait application trustspan-upload --for=jsonpath='{.status.sync.status}'=Synced --timeout=90s

"${kube[@]}" -n argocd apply -f - <<'YAML'
apiVersion: v1
kind: ServiceAccount
metadata:
  name: upload-coordinator
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: upload-coordinator
rules:
  - apiGroups: [argoproj.io]
    resources: [applications]
    resourceNames: [trustspan-upload]
    verbs: [get, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: upload-coordinator
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: upload-coordinator}
subjects:
  - {kind: ServiceAccount, name: upload-coordinator, namespace: argocd}
YAML
(
  export TRUSTSPAN_FIXTURE_TOKEN="$("${kube[@]}" -n argocd create token upload-coordinator --duration=20m)"
  "${kube[@]}" config view --minify --flatten --raw -o json | jq '
    .contexts[0].context.user = "upload-coordinator" |
    .users = [{name:"upload-coordinator",user:{token:env.TRUSTSPAN_FIXTURE_TOKEN}}]
  ' > "$state/coordinator-kubeconfig"
)
scoped=(kubectl --kubeconfig "$state/coordinator-kubeconfig" --context "$context" -n argocd)
"${scoped[@]}" auth can-i --quiet patch applications.argoproj.io/trustspan-upload
if "${scoped[@]}" auth can-i --quiet patch applications.argoproj.io/other ||
   "${scoped[@]}" auth can-i --quiet get secrets; then
  echo 'Upload deployment identity has permissions outside its enrolled application.' >&2
  exit 1
fi

probe() {
  "${upload[@]}" rollout status deployment/upload --timeout=120s
  local role=a
  [[ "$1" != rotated ]] || role=b
  for _ in {1..30}; do
    if node test/staged-upload-client.mjs "ready-$role" "$state" > "$state/readiness.log" 2>&1; then
      node test/staged-upload-client.mjs "$1" "$state"
      return
    fi
    sleep 1
  done
  cat "$state/readiness.log" >&2
  "${upload[@]}" logs deployment/upload --tail=30 >&2
  return 1
}

probe interruption
KUBECONFIG="$state/coordinator-kubeconfig" node test/staged-upload-argo.mjs "$context" "$namespace" "$giturl" promotion "$baseline" "$candidate"
probe rotated
KUBECONFIG="$state/coordinator-kubeconfig" node test/staged-upload-argo.mjs "$context" "$namespace" "$giturl" rollback "$candidate" "$baseline"
probe recovered
