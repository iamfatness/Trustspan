#!/usr/bin/env bash
set -euo pipefail
work="$(realpath -m "$1")"
mode="${2:-standard}"
[[ "$mode" == standard || "$mode" == rsa ]]
mkdir -p "$work"
chmod 700 "$work"
export TRUSTSPAN_CONTEXT=kind-trustspan-release
kube=(kubectl --context "$TRUSTSPAN_CONTEXT")
name=trustspan-release
kind create cluster --name "$name" --wait 100s
"${kube[@]}" create namespace argocd
curl --fail --silent --show-error --location --retry 3 https://raw.githubusercontent.com/argoproj/argo-cd/v3.5.8/manifests/install.yaml -o "$work/argocd.yaml"
"${kube[@]}" apply --server-side --force-conflicts -n argocd -f "$work/argocd.yaml"
"${kube[@]}" -n argocd rollout status deployment/argocd-repo-server --timeout=180s
"${kube[@]}" -n argocd rollout status statefulset/argocd-application-controller --timeout=180s

mkdir "$work/build"
CGO_ENABLED=0 go -C staging/https-gate build -o "$work/build/https-gate" .
fixture="$work/build/https-gate"
cp test/operator-origin.Dockerfile "$work/build/Dockerfile"
docker build -t trustspan-release-origin:v06 "$work/build"
kind load docker-image trustspan-release-origin:v06 --name "$name"
envoy="$(cat staging/https-gate/envoy-image.txt)"

gitroot="$work/gitsource"
git init -q -b main "$gitroot"
git -C "$gitroot" config user.name 'Trustspan staging fixture'
git -C "$gitroot" config user.email 'fixture@trustspan.test'

gateway() {
  local env="$1" name="$2" variant="$3"
  local dir="$work/$env"
  local config="$name-$variant"
  cat <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: $config
data:
  envoy.json: |
EOF
  sed 's/^/    /' "$dir/$variant.json"
  cat <<EOF
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: $name
spec:
  replicas: 1
  strategy: { type: Recreate }
  selector: { matchLabels: { app: $name } }
  template:
    metadata:
      labels: { app: $name }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: envoy
          image: $envoy
          command: ["/usr/local/bin/envoy"]
          args: [-c, /config/envoy.json, --disable-hot-restart, --concurrency, "1", --file-flush-interval-msec, "100", --log-level, warning]
          readinessProbe: { tcpSocket: { port: 8444 }, periodSeconds: 1 }
          ports: [{ containerPort: 8444 }, { containerPort: 9901 }]
          volumeMounts:
            - { name: pki, mountPath: /fixture, readOnly: true }
            - { name: config, mountPath: /config, readOnly: true }
      volumes:
        - { name: pki, secret: { secretName: fixture-pki } }
        - { name: config, configMap: { name: $config } }
EOF
}

roles=(a b)
variants=(baseline:a:a stale:b:a candidate:b:b)
if [[ "$mode" == rsa ]]; then
  roles+=(c)
  variants=(baseline:a:a affected:rsa:a candidate:b:b recovery:c:b)
fi
for env in stage-east stage-west; do
  dir="$work/$env"
  mkdir -p "$dir" "$gitroot/$env"
  "$fixture" operator-fixture --output "$dir/pki"
  if [[ "$mode" == rsa ]]; then
    issuer="$dir/issuer"
    mkdir -m 700 "$issuer"
    openssl req -new -x509 -newkey rsa:2048 -noenc -days 2 -subj '/CN=Trustspan RSA fixture root' \
      -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -keyout "$issuer/root.key" -out "$dir/pki/root-a.pem"
    openssl req -new -key "$dir/pki/origin-a.key" -subj '/CN=origin.trustspan.test' -out "$issuer/origin.csr"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'subjectAltName=DNS:origin.trustspan.test' \
      'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$issuer/origin.ext"
    openssl x509 -req -in "$issuer/origin.csr" -CA "$dir/pki/root-a.pem" -CAkey "$issuer/root.key" \
      -CAcreateserial -days 2 -extfile "$issuer/origin.ext" -out "$dir/pki/origin-a.pem"
  fi
  "${kube[@]}" create namespace "$env"
  "${kube[@]}" -n "$env" create secret generic fixture-pki --from-file="$dir/pki"
  for role in "${roles[@]}"; do
    credential="$role"
    [[ "$role" != c ]] || credential=b
    "${kube[@]}" -n "$env" apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: origin-$role
spec:
  replicas: 1
  selector: { matchLabels: { app: origin-$role } }
  template:
    metadata:
      labels: { app: origin-$role }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: origin
          image: trustspan-release-origin:v06
          imagePullPolicy: Never
          args: [operator-origin, --listen, ":8443", --cert, "/fixture/origin-$credential.pem", --key, "/fixture/origin-$credential.key"]
          readinessProbe: { tcpSocket: { port: 8443 }, periodSeconds: 1 }
          volumeMounts:
            - { name: pki, mountPath: /fixture, readOnly: true }
      volumes:
        - { name: pki, secret: { secretName: fixture-pki } }
---
apiVersion: v1
kind: Service
metadata:
  name: origin-$role
spec:
  selector: { app: origin-$role }
  ports: [{ port: 8443, targetPort: 8443 }]
EOF
  done
  if [[ "$mode" == rsa ]]; then
    "${kube[@]}" -n "$env" expose deployment origin-a --name=origin-rsa --port=8443 --target-port=8443
  fi
  for profile in "${variants[@]}"; do
    IFS=: read -r stage origin ca <<< "$profile"
    "$fixture" operator-template --origin "origin-$origin" --ca "$dir/pki/root-$ca.pem" > "$dir/$stage.json"
    "$fixture" operator-template --origin "origin-$origin" --ca "$dir/pki/root-$ca.pem" --revision > "$dir/$stage.rev"
  done
  if [[ "$mode" == rsa ]]; then
    gateway "$env" preview-affected affected | "${kube[@]}" -n "$env" apply -f -
    gateway "$env" preview-recovery recovery | "${kube[@]}" -n "$env" apply -f -
  else
    gateway "$env" preview-stale stale | "${kube[@]}" -n "$env" apply -f -
    gateway "$env" preview-missing candidate | "${kube[@]}" -n "$env" apply -f -
  fi
  gateway "$env" preview-candidate candidate | "${kube[@]}" -n "$env" apply -f -
  for role in "${roles[@]}"; do
    "${kube[@]}" -n "$env" rollout status deployment/origin-"$role" --timeout=90s
  done
done

for profile in "${variants[@]}"; do
  variant="${profile%%:*}"
  for env in stage-east stage-west; do
    gateway "$env" gateway "$variant" > "$gitroot/$env/gateway.yaml"
  done
  git -C "$gitroot" add .
  git -C "$gitroot" commit -qm "$variant"
  git -C "$gitroot" rev-parse HEAD > "$work/$variant.git"
done
git clone -q --bare "$gitroot" "$work/repo.git"
git --git-dir="$work/repo.git" update-server-info
"${kube[@]}" create namespace trustspan-infra
"${kube[@]}" -n trustspan-infra apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: git-fixture
  labels: { app: git-fixture }
spec:
  automountServiceAccountToken: false
  containers:
    - name: git
      image: busybox:1.37.0
      command: ["/bin/httpd", "-f", "-p", "8080", "-h", "/www"]
      ports: [{ containerPort: 8080 }]
      volumeMounts: [{ name: repo, mountPath: /www }]
  volumes: [{ name: repo, emptyDir: {} }]
---
apiVersion: v1
kind: Service
metadata:
  name: git-fixture
spec:
  selector: { app: git-fixture }
  ports: [{ port: 8080, targetPort: 8080 }]
EOF
"${kube[@]}" -n trustspan-infra wait --for=condition=Ready pod/git-fixture --timeout=90s
tar -C "$work" -cf - repo.git | "${kube[@]}" -n trustspan-infra exec -i git-fixture -- tar -xf - -C /www
giturl=http://git-fixture.trustspan-infra.svc:8080/repo.git
baseline="$(cat "$work/baseline.git")"
"${kube[@]}" -n argocd apply -f - <<EOF
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: trustspan
spec:
  sourceRepos: [$giturl]
  destinations:
    - { server: "https://kubernetes.default.svc", namespace: stage-east }
    - { server: "https://kubernetes.default.svc", namespace: stage-west }
  namespaceResourceWhitelist:
    - { group: "", kind: ConfigMap }
    - { group: apps, kind: Deployment }
EOF
for env in stage-east stage-west; do
  "${kube[@]}" -n argocd apply -f - <<EOF
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: $env
spec:
  project: trustspan
  source: { repoURL: "$giturl", targetRevision: "$baseline", path: "$env" }
  destination: { server: "https://kubernetes.default.svc", namespace: "$env" }
operation:
  sync: { revision: "$baseline", prune: true }
EOF
done
for env in stage-east stage-west; do
  "${kube[@]}" -n argocd wait application "$env" --for=jsonpath='{.status.operationState.phase}'=Succeeded --timeout=150s
  "${kube[@]}" -n "$env" rollout status deployment/gateway --timeout=90s
done
"${kube[@]}" -n argocd apply -f - <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata:
  name: trustspan-coordinator
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: trustspan-coordinator
rules:
  - apiGroups: [argoproj.io]
    resources: [applications]
    resourceNames: [stage-east, stage-west]
    verbs: [get, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: trustspan-coordinator
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: trustspan-coordinator
subjects:
  - kind: ServiceAccount
    name: trustspan-coordinator
    namespace: argocd
EOF
(
  umask 077
  token="$("${kube[@]}" -n argocd create token trustspan-coordinator --duration=4h)"
  "${kube[@]}" config view --minify --flatten --raw -o json |
    jq --arg token "$token" '
      .contexts[0].context.user = "trustspan-coordinator" |
      .users = [{name:"trustspan-coordinator",user:{token:$token}}]
    ' > "$work/coordinator-kubeconfig"
)
limited=(kubectl --kubeconfig "$work/coordinator-kubeconfig" --context "$TRUSTSPAN_CONTEXT" -n argocd)
"${limited[@]}" auth can-i --quiet get applications.argoproj.io/stage-east
"${limited[@]}" auth can-i --quiet patch applications.argoproj.io/stage-west
if "${limited[@]}" auth can-i --quiet patch applications.argoproj.io/other ||
   "${limited[@]}" auth can-i --quiet get secrets; then
  echo 'The coordinator credential has access outside its staging applications.' >&2
  exit 1
fi
node test/control/enroll.mjs "$work" "$TRUSTSPAN_CONTEXT" "$giturl" "$mode"
