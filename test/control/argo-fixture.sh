#!/usr/bin/env bash

argo_fixture_wait() {
  local mode="${1:-standard}" resource
  local resources=(deployment/argocd-redis deployment/argocd-repo-server statefulset/argocd-application-controller)
  if [[ "$mode" != rollout ]]; then resources+=(deployment/argocd-server); fi
  for resource in "${resources[@]}"; do
    if ! "${kube[@]}" -n argocd rollout status "$resource" --timeout=180s; then
      "${kube[@]}" -n argocd get pods -o wide >&2 || true
      "${kube[@]}" -n argocd get events --sort-by=.lastTimestamp >&2 || true
      return 1
    fi
  done
  for resource in deployment/argocd-repo-server statefulset/argocd-application-controller; do
    "${kube[@]}" -n argocd exec "$resource" -- bash -ec '
      for attempt in {1..15}; do
        if timeout 3 bash -c "true >/dev/tcp/trustspan-redis.argocd.svc/6379"; then exit 0; fi
        sleep 1
      done
      echo "The Argo CD fixture cannot connect to Redis" >&2
      exit 1
    '
  done
}

argo_fixture_install() {
  local work="$1" mode="${2:-standard}"
  "${kube[@]}" create namespace argocd
  (
    umask 077
    local password_file
    password_file="$(mktemp "$work/redis-password.XXXXXXXX")"
    trap 'rm -f "$password_file"' EXIT
    openssl rand -hex 32 | tr -d '\n' > "$password_file"
    "${kube[@]}" -n argocd create secret generic argocd-redis --from-file="auth=$password_file"
  )
  local manifests="$work/argocd-fixture"
  mkdir -p "$manifests"
  curl --fail --silent --show-error --location --retry 3 https://raw.githubusercontent.com/argoproj/argo-cd/v3.5.8/manifests/install.yaml -o "$manifests/upstream.yaml"
  # Install the fixture settings with the original pod templates so cold starts
  # do not create a second ReplicaSet while the first one is still pulling images.
  cat > "$manifests/kustomization.yaml" <<'YAML'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [upstream.yaml, redis-service.yaml]
patches:
  - patch: |-
      apiVersion: v1
      kind: ConfigMap
      metadata:
        name: argocd-cmd-params-cm
      data:
        redis.server: trustspan-redis.argocd.svc:6379
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: argocd-redis
      spec:
        template:
          spec:
            initContainers:
              - name: secret-init
                $patch: delete
            containers:
              - name: redis
                image: public.ecr.aws/docker/library/redis:8.2.3-alpine@sha256:08ad0b1d280850169a790dba1393ff7a90aef951fc19632cf4d3ce4f78e679ba
                imagePullPolicy: IfNotPresent
                readinessProbe:
                  tcpSocket:
                    port: 6379
YAML
  if [[ "$mode" == rollout ]]; then
    local deployment
    for deployment in argocd-server argocd-dex-server argocd-applicationset-controller argocd-notifications-controller; do
      cat >> "$manifests/kustomization.yaml" <<YAML
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: $deployment
      spec:
        replicas: 0
YAML
    done
  fi
  # Keep Redis on the pod network when the ephemeral runner drops ClusterIP connections.
  cat > "$manifests/redis-service.yaml" <<'YAML'
apiVersion: v1
kind: Service
metadata:
  name: trustspan-redis
spec:
  clusterIP: None
  selector: {app.kubernetes.io/name: argocd-redis}
  ports: [{name: redis, port: 6379, targetPort: 6379}]
YAML
  "${kube[@]}" apply --server-side --force-conflicts -n argocd -k "$manifests"
  argo_fixture_wait "$mode"
}

argo_fixture_publish_git() {
  local work="$1" gitroot="$2"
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
}
