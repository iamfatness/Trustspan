#!/usr/bin/env bash

argo_fixture_configure_redis() {
  # A headless service keeps the fixture cache on the pod network when the
  # ephemeral kind runner intermittently drops Redis ClusterIP connections.
  "${kube[@]}" -n argocd apply -f - <<'YAML'
apiVersion: v1
kind: Service
metadata:
  name: trustspan-redis
spec:
  clusterIP: None
  selector: {app.kubernetes.io/name: argocd-redis}
  ports: [{name: redis, port: 6379, targetPort: 6379}]
YAML
  "${kube[@]}" -n argocd patch configmap argocd-cmd-params-cm --type=merge \
    -p '{"data":{"redis.server":"trustspan-redis.argocd.svc:6379"}}'
  "${kube[@]}" -n argocd rollout restart deployment/argocd-repo-server deployment/argocd-server statefulset/argocd-application-controller
  for resource in deployment/argocd-redis deployment/argocd-repo-server deployment/argocd-server statefulset/argocd-application-controller; do
    if ! "${kube[@]}" -n argocd rollout status "$resource" --timeout=120s; then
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
  local work="$1"
  "${kube[@]}" create namespace argocd
  (
    umask 077
    local password_file
    password_file="$(mktemp "$work/redis-password.XXXXXXXX")"
    trap 'rm -f "$password_file"' EXIT
    openssl rand -hex 32 | tr -d '\n' > "$password_file"
    "${kube[@]}" -n argocd create secret generic argocd-redis --from-file="auth=$password_file"
  )
  curl --fail --silent --show-error --location --retry 3 https://raw.githubusercontent.com/argoproj/argo-cd/v3.5.8/manifests/install.yaml -o "$work/argocd.yaml"
  "${kube[@]}" apply --server-side --force-conflicts -n argocd -f "$work/argocd.yaml"
  # Keep the upstream Redis digest on its public ECR mirror and initialize auth through
  # the fixture administrator so startup does not depend on the init pod's API path.
  "${kube[@]}" -n argocd patch deployment argocd-redis --type=strategic -p '{
    "spec":{"template":{"spec":{
      "initContainers":[{"name":"secret-init","$patch":"delete"}],
      "containers":[{"name":"redis","image":"public.ecr.aws/docker/library/redis:8.2.3-alpine@sha256:08ad0b1d280850169a790dba1393ff7a90aef951fc19632cf4d3ce4f78e679ba",
        "imagePullPolicy":"IfNotPresent","readinessProbe":{"tcpSocket":{"port":6379}}}]
    }}}
  }'
  argo_fixture_configure_redis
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
