#!/usr/bin/env bash

argo_fixture_install() {
  local work="$1"
  "${kube[@]}" create namespace argocd
  curl --fail --silent --show-error --location --retry 3 https://raw.githubusercontent.com/argoproj/argo-cd/v3.5.8/manifests/install.yaml -o "$work/argocd.yaml"
  "${kube[@]}" apply --server-side --force-conflicts -n argocd -f "$work/argocd.yaml"
  "${kube[@]}" -n argocd rollout status deployment/argocd-repo-server --timeout=180s
  "${kube[@]}" -n argocd rollout status statefulset/argocd-application-controller --timeout=180s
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
