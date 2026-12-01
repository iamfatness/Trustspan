#!/usr/bin/env bash
set -euo pipefail
operation="$1"
state="$(realpath -m "$2")"
if [[ "$operation" == build ]]; then
  private="$state/oci"
  mkdir -p "$private"
  cp "$(command -v kubectl)" "$private/kubectl"
  kubectl --context kind-trustspan-release config view --minify --flatten --raw > "$state/kubeconfig"
  chmod 600 "$state/kubeconfig"
  docker build -t trustspan-release-runner:v06 -f test/control/runner.Dockerfile "$private"
elif [[ "$operation" =~ ^[123]$ ]]; then
  proof="$(realpath -m "$3")"
  mkdir -p "$proof"
  docker run --rm --read-only --tmpfs /tmp:exec --network host \
    --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD:ro" -v "$state:$state" -v "$proof:$proof" -w "$PWD" \
    --env "KUBECONFIG=$state/kubeconfig" --env "TRUSTSPAN_HTTPS_GATE=$state/build/https-gate" \
    --env "TRUSTSPAN_BC_CLASSPATH=$PWD/java/target/dependency/*" \
    --env TRUSTSPAN_PACKAGED_COORDINATOR \
    --env "GITHUB_SHA=${GITHUB_SHA:-$(git rev-parse HEAD)}" \
    trustspan-release-runner:v06 test/control/rehearse.mjs "$state" "$proof" "$operation" "${@:4}"
else
  echo 'Use build or a rehearsal ordinal from 1 through 3.' >&2
  exit 2
fi
