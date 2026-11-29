#!/usr/bin/env bash
set -euo pipefail
mode="$1"
started=$SECONDS
out="$(realpath -m "$2")"
repo="$(pwd)"
scratch="$(mktemp -d)"
name="trustspan-$(openssl rand -hex 6)"
admin_port=19901
https_port=18444
network=
namespace=
port_forward=
container=
origin_image="$name-origin:fixture"
image="$(cat staging/https-gate/envoy-image.txt)"
mkdir -p "$out" "$scratch/build"
cleanup() {
  if [[ -n "$port_forward" ]]; then kill "$port_forward" 2>/dev/null || true; fi
  if [[ -n "$namespace" ]]; then "${kube[@]}" delete namespace "$namespace" --wait=false >/dev/null 2>&1 || true; fi
  if [[ -n "$network" ]]; then
    docker rm -f "$name-a" "$name-b" "$name-gateway" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
  fi
  docker image rm "$origin_image" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT

if [[ "$mode" != standalone-envoy && "$mode" != kubernetes-envoy ]]; then exit 2; fi
if [[ "$mode" == kubernetes-envoy ]]; then
  kube=(kubectl --context kind-trustspan)
  "${kube[@]}" cluster-info >/dev/null
fi
CGO_ENABLED=0 go -C staging/https-gate build -o "$scratch/build/https-gate" .
fixture="$scratch/build/https-gate"
"$fixture" operator-fixture --output "$scratch/pki"
cp test/operator-origin.Dockerfile "$scratch/build/Dockerfile"
docker build -t "$origin_image" "$scratch/build"
node test/operator-setup.mjs prepare "$scratch" "$mode" gateway-tls policies/operator-gateway.v1.json
if [[ "$mode" == standalone-envoy ]]; then
  docker pull "$image"
  docker network create "$name" >/dev/null
  network="$name"
  for role in a b; do
    docker run -d --name "$name-$role" --network "$network" --network-alias "origin-$role" \
      --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
      -v "$scratch/pki:/fixture:ro" "$origin_image" operator-origin --listen :8443 \
      --cert "/fixture/origin-$role.pem" --key "/fixture/origin-$role.key" >/dev/null
  done
else
  "${kube[@]}" create namespace "$name" >/dev/null
  namespace="$name"
  kind load docker-image "$origin_image" --name trustspan
  "${kube[@]}" -n "$namespace" create secret generic fixture-pki --from-file="$scratch/pki" >/dev/null
  for role in a b; do
    "${kube[@]}" -n "$namespace" apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: origin-$role
  labels: { app: origin-$role }
spec:
  automountServiceAccountToken: false
  containers:
    - name: origin
      image: $origin_image
      imagePullPolicy: Never
      args: [operator-origin, --listen, ":8443", --cert, "/fixture/origin-$role.pem", --key, "/fixture/origin-$role.key"]
      readinessProbe: { tcpSocket: { port: 8443 } }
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
  ports:
    - { port: 8443, targetPort: 8443 }
EOF
    "${kube[@]}" -n "$namespace" wait --for=condition=Ready "pod/origin-$role" --timeout=60s
  done
fi

stage_gateway() {
  local stage="$1" origin="$2" root="$3"
  "$fixture" operator-template --origin "origin-$origin" --ca "$scratch/pki/root-$root.pem" > "$scratch/$stage.json"
  revision=$("$fixture" operator-template --origin "origin-$origin" --ca "$scratch/pki/root-$root.pem" --revision)
  if [[ -n "$network" ]]; then
    docker rm -f "$name-gateway" >/dev/null 2>&1 || true
    docker run -d --name "$name-gateway" --network "$network" \
      -p "127.0.0.1:$https_port:8444" -p "127.0.0.1:$admin_port:9901" \
      --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
      -v "$scratch/pki:/fixture:ro" -v "$scratch/$stage.json:/envoy.json:ro" \
      --entrypoint /usr/local/bin/envoy "$image" -c /envoy.json --disable-hot-restart --concurrency 1 \
      --log-level warning >/dev/null
    log_args=(--log-program docker --log-arg logs --log-arg "$name-gateway")
  else
    if [[ -n "$port_forward" ]]; then
      kill "$port_forward" 2>/dev/null || true
      wait "$port_forward" 2>/dev/null || true
    fi
    "${kube[@]}" -n "$namespace" delete pod gateway --ignore-not-found --wait=true --timeout=45s >/dev/null
    "${kube[@]}" -n "$namespace" create configmap "gateway-$stage" --from-file="envoy.json=$scratch/$stage.json" >/dev/null
    "${kube[@]}" -n "$namespace" apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: gateway
spec:
  automountServiceAccountToken: false
  containers:
    - name: envoy
      image: $image
      command: ["/usr/local/bin/envoy"]
      args: [-c, /config/envoy.json, --disable-hot-restart, --concurrency, "1", --log-level, warning]
      readinessProbe: { tcpSocket: { port: 8444 } }
      volumeMounts:
        - { name: pki, mountPath: /fixture, readOnly: true }
        - { name: config, mountPath: /config, readOnly: true }
  volumes:
    - { name: pki, secret: { secretName: fixture-pki } }
    - { name: config, configMap: { name: gateway-$stage } }
EOF
    "${kube[@]}" -n "$namespace" wait --for=condition=Ready pod/gateway --timeout=90s
    "${kube[@]}" -n "$namespace" port-forward pod/gateway "$https_port:8444" "$admin_port:9901" > "$scratch/forward.log" 2>&1 &
    port_forward=$!
    log_args=(--log-program kubectl --log-arg=--context --log-arg=kind-trustspan --log-arg=-n --log-arg "$namespace" --log-arg logs --log-arg gateway)
  fi
  for _ in {1..45}; do
    if curl -fsS --max-time 1 "http://127.0.0.1:$admin_port/ready" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  echo "Envoy readiness timed out" >&2
  return 1
}

collect() {
  local output="$1" phase="$2"
  shift 2
  local params=(--endpoint "https://127.0.0.1:$https_port/fixture" --admin "http://127.0.0.1:$admin_port/"
    --gateway-ca "$scratch/pki/gateway.pem" "${log_args[@]}" "$@")
  local adapter_args=(--adapter "$(command -v node)" --adapter-arg "$repo/src/operator-envoy.mjs")
  for param in "${params[@]}"; do adapter_args+=("--adapter-arg=$param"); done
  node src/operator-stage.mjs collect --manifest "$scratch/target.json" --source-commit "${GITHUB_SHA:-$(git rev-parse HEAD)}" \
    --policy policies/operator-gateway.v1.json --key "$scratch/publisher.key" --out "$scratch/$output.json" --revision "$revision" --phase "$phase" "${adapter_args[@]}"
}

gate() {
  local name="$1" phase="$2" status=0 expected="$3"
  node src/operator-stage.mjs gate --manifest "$scratch/target.json" --trust "$scratch/trust.json" \
    --baseline "$scratch/baseline.json" --approval "$scratch/approval.json" --candidate "$scratch/$name.json" \
    --phase "$phase" --revision "$revision" --enforce --out "$scratch/$name-decision.json" || status=$?
  test "$status" -eq "$expected"
}

stage_gateway baseline a a
baseline_ready=$((SECONDS-started))
collect baseline baseline
node src/operator-stage.mjs approve --manifest "$scratch/target.json" --trust "$scratch/trust.json" \
  --baseline "$scratch/baseline.json" --key "$scratch/reviewer.key" --out "$scratch/approval.json"
stage_gateway stale b a
collect blocked promotion
gate blocked promotion 1
jq -e '.finding == "upstream-tls"' "$scratch/blocked-decision.json"
failure_found=$((SECONDS-started))
stage_gateway deployment b b
collect deployment deployment
gate deployment deployment 0
collect unknown promotion --omit-upstream
gate unknown promotion 2
stage_gateway rollback a a
collect rollback rollback
gate rollback rollback 0
node test/operator-setup.mjs bundle "$scratch"
node src/operator-stage.mjs verify --manifest "$scratch/target.json" --trust "$scratch/trust.json" \
  --bundle "$scratch/bundle.json" --out "$out/verification.json"
cp "$scratch"/{target,trust,bundle}.json "$out/"
printf 'Seconds until the baseline gateway was ready: %s\nSeconds until the first blocking rule: %s\n' \
  "$baseline_ready" "$failure_found" | tee "$out/timing.txt"
