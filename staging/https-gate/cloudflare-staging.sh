#!/usr/bin/env bash
set -euo pipefail

output_dir="${1:-artifacts/cdn-gate}"
origin_name=origin.trustspan.test
scratch="$(mktemp -d)"
origin_pid=
tunnel_pid=
stop_tunnel() {
  if [[ -z "$tunnel_pid" ]]; then return; fi
  kill "$tunnel_pid" 2>/dev/null || true
  wait "$tunnel_pid" 2>/dev/null || true
  tunnel_pid=
}
cleanup() {
  stop_tunnel
  if [[ -n "$origin_pid" ]]; then kill "$origin_pid" 2>/dev/null || true; fi
  rm -f "$scratch/origin.key" "$scratch/origin.pem" "$scratch/cloudflared.log" "$scratch/readiness.log" "$scratch/https-gate"
  rmdir "$scratch"
}
trap cleanup EXIT
mkdir -p "$output_dir"

go build -o "$scratch/https-gate" .
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
  -subj "/CN=$origin_name" -addext "subjectAltName=DNS:$origin_name" \
  -addext 'extendedKeyUsage=serverAuth' -keyout "$scratch/origin.key" -out "$scratch/origin.pem"
TRUSTSPAN_ORIGIN_EVIDENCE_KEY="$(openssl rand -hex 32)"
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  echo "::add-mask::$TRUSTSPAN_ORIGIN_EVIDENCE_KEY"
fi
export TRUSTSPAN_ORIGIN_EVIDENCE_KEY
"$scratch/https-gate" origin -listen 127.0.0.1:8443 -cert "$scratch/origin.pem" -key "$scratch/origin.key" &
origin_pid=$!

start_tunnel() {
  "${TRUSTSPAN_CLOUDFLARED:-cloudflared}" tunnel --no-autoupdate --protocol http2 \
    --url https://127.0.0.1:8443 --origin-server-name "$origin_name" --origin-ca-pool "$scratch/origin.pem" \
    > "$scratch/cloudflared.log" 2>&1 &
  tunnel_pid=$!
}

wait_for_tunnel() {
  local deadline=$((SECONDS + 50))
  endpoint=
  readiness_status=
  while (( SECONDS < deadline )) && kill -0 "$tunnel_pid" 2>/dev/null; do
    endpoint="$(grep -Eom1 'https://[a-z0-9-]+\.trycloudflare\.com' "$scratch/cloudflared.log" || true)"
    if [[ -n "$endpoint" ]] &&
      readiness_status="$(curl --max-time 3 --silent --show-error --output /dev/null --write-out '%{http_code}' \
        "$endpoint/__trustspan/tls" 2>"$scratch/readiness.log")" &&
      [[ "$readiness_status" == 400 ]]; then
      return 0
    fi
    sleep 2
  done
  return 1
}

record_readiness_failure() {
  local attempt="$1"
  printf 'Quick Tunnel attempt %s did not reach the staging origin (last HTTP status: %s).\n' \
    "$attempt" "${readiness_status:-none}" >&2
  cat "$scratch/cloudflared.log" >&2
  if [[ -s "$scratch/readiness.log" ]]; then
    cat "$scratch/readiness.log" >&2
  fi
  if [[ -n "$endpoint" ]]; then
    "$scratch/https-gate" check -url "$endpoint/__trustspan/tls" -route tunnel \
      -origin-name "$origin_name" -origin-cert "$scratch/origin.pem" \
      -output "$output_dir/readiness-$attempt.json" -summary "$output_dir/readiness-$attempt.md" || true
  fi
}

ready=false
for attempt in 1 2; do
  : > "$scratch/readiness.log"
  start_tunnel
  if wait_for_tunnel; then
    ready=true
    break
  fi
  record_readiness_failure "$attempt"
  stop_tunnel
done
if [[ "$ready" != true ]]; then
  echo 'Cloudflare did not deliver the staging health request after two Quick Tunnel attempts' >&2
  exit 1
fi

observe() {
  local name="$1" policy="$2" client="$3" expected_status="$4" expected_group="$5"
  local status=0
  "$scratch/https-gate" check -url "$endpoint/__trustspan/tls" -route tunnel \
    -origin-name "$origin_name" -origin-cert "$scratch/origin.pem" -policy "$policy" -client "$client" \
    -output "$output_dir/$name.json" -summary "$output_dir/$name.md" || status=$?
  if [[ "$status" != "$expected_status" ]]; then
    cat "$scratch/cloudflared.log"
    return 1
  fi
  if ! jq -e --arg group "$expected_group" \
    '.httpOutcome == "delivered" and .clientToEdge.keyExchangeGroup == $group
      and .originTLS.verdict == "pass" and .cdnTunnelTransit.verdict == "unknown"' "$output_dir/$name.json"; then
    cat "$scratch/cloudflared.log"
    return 1
  fi
}

observe hybrid fallback hybrid 2 X25519MLKEM768
observe fallback fallback classical 2 X25519

status=0
"$scratch/https-gate" check -url "$endpoint/__trustspan/tls" -route tunnel \
  -origin-name "$origin_name" -origin-cert "$scratch/origin.pem" -policy strict -client classical \
  -output "$output_dir/strict-classical.json" -summary "$output_dir/strict-classical.md" || status=$?
test "$status" -eq 1
jq -e '.verdict == "fail" and .clientToEdge.verdict == "fail"' "$output_dir/strict-classical.json"
