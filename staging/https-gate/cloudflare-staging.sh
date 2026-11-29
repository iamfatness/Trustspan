#!/usr/bin/env bash
set -euo pipefail

output_dir="${1:-artifacts/cdn-gate}"
origin_name=origin.trustspan.test
scratch="$(mktemp -d)"
origin_pid=
tunnel_pid=
cleanup() {
  if [[ -n "$tunnel_pid" ]]; then kill "$tunnel_pid" 2>/dev/null || true; fi
  if [[ -n "$origin_pid" ]]; then kill "$origin_pid" 2>/dev/null || true; fi
  rm -f "$scratch/origin.key" "$scratch/origin.pem" "$scratch/cloudflared.log" "$scratch/https-gate"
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

"${TRUSTSPAN_CLOUDFLARED:-cloudflared}" tunnel --no-autoupdate --protocol http2 \
  --url https://127.0.0.1:8443 --origin-server-name "$origin_name" --origin-ca-pool "$scratch/origin.pem" \
  > "$scratch/cloudflared.log" 2>&1 &
tunnel_pid=$!

endpoint=
ready=false
for attempt in {1..55}; do
  endpoint="$(grep -Eom1 'https://[a-z0-9-]+\.trycloudflare\.com' "$scratch/cloudflared.log" || true)"
  if [[ -n "$endpoint" ]] && curl --max-time 3 --silent --output /dev/null --write-out '%{http_code}' \
    "$endpoint/__trustspan/tls" | grep -qx '400'; then
    ready=true
    break
  fi
  if ! kill -0 "$tunnel_pid" 2>/dev/null; then
    cat "$scratch/cloudflared.log"
    exit 1
  fi
  sleep 2
done
if [[ "$ready" != "true" ]]; then
  cat "$scratch/cloudflared.log"
  if [[ -n "$endpoint" ]]; then
    "$scratch/https-gate" check -url "$endpoint/__trustspan/tls" -route tunnel \
      -origin-name "$origin_name" -origin-cert "$scratch/origin.pem" \
      -output "$output_dir/readiness.json" -summary "$output_dir/readiness.md" || true
  fi
  echo 'Cloudflare did not deliver the staging health request before the readiness deadline' >&2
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
