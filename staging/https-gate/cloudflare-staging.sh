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
  rm -f "$scratch/origin.key" "$scratch/origin.pem" "$scratch/cloudflared.log" "$scratch/readiness.log" "$scratch/dns.log" "$scratch/https-gate"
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

tunnel_dns_ready() {
  local answer
  if ! answer="$(curl --fail --silent --show-error --max-time 3 --get \
    --header 'accept: application/dns-json' --data-urlencode "name=${endpoint#https://}" --data-urlencode 'type=A' \
    'https://cloudflare-dns.com/dns-query' 2>"$scratch/dns.log")" ||
    ! jq -e '.Status | type == "number"' <<< "$answer" >/dev/null 2>&1; then
    dns_readiness=resolver-unavailable
    return 0
  fi
  if jq -e '.Status == 0 and any(.Answer[]?; .type == 1)' <<< "$answer" > /dev/null; then
    dns_readiness=published
    return 0
  fi
  dns_readiness=pending
  return 1
}

wait_for_tunnel() {
  local deadline=$((SECONDS + 90))
  endpoint=
  readiness_status=
  dns_readiness=not-checked
  while (( SECONDS < deadline )) && kill -0 "$tunnel_pid" 2>/dev/null; do
    endpoint="$(grep -Eom1 'https://[a-z0-9-]+\.trycloudflare\.com' "$scratch/cloudflared.log" || true)"
    # An early negative lookup can keep the runner resolver from seeing the new hostname.
    if [[ -n "$endpoint" ]] && { [[ "$dns_readiness" == published ]] || tunnel_dns_ready; } &&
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
  local attempt="$1" retry_delay="$2" assigned=false
  if [[ -n "$endpoint" ]]; then assigned=true; fi
  jq -n --argjson attempt "$attempt" --argjson assigned "$assigned" --argjson retryDelay "$retry_delay" \
    --arg dns "$dns_readiness" --arg provisioning "$provisioning_status" --arg readiness "$readiness_status" '
    def http_status: if . == "" or . == "000" then null else tonumber end;
    {attempt: $attempt, hostnameAssigned: $assigned, provisioningHttpStatus: ($provisioning | http_status),
      dnsReadiness: $dns, readinessHttpStatus: ($readiness | http_status), retryDelaySeconds: $retryDelay}
  ' > "$output_dir/tunnel-attempt-$attempt.json"
  printf 'Quick Tunnel attempt %s did not reach the staging origin (DNS: %s, last HTTP status: %s).\n' \
    "$attempt" "$dns_readiness" "${readiness_status:-none}" >&2
  cat "$scratch/cloudflared.log" >&2
  if [[ -s "$scratch/readiness.log" ]]; then
    cat "$scratch/readiness.log" >&2
  fi
  if [[ -s "$scratch/dns.log" ]]; then
    cat "$scratch/dns.log" >&2
  fi
  if [[ -n "$endpoint" && "$dns_readiness" != pending ]]; then
    "$scratch/https-gate" check -url "$endpoint/__trustspan/tls" -route tunnel \
      -origin-name "$origin_name" -origin-cert "$scratch/origin.pem" \
      -output "$output_dir/readiness-$attempt.json" -summary "$output_dir/readiness-$attempt.md" || true
  fi
}

ready=false
for attempt in 1 2 3; do
  : > "$scratch/readiness.log"
  : > "$scratch/dns.log"
  start_tunnel
  if wait_for_tunnel; then
    ready=true
    break
  fi
  provisioning_status="$(sed -nE 's/.*quick tunnel provisioning failed with status ([1-5][0-9][0-9])([^0-9].*)?$/\1/p' \
    "$scratch/cloudflared.log" | tail -n 1)"
  retry_delay=0
  if (( attempt < 3 )) && [[ "$provisioning_status" == 429 || "$readiness_status" == 429 ]]; then
    retry_delay=$((30 * attempt + RANDOM % 10))
  fi
  record_readiness_failure "$attempt" "$retry_delay"
  stop_tunnel
  if (( retry_delay )); then
    printf 'Cloudflare rate limited the tunnel. Retrying in %s seconds.\n' "$retry_delay" >&2
    sleep "$retry_delay"
  elif (( attempt >= 2 )); then
    break
  fi
done
if [[ "$ready" != true ]]; then
  printf 'Cloudflare did not deliver the staging health request after %s Quick Tunnel attempts.\n' "$attempt" >&2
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
