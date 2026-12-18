#!/usr/bin/env bash
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export TRUSTSPAN_TEST_SLEEP
TRUSTSPAN_TEST_SLEEP="$(command -v sleep)"
mkdir -p "$work/bin"
cat > "$work/bin/cloudflared" <<'EOF'
#!/usr/bin/env bash
printf 'quick tunnel provisioning failed with status %s: fixture\n' "$TRUSTSPAN_TEST_STATUS" >&2
exit 1
EOF
cat > "$work/bin/sleep" <<'EOF'
#!/usr/bin/env bash
if (( $1 >= 30 )); then
  printf '%s\n' "$1" >> "$TRUSTSPAN_TEST_DELAYS"
else
  exec "$TRUSTSPAN_TEST_SLEEP" "$@"
fi
EOF
chmod 0755 "$work/bin/cloudflared" "$work/bin/sleep"

exercise() {
  local status="$1" attempts="$2" output="$work/$1" result=0
  PATH="$work/bin:$PATH" TRUSTSPAN_CLOUDFLARED="$work/bin/cloudflared" TRUSTSPAN_TEST_STATUS="$status" \
    TRUSTSPAN_TEST_DELAYS="$work/delays-$status" bash cloudflare-staging.sh "$output" > "$work/staging-$status.log" 2>&1 || result=$?
  if [[ "$result" != 1 ]]; then
    cat "$work/staging-$status.log" >&2
    return 1
  fi
  grep -Fq "after $attempts Quick Tunnel attempts" "$work/staging-$status.log"
  jq -e -s --argjson status "$status" --argjson attempts "$attempts" '
    length == $attempts and all(.[]; .provisioningHttpStatus == $status
      and (.hostnameAssigned | not) and .readinessHttpStatus == null)
    and .[-1].retryDelaySeconds == 0
  ' "$output"/tunnel-attempt-*.json
}

exercise 429 3
jq -e -s '
  .[0].retryDelaySeconds >= 30 and .[0].retryDelaySeconds <= 39
    and .[1].retryDelaySeconds >= 60 and .[1].retryDelaySeconds <= 69
' "$work/429"/tunnel-attempt-*.json
jq -r -s '.[0:2][] | .retryDelaySeconds' "$work/429"/tunnel-attempt-*.json | diff - "$work/delays-429"
exercise 403 2
test ! -e "$work/delays-403"
echo 'Quick Tunnel provisioning retries and exhaustion diagnostics verified with fixture responses.'

cat > "$work/bin/dns-cloudflared" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' 'https://fixture-dns-readiness.trycloudflare.com'
exec "$TRUSTSPAN_TEST_SLEEP" 30
EOF
cat > "$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${@: -1}" in
  https://cloudflare-dns.com/dns-query)
    [[ " $* " == *'name=fixture-dns-readiness.trycloudflare.com'* ]]
    if [[ -s "$TRUSTSPAN_TEST_DNS_LOG" ]]; then
      printf '%s\n' published >> "$TRUSTSPAN_TEST_DNS_LOG"
      printf '%s\n' '{"Status":0,"Answer":[{"type":1,"data":"192.0.2.10"}]}'
    else
      printf '%s\n' pending >> "$TRUSTSPAN_TEST_DNS_LOG"
      printf '%s\n' '{"Status":3}'
    fi
    ;;
  https://fixture-dns-readiness.trycloudflare.com/__trustspan/tls)
    printf '%s\n' https >> "$TRUSTSPAN_TEST_DNS_LOG"
    printf '%s' 400
    ;;
  *) exit 1 ;;
esac
EOF
cat > "$work/bin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == build && "$2" == -o ]]
cp "$TRUSTSPAN_TEST_GATE" "$3"
EOF
cat > "$work/https-gate" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == origin ]]; then exec "$TRUSTSPAN_TEST_SLEEP" 30; fi
shift
while (( $# )); do
  case "$1" in
    -client) client="$2" ;;
    -policy) policy="$2" ;;
    -output) output="$2" ;;
  esac
  shift 2
done
group=X25519
if [[ "$client" == hybrid ]]; then group=X25519MLKEM768; fi
if [[ "$policy" == strict ]]; then
  printf '%s\n' '{"verdict":"fail","clientToEdge":{"verdict":"fail"}}' > "$output"
  exit 1
fi
jq -n --arg group "$group" '{httpOutcome:"delivered",clientToEdge:{keyExchangeGroup:$group},
  originTLS:{verdict:"pass"},cdnTunnelTransit:{verdict:"unknown"}}' > "$output"
exit 2
EOF
chmod 0755 "$work/bin/dns-cloudflared" "$work/bin/curl" "$work/bin/go" "$work/https-gate"
PATH="$work/bin:$PATH" TRUSTSPAN_CLOUDFLARED="$work/bin/dns-cloudflared" \
  TRUSTSPAN_TEST_GATE="$work/https-gate" TRUSTSPAN_TEST_DNS_LOG="$work/dns-checks" \
  bash cloudflare-staging.sh "$work/dns" > "$work/dns.log" 2>&1 || { cat "$work/dns.log" >&2; exit 1; }
printf '%s\n' pending published https | diff - "$work/dns-checks"
echo 'Quick Tunnel HTTPS readiness waits for the published DNS record.'
