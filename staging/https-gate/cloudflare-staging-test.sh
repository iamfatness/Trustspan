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
if (( $1 >= 15 )); then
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
  .[0].retryDelaySeconds >= 15 and .[0].retryDelaySeconds <= 24
    and .[1].retryDelaySeconds >= 30 and .[1].retryDelaySeconds <= 39
' "$work/429"/tunnel-attempt-*.json
jq -r -s '.[0:2][] | .retryDelaySeconds' "$work/429"/tunnel-attempt-*.json | diff - "$work/delays-429"
exercise 403 2
test ! -e "$work/delays-403"
echo 'Quick Tunnel provisioning retries and exhaustion diagnostics verified with fixture responses.'
