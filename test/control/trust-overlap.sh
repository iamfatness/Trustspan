#!/usr/bin/env bash
set -euo pipefail

state="$(realpath "$1")"
proof="$(realpath -m "$2")"
target="${STAGING_TARGET:-stage-east}"
case "$target" in
  stage-east|stage-west) ;;
  *) echo "Unsupported staging target: $target" >&2; exit 1 ;;
esac
mkdir -p "$proof"
workload=trust-overlap
kube=(kubectl --context kind-trustspan-release -n "$target")
pki="$state/$target/pki"
target_hash="$(jq -er '.trust.targetSha256' "$state/$target/verification.json")"
gate="$state/build/https-gate"
source_commit="${GITHUB_SHA:-$(git rev-parse HEAD)}"
scratch="$(mktemp -d)"
forward=

stop_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
    forward=
  fi
}

cleanup() {
  stop_forward
  rm -f "$scratch/envoy.json" "$scratch/overlap.pem" "$scratch/forward.log"
  rmdir "$scratch"
}
trap cleanup EXIT

cat "$pki/root-a.pem" "$pki/root-b.pem" > "$scratch/overlap.pem"
old_root="$(openssl x509 -in "$pki/root-a.pem" -fingerprint -sha256 -noout | cut -d= -f2)"
new_root="$(openssl x509 -in "$pki/root-b.pem" -fingerprint -sha256 -noout | cut -d= -f2)"

observe() {
  local phase="$1" origin="$2" ca="$3" expected="$4" fingerprint="$5" authentication="$6"
  local config="$workload-$phase" revision

  "$gate" operator-template --origin "$origin" --ca "$ca" > "$scratch/envoy.json"
  revision="$("$gate" operator-template --origin "$origin" --ca "$ca" --revision)"
  "${kube[@]}" create configmap "$config" --from-file="envoy.json=$scratch/envoy.json" --dry-run=client -o yaml |
    "${kube[@]}" apply -f -

  "${kube[@]}" get deployment gateway -o json |
    jq --arg name "$workload" --arg config "$config" '{
      apiVersion, kind, metadata: {name: $name},
      spec: (.spec | .selector.matchLabels.app = $name | .template.metadata = {labels: {app: $name}}
        | (.template.spec.volumes[] | select(.name == "config").configMap.name) = $config)
    }' | "${kube[@]}" apply -f -
  "${kube[@]}" rollout status "deployment/$workload" --timeout=90s
  "${kube[@]}" port-forward --address 127.0.0.1 "deployment/$workload" 28446:8444 29903:9901 > "$scratch/forward.log" 2>&1 &
  forward=$!
  for attempt in {1..10}; do
    if curl -fs --max-time 2 http://127.0.0.1:29903/ready >/dev/null; then break; fi
    if [[ "$attempt" == 10 ]] || ! kill -0 "$forward" 2>/dev/null; then
      cat "$scratch/forward.log" >&2
      return 1
    fi
    sleep 1
  done

  TRUSTSPAN_STAGE_CHALLENGE="$(openssl rand -hex 16)" TRUSTSPAN_STAGE_TARGET="$target_hash" \
    node src/operator-envoy.mjs --endpoint https://127.0.0.1:28446/fixture --admin http://127.0.0.1:29903/ \
    --gateway-ca "$pki/gateway.pem" --log-program kubectl --log-arg=--context --log-arg=kind-trustspan-release \
    --log-arg=-n --log-arg="$target" --log-arg=logs --log-arg=--tail=50 --log-arg="deployment/$workload" \
    --rsa-retirement > "$proof/$phase.json"

  jq -e --arg revision "$revision" --arg expected "$expected" --arg fingerprint "$fingerprint" --arg authentication "$authentication" '
    .revision == $revision and (.checks | any(.id == "client-tls" and .verdict == "pass"))
    and (if $expected == "pass" then
      (.checks | any(.id == "upstream-tls" and .verdict == "pass")) and
      (.checks | any(.id == "workload" and .verdict == "pass")) and
      .authentication.upstream.status == $authentication and
      (.authentication.upstream.chain | any(.role == "anchor" and .sha256 == $fingerprint))
    else
      (.checks | any(.id == "upstream-tls" and .verdict == "fail" and .reason == "untrusted-chain")) and
      (.checks | any(.id == "workload" and .verdict == "fail"))
    end)
  ' "$proof/$phase.json"

  node --input-type=module - "$proof/$phase.json" "$state/$target/observer.key" "$target" "$phase" "$source_commit" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';
import { readJson, seal } from './src/operator-evidence.mjs';
import { hash } from './src/release-state.mjs';
import scenario from './fixtures/shared-ca-retirement.v1.json' with { type: 'json' };

const [path, key, location, phase, sourceRevision] = process.argv.slice(2);
const envelope = seal({ kind: 'acceptance-trust-overlap', schemaVersion: 1, evidenceClass: scenario.evidenceClass,
  manifestSha256: hash(scenario), location, phase, sourceRevision, observedAt: new Date().toISOString(),
  observation: readJson(path) }, readFileSync(key));
writeFileSync(path, JSON.stringify(envelope) + '\n');
JS
  stop_forward
}

observe initial origin-a "$pki/root-a.pem" pass "$old_root" rsa-observed
observe overlap-old origin-a "$scratch/overlap.pem" pass "$old_root" rsa-observed
observe overlap-new origin-b "$scratch/overlap.pem" pass "$new_root" no-rsa-observed
observe retired-origin origin-a "$pki/root-b.pem" fail '' ''
observe retired-trust origin-b "$pki/root-b.pem" pass "$new_root" no-rsa-observed
