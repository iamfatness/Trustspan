#!/usr/bin/env bash
set -euo pipefail

state="$(realpath "$1")"
target="$2"
[[ "$target" == stage-east || "$target" == stage-west ]]
[[ -f "$state/affected.git" && -f "$state/recovery.git" && -f "$state/baseline.git" ]]
baseline="$(cat "$state/baseline.git")"
recovery="$(cat "$state/recovery.git")"
[[ "$baseline" =~ ^[[:xdigit:]]{40}$ && "$recovery" =~ ^[[:xdigit:]]{40}$ && "$baseline" != "$recovery" ]]
kube=(kubectl --context kind-trustspan-release -n argocd)
application="$("${kube[@]}" get application "$target" -o json)"
patch="$(jq -cer --arg before "$recovery" --arg after "$baseline" '
  select(.operation == null and .spec.source.targetRevision == $before and .status.sync.revision == $before)
  | [{op: "test", path: "/metadata/resourceVersion", value: .metadata.resourceVersion},
     {op: "replace", path: "/spec/source/targetRevision", value: $after},
     {op: "add", path: "/operation", value: {initiatedBy: {username: "trustspan-test-fixture"},
       sync: {revision: $after, prune: true}}}]
' <<<"$application")"
"${kube[@]}" patch application "$target" --type=json -p "$patch"
"${kube[@]}" wait --for="jsonpath={.status.sync.revision}=$baseline" application/"$target" --timeout=120s
"${kube[@]}" wait --for="jsonpath={.status.operationState.syncResult.revision}=$baseline" application/"$target" --timeout=120s
"${kube[@]}" wait --for="jsonpath={.status.operationState.phase}=Succeeded" application/"$target" --timeout=120s
