#!/usr/bin/env bash
set -euo pipefail
umask 077

image="$1"
output="$2"
vault_image='hashicorp/vault@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569'
state="$(mktemp -d)"
vault=
cleanup() {
  if [[ -n "$vault" ]]; then docker rm -f "$vault" >/dev/null; fi
  rm -f "$state/root-token" "$state/vault-ca.pem" "$state/evidence.json"
  rmdir "$state"
}
trap cleanup EXIT

bind_path() {
  if command -v cygpath >/dev/null; then cygpath -am "$1"; else realpath "$1"; fi
}
export MSYS_NO_PATHCONV=1
printf '%s\n' "$(openssl rand -hex 32)" > "$state/root-token"
vault="$(VAULT_DEV_ROOT_TOKEN_ID="$(cat "$state/root-token")" docker run --detach --network none --log-driver none \
  --env VAULT_DEV_ROOT_TOKEN_ID "$vault_image" server -dev -dev-tls -dev-no-store-token -dev-tls-cert-dir=/tmp)"
ready=false
for ((attempt=0;attempt<50;attempt++)); do
  if docker exec "$vault" sh -ec 'VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/tmp/vault-ca.pem vault status' >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true
docker cp "$vault:/tmp/vault-ca.pem" "$(bind_path "$state")/vault-ca.pem"

identity="$(id -u):$(id -g)"
if [[ "${TRUSTSPAN_NATIVE_RENEWAL:-0}" == 1 ]]; then identity=0:0; fi
docker run --rm --pull never --network "container:$vault" --user "$identity" \
  --env TRUSTSPAN_NATIVE_RENEWAL \
  --mount "type=bind,source=$(bind_path test/control),target=/app/test/control,readonly" \
  --mount "type=bind,source=$(bind_path "$state"),target=/state" \
  --env NODE_EXTRA_CA_CERTS=/state/vault-ca.pem --entrypoint node "$image" \
  test/control/staging-vault-renewal.mjs /state/root-token /state/evidence.json
cp "$state/evidence.json" "$output"
