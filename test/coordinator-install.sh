#!/usr/bin/env bash
set -euo pipefail
umask 077
state="$(realpath -m "$1")"
mkdir -p "$state"
name=trustspan-package
ns=trustspan-install
kind create cluster --name "$name" --wait 120s
context="kind-$name"
kube=(kubectl --context "$context" -n "$ns")
kubectl --context "$context" create namespace "$ns"
image="${TRUSTSPAN_IMAGE:-trustspan-coordinator:package-test}"
chart_path="${TRUSTSPAN_CHART:-deploy/chart}"
if [[ -n "${TRUSTSPAN_IMAGE_ARCHIVE:-}" ]]; then
  docker load --input "$TRUSTSPAN_IMAGE_ARCHIVE"
else
  docker build -t "$image" --build-arg "SOURCE_REVISION=${GITHUB_SHA:-}" -f deploy/coordinator.Dockerfile .
fi
kind load docker-image "$image" --name "$name"

openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 2 \
  -subj '/CN=Trustspan fixture CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$state/ca.key" -out "$state/ca.pem"
issuer="issuer.$ns.svc.cluster.local"
for credential in issuer coordinator; do
  identity="$issuer"
  if [[ "$credential" == coordinator ]]; then identity=localhost; fi
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj "/CN=$identity" \
    -keyout "$state/$credential.key" -out "$state/$credential.csr"
  printf '%s\n' "subjectAltName=DNS:$identity" 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$state/$credential.ext"
  openssl x509 -req -in "$state/$credential.csr" -CA "$state/ca.pem" -CAkey "$state/ca.key" -CAcreateserial \
    -days 2 -extfile "$state/$credential.ext" -out "$state/$credential.pem"
  "${kube[@]}" create secret tls "$credential-tls" --cert "$state/$credential.pem" --key "$state/$credential.key"
done

if [[ -n "${TRUSTSPAN_IMPACT_SCOPE_EVIDENCE:-}" ]]; then
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj '/CN=localhost' \
    -keyout "$state/impact-peer.key" -out "$state/impact-peer.csr"
  openssl x509 -req -in "$state/impact-peer.csr" -CA "$state/ca.pem" -CAkey "$state/ca.key" -CAcreateserial \
    -days 2 -extfile "$state/coordinator.ext" -out "$state/impact-peer.pem"
fi

if [[ -n "${TRUSTSPAN_MANUAL_PIN_EVIDENCE:-}" ]]; then
  for pin in previous-pin replacement-pin; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj '/CN=localhost' \
      -keyout "$state/$pin.key" -out "$state/$pin.csr"
    openssl x509 -req -in "$state/$pin.csr" -CA "$state/ca.pem" -CAkey "$state/ca.key" -CAcreateserial \
      -days 2 -extfile "$state/coordinator.ext" -out "$state/$pin.pem"
  done
  openssl x509 -req -in "$state/replacement-pin.csr" -CA "$state/ca.pem" -CAkey "$state/ca.key" -CAcreateserial \
    -days 2 -extfile "$state/coordinator.ext" -out "$state/replacement-pin-reissued.pem"
fi

TRUSTSPAN_FIXTURE="$state" TRUSTSPAN_ISSUER="https://$issuer" node --input-type=module <<'JS'
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { digest, evidenceKeyId, target } from './src/operator-evidence.mjs';

const state = process.env.TRUSTSPAN_FIXTURE;
const issuer = process.env.TRUSTSPAN_ISSUER;
const write = (name, content) => writeFileSync(join(state, name), content, { mode: 0o600 });
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const coordinator = key();
const observer = key();
const application = key();
const signer = key();
const receiver = key();
const receiptSigner = evidenceKeyId(receiver.publicKey);
const adapter = key();
const adapterReviewer = process.env.TRUSTSPAN_ADAPTER_LIFECYCLE_EVIDENCE ? key() : null;
const transitionObserver = process.env.TRUSTSPAN_TRANSITION_EVIDENCE ? key() : null;
const sshLedgerObserver = process.env.TRUSTSPAN_SSH_EVIDENCE ? key() : null;
const federationVerifier = process.env.TRUSTSPAN_FEDERATION_EVIDENCE ? key() : null;
const federationTelemetry = federationVerifier && key();
const delegatedVerifier = process.env.TRUSTSPAN_DELEGATED_EVIDENCE ? key() : null;
const delegatedControlObserver = delegatedVerifier && key();
const webhookVerifier = process.env.TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE ? key() : null;
const webhookTelemetry = webhookVerifier && key();
const manualPinKeys = process.env.TRUSTSPAN_MANUAL_PIN_EVIDENCE ?
  ['issuer', 'delivery', 'runtime'].map(role => ({ role, ...key() })) : [];
const routing = JSON.parse(readFileSync('fixtures/staging-incident-routing.v1.json', 'utf8'));
const manifest = { schemaVersion: 1, environment: 'staging', targetId: 'fixture', topology: 'operator-runner',
  profile: 'upload-rotation', policySha256: digest('package-fixture-policy') };
write('coordinator-signing.key', coordinator.privateKey);
write('observer-signing.key', observer.privateKey);
write('application-signing.key', application.privateKey);
write('receiver-signing.key', receiver.privateKey);
write('receiver-verification.pem', receiver.publicKey);
write('graph-adapter-signing.key', adapter.privateKey);
if (sshLedgerObserver) write('ssh-ledger-observer.key', sshLedgerObserver.privateKey);
if (sshLedgerObserver) write('ssh-transition-approver.key', signer.privateKey);
if (adapterReviewer) write('graph-adapter-reviewer.key', adapterReviewer.privateKey);
if (webhookVerifier) {
  write('webhook-verifier.key', webhookVerifier.privateKey);
  write('webhook-telemetry.key', webhookTelemetry.privateKey);
  write('webhook-transition-approver.key', signer.privateKey);
}
if (federationVerifier) {
  write('federation-verifier.key', federationVerifier.privateKey);
  write('federation-telemetry.key', federationTelemetry.privateKey);
}
if (delegatedVerifier) {
  write('delegated-verifier.key', delegatedVerifier.privateKey);
  write('delegated-control-observer.key', delegatedControlObserver.privateKey);
}
for (const { role, privateKey } of manualPinKeys) write('pin-' + role + '.key', privateKey);
if (transitionObserver) {
  write('transition-observer.key', transitionObserver.privateKey);
  write('transition-approver.key', signer.privateKey);
}
write('trust-integrations.json', JSON.stringify({ schemaVersion: 1, targets: {
  fixture: { entries: [{ id: 'checkout', name: 'Checkout', entity: routing.entity }],
    dynatrace: { origin: issuer, tokenEnv: 'FIXTURE_DISCOVERY_TOKEN', topologyQuery: 'fixture-topology', traceQuery: 'fixture-traces' },
    serviceNow: { origin: issuer, tokenEnv: 'FIXTURE_DISCOVERY_TOKEN', ciIds: [routing.ci] },
    notifications: { routes: [
      { id: 'stage-support', type: 'webhook', group: routing.primaryGroup, url: issuer + '/incident-notifications', receiptSigner },
      { id: 'stage-backup', type: 'webhook', backup: true, url: issuer + '/incident-backup', receiptSigner },
      { id: 'stage-on-call', type: 'webhook', group: routing.successorGroup, url: issuer + '/incident-on-call', receiptSigner },
      ...(webhookVerifier ? [{ id: 'stage-webhook-owner', type: 'webhook', group: 'checkout-support', url: issuer + '/webhook-advisory' }] : []),
    ] },
  },
} }));
const config = { schemaVersion: 1, principals: ['reviewer', 'operator', 'collector'].map(role => ({
  id: role, subject: 'fixture-' + role, role, targets: ['fixture'], approvalKeyId: null,
})),
  oidc: { issuer, audience: 'trustspan-fixture', jwksURL: issuer + '/jwks.json', algorithm: 'ES256' },
  targets: [{ coordinatorKeyPath: '/etc/trustspan/config/coordinator-signing.key', argo: null,
    verification: { manifest, trust: { schemaVersion: 1, environment: manifest.environment,
      targetSha256: target(manifest).targetSha256, maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60,
      evidenceKeys: [observer.publicKey, application.publicKey, adapter.publicKey,
        ...(transitionObserver ? [transitionObserver.publicKey] : []), ...(federationVerifier ? [federationVerifier.publicKey, federationTelemetry.publicKey] : []),
        ...(sshLedgerObserver ? [sshLedgerObserver.publicKey] : []),
        ...(webhookVerifier ? [webhookVerifier.publicKey, webhookTelemetry.publicKey] : []),
        ...(delegatedVerifier ? [delegatedVerifier.publicKey, delegatedControlObserver.publicKey] : []),
        ...manualPinKeys.map(pair => pair.publicKey), receiver.publicKey],
      approvalKeys: [signer.publicKey, ...(adapterReviewer ? [adapterReviewer.publicKey] : [])] }, mode: 'report', coordinatorKey: coordinator.publicKey,
    deploymentBinding: null } }] };
write('baseline-config.json', JSON.stringify(config));
write('config.json', JSON.stringify({ ...config, oidc: { ...config.oidc, jwksCacheSeconds: 5 } }));
const extraSubjects = process.env.TRUSTSPAN_ARTIFACT_SIGNER_STAGING ? ['fixture-artifact-approver'] : [];
if (process.env.TRUSTSPAN_IMPACT_SCOPE_EVIDENCE) {
  const peer = key();
  const peerManifest = { ...manifest, targetId: 'fixture-peer' };
  const [primary] = config.targets;
  const peerTarget = { ...primary, coordinatorKeyPath: '/etc/trustspan/config/peer-coordinator-signing.key', verification: {
    ...primary.verification, manifest: peerManifest, coordinatorKey: peer.publicKey, trust: {
      ...primary.verification.trust, targetSha256: target(peerManifest).targetSha256,
    },
  } };
  const peerPrincipals = ['operator', 'reviewer'].map(role => ({
    id: 'peer-' + role, subject: 'fixture-peer-' + role, role, targets: [peerManifest.targetId], approvalKeyId: null,
  }));
  extraSubjects.push(...peerPrincipals.map(principal => principal.subject));
  write('peer-coordinator-signing.key', peer.privateKey);
  write('impact-scope-config.json', JSON.stringify({ ...config, principals: [...config.principals, ...peerPrincipals],
    targets: [primary, peerTarget] }));
}
const jwt = await generateKeyPair('ES256', { extractable: true });
const successor = await generateKeyPair('ES256', { extractable: true });
const initialJwk = { ...await exportJWK(jwt.publicKey), kid: 'fixture' };
const successorJwk = { ...await exportJWK(successor.publicKey), kid: 'fixture-successor' };
write('jwks.json', JSON.stringify({ keys: [initialJwk] }));
write('jwks-overlap.json', JSON.stringify({ keys: [initialJwk, successorJwk] }));
write('jwks-retired.json', JSON.stringify({ keys: [successorJwk] }));
const issue = (subject, kid, key) => new SignJWT({}).setProtectedHeader({ alg: 'ES256', kid, typ: 'at+jwt' })
  .setIssuer(issuer).setAudience('trustspan-fixture').setSubject(subject).setIssuedAt().setExpirationTime('10m').sign(key);
for (const subject of ['fixture-reviewer', 'fixture-operator', 'fixture-collector', 'unassigned', ...extraSubjects]) {
  write(subject + '.token', await issue(subject, 'fixture', jwt.privateKey));
}
write('fixture-reviewer-successor.token', await issue('fixture-reviewer', 'fixture-successor', successor.privateKey));
JS
"${kube[@]}" create configmap issuer-ca --from-file="ca.pem=$state/ca.pem"
"${kube[@]}" create configmap issuer-jwks --from-file="jwks.json=$state/jwks.json" \
  --from-file="jwks-overlap.json=$state/jwks-overlap.json" --from-file="jwks-retired.json=$state/jwks-retired.json" \
  --from-file="test/control/staging-incident-receiver.mjs" --from-file="fixtures/staging-incident-routing.v1.json"
"${kube[@]}" create secret generic staging-receiver-key --from-file="$state/receiver-signing.key"
"${kube[@]}" create secret generic coordinator-config --from-file="$state/config.json" --from-file="$state/coordinator-signing.key" \
  --from-file="$state/trust-integrations.json"
"${kube[@]}" apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: issuer
spec:
  replicas: 1
  selector:
    matchLabels: {app: issuer}
  template:
    metadata:
      labels: {app: issuer}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: issuer
          image: "$image"
          imagePullPolicy: IfNotPresent
          command: ["node", "--preserve-symlinks-main", "/app/test/control/staging-incident-receiver.mjs"]
          args: ["/app/test/control/jwks.json", "/tls/tls.crt", "/tls/tls.key", "/receiver/receiver-signing.key"]
          env:
            - {name: TRUSTSPAN_ROUTING_SOURCE, value: "${GITHUB_SHA:-}"}
            - name: TRUSTSPAN_RECEIVER_POD
              valueFrom: {fieldRef: {fieldPath: metadata.uid}}
          ports: [{containerPort: 8443}]
          readinessProbe:
            tcpSocket: {port: 8443}
            periodSeconds: 2
          volumeMounts:
            - {name: keys, mountPath: /app/test/control, readOnly: true}
            - {name: tls, mountPath: /tls, readOnly: true}
            - {name: receiver, mountPath: /receiver, readOnly: true}
      volumes:
        - {name: keys, configMap: {name: issuer-jwks}}
        - {name: tls, secret: {secretName: issuer-tls}}
        - {name: receiver, secret: {secretName: staging-receiver-key}}
---
apiVersion: v1
kind: Service
metadata:
  name: issuer
spec:
  selector: {app: issuer}
  ports: [{port: 443, targetPort: 8443}]
YAML

base_chart=(--set "image=$image" --set configSecret=coordinator-config --set tlsSecret=coordinator-tls --set issuerCAConfigMap=issuer-ca)
chart=("${base_chart[@]}")
integration_chart=(--set trustIntegrations.enabled=true --set trustIntegrations.credentialsSecret=coordinator-integrations)
if [[ -n "${TRUSTSPAN_ROUTING_EVIDENCE:-}${TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE:-}" ]]; then
  "${kube[@]}" create secret generic coordinator-integrations --from-literal=FIXTURE_DISCOVERY_TOKEN=fixture-only
fi
if [[ -n "${TRUSTSPAN_ROUTING_EVIDENCE:-}" ]]; then
  chart+=("${integration_chart[@]}")
fi
helm lint "$chart_path" "${chart[@]}"
wait_for_deployment() {
  local deployment="$1"
  if ! "${kube[@]}" rollout status "deployment/$deployment" --timeout=120s; then
    "${kube[@]}" get pods -o wide || true
    "${kube[@]}" logs "deployment/$deployment" --tail=40 || true
    "${kube[@]}" logs "deployment/$deployment" --previous --tail=40 || true
    return 1
  fi
}
wait_for_deployment issuer
helm upgrade --install coordinator "$chart_path" --kube-context "$context" --namespace "$ns" "${chart[@]}"
wait_for_deployment coordinator
if [[ -n "${TRUSTSPAN_IMAGE_ARCHIVE:-}" && -n "${GITHUB_SHA:-}" ]]; then
  test "$("${kube[@]}" exec deployment/coordinator -- cat /app/SOURCE_COMMIT)" = "$GITHUB_SHA"
fi
"${kube[@]}" get pvc coordinator -o json | jq -e '.status.phase == "Bound"'
if "${kube[@]}" auth can-i --quiet --as="system:serviceaccount:$ns:coordinator" get secrets; then
  echo 'Report-only coordinator service account can read Secrets' >&2
  exit 1
fi

"${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator 28788:8788 > "$state/forward.log" 2>&1 &
forward=$!
trap 'kill "$forward" 2>/dev/null || true; wait "$forward" 2>/dev/null || true' EXIT
curl_options=(--silent --show-error --max-time 10 --cacert "$state/ca.pem")
curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28788/health | jq -e '.status == "ready"'
for subject in fixture-reviewer unassigned; do
  printf 'Authorization: Bearer %s\n' "$(cat "$state/$subject.token")" > "$state/auth-header"
  status="$(curl "${curl_options[@]}" -H "@$state/auth-header" -o "$state/session.json" -w '%{http_code}' https://localhost:28788/api/v1/session)"
  if [[ "$subject" == fixture-reviewer ]]; then
    [[ "$status" == 200 ]]
    jq -e '.role == "reviewer"' "$state/session.json"
  else
    [[ "$status" == 401 ]]
  fi
done
echo 'The packaged coordinator started on Kubernetes with a persistent database and enforced the enrolled HTTPS identity.'

if [[ -n "${TRUSTSPAN_ARTIFACT_SIGNER_STAGING:-}" ]]; then
  bash test/control/staging-artifact-signer.sh "$state" "$context" "$ns" "$image" "$chart_path" "$TRUSTSPAN_ARTIFACT_SIGNER_STAGING"
fi

if [[ -n "${TRUSTSPAN_TRANSITION_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-transition "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}"
    wait_for_deployment coordinator-transition
    "${kube[@]}" exec -i deployment/coordinator-transition -- node --input-type=module \
      < test/control/seed-transition-workflow.mjs > "$state/transition-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-transition 28790:8788 > "$state/transition-forward.log" 2>&1 &
    transition_forward=$!
    trap 'kill "$transition_forward" 2>/dev/null || true; wait "$transition_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28790/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-transition-outcome.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_TRANSITION_EVIDENCE"
    chmod 644 "$TRUSTSPAN_TRANSITION_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_IMPACT_SCOPE_EVIDENCE:-}" ]]; then
  (
    "${kube[@]}" create secret generic coordinator-impact-scope-config --from-file="config.json=$state/impact-scope-config.json" \
      --from-file="$state/coordinator-signing.key" --from-file="$state/peer-coordinator-signing.key"
    helm install coordinator-impact-scope "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}" \
      --set configSecret=coordinator-impact-scope-config
    wait_for_deployment coordinator-impact-scope
    "${kube[@]}" exec -i deployment/coordinator-impact-scope -- node --input-type=module \
      < test/control/seed-impact-scope-workflow.mjs > "$state/impact-scope-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-impact-scope 28804:8788 > "$state/impact-scope-forward.log" 2>&1 &
    scope_forward=$!
    trap 'kill "$scope_forward" 2>/dev/null || true; wait "$scope_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28804/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-impact-scope.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_IMPACT_SCOPE_EVIDENCE"
    chmod 644 "$TRUSTSPAN_IMPACT_SCOPE_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_SSH_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-ssh "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}"
    wait_for_deployment coordinator-ssh
    "${kube[@]}" exec -i deployment/coordinator-ssh -- env TRUSTSPAN_SSH_DRILL=1 node --input-type=module \
      < test/control/seed-federation-workflow.mjs > "$state/ssh-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-ssh 28792:8788 > "$state/ssh-forward.log" 2>&1 &
    ssh_forward=$!
    trap 'kill "$ssh_forward" 2>/dev/null || true; wait "$ssh_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28792/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-ssh-algorithm.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_SSH_EVIDENCE"
    chmod 644 "$TRUSTSPAN_SSH_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_FEDERATION_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-federation "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}"
    wait_for_deployment coordinator-federation
    "${kube[@]}" exec -i deployment/coordinator-federation -- node --input-type=module \
      < test/control/seed-federation-workflow.mjs > "$state/federation-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-federation 28794:8788 > "$state/federation-forward.log" 2>&1 &
    federation_forward=$!
    trap 'kill "$federation_forward" 2>/dev/null || true; wait "$federation_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28794/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-federation-refresh.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_FEDERATION_EVIDENCE"
    chmod 644 "$TRUSTSPAN_FEDERATION_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_DELEGATED_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-delegated "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}"
    wait_for_deployment coordinator-delegated
    "${kube[@]}" exec -i deployment/coordinator-delegated -- env TRUSTSPAN_DELEGATED_DRILL=1 node --input-type=module \
      < test/control/seed-federation-workflow.mjs > "$state/delegated-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-delegated 28797:8788 > "$state/delegated-forward.log" 2>&1 &
    delegated_forward=$!
    trap 'kill "$delegated_forward" 2>/dev/null || true; wait "$delegated_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28797/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-delegated-identity.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_DELEGATED_EVIDENCE"
    chmod 644 "$TRUSTSPAN_DELEGATED_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-webhook "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}" "${integration_chart[@]}"
    wait_for_deployment coordinator-webhook
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-webhook 28796:8788 > "$state/webhook-forward.log" 2>&1 &
    webhook_forward=$!
    trap 'kill "$webhook_forward" 2>/dev/null || true; wait "$webhook_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28796/health | jq -e '.status == "ready"'
    printf 'Authorization: Bearer %s\n' "$(cat "$state/fixture-reviewer.token")" > "$state/webhook-auth-header"
    for attempt in {1..15}; do
      curl "${curl_options[@]}" --fail -H "@$state/webhook-auth-header" https://localhost:28796/api/v1/trust-workflows/fixture > "$state/webhook-discovery.json"
      if jq -e '.snapshotHash != null' "$state/webhook-discovery.json" > /dev/null; then break; fi
      sleep 1
    done
    jq -e '.snapshotHash != null' "$state/webhook-discovery.json"
    "${kube[@]}" exec -i deployment/coordinator-webhook -- env TRUSTSPAN_WEBHOOK_DRILL=1 node --input-type=module \
      < test/control/seed-federation-workflow.mjs > "$state/webhook-workflow.json"
    NODE_EXTRA_CA_CERTS="$state/ca.pem" TRUSTSPAN_WEBHOOK_STAGING_STATE="$state" TRUSTSPAN_WEBHOOK_EVIDENCE="$TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE" \
      node test/trust-webhook-verifier.mjs
    "${kube[@]}" logs deployment/issuer > "$state/webhook-receiver.log"
    node --input-type=module - "$TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE" "$state" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const [, , evidencePath, state] = process.argv;
const packet = JSON.parse(readFileSync(evidencePath, 'utf8'));
const { advisoryDispatch } = packet.checkpoints;
advisoryDispatch.receiverPublicKey = readFileSync(join(state, 'receiver-verification.pem'), 'utf8');
const receipts = readFileSync(join(state, 'webhook-receiver.log'), 'utf8').trim().split('\n').map(JSON.parse);
advisoryDispatch.receiverReceipt = receipts.find(document =>
  JSON.parse(Buffer.from(document.payload, 'base64url')).kind === 'staging-webhook-advisory-acceptance');
if (!advisoryDispatch.receiverReceipt) throw new Error('Missing webhook advisory acceptance from the staging receiver');
writeFileSync(evidencePath, JSON.stringify(packet) + '\n');
JS
    chmod 644 "$TRUSTSPAN_WEBHOOK_STAGING_EVIDENCE"
  )
fi

if [[ -n "${TRUSTSPAN_MANUAL_PIN_EVIDENCE:-}" ]]; then
  (
    helm install coordinator-manual-pin "$chart_path" --kube-context "$context" --namespace "$ns" "${base_chart[@]}"
    wait_for_deployment coordinator-manual-pin
    "${kube[@]}" exec -i deployment/coordinator-manual-pin -- env TRUSTSPAN_MANUAL_PIN_DRILL=1 node --input-type=module \
      < test/control/seed-federation-workflow.mjs > "$state/manual-pin-workflow.json"
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-manual-pin 28795:8788 > "$state/manual-pin-forward.log" 2>&1 &
    manual_pin_forward=$!
    trap 'kill "$manual_pin_forward" 2>/dev/null || true; wait "$manual_pin_forward" 2>/dev/null || true' EXIT
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28795/health | jq -e '.status == "ready"'
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-manual-pin.mjs capture "$state" "$GITHUB_SHA" > "$TRUSTSPAN_MANUAL_PIN_EVIDENCE"
    public_key_pin_evidence="${TRUSTSPAN_MANUAL_PIN_EVIDENCE%.json}-public-key.json"
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-manual-pin.mjs capture "$state" "$GITHUB_SHA" --public-key-pin > "$public_key_pin_evidence"
    chmod 644 "$TRUSTSPAN_MANUAL_PIN_EVIDENCE" "$public_key_pin_evidence"
  )
fi

if [[ -n "${TRUSTSPAN_ROUTING_EVIDENCE:-}" ]]; then
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs enroll "$state" 28788
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs baseline-incident-window "$state" 28788
  routing_drill() {
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs open "$state" 28788
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-incident-routing.mjs wait "$state" trust-incident-opened "$@"
    if [[ "${1:-}" == --successor ]]; then
      NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs reassign "$state" 28788
      NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-incident-routing.mjs wait "$state" trust-incident-reassigned "$@"
    fi
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs recover "$state" 28788
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-incident-routing.mjs wait "$state" trust-incident-recovered "$@"
  }
  routing_drill
  mkdir -p "$state/routing-primary"
  cp "$state/workflow-pending.json" "$state/workflow-pending-incident.json" "$state/workflow-recovered.json" "$state/routing-primary/"
  routing_drill --backup
  mkdir -p "$state/routing-fallback"
  cp "$state/workflow-pending.json" "$state/workflow-pending-incident.json" "$state/workflow-recovered.json" "$state/routing-fallback/"
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs refresh-owner "$state" 28788
  routing_drill --successor
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs incident-window "$state" 28788
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs cbom-evidence "$state" 28788
  "${kube[@]}" logs deployment/issuer > "$state/receiver-receipts.jsonl"
  node test/control/staging-incident-routing.mjs assemble "$state" "$GITHUB_SHA" > "$TRUSTSPAN_ROUTING_EVIDENCE"
  if [[ -n "${TRUSTSPAN_ADAPTER_LIFECYCLE_EVIDENCE:-}" ]]; then
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-graph-source.mjs "$state" "$TRUSTSPAN_ADAPTER_LIFECYCLE_EVIDENCE"
  fi
fi

if [[ -n "${TRUSTSPAN_ADVISORY_EVIDENCE:-}" ]]; then
  test -n "${TRUSTSPAN_ROUTING_EVIDENCE:-}"
  (
    "${kube[@]}" port-forward --address 127.0.0.1 service/issuer 28793:443 > "$state/advisory-forward.log" 2>&1 &
    advisory_forward=$!
    trap 'kill "$advisory_forward" 2>/dev/null || true; wait "$advisory_forward" 2>/dev/null || true' EXIT
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-advisory-dispatch.mjs capture "$state"
  )
  "${kube[@]}" logs deployment/issuer > "$state/advisory-receiver-receipts.jsonl"
  node test/control/staging-advisory-dispatch.mjs assemble "$state" "$GITHUB_SHA" > "$TRUSTSPAN_ADVISORY_EVIDENCE"
fi

if [[ -n "${TRUSTSPAN_IDENTITY_ROTATION_EVIDENCE:-}" ]]; then
  identity_drill() {
    NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/staging-identity-rotation.mjs "$1" "$state" "$GITHUB_SHA"
  }
  identity_jwks() {
    "${kube[@]}" set env deployment/issuer "TRUSTSPAN_IDENTITY_STAGE=$1"
    wait_for_deployment issuer
  }
  identity_drill baseline
  identity_jwks overlap
  identity_drill overlap
  identity_jwks retired
  identity_drill retired > "$TRUSTSPAN_IDENTITY_ROTATION_EVIDENCE"
  identity_jwks initial
fi

if [[ -n "${TRUSTSPAN_FAILED_UPGRADE_EVIDENCE:-}" ]]; then
  bash test/control/staging-failed-upgrade.sh "$state" "$chart_path" "$image"
fi

if [[ -n "${TRUSTSPAN_PVC_RESTORE_EVIDENCE:-}" ]]; then
  mkdir -p "$TRUSTSPAN_PVC_RESTORE_EVIDENCE"
  bash test/control/staging-monitoring-restore.sh "$state" "$chart_path" "$image"
fi

if [[ -n "${TRUSTSPAN_BASELINE_ARCHIVE:-}" ]]; then
  kill "$forward"
  wait "$forward" 2>/dev/null || true
  baseline_image=trustspan-coordinator:upgrade-baseline
  candidate_id="$(docker image inspect --format '{{.Id}}' "$image")"
  docker load --input "$TRUSTSPAN_BASELINE_ARCHIVE"
  baseline_id="$(docker image inspect --format '{{.Id}}' "$TRUSTSPAN_BASELINE_IMAGE")"
  docker tag "$baseline_id" "$baseline_image"
  docker tag "$candidate_id" "$image"
  kind load docker-image "$baseline_image" --name "$name"
  "${kube[@]}" create secret generic coordinator-upgrade-config --from-file="config.json=$state/baseline-config.json" \
    --from-file="$state/coordinator-signing.key"
  upgrade_chart=(--set configSecret=coordinator-upgrade-config --set tlsSecret=coordinator-tls --set issuerCAConfigMap=issuer-ca)
  helm install coordinator-upgrade "$TRUSTSPAN_BASELINE_CHART" --kube-context "$context" --namespace "$ns" \
    "${upgrade_chart[@]}" --set "image=$baseline_image"

  start_upgrade_forward() {
    wait_for_deployment coordinator-upgrade
    "${kube[@]}" port-forward --address 127.0.0.1 deployment/coordinator-upgrade 28789:8788 > "$state/upgrade-forward.log" 2>&1 &
    forward=$!
    curl "${curl_options[@]}" --fail --retry 8 --retry-delay 1 --retry-connrefused https://localhost:28789/health | jq -e '.status == "ready"'
  }
  upgrade_pod() {
    "${kube[@]}" get pods -l app.kubernetes.io/instance=coordinator-upgrade -o json |
      jq -er '.items[] | select(.metadata.deletionTimestamp == null and
        any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.uid'
  }
  upgrade_claim() {
    "${kube[@]}" get pvc coordinator-upgrade -o json | jq -er 'select(.status.phase == "Bound") | .metadata.uid'
  }

  start_upgrade_forward
  claim="$(upgrade_claim)"
  previous_pod="$(upgrade_pod)"
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/coordinator-upgrade.mjs seed "$state" "$TRUSTSPAN_BASELINE_SOURCE" > "$state/before.json"
  "${kube[@]}" exec -i deployment/coordinator-upgrade -- node --input-type=module < test/control/seed-upgrade-workflow.mjs > "$state/workflow-binding.json"
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs open "$state"
  release_id="$(node --input-type=module -e 'import { readFileSync } from "node:fs"; const bundle = JSON.parse(readFileSync(process.argv[1])); console.log(JSON.parse(Buffer.from(bundle.checkpoint.payload, "base64url")).releaseId)' "$state/before.json")"
  kill "$forward"
  wait "$forward" 2>/dev/null || true
  helm upgrade coordinator-upgrade "$chart_path" --kube-context "$context" --namespace "$ns" \
    "${upgrade_chart[@]}" --set "image=$image"
  start_upgrade_forward
  [[ "$(upgrade_claim)" == "$claim" ]]
  next_pod="$(upgrade_pod)"
  printf 'Authorization: Bearer %s\n' "$(cat "$state/fixture-reviewer.token")" > "$state/auth-header"
  curl "${curl_options[@]}" --fail -H "@$state/auth-header" "https://localhost:28789/api/v1/releases/$release_id/export" > "$state/after.json"
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/coordinator-upgrade.mjs seed "$state" "$GITHUB_SHA" > "$state/newHistory.json"
  NODE_EXTRA_CA_CERTS="$state/ca.pem" node test/control/workflow-upgrade.mjs recover "$state"
  node test/control/coordinator-upgrade.mjs record "$state" "$TRUSTSPAN_BASELINE_SOURCE" "$GITHUB_SHA" "$claim" "$previous_pod" "$next_pod" \
    > "$TRUSTSPAN_UPGRADE_EVIDENCE"
fi
