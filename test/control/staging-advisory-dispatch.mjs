import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyRiskNotification } from '../../src/trust-risk-evidence.mjs';
import routing from '../../fixtures/staging-incident-routing.v1.json' with { type: 'json' };

const kind = 'staging-advisory-dispatch-receipt';
const advisoryId = 'staging-ec-leaf';
const route = 'stage-on-call';
const group = routing.successorGroup;
const read = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet, revision, { requireProbeReceipts = false } = {}) {
  requireShape(packet, ['schemaVersion', 'evidenceClass', 'verification', 'receiverPublicKey', 'firstProbe', 'retryProbe',
    'rejected', 'delivered', 'receipts']);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.evidenceClass, 'owned-staging');
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const receiver = createPublicKey(packet.receiverPublicKey);
  assert.ok(![scope.coordinator, ...scope.trust.approvalKeys].map(evidenceKeyId).includes(evidenceKeyId(receiver)));
  const rejected = verifyRiskNotification(packet.rejected, scope);
  const delivered = verifyRiskNotification(packet.delivered, scope);
  const { payload } = openSignedEnvelope(packet.delivered, 'trust-risk-notification', [scope.coordinator]);
  const { payload: rejectedExport } = openSignedEnvelope(packet.rejected, 'trust-risk-notification', [scope.coordinator]);
  assert.equal(delivered.advisory, advisoryId);
  assert.equal(delivered.workflow, 'checkout');
  assert.equal(rejected.status, 'pending');
  assert.equal(delivered.status, 'delivered');
  assert.equal(rejected.notification, delivered.notification);
  assert.deepEqual(rejected.delivery.routes.map(row => [row.name, row.attempts, row.status]), [[route, 1, 'destination-rejected']]);
  assert.deepEqual(delivered.delivery.routes.map(row => [row.name, row.attempts, row.status]), [[route, 2, 'delivered']]);
  assert.deepEqual(delivered.delivery.recipientGroupsConfirmed, [group]);
  assert.equal(delivered.delivery.acceptedDestinations.length, 1);
  assert.equal(delivered.delivery.dispatches.length, 1);
  const [acceptance] = delivered.delivery.acceptedDestinations;
  const [dispatch] = delivered.delivery.dispatches;
  const approvalHealth = openSignedEnvelope(payload.workflowHealth, 'workflow-health', [scope.coordinator]).payload;
  const dispatchHealth = openSignedEnvelope(payload.delivery.dispatchProofs[dispatch.evidenceSha256], 'workflow-health', [scope.coordinator]).payload;
  assert.equal(approvalHealth.coordinatorBuild?.sourceRevision, revision);
  assert.deepEqual(dispatchHealth.coordinatorBuild, approvalHealth.coordinatorBuild);
  assert.equal(delivered.matches[0].evidenceSha256, hash(packet.firstProbe), 'Approval must bind the first peer observation');
  assert.equal(dispatch.matches[0].evidenceSha256, hash(packet.retryProbe), 'Accepted retry must bind the fresh peer observation');
  assert.equal(dispatch.matches[0].purpose, 'server-public-key');
  assert.equal(dispatch.matches[0].algorithm, 'EC');
  const probeReceiptsVerified = delivered.approvalProbeReceiptsVerified === true;
  if (requireProbeReceipts) assert.ok(probeReceiptsVerified, 'Current staged advisory requires approval probe receipt evidence');
  if (probeReceiptsVerified) {
    assert.equal(dispatch.probeReceiptsVerified, true);
    assert.equal(delivered.matches[0].probeReceiptStatus, 'verified');
    assert.equal(dispatch.matches[0].probeReceiptStatus, 'verified');
    assert.ok(delivered.matches[0].probeReceivedAt <= delivered.at &&
      delivered.matches[0].probeReceivedAt < dispatch.matches[0].probeReceivedAt && dispatch.matches[0].probeReceivedAt <= dispatch.at);
  }
  const probes = [packet.firstProbe, packet.retryProbe].map(document =>
    openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys).payload);
  assert.ok(probes.every(probe => probe.trust === 'accepted' && probe.operation === 'passed'));
  for (const probe of probes) assert.match(probe.operationSha256, sha256);
  assert.notEqual(probes[0].operationSha256, probes[1].operationSha256);
  assert.equal(packet.receipts.length, 2);
  const [failure, success] = packet.receipts.map(document => openSignedEnvelope(document, kind, [receiver]).payload);
  for (const receipt of [failure, success]) {
    requireShape(receipt, ['schemaVersion', 'kind', 'sourceRevision', 'receiverPod', 'target', 'workflow', 'notification', 'advisorySha256',
      'workflowRevision', 'policy', 'monitoringSince', 'route', 'group', 'endpointSha256', 'tlsCertificateSha256', 'deliveryId', 'httpStatus', 'at']);
    assert.equal(receipt.schemaVersion, 1);
    assert.equal(receipt.sourceRevision, revision);
    assert.match(receipt.receiverPod, /^[a-f0-9-]{36}$/);
    assert.equal(receipt.receiverPod, success.receiverPod);
    assert.equal(receipt.target, scope.selected.targetId);
    assert.equal(receipt.workflow, delivered.workflow);
    assert.equal(receipt.notification, delivered.notification);
    assert.equal(receipt.advisorySha256, payload.record.revision);
    assert.equal(receipt.workflowRevision, delivered.workflowRevision);
    assert.equal(receipt.policy, delivered.policy);
    assert.equal(receipt.monitoringSince, delivered.monitoringSince);
    assert.ok(probes.every(probe => probe.identitySha256 === receipt.tlsCertificateSha256));
    assert.equal(receipt.group, group);
    assert.equal(receipt.route, route);
    assert.equal(receipt.endpointSha256, acceptance.endpointSha256);
    assert.equal(receipt.deliveryId, acceptance.deliveryId);
    assert.equal(receipt.at, new Date(receipt.at).toISOString());
  }
  assert.deepEqual([failure.httpStatus, success.httpStatus], [503, 204]);
  assert.ok(rejected.delivery.routes[0].lastAttemptAt <= failure.at && failure.at <= rejectedExport.at &&
    rejectedExport.at < probes[1].observedAt && probes[1].observedAt <= dispatch.at &&
    acceptance.attemptedAt <= success.at && success.at <= acceptance.acceptedAt);
  return { evidenceClass: packet.evidenceClass, sourceRevision: revision, workflow: delivered.workflow,
    route, group, deliveryId: acceptance.deliveryId, endpointSha256: acceptance.endpointSha256,
    receiverPod: success.receiverPod, retryIdVerified: true, freshDispatchVerified: true, receiverAcceptanceVerified: true,
    ...(probeReceiptsVerified && { probeReceiptsVerified }), rejectedAt: failure.at, acceptedAt: success.at };
}

async function capture(directory) {
  const path = name => join(directory, name);
  const config = read(path('config.json'));
  const { verification } = config.targets[0];
  const scope = verificationScope(verification);
  const binding = read(path('workflow-binding.json'));
  const origin = 'https://localhost:28788/api/v1/';
  const base = 'trust-settings/' + scope.selected.targetId + '/risk-advisories';
  const probeRoute = 'trust-workflows/' + scope.selected.targetId + '/' + binding.workflow + '/check';
  const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role, readFileSync(path('fixture-' + role + '.token'), 'utf8')]));
  async function request(endpoint, body) {
    const response = await fetch(origin + endpoint, { signal: AbortSignal.timeout(5_000), redirect: 'error',
      headers: { authorization: 'Bearer ' + tokens[body ? 'operator' : 'reviewer'],
        ...(body && { 'content-type': 'application/json' }) }, ...(body && { method: 'POST', body: JSON.stringify(body) }) });
    const result = await response.json();
    assert.ok(response.ok, result.error ?? 'Installed advisory request failed');
    return result;
  }
  const hostname = new URL(config.oidc.issuer).hostname;
  const peer = new X509Certificate(readFileSync(path('issuer.pem')));
  const expectedIdentity = digest(peer.raw);
  const expectedBodySha256 = digest(readFileSync(path('jwks.json')));
  async function observePeer() {
    for (let attempt = 0; attempt < 12; attempt++) {
      const observation = await runTrustProbe({ ...binding, url: 'https://' + hostname + ':28793/jwks.json',
        dns: { zone: hostname, requireDnssec: false, expectedAddresses: ['127.0.0.1'] },
        caFile: path('ca.pem'), signingKeyFile: path('observer-signing.key'), expectedStatus: 200,
        expectedBodySha256, expectedIdentity, correlateOutcome: true, disallowedIdentities: [] },
      { networkLookup: async () => [{ address: '127.0.0.1', family: 4 }] });
      const { payload } = openSignedEnvelope(observation, 'workflow-check', scope.trust.evidenceKeys);
      if (payload.trust === 'unknown') {
        await delay(250);
        continue;
      }
      assert.equal(payload.trust, 'accepted');
      assert.equal(payload.operation, 'passed');
      assert.equal(payload.identitySha256, expectedIdentity);
      assert.equal(payload.transport.publicKeyAlgorithm, 'ec');
      await request(probeRoute, observation);
      return observation;
    }
    assert.fail('The forwarded staging TLS peer was unavailable');
  }
  const firstProbe = await observePeer();
  const reviewed = await request(base + '?operation=review', { id: advisoryId, title: 'Review the staged gateway certificate',
    source: 'https://staging.example.invalid/advisory', publishedOn: new Date().toISOString().slice(0, 10),
    disposition: 'actionable', urgency: 'planned', rationale: 'Exercise owner routing for the staged EC gateway certificate.',
    selectors: [{ purpose: 'server-public-key', algorithm: 'EC', parameters: [] }],
    action: 'Review the gateway certificate with its support group.',
    verification: ['Verify the next gateway certificate with the enrolled TLS observer.'] });
  const notice = await request(base + '?operation=notify', { advisory: advisoryId, revision: reviewed.revision, workflow: binding.workflow });
  async function readEvidence(matches) {
    const deadline = Date.now() + 70_000;
    do {
      const document = await request(base + '?notification=' + notice.id);
      if (matches(verifyRiskNotification(document, scope))) return document;
      await delay(250);
    } while (Date.now() < deadline);
    assert.fail('The installed coordinator did not record the expected advisory result');
  }
  const rejected = await readEvidence(result => result.delivery.routes.some(row => row.status === 'destination-rejected'));
  const retryProbe = await observePeer();
  const delivered = await readEvidence(result => result.status === 'delivered');
  writeFileSync(path('advisory-dispatch-checkpoints.json'), JSON.stringify({ firstProbe, retryProbe, rejected, delivered }) + '\n', { mode: 0o600 });
}

const [mode, file, revision, requirement, ...extra] = process.argv.slice(2);
const requireProbeReceipts = requirement === '--require-probe-receipts';
assert.ok(['capture', 'assemble', 'verify'].includes(mode) && file && (mode === 'capture' ? !revision : /^[a-f0-9]{40}$/.test(revision)) &&
  !extra.length && (!requirement || (mode === 'verify' && requireProbeReceipts)),
'Usage: node test/control/staging-advisory-dispatch.mjs capture state-directory | assemble input source-commit | verify input source-commit [--require-probe-receipts]');
if (mode === 'capture') {
  await capture(file);
} else if (mode === 'assemble') {
  const { verification } = read(join(file, 'config.json')).targets[0];
  const receiverPublicKey = readFileSync(join(file, 'receiver-verification.pem'), 'utf8');
  const receipts = readFileSync(join(file, 'advisory-receiver-receipts.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse).filter(document =>
    JSON.parse(Buffer.from(document.payload, 'base64url')).kind === kind);
  const packet = { schemaVersion: 1, evidenceClass: 'owned-staging', verification, receiverPublicKey,
    ...read(join(file, 'advisory-dispatch-checkpoints.json')), receipts };
  verify(packet, revision, { requireProbeReceipts: true });
  console.log(JSON.stringify(packet));
} else {
  console.log(JSON.stringify(verify(read(file === '-' ? 0 : file), revision, { requireProbeReceipts })));
}
