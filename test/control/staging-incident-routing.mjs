import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { assertPilotIncidentResponse, verifyIncidentMetrics } from '../../src/trust-incident-metrics.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const route = 'stage-support';
const group = 'checkout-support';
const notices = ['trust-incident-opened', 'trust-incident-recovered'];
const read = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet, sourceRevision) {
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  assert.equal(packet.sourceRevision, sourceRevision);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.evidenceClass, 'owned-staging');
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const receiver = createPublicKey(packet.receiverPublicKey);
  assert.ok(![scope.coordinator, ...scope.trust.evidenceKeys, ...scope.trust.approvalKeys]
    .map(evidenceKeyId).includes(evidenceKeyId(receiver)), 'The destination must use a separate signing key');
  const metrics = verifyIncidentMetrics(packet.incident, scope);
  assertPilotIncidentResponse(metrics);
  const { payload: incident } = openSignedEnvelope(packet.incident, 'trust-incident', [scope.coordinator]);
  const pendingSummary = verifyTrustExport(packet.pending, 'workflow-health', scope);
  const { payload: pending } = openSignedEnvelope(packet.pending, 'workflow-health', [scope.coordinator]);
  assert.deepEqual(pendingSummary.incident, { id: incident.id, open: true });
  assert.equal(pending.workflow, incident.workflow);
  assert.equal(pending.version, incident.checks[0].version);
  assert.equal(pending.policy, incident.checks[0].policy);
  const affected = pending.paths.find(row => row.path.id === incident.events[0].affected[0].path);
  assert.equal(affected.trust, 'accepted');
  assert.equal(affected.outcome.status, 'missing');
  assert.match(affected.operationSha256, sha256);
  const recovered = incident.checks.at(-1).paths.find(row => row.path.id === affected.path.id);
  assert.equal(recovered.operationSha256, affected.operationSha256);
  assert.equal(recovered.outcome.status, 'passed');
  assert.ok(incident.events[0].at <= pending.at && pending.at <= metrics.verifiedRecoveryAt);
  assert.equal(packet.receipts.length, notices.length, 'Expected one signed receiver acceptance per notice');
  const receipts = packet.receipts.map(document => openSignedEnvelope(document, 'staging-incident-acceptance', [receiver]).payload);
  const receiverPod = receipts[0].receiverPod;
  assert.match(receiverPod, /^[a-f0-9-]{36}$/);
  const confirmed = notices.map(kind => {
    const delivery = incident.deliveries.find(item => item.kind === kind);
    const destination = delivery.acceptedDestinations?.find(item => item.route === route && item.type === 'webhook' &&
      item.group === group && !item.backup);
    assert.ok(destination, 'Coordinator evidence is missing the staging destination');
    const receipt = receipts.find(item => item.notice === kind);
    requireShape(receipt, ['schemaVersion', 'kind', 'sourceRevision', 'receiverPod', 'target', 'workflow', 'incident', 'notice',
      'notificationSha256', 'deliveryId', 'at']);
    assert.equal(receipt.schemaVersion, 1);
    assert.equal(receipt.sourceRevision, sourceRevision);
    assert.equal(receipt.receiverPod, receiverPod, 'Both notices must come from the same receiver pod');
    assert.equal(receipt.target, scope.selected.targetId);
    assert.equal(receipt.workflow, incident.workflow);
    assert.equal(receipt.incident, incident.id);
    assert.equal(receipt.notificationSha256, delivery.id);
    assert.equal(receipt.deliveryId, destination.deliveryId);
    assert.ok(Number.isFinite(Date.parse(receipt.at)) && destination.attemptedAt <= receipt.at && receipt.at <= destination.acceptedAt,
      'Receiver acceptance is outside the coordinator delivery interval');
    return { kind, route, group, deliveryId: receipt.deliveryId, acceptedAt: receipt.at };
  });
  return { evidenceClass: packet.evidenceClass, sourceRevision, workflow: incident.workflow, recoveryVerified: true,
    incident: incident.id, receiverPod, receipts: confirmed, verificationSha256: hash(packet.verification) };
}

async function captureConfirmedNotice(directory, requested) {
  assert.ok(notices.includes(requested));
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const scope = verificationScope(verification);
  const { payload: initial } = openSignedEnvelope(read(join(directory, 'workflow-before.json')), 'trust-incident', [scope.coordinator]);
  const token = readFileSync(join(directory, 'fixture-reviewer.token'), 'utf8');
  const url = 'https://localhost:28788/api/v1/trust-workflows/' + scope.selected.targetId + '/' + initial.workflow + '/incident-export?id=' + initial.id;
  const deadline = Date.now() + 25_000;
  do {
    const response = await fetch(url, { headers: { authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(5000) });
    assert.ok(response.ok, 'Packaged coordinator could not export the staging incident');
    const report = await response.json();
    const { payload } = openSignedEnvelope(report, 'trust-incident', [scope.coordinator]);
    const event = payload.deliveries.find(item => item.kind === requested);
    if (event?.confirmedAt && event.acceptedDestinations?.some(item => item.route === route)) {
      verifyIncidentMetrics(report, scope);
      if (requested === 'trust-incident-recovered') writeFileSync(join(directory, 'workflow-recovered.json'), JSON.stringify(report) + '\n');
      return;
    }
    await delay(200);
  } while (Date.now() < deadline);
  assert.fail('The installed coordinator did not record the expected acceptance for ' + requested);
}

const [mode, file, source, ...extra] = process.argv.slice(2);
assert.ok(['wait', 'assemble', 'verify'].includes(mode) && file && source && !extra.length,
  'Usage: node test/control/staging-incident-routing.mjs wait|assemble|verify input notice-kind-or-source-commit');
if (mode === 'wait') {
  await captureConfirmedNotice(file, source);
} else if (mode === 'assemble') {
  const { verification } = read(join(file, 'config.json')).targets[0];
  const packet = { schemaVersion: 1, evidenceClass: 'owned-staging', sourceRevision: source, verification,
    receiverPublicKey: readFileSync(join(file, 'receiver-verification.pem'), 'utf8'),
    incident: read(join(file, 'workflow-recovered.json')), pending: read(join(file, 'workflow-pending.json')),
    receipts: readFileSync(join(file, 'receiver-receipts.jsonl'), 'utf8').trim().split(/\r?\n/).map(line => JSON.parse(line)),
  };
  verify(packet, source);
  console.log(JSON.stringify(packet));
} else {
  console.log(JSON.stringify(verify(read(file === '-' ? 0 : file), source)));
}
