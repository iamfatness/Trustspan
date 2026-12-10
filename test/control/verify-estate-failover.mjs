import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, requireShape } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

export const estateNoticeAttempt = 'estate-notice-attempt';

export function verifyEstateFailover(packet, sourceRevision) {
  assert.match(sourceRevision, gitCommit);
  requireShape(packet, ['schemaVersion', 'evidenceClass', 'verification', 'receiverKey', 'incidents', 'attempts']);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.evidenceClass, 'fixture');
  const scope = verificationScope(packet.verification);
  const receiver = createPublicKey(packet.receiverKey);
  assert.ok(![scope.coordinator, ...scope.trust.evidenceKeys, ...scope.trust.approvalKeys]
    .map(evidenceKeyId).includes(evidenceKeyId(receiver)), 'Use a separate receiver signing key');
  const attempts = packet.attempts.map(document => openSignedEnvelope(document, estateNoticeAttempt, [receiver]).payload);
  assert.equal(attempts.length, 49, 'Expected 48 accepted notices and one interrupted response');
  const byIncident = Map.groupBy(attempts, row => row.incident);
  const workflows = new Set(Array.from({ length: 24 }, (_, index) => 'checkout-' + String(index + 1).padStart(2, '0')));
  assert.equal(packet.incidents.length, workflows.size);
  assert.equal(byIncident.size, workflows.size);
  let retries = 0;
  let signedActions = 0;
  for (const { held, recovered } of packet.incidents) {
    const reports = [held, recovered].map(document => {
      const result = verifyTrustExport(document, 'trust-incident', scope);
      assert.equal(result.missingEvidenceEvents, 0);
      const { payload } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
      assert.equal(payload.coordinatorBuild?.sourceRevision, sourceRevision);
      return { result, payload };
    });
    const [{ payload: before, result: opening }, { payload: after, result: recovery }] = reports;
    assert.ok(workflows.delete(before.workflow), 'A required workflow was omitted or repeated');
    assert.equal(opening.status, 'open');
    assert.equal(recovery.recoveryVerified, true);
    assert.equal(before.id, after.id);
    assert.equal(before.workflow, after.workflow);
    assert.ok(before.at < after.events.at(-1).at);
    assert.deepEqual(after.events.slice(0, -1), before.events);
    assert.deepEqual(after.checks.slice(0, -1), before.checks);
    assert.deepEqual(after.actions, before.actions);
    signedActions += before.actions.length;
    const notices = ['trust-incident-opened', 'trust-incident-recovered'];
    assert.deepEqual(after.deliveries.map(row => row.kind), notices);
    const received = byIncident.get(before.id);
    assert.ok(received && [2, 3].includes(received.length));
    byIncident.delete(before.id);
    if (received.length === 3) retries++;
    const expectedResults = received.length === 3 ? ['response-dropped', 'accepted', 'accepted'] : ['accepted', 'accepted'];
    for (const [index, receipt] of received.entries()) {
      requireShape(receipt, ['schemaVersion', 'kind', 'sourceRevision', 'target', 'workflow', 'incident',
        'notice', 'notificationSha256', 'deliveryId', 'at', 'result']);
      assert.equal(receipt.schemaVersion, 1);
      assert.equal(receipt.sourceRevision, sourceRevision);
      assert.equal(receipt.target, scope.selected.targetId);
      assert.equal(receipt.workflow, before.workflow);
      assert.equal(receipt.result, expectedResults[index]);
      assert.equal(receipt.at, new Date(receipt.at).toISOString());
      assert.ok(receipt.at > before.at && (!index || received[index - 1].at <= receipt.at));
      const delivery = after.deliveries[index === received.length - 1 ? 1 : 0];
      assert.equal(receipt.notice, delivery.kind);
      assert.equal(receipt.notificationSha256, delivery.id);
      const [destination] = delivery.acceptedDestinations;
      assert.equal(delivery.acceptedDestinations.length, 1);
      assert.equal(destination.route, 'estate-receiver');
      assert.equal(destination.group, 'payments');
      assert.equal(receipt.deliveryId, destination.deliveryId);
      if (receipt.result === 'accepted') assert.ok(destination.attemptedAt <= receipt.at && receipt.at <= destination.acceptedAt);
      else assert.ok(receipt.at <= destination.attemptedAt);
    }
  }
  assert.equal(retries, 1);
  assert.equal(signedActions, 2);
  assert.equal(byIncident.size, 0);
  return { evidenceClass: packet.evidenceClass, sourceRevision, recoveredWorkflows: packet.incidents.length,
    independentAcceptances: attempts.length - retries, retriedDeliveries: retries, preservedOperatorActions: signedActions };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [file, revision] = process.argv.slice(2);
  console.log(JSON.stringify(verifyEstateFailover(JSON.parse(readFileSync(file, 'utf8')), revision)));
}
