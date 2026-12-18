import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { assertPilotIncidentResponse, verifyIncidentMetrics, verifyRetainedIncidentResponse } from '../../src/trust-incident-metrics.mjs';
import { incidentBackupRouteId, notificationHealthKind } from '../../src/trust-notification-status.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyIncidentWindowCheckpoints } from '../../src/trust-incident-window.mjs';
import { assertPilotRecoveryCertificate, pilotPathCheck, pilotRecoveryCertificate, reconcilePilotImpactObservers,
  verifyPilotBaselineIncidentWindow } from '../../src/trust-pilot-review.mjs';
import { assertCoordinatorBuildContinuity } from '../../src/coordinator-build.mjs';
import routing from '../../fixtures/staging-incident-routing.v1.json' with { type: 'json' };

const route = 'stage-support';
const backupRoute = 'stage-backup';
const successorRoute = 'stage-on-call';
const notices = ['trust-incident-opened', 'trust-incident-recovered'];
const reassignment = 'trust-incident-reassigned';
const acceptance = 'staging-incident-acceptance';
const rejection = 'staging-incident-rejection';
const ownership = 'staging-servicenow-ownership';
const read = file => JSON.parse(readFileSync(file, 'utf8'));

function verifyCase(drill, scope, receiver, sourceRevision, { group, backup = false, successor = false, handoff = false }) {
  const metrics = verifyIncidentMetrics(drill.incident, scope);
  assertPilotIncidentResponse(metrics);
  const { payload: incident } = openSignedEnvelope(drill.incident, 'trust-incident', [scope.coordinator]);
  const receiptSigner = evidenceKeyId(receiver);
  const receiverEnrolled = scope.trust.evidenceKeys.some(key => evidenceKeyId(key) === receiptSigner);
  const pendingSummary = verifyTrustExport(drill.pending, 'workflow-health', scope);
  const { payload: pending } = openSignedEnvelope(drill.pending, 'workflow-health', [scope.coordinator]);
  assert.deepEqual(pendingSummary.incident, { id: incident.id, open: true });
  assert.equal(pending.workflow, incident.workflow);
  assert.equal(pending.version, incident.checks[0].version);
  assert.equal(pending.policy, incident.checks[0].policy);
  const affected = pending.paths.find(row => row.path.id === incident.events[0].affected[0].path);
  assert.equal(affected.owner.id, group);
  assert.deepEqual(incident.events[0].recipients, [group]);
  if (group !== 'checkout-support') {
    assert.equal(affected.ownerSource, 'path');
    assert.equal(affected.path.to.ci.id, routing.ci);
    assert.equal(affected.path.to.id, routing.entity);
    assert.deepEqual(metrics.openingNoticeOwners, [{ path: affected.path.id, vantage: null, group: affected.owner, source: 'path' }]);
  }
  assert.equal(affected.trust, 'accepted');
  assert.equal(affected.outcome.status, 'missing');
  assert.match(affected.operationSha256, sha256);
  const recovered = incident.checks.at(-1).paths.find(row => row.path.id === affected.path.id);
  assert.equal(recovered.operationSha256, affected.operationSha256);
  assert.equal(recovered.outcome.status, 'passed');
  if (pending.coordinatorBuild) {
    for (const check of incident.checks) assert.deepEqual(check.coordinatorBuild, pending.coordinatorBuild);
  }
  assert.ok(incident.events[0].at <= pending.at && pending.at <= metrics.verifiedRecoveryAt);
  assert.equal(drill.receipts.length, notices.length + (handoff ? 2 : 0), 'Missing an expected signed receiver acceptance');
  const receipts = drill.receipts.map(document => openSignedEnvelope(document, acceptance, [receiver]).payload);
  const rejections = (drill.rejections ?? []).map(document => openSignedEnvelope(document, rejection, [receiver]).payload);
  assert.equal(rejections.length, backup ? 4 : 0, 'Expected the signed primary and backup rejections for the retry drill');
  const receiverPod = receipts[0].receiverPod;
  assert.match(receiverPod, /^[a-f0-9-]{36}$/);
  function verifyReceipt(receipt, delivery, deliveryId, rejected) {
    requireShape(receipt, ['schemaVersion', 'kind', 'sourceRevision', 'receiverPod', 'target', 'workflow', 'incident', 'notice',
      'notificationSha256', 'deliveryId', 'at', ...(Object.hasOwn(receipt, 'noticeSequence') ? ['noticeSequence'] : []),
      ...(rejected ? ['route', 'httpStatus'] : [])]);
    assert.equal(receipt.schemaVersion, 1);
    assert.equal(receipt.sourceRevision, sourceRevision);
    assert.equal(receipt.receiverPod, receiverPod, 'Both notices must come from the same receiver pod');
    assert.equal(receipt.target, scope.selected.targetId);
    assert.equal(receipt.workflow, incident.workflow);
    assert.equal(receipt.incident, incident.id);
    assert.equal(receipt.notice, delivery.kind);
    assert.equal(receipt.noticeSequence, delivery.noticeSequence, 'The receiver and coordinator disagree on the incident notice sequence');
    assert.equal(receipt.notificationSha256, delivery.id);
    assert.equal(receipt.deliveryId, deliveryId);
    assert.ok(Number.isFinite(Date.parse(receipt.at)) && new Date(receipt.at).toISOString() === receipt.at);
  }
  function verifyEmbeddedReceipt(destination, receipt) {
    if (!receiverEnrolled) return;
    assert.equal(destination.receiptSigner, receiptSigner);
    const { payload } = openSignedEnvelope(destination.receiverReceipt, 'trust-webhook-acceptance', [receiver]);
    assert.equal(payload.receivedAt, receipt.at, 'The incident must retain the independently logged acceptance');
  }
  const confirmed = notices.map((kind, index) => {
    const deliveries = incident.deliveries.filter(item => item.kind === kind);
    assert.equal(deliveries.length, 1, 'Expected one coordinator notification per incident transition');
    const [delivery] = deliveries;
    const expectedRoute = backup ? backupRoute : successor ? successorRoute : route;
    const destination = delivery.acceptedDestinations?.find(item => item.route === expectedRoute && item.type === 'webhook' &&
      item.group === (backup ? null : group) && item.backup === backup);
    assert.ok(destination && delivery.acceptedDestinations.length === (handoff && index === 1 ? 2 : 1),
      'Coordinator evidence is missing the expected staging destination');
    const expectedRejections = rejections.filter(receipt => receipt.notice === kind);
    const receipt = receipts.find(item => item.deliveryId === destination.deliveryId);
    verifyReceipt(receipt, delivery, destination.deliveryId, false);
    verifyEmbeddedReceipt(destination, receipt);
    assert.ok(destination.attemptedAt <= receipt.at && receipt.at <= destination.acceptedAt,
      'Receiver acceptance is outside the coordinator delivery interval');
    const noticeType = index === 0 ? 'opening' : 'recovery';
    const asOf = destination.acceptedAt;
    const atAcceptance = verifyIncidentMetrics(drill.incident, scope, Date.now(), { asOf }).measurements[noticeType];
    const recipient = atAcceptance.recipients.find(row => row.group === group);
    assert.equal(backup ? atAcceptance.backupAcceptedAt : recipient.acceptedAt, asOf,
      'Cutoff-timed destination acceptance differs from the independently verified receiver receipt');
    if (backup) assert.equal(recipient.status, 'unknown', 'Backup delivery does not establish recipient acceptance');
    const beforeAcceptance = new Date(Date.parse(asOf) - 1).toISOString();
    const before = verifyIncidentMetrics(drill.incident, scope, Date.now(), { asOf: beforeAcceptance }).measurements[noticeType];
    assert.equal((backup ? before?.backupAcceptedAt : before?.recipients.find(row => row.group === group)?.acceptedAt) ?? null, null,
      'A later receiver acceptance cannot be credited before its cutoff');
    if (backup) {
      assert.equal(delivery.backup?.reason, index === 0 ? 'primary-unavailable' : 'incident-follow-up');
      assert.equal(delivery.attempts, index === 0 ? 2 : 1);
      const primary = expectedRejections.filter(item => item.route === route);
      const deferred = expectedRejections.filter(item => item.route === backupRoute);
      assert.equal(primary.length, index === 0 ? 2 : 1);
      assert.equal(deferred.length, index === 0 ? 1 : 0);
      assert.equal(expectedRejections.length, primary.length + deferred.length);
      const primaryId = hash({ event: delivery.id, destination: 'webhook:' + route });
      const backupId = hash({ event: delivery.id, destination: incidentBackupRouteId('webhook', backupRoute) });
      assert.equal(destination.deliveryId, backupId);
      for (const rejected of expectedRejections) {
        verifyReceipt(rejected, delivery, rejected.route === route ? primaryId : backupId, true);
        assert.equal(rejected.httpStatus, 503);
        assert.ok(incident.events[0].at <= rejected.at && rejected.at <= receipt.at);
      }
      if (index === 0) {
        const [first, second] = primary.map(item => item.at).sort();
        assert.ok(first <= deferred[0].at && deferred[0].at < second && second <= receipt.at,
          'The backup must reject the first attempt and accept a later retry');
      }
      if (delivery.routeStates) {
        const failedRoute = delivery.routeStates.find(item => item.deliveryId === primaryId);
        const acceptedRoute = delivery.routeStates.find(item => item.deliveryId === backupId);
        assert.deepEqual([failedRoute.status, failedRoute.attempts], ['destination-rejected', primary.length]);
        assert.deepEqual([acceptedRoute.status, acceptedRoute.attempts], ['delivered', deferred.length + 1]);
      }
    } else assert.equal(delivery.backup, undefined);
    return { kind, route: expectedRoute, group, deliveryId: receipt.deliveryId, acceptedAt: receipt.at };
  });
  let handoffEvidence;
  if (handoff) {
    assert.equal(metrics.responseAssignments.length, 1);
    const [assignment] = metrics.responseAssignments;
    assert.deepEqual(assignment.fromGroups, [group]);
    assert.equal(assignment.group.id, routing.primaryGroup);
    assert.equal(assignment.notification.acceptedDestinations.length, 1);
    const prove = (kind, known) => {
      const delivery = incident.deliveries.find(item => item.kind === kind);
      const destination = delivery.acceptedDestinations.find(item => item.route === route && !item.backup && item.group === routing.primaryGroup);
      assert.ok(destination, 'Expected acceptance from the assigned team');
      if (known) assert.equal(destination.acceptedAt, known);
      const receipt = receipts.find(item => item.deliveryId === destination.deliveryId);
      assert.ok(receipt, 'Missing the assigned team receiver signature');
      verifyReceipt(receipt, delivery, destination.deliveryId, false);
      verifyEmbeddedReceipt(destination, receipt);
      assert.ok(destination.attemptedAt <= receipt.at && receipt.at <= destination.acceptedAt);
      return { route, acceptedAt: receipt.at, deliveryId: receipt.deliveryId };
    };
    assert.ok(assignment.notification.assignedTeamAcceptedAt, 'The assigned team must accept the handoff');
    const acceptedAt = assignment.notification.assignedTeamAcceptedAt;
    const measure = asOf => verifyIncidentMetrics(drill.incident, scope, Date.now(), { asOf }).measurements;
    const before = at => new Date(Date.parse(at) - 1).toISOString();
    assert.deepEqual(measure(before(assignment.at)).handoffs, []);
    const atAcceptance = measure(acceptedAt);
    assert.deepEqual(atAcceptance.assignedGroup, assignment.group);
    assert.equal(atAcceptance.handoffs[0].confirmedAt, acceptedAt);
    assert.equal(atAcceptance.handoffs[0].notificationId, assignment.notification.id);
    assert.equal(atAcceptance.handoffs[0].elapsedMs, Date.parse(acceptedAt) - Date.parse(assignment.at));
    if (assignment.at < acceptedAt) {
      const pendingHandoff = measure(before(acceptedAt));
      assert.deepEqual(pendingHandoff.assignedGroup, assignment.group);
      assert.equal(pendingHandoff.handoffs[0].status, 'unconfirmed-at-cutoff');
      assert.equal(pendingHandoff.handoffs[0].confirmedAt, null);
    }
    const accepted = prove(reassignment, acceptedAt);
    assert.ok(confirmed[0].acceptedAt <= assignment.at && assignment.at <= accepted.acceptedAt && accepted.acceptedAt <= pending.at);
    handoffEvidence = { group: assignment.group.id, assignment: accepted, recovery: prove(notices[1]) };
  }
  let pendingResponse;
  if (drill.pendingIncident) {
    const openMetrics = verifyIncidentMetrics(drill.pendingIncident, scope);
    assertPilotIncidentResponse(openMetrics, { pending: true });
    const { payload: open } = openSignedEnvelope(drill.pendingIncident, 'trust-incident', [scope.coordinator]);
    assert.equal(open.id, incident.id);
    assert.equal(open.workflow, pending.workflow);
    assert.deepEqual(open.coordinatorBuild, pending.coordinatorBuild);
    assert.ok(open.events.at(-1).open && pending.at <= open.at && open.at <= recovered.outcome.observedAt,
      'Capture the signed response while the order is still pending');
    const openingDelivery = report => report.deliveries.find(item => item.kind === notices[0]);
    const deliveryId = confirmed[0].deliveryId;
    const openingReceipt = openingDelivery(open)?.acceptedDestinations?.find(item => item.deliveryId === deliveryId);
    const retainedReceipt = openingDelivery(incident)?.acceptedDestinations?.find(item => item.deliveryId === deliveryId);
    assert.ok(openingReceipt, 'Pending response is missing the independently verified opening delivery');
    assert.deepEqual(retainedReceipt, openingReceipt, 'Recovery changed the pending opening receipt');
    if (handoff) assert.deepEqual(openMetrics.responseAssignments, metrics.responseAssignments,
      'The assigned team must accept the handoff before the order acknowledgment');
    verifyRetainedIncidentResponse(open, incident);
    pendingResponse = { at: open.at, acknowledgedAt: openMetrics.acknowledgedAt, mitigationRecordedAt: openMetrics.mitigationRecordedAt,
      openingDeliveryId: deliveryId, evidenceSha256: openMetrics.evidenceSha256 };
  }
  return { workflow: incident.workflow, recoveryVerified: true, recoveryVerifiedAt: metrics.verifiedRecoveryAt,
    incident: incident.id, receiverPod, receipts: confirmed,
    ...(metrics.noticeSequence && { noticeSequence: metrics.noticeSequence }),
    ...(receiverEnrolled && { embeddedReceiverReceiptsVerified: true }),
    ...(group !== 'checkout-support' && { openedAt: incident.events[0].at, path: affected.path.id, version: pending.version,
      policy: pending.policy, monitoringSince: pending.since }),
    operation: affected.operationSha256, build: pending.coordinatorBuild, cutoffNoticeTimingVerified: true,
    ...(pendingResponse && { pendingResponse }),
    ...(backup && { retryIdVerified: true, rejections: rejections.length }),
    ...(handoffEvidence && { handoff: handoffEvidence }) };
}

function verifyOwnershipChange(change, primary, fallback, scope, receiver, sourceRevision, handoff) {
  const successor = verifyCase(change, scope, receiver, sourceRevision, { group: routing.successorGroup, successor: true, handoff });
  assert.deepEqual(successor.build, primary.build);
  for (const field of ['workflow', 'version', 'policy', 'path', 'receiverPod']) {
    assert.equal(successor[field], primary[field]);
    assert.equal(successor[field], fallback[field]);
  }
  assert.equal(new Set([primary.incident, fallback.incident, successor.incident]).size, 3);
  assert.equal(new Set([primary.operation, fallback.operation, successor.operation]).size, 3);
  assert.equal(change.observations.length, 2, 'Expected the original and changed ServiceNow observations');
  const reads = change.observations.map(document => openSignedEnvelope(document, ownership, [receiver]).payload);
  for (const record of reads) {
    requireShape(record, ['schemaVersion', 'kind', 'sourceRevision', 'receiverPod', 'provider', 'target', 'ci', 'entity', 'supportGroup', 'at']);
    assert.equal(record.schemaVersion, 1);
    assert.equal(record.sourceRevision, sourceRevision);
    assert.equal(record.receiverPod, successor.receiverPod);
    assert.equal(record.provider, 'servicenow-fixture');
    assert.equal(record.target, scope.selected.targetId);
    assert.equal(record.ci, routing.ci);
    assert.equal(record.entity, routing.entity);
    assert.ok(Number.isFinite(Date.parse(record.at)) && new Date(record.at).toISOString() === record.at);
  }
  const [before, after] = reads;
  assert.equal(before.supportGroup, routing.primaryGroup);
  assert.equal(after.supportGroup, routing.successorGroup);
  assert.ok(before.at <= primary.openedAt && fallback.receipts.at(-1).acceptedAt <= after.at);
  const refreshed = verifyTrustExport(change.refreshed, 'workflow-health', scope);
  const { payload: health } = openSignedEnvelope(change.refreshed, 'workflow-health', [scope.coordinator]);
  assert.ok(!refreshed.incident?.open && after.at <= health.at && health.at <= successor.openedAt,
    'Refresh the ServiceNow ownership before opening the next incident');
  for (const field of ['workflow', 'version', 'policy']) assert.equal(health[field], successor[field]);
  assert.deepEqual(health.coordinatorBuild, successor.build);
  const path = health.paths.find(item => item.path.id === successor.path);
  assert.ok(path?.path.to.ci.id === routing.ci && path.path.to.id === routing.entity &&
    path.ownerSource === 'path' && path.owner.id === after.supportGroup, 'Refreshed health differs from the changed ServiceNow owner');
  return { ...successor, source: after.provider, ci: routing.ci, previousGroup: before.supportGroup,
    supportGroup: after.supportGroup, refreshedAt: health.at };
}

function verify(packet, sourceRevision, flag) {
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  assert.equal(packet.sourceRevision, sourceRevision);
  assert.ok([1, 2, 3, 4, 5, 6, 7].includes(packet.schemaVersion));
  if (flag === '--require-notice-sequence') assert.ok(packet.schemaVersion >= 6, 'Current staging packet requires sequenced incident notices');
  if (flag === '--require-notification-health') assert.equal(packet.schemaVersion, 7, 'Current staging packet requires notification health');
  const handoff = packet.schemaVersion >= 2;
  assert.ok(['owned-staging', 'fixture'].includes(packet.evidenceClass));
  if (flag || handoff) assert.ok(packet.fallback, 'Installed routing evidence must include the fallback drill');
  if (handoff || ['--require-ownership-change', '--require-handoff'].includes(flag)) {
    assert.ok(packet.ownershipChange, 'Installed routing evidence must include the ServiceNow ownership change');
  }
  if (['--require-handoff', '--require-incident-window'].includes(flag)) {
    assert.ok(handoff, 'Installed routing evidence must include the signed assigned-team handoff');
  }
  if (packet.schemaVersion >= 3 || ['--require-incident-window', '--require-cbom-evidence'].includes(flag)) {
    assert.ok(packet.incidentWindow, 'Installed routing evidence requires the signed incident window');
  }
  if (packet.schemaVersion >= 3 || flag === '--require-cbom-evidence') {
    assert.ok(packet.cbomEvidence, 'Installed staging evidence requires a bound workflow CBOM capture');
  }
  if (packet.schemaVersion >= 4 || flag === '--require-pending-response') {
    assert.ok(packet.pendingIncident && packet.fallback?.pendingIncident && packet.ownershipChange?.pendingIncident,
      'Installed routing evidence requires a signed pending response for each drill');
  }
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const receiver = createPublicKey(packet.receiverPublicKey);
  const receiverId = evidenceKeyId(receiver);
  assert.ok(![scope.coordinator, ...scope.trust.approvalKeys].map(evidenceKeyId).includes(receiverId),
    'The destination must use a separate signing key');
  if (packet.schemaVersion >= 5) assert.ok(scope.trust.evidenceKeys.some(key => evidenceKeyId(key) === receiverId),
    'Installed receipt verification requires the enrolled receiver key');
  const group = packet.ownershipChange ? routing.primaryGroup : 'checkout-support';
  const primary = verifyCase(packet, scope, receiver, sourceRevision, { group });
  const fallback = packet.fallback && verifyCase(packet.fallback, scope, receiver, sourceRevision, { group, backup: true });
  if (fallback) {
    assert.equal(primary.build?.sourceRevision, sourceRevision, 'Expected the installed coordinator build in signed health');
    assert.deepEqual(fallback.build, primary.build);
    assert.equal(fallback.receiverPod, primary.receiverPod);
    assert.equal(fallback.workflow, primary.workflow);
    assert.notEqual(fallback.incident, primary.incident);
    assert.notEqual(fallback.operation, primary.operation);
  }
  const ownershipChange = packet.ownershipChange && verifyOwnershipChange(packet.ownershipChange, primary, fallback, scope, receiver, sourceRevision, handoff);
  if (packet.schemaVersion >= 6) {
    for (const drill of [primary, fallback, ownershipChange]) {
      assert.equal(drill.noticeSequence?.firstRecorded, 1, 'Current installed staging requires a complete incident notice sequence');
    }
    assert.ok(ownershipChange.noticeSequence.lastRecorded >= 3, 'The reassignment must be sequenced before recovery');
  }
  let baselineIncidentWindow;
  if (packet.baselineIncidentWindow) {
    requireShape(packet.baselineIncidentWindow, ['health', 'window']);
    const { health, window } = packet.baselineIncidentWindow;
    verifyTrustExport(health, 'workflow-health', scope);
    const { payload: checkpoint } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
    assert.equal(checkpoint.state, 'healthy');
    assert.ok(!checkpoint.incident?.open);
    assert.deepEqual(checkpoint.coordinatorBuild, primary.build);
    for (const field of ['workflow', 'version', 'policy']) {
      assert.equal(checkpoint[field], primary[field], 'Baseline incident window belongs to another staging workflow');
    }
    assert.equal(checkpoint.since, primary.monitoringSince, 'Baseline incident window belongs to another staging session');
    const { observedAt } = verifyIncidentMetrics(packet.incident, scope);
    assert.ok(observedAt, 'The first installed routing failure must be verifiable');
    baselineIncidentWindow = verifyPilotBaselineIncidentWindow(window, checkpoint, scope, { before: observedAt });
    for (const drill of [packet, packet.fallback, packet.ownershipChange]) {
      const { payload: pending } = openSignedEnvelope(drill.pending, 'workflow-health', [scope.coordinator]);
      assertCoordinatorBuildContinuity(pending, checkpoint, 'Staging pending workflow health');
      for (const document of [drill.pendingIncident, drill.incident]) {
        const { payload: incident } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
        assertCoordinatorBuildContinuity(incident, checkpoint, 'Staging incident export');
        for (const check of incident.checks) assertCoordinatorBuildContinuity(check, checkpoint, 'Staging incident checkpoint');
      }
    }
    baselineIncidentWindow.coordinatorBuildContinuityVerified = true;
  }
  let incidentWindow;
  if (packet.incidentWindow) {
    assert.ok(handoff, 'The signed installed window must cover all three routing drills');
    const verified = verifyTrustExport(packet.incidentWindow, 'workflow-incident-window', scope);
    for (const field of ['workflow', 'version', 'policy', 'monitoringSince']) {
      assert.equal(verified[field], primary[field], 'The signed incident window belongs to another workflow session');
    }
    assert.equal(verified.from, verified.monitoringSince);
    assert.deepEqual(verified.incidents.map(({ id, openedAt, closedAt }) => ({ id, openedAt, closedAt })),
      [primary, fallback, ownershipChange].map(drill =>
        ({ id: drill.incident, openedAt: drill.openedAt, closedAt: drill.recoveryVerifiedAt })), 'The signed incident window differs from the recorded drills');
    if (verified.includesCheckpoints) {
      for (const [index, drill] of [packet, packet.fallback, packet.ownershipChange].entries()) {
        const { payload } = openSignedEnvelope(drill.incident, 'trust-incident', [scope.coordinator]);
        verifyIncidentWindowCheckpoints(verified.incidents[index], payload);
      }
    }
    incidentWindow = { from: verified.from, to: verified.to, incidents: verified.incidents, evidenceSha256: hash(packet.incidentWindow),
      ...(verified.includesCheckpoints && { checkpointsVerified: true }) };
  }
  let cbomEvidence;
  let certificateImpact;
  if (packet.cbomEvidence) {
    const reviewed = verifyWorkflowCbomEvidence(packet.cbomEvidence, scope);
    const health = openSignedEnvelope(packet.cbomEvidence.health, 'workflow-health', [scope.coordinator]).payload;
    const inventory = openSignedEnvelope(packet.cbomEvidence.inventory, 'trust-cbom', [scope.coordinator]).payload;
    assert.deepEqual(health.coordinatorBuild, primary.build);
    assert.deepEqual(inventory.coordinatorBuild, primary.build);
    assert.ok(health.workflow === primary.workflow && health.version === primary.version && health.policy === primary.policy &&
      health.since === primary.monitoringSince && health.state === 'healthy' && !health.incident?.open &&
      incidentWindow && health.at >= incidentWindow.to, 'Capture staging workflow inventory after the verified routing drills');
    assert.equal(reviewed.pairs.length, 1);
    assert.equal(reviewed.pairs[0].path, primary.path);
    cbomEvidence = { at: reviewed.at, requiredPairs: reviewed.requiredPairs, healthBound: reviewed.workflowHealthBound,
      evidenceSha256: reviewed.evidenceSha256 };
    if (packet.certificateImpact) {
      const impact = verifyTrustExport(packet.certificateImpact, 'trust-graph-impact', scope);
      const { payload: { graph, result, input } } = openSignedEnvelope(packet.certificateImpact, 'trust-graph-impact', [scope.coordinator]);
      const [pair] = reviewed.pairs;
      assert.ok(input.direction === 'consumers' && impact.rootAffected && !impact.truncated && result.subject.kind === 'certificate');
      assert.equal(result.subject.ref, pair.certificateSha256);
      const { payload: incident } = openSignedEnvelope(packet.ownershipChange.incident, 'trust-incident', [scope.coordinator]);
      const recovered = pilotPathCheck(incident.checks.at(-1), { path: pair.path, observer: pair.observer });
      const recoveryCertificate = pilotRecoveryCertificate(recovered);
      assert.equal(recoveryCertificate.operationSha256, ownershipChange.operation);
      assertPilotRecoveryCertificate(recoveryCertificate, pair.certificateSha256);
      for (const field of ['workflow', 'version', 'policy']) assert.equal(graph[field], health[field]);
      assert.equal(graph.monitoringSince, health.since);
      assert.ok(health.at <= graph.at && Date.parse(graph.at) < Date.parse(health.at) + health.maxAgeSeconds * 1000);
      const observers = reconcilePilotImpactObservers(graph, health, { paths: { checkout: { path: pair.path, observer: pair.observer } } });
      assert.equal(observers.checkout.status, 'observed');
      certificateImpact = { at: graph.at, observers, recoveryCertificate, evidenceSha256: hash(packet.certificateImpact) };
    }
  }
  let notificationHealth;
  if (packet.schemaVersion >= 7) {
    requireShape(packet.notificationHealth, ['retrying', 'drained']);
    const retry = verifyTrustExport(packet.notificationHealth.retrying, notificationHealthKind, scope);
    const drained = verifyTrustExport(packet.notificationHealth.drained, notificationHealthKind, scope);
    assert.deepEqual(retry.coordinatorBuild, primary.build);
    assert.deepEqual(drained.coordinatorBuild, primary.build);
    assert.equal(retry.routing, 'configured');
    assert.equal(drained.routing, 'configured');
    assert.ok(retry.backlog.retrying >= 1 && retry.backlog.oldestPendingAt === fallback.openedAt &&
      retry.at < fallback.receipts[0].acceptedAt, 'The fallback opening must be in the retry backlog before receiver acceptance');
    assert.ok(drained.backlog.pending === 0 && drained.at >= fallback.receipts[1].acceptedAt,
      'The fallback recovery must clear the notification backlog after receiver acceptance');
    notificationHealth = { retryingAt: retry.at, drainedAt: drained.at, oldestPendingAt: retry.backlog.oldestPendingAt,
      retryingSha256: hash(packet.notificationHealth.retrying), drainedSha256: hash(packet.notificationHealth.drained) };
  }
  return { evidenceClass: packet.evidenceClass, sourceRevision, ...primary, ...(fallback && { fallback }),
    ...(ownershipChange && { ownershipChange }), ...(incidentWindow && { incidentWindow }),
    ...(baselineIncidentWindow && { baselineIncidentWindow }),
    ...(cbomEvidence && { cbomEvidence }), ...(certificateImpact && { certificateImpact }),
    ...(notificationHealth && { notificationHealth }), verificationSha256: hash(packet.verification) };
}

async function captureConfirmedNotice(directory, requested, flag) {
  assert.ok([...notices, reassignment].includes(requested));
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const scope = verificationScope(verification);
  const { payload: initial } = openSignedEnvelope(read(join(directory, 'workflow-before.json')), 'trust-incident', [scope.coordinator]);
  const token = readFileSync(join(directory, 'fixture-reviewer.token'), 'utf8');
  const targetUrl = 'https://localhost:28788/api/v1/trust-workflows/' + scope.selected.targetId + '/';
  const base = targetUrl + initial.workflow + '/';
  const options = () => ({ headers: { authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(5000) });
  async function readNotificationHealth() {
    const response = await fetch(targetUrl + 'notification-health', options());
    assert.ok(response.ok, 'Packaged coordinator could not export notification health');
    const document = await response.json();
    return { document, ...verifyTrustExport(document, notificationHealthKind, scope) };
  }
  const backup = flag === '--backup';
  const expectedRoutes = backup ? [backupRoute] : flag !== '--successor' || requested === reassignment ? [route] :
    requested === notices[0] ? [successorRoute] : [successorRoute, route];
  const inspectFailure = backup && requested === notices[0];
  let sawRetry = false;
  let verifiedRetry = false;
  const deadline = Date.now() + (inspectFailure ? 75_000 : 25_000);
  do {
    if (inspectFailure && !sawRetry) {
      const response = await fetch(base + 'incident?id=' + initial.id, options());
      assert.ok(response.ok, 'Packaged coordinator could not read the incident response');
      const { response: triage } = await response.json();
      const failed = triage.notification.events?.find(item => item.kind === requested)?.routes ?? [];
      sawRetry = triage.notification.status === 'retrying' && [route, backupRoute].every(name =>
        failed.some(item => item.name === name && item.status === 'destination-rejected'));
    }
    const response = await fetch(base + 'incident-export?id=' + initial.id, options());
    assert.ok(response.ok, 'Packaged coordinator could not export the staging incident');
    const report = await response.json();
    const { payload } = openSignedEnvelope(report, 'trust-incident', [scope.coordinator]);
    const event = payload.deliveries.find(item => item.kind === requested);
    if (inspectFailure && sawRetry && event?.routeStates && !event.confirmedAt && !verifiedRetry) {
      const metrics = verifyIncidentMetrics(report, scope);
      assert.ok([route, backupRoute].every(name => metrics.openingNoticeRoutes.some(item =>
        item.name === name && item.status === 'destination-rejected')));
      const health = await readNotificationHealth();
      if (health.backlog.retrying > 0) {
        writeFileSync(join(directory, 'notification-health-retrying.json'), JSON.stringify(health.document) + '\n');
        verifiedRetry = true;
      }
    }
    if (event?.confirmedAt && expectedRoutes.every(name => event.acceptedDestinations?.some(item => item.route === name && item.backup === backup))) {
      assert.ok(!inspectFailure || sawRetry, 'Incident response must show both rejected routes while the notice is retrying');
      assert.ok(!inspectFailure || verifiedRetry, 'Signed incident and notification health must verify retry before the backup accepts');
      if (backup && requested === notices[1]) {
        const health = await readNotificationHealth();
        if (health.backlog.pending > 0) {
          await delay(200);
          continue;
        }
        writeFileSync(join(directory, 'notification-health-drained.json'), JSON.stringify(health.document) + '\n');
      }
      verifyIncidentMetrics(report, scope);
      if (requested === 'trust-incident-recovered') writeFileSync(join(directory, 'workflow-recovered.json'), JSON.stringify(report) + '\n');
      return;
    }
    await delay(200);
  } while (Date.now() < deadline);
  assert.fail('The installed coordinator did not record the expected acceptance for ' + requested);
}

const [mode, file, source, flag, ...extra] = process.argv.slice(2);
const flags = { wait: ['--backup', '--successor'], assemble: ['--fixture'],
  verify: ['--require-fallback', '--require-ownership-change', '--require-handoff', '--require-incident-window',
    '--require-cbom-evidence', '--require-pending-response', '--require-notice-sequence', '--require-notification-health'] };
assert.ok(Object.hasOwn(flags, mode) && file && source && !extra.length && (!flag || flags[mode].includes(flag)),
  'Usage: node test/control/staging-incident-routing.mjs wait|assemble|verify input notice-kind-or-source-commit [mode flag]');
if (mode === 'wait') {
  await captureConfirmedNotice(file, source, flag);
} else if (mode === 'assemble') {
  const { verification } = read(join(file, 'config.json')).targets[0];
  const receiverPublicKey = readFileSync(join(file, 'receiver-verification.pem'), 'utf8');
  const receiver = createPublicKey(receiverPublicKey);
  const coordinator = verificationScope(verification).coordinator;
  // The issuer pod's log is shared with other staging receivers (for example webhook advisory
  // acceptances), so keep only the incident-routing envelopes this packet is built from.
  const records = readFileSync(join(file, 'receiver-receipts.jsonl'), 'utf8').trim().split(/\r?\n/).map(line => {
    const document = JSON.parse(line);
    return { document, kind: JSON.parse(Buffer.from(document.payload, 'base64url')).kind };
  }).filter(({ kind }) => [acceptance, rejection, ownership].includes(kind)).map(({ document, kind }) => {
    const { payload } = openSignedEnvelope(document, kind, [receiver]);
    return { document, kind, incident: payload.incident };
  });
  function readCase(directory) {
    const incident = read(join(directory, 'workflow-recovered.json'));
    const { payload } = openSignedEnvelope(incident, 'trust-incident', [coordinator]);
    const collect = type => records.filter(record => record.kind === type && record.incident === payload.id).map(record => record.document);
    return { incident, pending: read(join(directory, 'workflow-pending.json')),
      pendingIncident: read(join(directory, 'workflow-pending-incident.json')), receipts: collect(acceptance), rejections: collect(rejection) };
  }
  const packet = { schemaVersion: flag ? 2 : 7, evidenceClass: flag ? 'fixture' : 'owned-staging', sourceRevision: source, verification,
    receiverPublicKey, ...readCase(join(file, 'routing-primary')), fallback: readCase(join(file, 'routing-fallback')),
    incidentWindow: read(join(file, 'workflow-incident-window.json')),
    ...(!flag && { baselineIncidentWindow: read(join(file, 'workflow-baseline-incident-window.json')),
      cbomEvidence: read(join(file, 'workflow-cbom-evidence.json')),
      certificateImpact: read(join(file, 'workflow-certificate-impact.json')),
      notificationHealth: { retrying: read(join(file, 'notification-health-retrying.json')),
        drained: read(join(file, 'notification-health-drained.json')) } }),
    ownershipChange: { ...readCase(file), refreshed: read(join(file, 'workflow-new-owner.json')),
      observations: records.filter(record => record.kind === ownership).map(record => record.document) } };
  const review = verify(packet, source, '--require-pending-response');
  assert.equal(review.incidentWindow?.checkpointsVerified, true);
  if (!flag) {
    assert.equal(review.baselineIncidentWindow?.signedCheckpoints, true);
    assert.equal(review.certificateImpact?.observers.checkout.status, 'observed');
  }
  console.log(JSON.stringify(packet));
} else {
  console.log(JSON.stringify(verify(read(file === '-' ? 0 : file), source, flag)));
}
