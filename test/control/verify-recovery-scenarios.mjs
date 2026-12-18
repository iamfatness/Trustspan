import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { replay, verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { hash, requireShape, validateApproval } from '../../src/release-state.mjs';
import { exceptionRequest, verifyRotationAuthorization } from '../../src/trust-emergency.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { cbomReference } from '../../src/trust-cbom.mjs';
import { renewalRoutingDigest } from '../../src/trust-certificate-renewals.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { verifyRetirementMetrics } from '../../src/trust-retirement-metrics.mjs';
import { verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

function checkManifest(report, scenario, expectedSource, versions = [1]) {
  assert.ok(versions.includes(report.schemaVersion), 'Unsupported evidence schema');
  assert.equal(report.scenario, scenario);
  assert.match(report.sourceRevision, /^[a-f0-9]{40}$/);
  if (expectedSource !== undefined) assert.equal(report.sourceRevision, expectedSource);
}

function signed(document, kind, scope) {
  return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
}

function releaseAtSource(document, scope, source) {
  const summary = verifyReleaseExport(document, scope);
  const { state } = replay(document.events, scope);
  assert.equal(state.proposal.sourceCommit, source, 'A signed release belongs to another source revision');
  return summary;
}

function verifyRotationInventory(document, scope, path, check, { workflow, version, at, maxAgeSeconds }) {
  assert.equal(verifyTrustExport(document, 'trust-cbom', scope).covered, 1);
  const snapshot = signed(document, 'trust-cbom', scope);
  assert.equal(snapshot.at, at);
  const { bom } = snapshot;
  const pathRef = 'urn:trustspan:path:' + hash({ scope: scope.selected.targetSha256,
    value: { workflow, path, ...(check.vantage && { vantage: check.vantage }) } });
  const service = bom.services.find(item => item['bom-ref'] === pathRef);
  assert.ok(service, 'Inventory is missing the verified workflow path');
  const properties = new Map(service.properties.map(({ name, value }) => [name, value]));
  assert.equal(properties.get('trustspan:workflow-revision'), version);
  assert.equal(properties.get('trustspan:source'), 'signed-live-client-check');
  assert.equal(properties.get('trustspan:observed-at'), check.observedAt);
  assert.equal(properties.get('trustspan:freshness-seconds'), String(maxAgeSeconds));
  const age = Date.parse(at) - Date.parse(check.observedAt);
  assert.ok(age >= 0 && age < maxAgeSeconds * 1000);
  const dependencies = bom.dependencies.find(item => item.ref === pathRef)?.dependsOn ?? [];
  const certificates = bom.components.filter(item => dependencies.includes(item['bom-ref']) &&
    item.cryptoProperties?.assetType === 'certificate');
  assert.deepEqual(certificates.flatMap(item => item.hashes), [{ alg: 'SHA-256', content: check.identitySha256 }],
    'Inventory path certificate differs from the signed observation');
}

function verifyRetirementTiming(wave, required) {
  assert.ok(wave.latestRequiredObservationAt <= wave.verifiedAt && wave.timeToRetirementObservationMs >= 0);
  assert.equal(wave.timeToRetirementObservationMs, Date.parse(wave.latestRequiredObservationAt) - Date.parse(wave.eligibleSince));
  if (required) assert.equal(wave.receiptTiming, 'known', 'Current rollout evidence must include all required receipt times');
  if (wave.receiptTiming === 'known') {
    assert.equal(wave.evidenceAvailableAt, [wave.latestRequiredObservationAt, wave.latestRequiredReceiptAt,
      wave.transitionGate?.windowClosedAt].filter(Boolean).sort().at(-1));
    assert.ok(wave.evidenceAvailableAt <= wave.verifiedAt);
    assert.equal(wave.timeToRetirementEvidenceMs, Date.parse(wave.evidenceAvailableAt) - Date.parse(wave.eligibleSince));
    assert.equal(wave.timeFromMonitoringToRetirementEvidenceMs, Date.parse(wave.evidenceAvailableAt) - Date.parse(wave.monitoringSince));
    assert.ok(wave.timeToRetirementEvidenceMs >= wave.timeToRetirementObservationMs);
  } else {
    assert.equal(wave.receiptTiming, 'unknown');
    assert.deepEqual([wave.latestRequiredReceiptAt, wave.evidenceAvailableAt, wave.timeToRetirementEvidenceMs,
      wave.timeFromMonitoringToRetirementEvidenceMs], [null, null, null, null]);
  }
}

export function verifyEmergencyRotation(report, expectedSource, { requireSignedCbom = false, requireScopedWaves = false,
  requireDispatchEvidence = false, requireQueuedWithdrawal = false, requireEmergencyDispatch = false, requireCaRetirementControls = false,
  requireLatestTransitionRollout = false, requireRecordedDispatchHolds = false, requireRolloutProbeReceipts = false,
  requireConsumerReceiptChronology = false, requireRetirementReceiptTiming = false, requireRecordedCompletionHolds = false,
  requireRolloutFirstUse = false } = {}) {
  checkManifest(report, 'emergency-rotation', expectedSource, requireSignedCbom ? [2] : [1, 2]);
  const { manifest } = report;
  assert.equal(new Set(manifest.targets).size, 2);
  const scopes = new Map(report.verification.map(config => [config.manifest.targetId, verificationScope(config)]));
  assert.deepEqual([...scopes.keys()], manifest.targets);
  const first = scopes.get(manifest.targets[0]);
  const verifiedRollout = document => {
    const result = verifyTrustExport(document, 'trust-rollout', first, scopes);
    const rollout = signed(document, 'trust-rollout', first);
    assert.equal(rollout.workflowId, manifest.workflow);
    assert.deepEqual(rollout.waves.map(wave => wave.target), manifest.targets);
    for (const [index, wave] of rollout.waves.entries()) {
      const release = releaseAtSource(rollout.releaseExports[index], scopes.get(wave.target), report.sourceRevision);
      assert.equal(release.releaseId, wave.id);
    }
    return { rollout, result };
  };
  const [initial, intervening, completed] = [report.held, report.interveningHold, report.completed]
    .map(document => verifiedRollout(document).rollout);
  assert.equal(initial.id, completed.id);
  assert.equal(intervening.id, completed.id);
  assert.ok(initial.at < intervening.at && intervening.at < completed.at);
  assert.equal(initial.status, 'held');
  assert.equal(initial.shadow.lane, 'rehearsal');
  assert.equal(initial.shadow.evidence.state, 'healthy');
  const { pinned, reload, external } = manifest.consumers;
  const exposure = Object.fromEntries(initial.exposures.map(item => [item.consumer, item.status]));
  assert.deepEqual(exposure, { [pinned]: 'loaded-different-digest', [reload]: 'loaded-different-digest', [external]: 'loaded-unknown' });
  assert.equal(initial.shadow.consumerProof.find(row => row.rule.id === pinned).rule.store, 'certificate-pin');
  assert.equal(initial.shadow.consumerProof.find(row => row.rule.id === reload).rule.refresh, 'manual');
  assert.equal(intervening.waves[0].status, 'verified');
  assert.equal(intervening.waves[1].status, 'approved');
  assert.equal(intervening.retired, false);
  assert.equal(intervening.rotationLive[0].consumerProof.find(row => row.rule.id === reload).status, 'loaded-different-digest');
  assert.equal(completed.retired, true);
  if (report.emergencyOutcomeHolds) {
    for (const [name, outcome] of [['missing', 'unverified'], ['failed', 'failed']]) {
      const { rollout, result } = verifiedRollout(report.emergencyOutcomeHolds[name]);
      assert.equal(rollout.id, completed.id);
      assert.ok(intervening.at < rollout.at && rollout.at < completed.at);
      assert.equal(result.status, 'held');
      assert.equal(result.hold.gate, 'completion');
      assert.equal(result.hold.criterion, 'consumer-outcome');
      assert.equal(result.hold.target, manifest.targets[1]);
      assert.ok(result.hold.unresolvedConsumers.length &&
        result.hold.unresolvedConsumers.every(row => row.applicationOutcome === outcome));
    }
  }
  if (requireEmergencyDispatch) assert.ok(report.expiredException, 'Current package requires an expired emergency exception checkpoint');
  if (report.expiredException) {
    const expired = verifiedRollout(report.expiredException);
    assert.equal(expired.rollout.id, completed.id);
    assert.ok(initial.at < expired.rollout.at && expired.rollout.at < intervening.at);
    assert.equal(expired.result.status, 'held');
    assert.equal(expired.rollout.waves[0].status, 'deploying');
    assert.equal(expired.rollout.waveDispatches[0], null);
    const promoted = signed(expired.rollout.promotionDecisions[0], 'trust-wave-decision', first);
    const request = exceptionRequest(expired.rollout, expired.rollout.waves[0], promoted.shadow.consumerProof);
    assert.throws(() => verifyRotationAuthorization(promoted.exception, request, first, expired.rollout.at), /Emergency approval expired/);
    const [withdrawn] = completed.recoveries;
    assert.equal(withdrawn.id, expired.rollout.waves[0].id);
    assert.equal(withdrawn.replacement, completed.waves[0].id);
    const withdrawnRelease = completed.recoveryExports[0];
    assert.equal(releaseAtSource(withdrawnRelease, first, report.sourceRevision).status, 'expired');
    const last = signed(withdrawnRelease.events.at(-1), 'release-event', first);
    assert.equal(last.action, 'withdraw');
    assert.equal(last.data.operationId, expired.rollout.queuedWithdrawal.operationId);
    assert.equal(completed.recoveryDispatches[0], null);
    assert.equal(verifiedRollout(report.completed).result.waveDispatchesVerified, manifest.targets.length);
  }
  const measuredHold = verifyRetirementMetrics(report.interveningHold, first, scopes);
  assert.equal(measuredHold.verifiedAt, null);
  assert.equal(measuredHold.waves[0].verifiedPairs, 1);
  assert.equal(measuredHold.waves[0].timeToRetirementEvidenceMs, null);
  assert.ok(measuredHold.waves[0].unresolvedConsumers.some(row => row.consumer === reload && row.status === 'loaded-different-digest'));
  assert.equal(measuredHold.waves[1].requiredPairs, null);
  const measuredCompletion = verifyRetirementMetrics(report.completed, first, scopes);
  assert.equal(measuredCompletion.verifiedAt, completed.at);
  for (const wave of measuredCompletion.waves) {
    assert.equal(wave.verifiedPairs, wave.requiredPairs);
    assert.equal(wave.unresolvedConsumers.length, 0);
    assert.equal(wave.eligibleSince, [wave.monitoringSince, wave.releaseVerifiedAt].sort().at(-1));
    assert.ok(wave.orderReceivedAt <= wave.promotedAt && wave.latestRequiredObservationAt <= wave.verifiedAt);
    if (report.expiredException) {
      assert.ok(wave.dispatchedAt && wave.dispatchOrderReceivedAt <= wave.dispatchedAt &&
        wave.promotedAt <= wave.dispatchedAt && wave.dispatchedAt <= wave.releaseVerifiedAt);
    }
    verifyRetirementTiming(wave, requireRetirementReceiptTiming);
  }
  assert.ok(completed.usedExceptions.length && completed.usedExceptions.every(item => item.target === manifest.targets[0]));
  for (const [index, proof] of completed.rotationLive.entries()) {
    for (const check of proof.evidence.paths.flatMap(pathChecks)) {
      assert.equal(check.status, 'healthy');
      assert.equal(check.retirement.identitySha256, completed.waves[index].rotation.retiredIdentity);
      assert.equal(check.retirement.outcome, 'rejected');
    }
    assert.ok(proof.consumerProof.every(item => item.status === 'ready'));
  }
  const graph = signed(report.graphProof, 'trust-graph-impact', first);
  verifyTrustExport(report.graphProof, 'trust-graph-impact', first, scopes);
  assert.equal(graph.graph.workflow, manifest.workflow);
  const partner = graph.result.matches.find(item => item.node.kind === 'partner' && item.node.ref === manifest.externalPartner);
  assert.equal(partner.confidence, 'unknown');
  assert.ok(graph.result.gaps.some(gap => gap.node === partner.node.id));
  assert.ok(graph.at <= initial.at);
  const response = signed(report.response, 'trust-incident', first);
  assert.equal(verifyTrustExport(report.response, 'trust-incident', first, scopes).recoveryVerified, true);
  assert.equal(response.workflow, manifest.workflow);
  assert.ok(response.events[0].at >= intervening.at && response.events.at(-1).at <= completed.at);
  assert.deepEqual(response.actions.map(action => action.type), ['acknowledged', 'mitigation']);
  assert.ok(response.checks[0].paths.flatMap(pathChecks).some(check => check.retirement?.outcome === 'accepted'));
  assert.deepEqual(report.before.map(item => item.target), manifest.targets);
  assert.deepEqual(report.after.map(item => item.target), manifest.targets);
  for (const [index, target] of manifest.targets.entries()) {
    const { rotation } = completed.waves[index];
    const before = report.before[index];
    const after = report.after[index];
    const scope = scopes.get(target);
    assert.equal(verifyTrustExport(before.impact, 'trust-impact', scope, scopes).observed, 1);
    const impact = signed(before.impact, 'trust-impact', scope);
    assert.equal(impact.subject.id, rotation.retiredIdentity);
    const result = verifyTrustExport(after.transition, 'trust-transition', scope, scopes);
    assert.equal(result.totals.legacy, 1);
    assert.ok(result.totals.hybrid >= 1);
    if (report.schemaVersion === 2) {
      assert.ok(impact.at <= initial.at);
      const workflow = impact.workflows.find(row => row.workflow === manifest.workflow);
      assert.equal(workflow.version, rotation.version);
      const match = workflow.matches.find(row => row.confidence === 'observed');
      const proof = completed.rotationLive[index];
      const path = proof.evidence.paths.find(row => row.path.id === match.path.id);
      assert.ok(path, 'Retirement proof is missing the original inventory path');
      const check = pathChecks(path).find(row => row.vantage === match.vantage);
      assert.ok(check, 'Retirement proof is missing the original observer');
      assert.match(check.identitySha256, /^[a-f0-9]{64}$/);
      assert.notEqual(check.identitySha256, rotation.retiredIdentity);
      const beforeCheck = { observedAt: match.observedAt, vantage: match.vantage, identitySha256: impact.subject.id };
      verifyRotationInventory(before.cbom, scope, match.path.id, beforeCheck, { ...proof, at: impact.at });
      verifyRotationInventory(after.cbom, scope, match.path.id, check, { ...proof, at: completed.at });
    }
  }
  let consumerOutcomeHoldVerified = false;
  if (requireScopedWaves || requireDispatchEvidence || requireQueuedWithdrawal) assert.ok(report.plannedRollout, 'Current package requires scoped planned rollout evidence');
  if (report.plannedRollout) {
    const { evidenceClass, destinationHold, consumerHold, dispatchHold, expiredApproval, completionHold, unrelatedOperation,
      completed: plannedCompletion } = report.plannedRollout;
    assert.equal(evidenceClass, 'fixture');
    const [destination, cutover, final] = [destinationHold, completionHold, plannedCompletion].map(verifiedRollout);
    assert.ok(destination.rollout.id === cutover.rollout.id && cutover.rollout.id === final.rollout.id);
    assert.ok(destination.rollout.at < cutover.rollout.at && cutover.rollout.at < final.rollout.at);
    assert.deepEqual(destination.rollout.waves.map(wave => wave.status), ['verified', 'approved']);
    assert.equal(destination.result.status, 'held');
    assert.ok(destination.rollout.blockedReason.includes(manifest.targets[1] + ' needs passing shadow'));
    if (consumerHold) {
      const shadow = verifyRetirementMetrics(destinationHold, first, scopes).hold;
      assert.equal(shadow.criterion, 'shadow-paths');
      assert.equal(shadow.destination, manifest.targets[1]);
      assert.equal(shadow.pairs[0].supportGroup.id, 'platform');
      assert.equal(shadow.pairs[0].status, 'unverified');
      const consumer = verifiedRollout(consumerHold);
      assert.equal(consumer.rollout.id, destination.rollout.id);
      assert.ok(destination.rollout.at < consumer.rollout.at && consumer.rollout.at < cutover.rollout.at);
      const metrics = verifyRetirementMetrics(consumerHold, first, scopes).hold;
      assert.equal(metrics.criterion, 'shadow-consumers');
      assert.equal(metrics.gate, 'promotion');
      assert.equal(metrics.unresolvedConsumers[0].stages.loaded.status, 'different-digest');
    }
    assert.deepEqual(cutover.rollout.waves.map(wave => wave.status), ['verified', 'verified']);
    assert.equal(cutover.result.status, 'awaiting-final-evidence');
    assert.equal(cutover.rollout.blockedReason, 'Fresh post-cutover evidence is required in ' + manifest.targets[1]);
    if (requireDispatchEvidence) assert.ok(dispatchHold, 'Current package requires a dispatch recheck checkpoint');
    if (dispatchHold) {
      const dispatch = verifiedRollout(dispatchHold);
      assert.equal(dispatch.rollout.id, final.rollout.id);
      assert.ok(destination.rollout.at < dispatch.rollout.at && dispatch.rollout.at < cutover.rollout.at);
      assert.equal(dispatch.result.status, 'held');
      assert.deepEqual(dispatch.rollout.waves.map(wave => wave.status), ['verified', 'deploying']);
      const reason = final.rollout.requireConsumerOutcomes ? 'signed workflow check refers to a different operation' : 'needs passing shadow';
      assert.ok(dispatch.rollout.blockedReason.startsWith('Rollout held: ' + manifest.targets[1]) && dispatch.rollout.blockedReason.includes(reason));
      assert.ok(dispatch.rollout.promotionDecisions[1]);
      assert.equal(dispatch.rollout.waveDispatches[1], null);
      consumerOutcomeHoldVerified = dispatch.result.consumerOutcomeHoldVerified === true;
      assert.equal(final.result.waveDispatchesVerified, manifest.targets.length);
      if (requireRecordedDispatchHolds) {
        assert.equal(dispatch.result.dispatchHoldHistory?.length, 1, 'Retain the failed dispatch before wave replacement');
        assert.equal(final.result.dispatchHoldHistory?.length, report.consumerReceiptTiming?.planned ? 2 : 1);
        assert.deepEqual(final.result.dispatchHoldHistory[0], dispatch.result.dispatchHoldHistory[0]);
      }
    }
    if (requireQueuedWithdrawal) assert.ok(expiredApproval, 'Current package requires a queued withdrawal checkpoint');
    if (expiredApproval) {
      const expired = verifiedRollout(expiredApproval);
      assert.equal(expired.rollout.id, final.rollout.id);
      assert.ok(expired.rollout.at < cutover.rollout.at);
      assert.equal(expired.result.status, 'held');
      const [withdrawn] = final.rollout.recoveries;
      assert.equal(withdrawn.id, expired.rollout.waves[1].id);
      assert.equal(withdrawn.replacement, final.rollout.waves[1].id);
      const west = scopes.get(withdrawn.target);
      const { state: queued } = replay(expired.rollout.releaseExports[1].events, west);
      assert.equal(queued.status, 'deploying');
      assert.throws(() => validateApproval(queued, queued.approval, west, Date.parse(expired.rollout.at)), /stale|expired|window/i);
      assert.deepEqual(expired.rollout.queuedWithdrawal, { release: withdrawn.id, operationId: queued.intent.operationId });
      const closed = releaseAtSource(final.rollout.recoveryExports[0], west, report.sourceRevision);
      assert.equal(closed.status, 'expired');
      const receipt = signed(final.rollout.recoveryExports[0].events.at(-1), 'release-event', west);
      assert.equal(receipt.action, 'withdraw');
      assert.equal(receipt.data.operationId, queued.intent.operationId);
      assert.equal(final.rollout.recoveryDispatches[0], null);
      assert.equal(final.rollout.dispatchApprovalRequired, true);
    }
    if (final.rollout.requireConsumerOutcomes) {
      const held = verifiedRollout(unrelatedOperation);
      assert.equal(held.rollout.id, final.rollout.id);
      assert.ok(cutover.rollout.at < held.rollout.at && held.rollout.at < final.rollout.at);
      assert.ok(['held', 'awaiting-final-evidence'].includes(held.result.status));
      assert.equal(held.result.hold.gate, 'completion');
      assert.equal(held.result.hold.criterion, 'consumer-outcome');
      assert.equal(held.result.hold.target, manifest.targets[1]);
      assert.ok(held.result.hold.unresolvedConsumers.every(row => row.applicationOutcome === 'unverified'));
      const west = held.rollout.waveLive[1];
      const measurements = verifyRetirementMetrics(unrelatedOperation, first, scopes);
      assert.equal(measurements.retirementVerified, false);
      const westMetrics = measurements.waves[1];
      assert.equal(westMetrics.verifiedPairs, westMetrics.requiredPairs);
      assert.equal(westMetrics.timeToRetirementEvidenceMs, null);
      assert.ok(westMetrics.unresolvedConsumers.length && westMetrics.unresolvedConsumers.every(consumer =>
        consumer.status === 'application-outcome-unverified' && consumer.reason.includes('different operation')));
      assert.equal(west.evidence.state, 'healthy');
      assert.ok(west.consumerProof.length && west.consumerProof.every(row => row.status === 'ready'));
      for (const row of west.consumerProof) {
        const path = west.evidence.paths.find(item => item.path.id === row.rule.path);
        const check = pathChecks(path).find(item => (item.vantage ?? null) === row.rule.vantage);
        assert.equal(check.outcome.status, 'passed');
        assert.match(row.stages.exercised.event.operationSha256, /^[a-f0-9]{64}$/);
        assert.notEqual(row.stages.exercised.event.operationSha256, check.operationSha256);
      }
    }
    assert.equal(final.result.waveTargetsVerified, manifest.targets.length);
    assert.equal(final.result.retired, true);
  }
  if (requireCaRetirementControls || requireRolloutProbeReceipts) {
    assert.ok(report.caRetirementRollouts, 'Current package requires approved CA retirement controls');
  }
  if (report.caRetirementRollouts) {
    for (const type of ['planned', 'emergency']) {
      const { evidenceClass, endpointHold, dispatchHold, precedingHold, completionHold, completed: completion, receiptTiming } = report.caRetirementRollouts[type];
      assert.equal(evidenceClass, 'fixture');
      const [endpoint, dispatch, preceding, finalHold, completed] = [endpointHold, dispatchHold, precedingHold, completionHold, completion]
        .map(verifiedRollout);
      assert.equal(Boolean(completed.rollout.emergency), type === 'emergency');
      assert.equal(completed.result.caRetirementControlsVerified, true);
      assert.equal(completed.result.waveDispatchesVerified, manifest.targets.length);
      for (const hold of [endpoint, dispatch, preceding, finalHold]) {
        assert.equal(hold.rollout.id, completed.rollout.id);
        assert.ok(hold.rollout.at < completed.rollout.at);
        assert.equal(hold.result.retired, false);
      }
      assert.ok(endpoint.rollout.blockedReason.includes('reject the scoped retired identity in rehearsal'));
      assert.equal(dispatch.rollout.waveDispatches[0], null);
      assert.ok(preceding.rollout.blockedReason.includes('needs current live replacement and retired-identity rejection'));
      const west = finalHold.rollout.waves[1];
      const binding = west.rotation ?? west.workflowBinding;
      const [approved] = binding.retiredCaControls;
      const live = (finalHold.rollout.rotationLive ?? finalHold.rollout.waveLive)[1];
      const [check] = pathChecks(live.evidence.paths.find(item => item.path.id === approved.path));
      assert.equal(live.evidence.state, 'healthy');
      assert.equal(check.retirement.outcome, 'rejected');
      assert.equal(check.retirement.anchorControl.leafSha256, approved.leafSha256);
      assert.notEqual(check.retirement.anchorControl.endpointSha256, approved.endpointSha256);
      const held = verifyRetirementMetrics(completionHold, first, scopes);
      assert.equal(held.mode, type);
      assert.equal(held.waves[1].unresolvedPairs[0].status, 'retirement-unverified');
      assert.equal(held.waves[1].timeToRetirementEvidenceMs, null);
      const measured = verifyRetirementMetrics(completion, first, scopes);
      assert.ok(measured.retirementVerified && measured.waves.every(wave => wave.verifiedPairs === wave.requiredPairs));
      if (requireRolloutProbeReceipts) assert.ok(receiptTiming, 'Current package requires rollout probe receipt timing holds');
      if (receiptTiming) {
        const stages = [
          ['dispatch', 'dispatch', 'shadow-paths', 0, 0],
          ['preceding', 'promotion', 'preceding-live', 0, 1],
          ['promotion', 'promotion', 'shadow-paths', 1, 1],
          ...(type === 'planned' ? [['baseline', 'promotion', 'baseline-live', 1, 1]] : []),
          ['completion', 'completion', 'probe-receipt-timing', 1, 1],
        ];
        for (const [key, gate, criterion, blocker, destination] of stages) {
          const { rollout, result } = verifiedRollout(receiptTiming[key]);
          assert.equal(rollout.id, completed.rollout.id);
          assert.equal(rollout.probeReceiptTimingRequired, true);
          assert.ok(rollout.at < completed.rollout.at);
          assert.equal(result.status, 'held');
          assert.equal(result.retired, false);
          assert.equal(result.hold.gate, gate);
          assert.equal(result.hold.criterion, criterion);
          assert.equal(result.hold.target, manifest.targets[blocker]);
          assert.equal(result.hold.destination, manifest.targets[destination]);
          assert.ok(result.hold.pairs.some(pair => pair.status === 'probe-receipt-unknown' && pair.probeReceivedAt === null &&
            pair.supportGroup?.id === 'platform'));
          if (gate === 'dispatch') {
            const record = result.dispatchHoldHistory.find(hold => hold.criterion === criterion &&
              hold.reason === result.hold.reason && hold.operationId === rollout.queuedWithdrawal.operationId);
            assert.ok(record, 'Retain the failed receipt timing check in signed dispatch history');
            assert.ok(completed.result.dispatchHoldHistory?.some(hold => hash(hold) === hash(record)));
          }
        }
      }
      for (const wave of measured.waves) {
        assert.equal(wave.eligibleSince, [wave.monitoringSince, wave.releaseVerifiedAt].sort().at(-1));
        assert.ok(wave.caControlReceivedAt && wave.caControlReceivedAt <= wave.promotedAt);
        assert.ok(wave.dispatchCaControlReceivedAt && wave.dispatchCaControlReceivedAt <= wave.dispatchedAt);
        verifyRetirementTiming(wave, requireRetirementReceiptTiming);
      }
      if (preceding.rollout.rotationLive || preceding.rollout.waveLive) {
        const interim = verifyRetirementMetrics(precedingHold, first, scopes);
        assert.equal(interim.retirementVerified, false);
        assert.equal(interim.waves[0].unresolvedPairs[0].status, 'retirement-unverified');
        assert.equal(interim.waves[1].latestRequiredObservationAt, null);
      }
    }
  }
  if (requireLatestTransitionRollout || requireRecordedDispatchHolds) assert.ok(report.latestTransitionRollout, 'Current package requires a signed latest transition rollout');
  let transitionRetirementTimingVerified = false;
  if (report.latestTransitionRollout) {
    const { evidenceClass, dispatchHold, completionHold, completionRegression, completed: final } = report.latestTransitionRollout;
    assert.equal(evidenceClass, 'fixture');
    const [dispatch, completion, verified] = [dispatchHold, completionHold, final].map(verifiedRollout);
    assert.equal(dispatch.rollout.id, verified.rollout.id);
    assert.equal(completion.rollout.id, verified.rollout.id);
    assert.equal(dispatch.result.transitionHoldVerified, true);
    assert.ok(dispatch.rollout.queuedWithdrawal && /latest-observation-not-accepted/.test(dispatch.result.blockedReason));
    assert.match(completion.result.blockedReason, /signed transition approval is required/);
    assert.equal(verified.result.transitionGateVerified, true);
    assert.equal(verified.result.waveDispatchesVerified, manifest.targets.length);
    if (verified.rollout.retiredIdentity !== null) {
      assert.ok(completionRegression, 'Transition-gated retirement requires a retained regression checkpoint');
      const awaiting = verifyRetirementMetrics(completionHold, first, scopes);
      assert.equal(awaiting.waves[0].transitionGate.status, 'verified');
      assert.equal(awaiting.waves[1].transitionGate.status, 'held');
      assert.equal(awaiting.waves[1].verifiedAt, null);
      const regression = verifyRetirementMetrics(completionRegression, first, scopes);
      const west = regression.waves.at(-1);
      assert.equal(regression.retirementVerified, false);
      assert.equal(west.verifiedPairs, west.requiredPairs);
      assert.equal(west.transitionGate.status, 'held');
      assert.match(west.transitionGate.reason, /latest-observation-not-accepted/);
      assert.deepEqual([west.verifiedAt, west.evidenceAvailableAt, west.timeToRetirementEvidenceMs], [null, null, null]);
      const finalTiming = verifyRetirementMetrics(final, first, scopes);
      assert.equal(finalTiming.retirementVerified, true);
      for (const [index, wave] of finalTiming.waves.entries()) {
        const { report, approval } = verified.rollout.waveLive[index].transition;
        const { to } = signed(report, 'trust-transition', scopes.get(wave.target));
        assert.equal(wave.transitionGate.status, 'verified');
        assert.equal(wave.transitionGate.windowClosedAt, to);
        assert.equal(wave.transitionGate.approvalReceivedAt, approval.receivedAt);
        assert.ok(wave.latestRequiredReceiptAt >= wave.transitionGate.latestReceiptAt);
        verifyRetirementTiming(wave, true);
      }
      const finalWave = finalTiming.waves.at(-1);
      assert.ok(finalWave.latestRequiredReceiptAt < finalWave.transitionGate.windowClosedAt);
      assert.equal(finalWave.evidenceAvailableAt, finalWave.transitionGate.windowClosedAt);
      transitionRetirementTimingVerified = true;
    }
    if (requireRecordedDispatchHolds) {
      assert.equal(dispatch.result.dispatchHoldHistory?.length, 1, 'Retain the failed transition dispatch check');
      assert.deepEqual(verified.result.dispatchHoldHistory, dispatch.result.dispatchHoldHistory);
      const [hold] = verified.result.dispatchHoldHistory;
      assert.equal(hold.operationId, dispatch.rollout.queuedWithdrawal.operationId);
      assert.equal(hold.criterion, 'latest-transition');
    }
  }
  let mixedConsumerCompletionHoldVerified = false;
  if (requireConsumerReceiptChronology) assert.ok(report.consumerReceiptTiming, 'Current package requires signed consumer receipt chronology holds');
  if (report.consumerReceiptTiming) {
    for (const type of ['planned', 'emergency']) {
      const completion = verifiedRollout(type === 'planned' ? report.plannedRollout.completed : report.completed);
      assert.equal(completion.rollout.consumerReceiptTimingRequired, true);
      assert.equal(completion.result.status, 'verified');
      const stages = [
        ['promotion', 'promotion', 0, 0],
        ['preceding', 'promotion', 0, 1],
        ['dispatch', 'dispatch', 1, 1],
        ['completion', 'completion', 1, 1],
      ];
      for (const [name, gate, blockedTarget, destination] of stages) {
        const { rollout, result } = verifiedRollout(report.consumerReceiptTiming[type][name]);
        assert.equal(rollout.id, completion.rollout.id);
        assert.ok(rollout.at < completion.rollout.at);
        assert.equal(result.status, 'held');
        assert.equal(result.retired, false);
        assert.equal(result.hold.criterion, 'consumer-outcome');
        assert.equal(result.hold.gate, gate);
        assert.equal(result.hold.target, manifest.targets[blockedTarget]);
        assert.equal(result.hold.destination, manifest.targets[destination]);
        const proof = rollout.consumerOutcomeHold?.proof ?? (rollout.rotationLive ?? rollout.waveLive)[blockedTarget];
        assert.equal(proof.evidence.consumerReceiptTimingRequired, true);
        assert.equal(proof.evidence.state, 'healthy');
        const issue = result.hold.unresolvedConsumers.find(row => row.receiptHold);
        assert.equal(issue.supportGroup.id, 'platform');
        const consumer = proof.consumerProof.find(row => row.rule.id === issue.consumer);
        assert.equal(consumer.status, 'ready');
        const application = type === 'planned' ? name === 'dispatch' : name === 'completion';
        const time = application ? issue.receiptHold.applicationReceivedAt : issue.receiptHold.probeReceivedAt;
        assert.equal(issue.receiptHold.code, application ? 'application-receipt-outside-window' : 'probe-receipt-outside-window');
        assert.ok(time && time < consumer.stages.loaded.event.stateAt, 'The recorded receipt must predate the replacement load');
        const check = pathChecks(proof.evidence.paths.find(row => row.path.id === issue.path))
          .find(row => (row.vantage ?? null) === issue.vantage);
        assert.equal(check.operationSha256, issue.receiptHold.operationSha256);
        assert.equal(check.outcome.status, 'passed');
        if (type === 'planned' && gate === 'completion' && rollout.completionReceiptScan === 'all-consumers') {
          const [wrongOrder, receipt] = result.hold.unresolvedConsumers;
          assert.equal(wrongOrder.consumer, 'west-runtime');
          assert.match(wrongOrder.reason, /different operation/);
          assert.equal(receipt.consumer, 'west-signer');
          assert.equal(receipt, issue);
          assert.match(result.hold.reason, /west-signer.*probe receipt falls outside/);
          assert.deepEqual(completion.result.completionHoldHistory.at(-1), result.completionHoldHistory.at(-1));
          mixedConsumerCompletionHoldVerified = true;
        }
        if (gate === 'dispatch') {
          const recorded = result.dispatchHoldHistory.find(item => item.reason === result.hold.reason &&
            item.operationId === rollout.queuedWithdrawal.operationId);
          assert.ok(recorded && completion.result.dispatchHoldHistory?.some(item => hash(item) === hash(recorded)),
            'Retain the receipt chronology hold in signed dispatch history');
        }
      }
    }
  }
  if (requireRecordedCompletionHolds) {
    assert.ok(report.emergencyOutcomeHolds && report.plannedRollout?.unrelatedOperation && report.consumerReceiptTiming &&
      report.latestTransitionRollout?.completionHold && report.latestTransitionRollout.completionRegression,
      'Current package requires signed completion attempts and completed rollouts');
    for (const [finalDocument, attempts] of [
      [report.completed, [report.emergencyOutcomeHolds.missing, report.emergencyOutcomeHolds.failed, report.consumerReceiptTiming.emergency.completion]],
      [report.plannedRollout.completed, [report.plannedRollout.unrelatedOperation, report.consumerReceiptTiming.planned.completion]],
      [report.latestTransitionRollout.completed, [report.latestTransitionRollout.completionHold, report.latestTransitionRollout.completionRegression]],
    ]) {
      const final = verifiedRollout(finalDocument);
      assert.equal(final.result.status, 'verified', 'The final checkpoint must verify successful completion');
      assert.ok(final.rollout.requireLatestTransition ? final.result.transitionGateVerified : final.result.retired,
        'The final checkpoint must verify the rollout gate');
      const history = final.result.completionHoldHistory ?? [];
      assert.equal(history.length, attempts.length, 'Retain every distinct completion attempt after recovery');
      attempts.forEach((attempt, index) => {
        const { rollout, result } = verifiedRollout(attempt);
        assert.equal(rollout.id, final.rollout.id);
        assert.ok(result.at < final.result.at, 'The completion attempt must precede successful recovery');
        assert.equal(result.status, 'held');
        assert.equal(result.hold.gate, 'completion');
        assert.deepEqual(result.completionHoldHistory, history.slice(0, index + 1),
          'The final checkpoint must preserve the signed completion history');
        assert.equal(history[index].at, result.at);
        const { actor, ...recordedHold } = history[index];
        assert.ok(actor);
        assert.deepEqual(recordedHold, result.hold, 'The recorded hold must match the blocking evidence at the attempted completion');
      });
    }
  }
  if (requireRetirementReceiptTiming) {
    const emergencyWave = measuredCompletion.waves.at(-1);
    const useReceipts = completed.rotationLive.at(-1).consumerProof.map(consumer => consumer.stages.exercised.receivedAt);
    assert.ok(useReceipts.every(time => time === emergencyWave.latestRequiredReceiptAt));
    assert.equal(emergencyWave.evidenceAvailableAt, emergencyWave.latestRequiredReceiptAt);
    assert.equal(emergencyWave.timeToRetirementEvidenceMs - emergencyWave.timeToRetirementObservationMs, 700);
    assert.equal(Date.parse(emergencyWave.verifiedAt) - Date.parse(emergencyWave.latestRequiredReceiptAt), 5,
      'Duplicate runtime observations must preserve the first receipt time');
    const planned = verifiedRollout(report.plannedRollout.completed);
    const plannedMetrics = verifyRetirementMetrics(report.plannedRollout.completed, first, scopes);
    const plannedWave = plannedMetrics.waves.at(-1);
    const [check] = pathChecks(planned.rollout.waveLive.at(-1).evidence.paths[0]);
    assert.equal(plannedWave.latestRequiredReceiptAt, check.outcome.receivedAt);
    assert.equal(plannedWave.evidenceAvailableAt, check.outcome.receivedAt);
    assert.equal(plannedWave.timeToRetirementEvidenceMs - plannedWave.timeToRetirementObservationMs, 500);
    plannedMetrics.waves.forEach(wave => verifyRetirementTiming(wave, true));
  }
  const firstUseBefore = report.plannedRollout?.beforeFirstUseReceipt;
  if (requireRolloutFirstUse) assert.ok(firstUseBefore, 'Current package requires rollout first-use receipt evidence');
  if (firstUseBefore) {
    const before = verifyRetirementMetrics(firstUseBefore, first, scopes);
    const after = verifyRetirementMetrics(report.plannedRollout.completed, first, scopes);
    assert.equal(before.rollout, after.rollout);
    assert.ok(before.retirementVerified && after.retirementVerified && before.measuredAt < after.measuredAt);
    assert.ok([...after.waves, ...measuredCompletion.waves].every(wave => wave.consumers.length && wave.consumers.every(consumer =>
      consumer.firstUse && consumer.timing.firstUseMs === Date.parse(consumer.firstUse.stateAt) - Date.parse(consumer.stages.loaded.stateAt))));
    const previous = new Map(before.waves.at(-1).consumers.map(consumer => [consumer.consumer, consumer]));
    const improved = after.waves.at(-1).consumers.filter(consumer => consumer.firstUse.stateAt < previous.get(consumer.consumer)?.firstUse?.stateAt);
    assert.equal(improved.length, 1, 'The delayed use receipt must refine one consumer’s first-use measurement');
    const [consumer] = improved;
    const prior = previous.get(consumer.consumer);
    assert.ok(consumer.firstUse.observedAt <= before.measuredAt && before.measuredAt < consumer.firstUse.receivedAt &&
      consumer.firstUse.receivedAt <= after.measuredAt);
    assert.equal(consumer.refresh, 'automatic');
    assert.equal(consumer.supportGroup.id, 'platform');
    assert.ok(consumer.timing.firstUseMs < prior.timing.firstUseMs);
    assert.deepEqual(consumer.stages.exercised, prior.stages.exercised);
    assert.deepEqual(consumer.applicationOutcome, prior.applicationOutcome);
    assert.equal(consumer.applicationOutcome.status, 'passed');
    assert.notEqual(consumer.firstUse.operationSha256, consumer.applicationOutcome.proof.operationSha256);
  }
  return { scenario: report.scenario, targets: manifest.targets, retirementVerified: true, externalGapRecorded: true,
    ...(firstUseBefore && { rolloutFirstUseVerified: true }),
    ...(requireRetirementReceiptTiming && { retirementReceiptTimingVerified: true }),
    ...(requireRecordedCompletionHolds && { recordedCompletionHoldsVerified: true }),
    ...(report.consumerReceiptTiming && { consumerReceiptChronologyVerified: true }),
    ...(mixedConsumerCompletionHoldVerified && { mixedConsumerCompletionHoldVerified }),
    ...(report.emergencyOutcomeHolds && { emergencyCompletionOutcomeHoldsVerified: true }),
    signedInventoriesVerified: report.schemaVersion === 2 ? report.before.length + report.after.length : 0,
    ...(report.expiredException && { emergencyWaveDispatchesVerified: manifest.targets.length, expiredExceptionWithdrawalVerified: true }),
    ...(report.plannedRollout && { plannedWaveTargetsVerified: manifest.targets.length }),
    ...(report.plannedRollout?.dispatchHold && { plannedWaveDispatchesVerified: manifest.targets.length }),
    ...(consumerOutcomeHoldVerified && { consumerOutcomeHoldVerified }),
    ...(report.plannedRollout?.expiredApproval && { queuedWithdrawalVerified: true }),
    ...(report.caRetirementRollouts && { caRetirementControlsVerified: true }),
    ...(requireRolloutProbeReceipts && { rolloutProbeReceiptHoldsVerified: true }),
    ...(report.latestTransitionRollout && { latestTransitionRolloutVerified: true }),
    ...(transitionRetirementTimingVerified && { transitionRetirementTimingVerified }),
    ...(requireRecordedDispatchHolds && { recordedDispatchHoldsVerified: true }) };
}

function verifyArtifactRuntime(packet, scope, replacement, rollback) {
  assert.equal(verifyTrustExport(packet.incident, 'trust-incident', scope).recoveryVerified, true);
  const incident = signed(packet.incident, 'trust-incident', scope);
  const recovery = incident.checks.at(-1);
  const path = recovery.paths[0].path.id;
  for (const [document, expectedResult, expectedDigest, expectedOperation] of [
    [packet.rejected, 'failed', rollback.artifact.recovery.sha256, hash('settlement-mismatch')],
    [packet.recovered, 'passed', replacement.artifact.candidate.sha256, hash('settlement-recovered')],
  ]) {
    const verified = verifyTrustExport(document, 'trust-runtime-report', scope);
    const report = signed(document, 'trust-runtime-report', scope);
    assert.equal(report.workflow, incident.workflow);
    assert.equal(report.version, recovery.version);
    assert.equal(report.policy, recovery.policy);
    assert.equal(report.since, recovery.since);
    const source = report.sources.find(item => item.rule.path === path && item.rule.profile === 'artifact');
    const event = source.recent.find(item => item.event.operationSha256 === expectedOperation);
    assert.equal(verified.windowCoverage.find(item => item.source === source.rule.source).status, 'receipt-verified');
    assert.equal(event.event.algorithm, 'ed25519');
    assert.equal(event.result, expectedResult);
    assert.equal(event.reason, expectedResult === 'failed' ? 'digest-mismatch' : 'accepted');
    const pathCheck = incident.checks.flatMap(check => check.paths).findLast(check => check.operationSha256 === expectedOperation);
    const link = verified.operationLinks.find(item => item.operationSha256 === expectedOperation && item.eventSha256 === event.event.id);
    assert.equal(link.verifierResult, expectedResult === 'failed' ? 'denied' : 'accepted');
    assert.equal(link.probeResult, expectedResult);
    assert.equal(link.outcomeResult, expectedResult);
    assert.equal(pathCheck.trust, 'accepted');
    assert.equal(pathCheck.decisions[0].decision.artifactSha256, expectedDigest);
    assert.equal(pathCheck.decisions[0].decision.credentialSha256, replacement.artifact.candidate.signer);
    assert.equal(link.verifierReceiptSha256, hash(pathCheck.decisions[0].evidence));
    assert.equal(link.outcomeReceiptSha256, hash(pathCheck.outcome.evidence));
  }
}

function verifyArtifactSignerLookups(report, scope, blocked, rollback, replacement) {
  const { manifest, artifactSignerLookups: lookups } = report;
  const hasRuntime = Object.hasOwn(lookups, 'runtime');
  requireShape(lookups, ['mismatch', 'rollback', 'current', 'replaced', 'expired', 'scoped', ...(hasRuntime ? ['runtime'] : [])]);
  const currentSigner = replacement.artifact.candidate.signer;
  const previousSigner = rollback.artifact.recovery.signer;
  const expiredAt = Date.parse(replacement.deployedArtifact.observedAt) + scope.trust.maxObservationAgeSeconds * 1000;
  for (const [name, signer, release, confidence, reason] of [
    ['mismatch', blocked.artifact.candidate.signer, null, null, 'No current signed installed-artifact evidence'],
    ['rollback', previousSigner, rollback, 'confirmed', null],
    ['current', currentSigner, replacement, 'confirmed', null],
    ['replaced', previousSigner, replacement, null, null],
    ['expired', currentSigner, replacement, 'unknown', 'Signed installed-artifact evidence has expired'],
    ['scoped', currentSigner, replacement, 'confirmed', 'No current signed installed-artifact evidence'],
  ]) {
    const envelope = lookups[name];
    const payload = signed(envelope, 'trust-target-graph-impact', scope);
    const result = verifyTrustExport(envelope, 'trust-target-graph-impact', scope, new Map(), Math.max(Date.now(), Date.parse(payload.at)));
    assert.deepEqual(payload.input, { scope: 'target', direction: 'consumers', action: 'revoke', artifactSignerSha256: signer });
    assert.equal(result.coverageProtocol, 'installed-artifact-signer');
    assert.equal(result.subject.ref, signer);
    const scoped = name === 'scoped';
    const matches = scoped && hasRuntime ? 2 : confidence ? 1 : 0;
    assert.deepEqual([result.scanned, result.matched, result.truncated], [scoped ? 2 : 1, matches, false]);
    const graphs = [...payload.records, ...payload.coverageRecords].map(item => item.graph);
    const checkout = graphs.find(graph => graph.workflow === manifest.workflow);
    assert.equal(checkout.version, manifest.version);
    assert.deepEqual(result.workflowDependencies.filter(item => item.workflow === manifest.workflow)
      .map(item => [item.workflow, item.owner.id, item.confidence]),
    confidence ? [[manifest.workflow, checkout.owner.id, name === 'rollback' ? 'potential' : confidence]] : []);
    const installation = result.coverageWorkflows.flatMap(item => item.gaps.filter(gap => gap.source !== 'Artifact runtime verifier')
      .map(gap => ({ workflow: item.workflow, gap })));
    const gaps = installation.map(item => item.gap);
    assert.deepEqual(gaps.map(gap => gap.reason), reason ? [reason] : []);
    if (reason && name !== 'scoped') {
      assert.equal(installation[0].workflow, manifest.workflow);
      assert.equal(gaps[0].path, manifest.path);
      assert.equal(gaps[0].owner.id, checkout.owner.id);
    }
    if (name === 'expired') assert.equal(Date.parse(result.at), expiredAt);
    if (name === 'mismatch') assert.ok(result.at < rollback.deployedArtifact.observedAt);
    const receipts = checkout.artifactSignerLookup.receipts;
    assert.equal(receipts.length, release ? 1 : 0);
    if (release) {
      const evidence = verifyReleaseExport(checkout.documents[receipts[0]], scope, Math.max(Date.now(), Date.parse(result.at)));
      assert.equal(evidence.releaseId, release.releaseId);
      assert.deepEqual(evidence.deployedArtifact, release.deployedArtifact);
    }
    if (confidence) {
      const match = payload.records.find(item => item.graph.workflow === checkout.workflow).result.matches.find(item =>
        item.node.kind === 'artifact' && item.node.ref === release.deployedArtifact.sha256);
      assert.equal(match?.confidence, confidence);
      assert.ok(checkout.edges.find(edge => edge.id === match.route[0]).sources.some(source =>
        source.kind === 'artifact-deployment' && source.path === manifest.path && source.reference === receipts[0]));
    }
    if (name === 'scoped') {
      const other = graphs.find(graph => graph.workflow !== manifest.workflow);
      const otherHealth = signed(other.documents[other.artifactSignerLookup.healthSha256], 'workflow-health', scope);
      const [path] = otherHealth.paths;
      const [check] = pathChecks(path);
      assert.equal(installation[0].workflow, other.workflow);
      assert.equal(gaps[0].path, path.path.id);
      assert.equal(gaps[0].owner.id, path.owner.id);
      assert.equal(check.decisions.find(item => item.purpose === 'operation').decision.credentialSha256, currentSigner);
      assert.equal(check.outcome.status, 'passed');
      assert.deepEqual(other.artifactSignerLookup.receipts, []);
    }
  }
}

function verifyArtifactRuntimeSignerLookups(report, scope, rollback, replacement) {
  const { artifactSignerLookups: lookups, artifactRuntime } = report;
  requireShape(lookups.runtime, ['rejected', 'pending']);
  const incident = signed(artifactRuntime.incident, 'trust-incident', scope);
  const closed = incident.checks.at(-1).paths[0];
  const telemetry = verifyTrustExport(artifactRuntime.recovered, 'trust-runtime-report', scope);
  const signer = replacement.artifact.candidate.signer;
  for (const [document, operation, decision, outcome, bytes] of [
    [lookups.runtime.rejected, 'settlement-mismatch', 'denied', 'failed', rollback.deployedArtifact.sha256],
    [lookups.runtime.pending, 'settlement-recovered', 'accepted', 'missing', replacement.deployedArtifact.sha256],
    [lookups.scoped, 'settlement-recovered', 'accepted', 'passed', replacement.deployedArtifact.sha256],
  ]) {
    const result = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    const payload = signed(document, 'trust-target-graph-impact', scope);
    assert.deepEqual(payload.input, { scope: 'target', direction: 'consumers', action: 'revoke', artifactSignerSha256: signer });
    assert.deepEqual([result.scanned, result.matched, result.truncated], [2, decision === 'accepted' ? 2 : 1, false]);
    const workflow = incident.workflow;
    const [{ graph }] = [...payload.records, ...payload.coverageRecords].filter(item => item.graph.workflow === workflow);
    const health = signed(graph.documents[graph.artifactSignerLookup.healthSha256], 'workflow-health', scope);
    const [path] = health.paths;
    const [check] = pathChecks(path);
    const [row] = result.artifactRuntimeSigners.find(item => item.workflow === workflow).bindings;
    assert.deepEqual([row.path, row.vantage, row.owner.id, row.accepted, row.artifactSha256],
      [path.path.id, check.vantage ?? null, path.owner.id, decision === 'accepted' ? 'matched' : 'unknown', bytes]);
    const link = telemetry.operationLinks.find(item => item.operationSha256 === hash(operation));
    const receipt = check.decisions.find(item => item.purpose === 'operation');
    assert.equal(link.verifierReceiptSha256, hash(receipt.evidence));
    assert.deepEqual(row.attempt, { status: decision, reason: decision === 'accepted' ? 'authorized' : 'policy-denied',
      operationSha256: hash(operation), evidenceSha256: link.verifierReceiptSha256, receivedAt: receipt.receivedAt });
    assert.equal(row.applicationOutcome.status, outcome);
    assert.equal(row.applicationOutcome.evidenceSha256, outcome === 'missing' ? null : link.outcomeReceiptSha256);
    if (outcome === 'passed') {
      assert.deepEqual(check.outcome.evidence, closed.outcome.evidence);
      assert.equal(check.operationSha256, closed.operationSha256);
    }
    const scopeGaps = result.coverageWorkflows.find(item => item.workflow === workflow).gaps;
    assert.deepEqual(scopeGaps.map(item => item.reason), ['No current signed installed-artifact evidence',
      ...(decision === 'denied' ? ['No current accepted runtime artifact signing decision'] : [])]);
    assert.deepEqual(graph.artifactSignerLookup.receipts, []);
    const mounted = payload.records.find(item => item.graph.workflow === report.manifest.workflow).graph;
    assert.equal(mounted.artifactSignerLookup.receipts.length, 1);
    assert.equal(mounted.policy, graph.policy);
  }
}

function verifyArtifactRuntimeRetirement(packet, scope, blocked, replacement, incident) {
  const names = ['stillAccepted', 'missing', 'mismatched', 'rejected'];
  const hasImpact = Object.hasOwn(packet, 'impact');
  requireShape(packet, [...names, ...(hasImpact ? ['impact'] : [])]);
  if (hasImpact) requireShape(packet.impact, names);
  const states = [
    ['stillAccepted', 'policy-violation', 'authorized', 'accepted', true],
    ['missing', 'missing', null, null, true],
    ['mismatched', 'unverified', 'challenge-inconclusive', 'unverified', true],
    ['rejected', 'rejected', 'retired-credential', 'denied', false],
  ];
  assert.equal(verifyTrustExport(incident, 'trust-incident', scope).recoveryVerified, true);
  const verifiedIncident = signed(incident, 'trust-incident', scope);
  let baseline;
  let previousAt;
  let staleOperation;
  let recoveryOperation;
  for (const [name, status, reason, result, open] of states) {
    const document = packet[name];
    const health = signed(document, 'workflow-health', scope);
    verifyTrustExport(document, 'workflow-health', scope, new Map(), Math.max(Date.now(), Date.parse(health.at)));
    assert.equal(health.workflow, 'settlement');
    assert.deepEqual(health.incident, { id: verifiedIncident.id, open });
    assert.ok(previousAt === undefined || health.at > previousAt, 'Retirement checkpoints must be strictly ordered');
    previousAt = health.at;
    const [path] = health.paths;
    const [check] = pathChecks(path);
    assert.equal(health.requiredDecisions[path.path.id].retiredCredentialSha256, blocked.artifact.candidate.signer);
    const [operation, control] = check.decisions;
    assert.equal(operation.status, 'accepted');
    assert.equal(operation.decision.artifactSha256, replacement.deployedArtifact.sha256);
    assert.equal(check.outcome.status, 'passed');
    const binding = [health.version, health.policy, health.since, path.path.id];
    baseline ??= binding;
    assert.deepEqual(binding, baseline, 'Check retirement against the same enrolled path and monitoring session');
    if (name === 'stillAccepted') {
      staleOperation = check.operationSha256;
    } else {
      const retained = [check.operationSha256, check.evidence, operation.evidence, check.outcome.evidence];
      recoveryOperation ??= retained;
      assert.notEqual(check.operationSha256, staleOperation, 'A new attempt is required after a terminal acceptance');
      assert.deepEqual(retained, recoveryOperation, 'Check recovery against the same observed and acknowledged operation');
    }
    assert.equal(control.status, status);
    if (hasImpact) {
      const impact = verifyTrustExport(packet.impact[name], 'trust-target-graph-impact', scope, new Map(), Math.max(Date.now(), Date.parse(health.at)));
      assert.equal(impact.at, health.at);
      assert.equal(impact.subject.ref, blocked.artifact.candidate.signer);
      assert.equal(impact.matched, 1);
      const runtime = impact.artifactRuntimeSigners.find(row => row.workflow === health.workflow);
      const [binding] = runtime.bindings;
      const retirement = name === 'stillAccepted' ? 'still-accepted' : name === 'rejected' ? 'rejected' : 'unknown';
      assert.deepEqual([binding.path, binding.vantage, binding.owner, binding.accepted, binding.retirement, binding.retirementEvidenceSha256],
        [path.path.id, check.vantage ?? null, path.owner, 'different-key', retirement, control.evidence ? hash(control.evidence) : null]);
      const gaps = impact.coverageWorkflows.find(row => row.workflow === health.workflow).gaps;
      assert.equal(gaps.some(row => row.path === path.path.id && row.source === 'Artifact retirement verifier'), retirement === 'unknown');
      assert.ok(gaps.some(row => row.path === path.path.id && row.reason === 'No current signed installed-artifact evidence'));
    }
    if (name === 'missing') {
      assert.equal(control.evidence, null);
      continue;
    }
    assert.equal(control.decision.operationSha256, check.operationSha256);
    assert.equal(control.decision.credentialSha256, blocked.artifact.candidate.signer);
    assert.equal(control.decision.reason, reason);
    assert.equal(control.decision.result, result);
    assert.equal(control.decision.artifactSha256 === blocked.artifact.candidate.sha256, name !== 'mismatched');
    assert.ok(control.receivedAt && control.receivedAt <= health.at);
    if (name === 'rejected') {
      const recovered = verifiedIncident.checks.at(-1).paths.find(row => row.operationSha256 === check.operationSha256);
      assert.deepEqual(recovered.decisions, check.decisions);
      assert.deepEqual(recovered.outcome, check.outcome);
    }
  }
}

function verifyArtifactRuntimeCbom(packet, scope, blocked, rollback, replacement) {
  const expected = {
    noObservation: ['unknown', null, 'unknown', null, 'missing'],
    denied: ['unknown', 'denied', 'rejected', 'rejected', 'failed'],
    pending: ['observed', 'accepted', 'unknown', null, 'missing'],
    recovered: ['observed', 'accepted', 'rejected', 'rejected', 'passed'],
    expired: ['unknown', null, 'unknown', null, 'stale'],
  };
  requireShape(packet, Object.keys(expected));
  const ref = (kind, value) => cbomReference(scope.selected.targetSha256, 'runtime-artifact' + kind, value);
  for (const [name, [coverage, operationStatus, retirement, controlStatus, outcome]] of Object.entries(expected)) {
    const evidence = packet[name];
    const health = signed(evidence.health, 'workflow-health', scope);
    const verified = verifyWorkflowCbomEvidence(evidence, scope, Math.max(Date.now(), Date.parse(health.at)));
    assert.deepEqual([verified.workflow, verified.requiredPairs, verified.workflowHealthBound], ['settlement', 1, true]);
    assert.equal(verified.artifactDeployment, undefined);
    const [row] = verified.pairs;
    const { artifactRuntime: runtime } = row;
    const [path] = health.paths;
    const [check] = pathChecks(path);
    assert.equal(row.supportGroup, path.owner.id);
    assert.deepEqual([runtime.coverage, runtime.operation?.status ?? null, runtime.retirement, runtime.control?.status ?? null],
      [coverage, operationStatus, retirement, controlStatus]);
    assert.equal(runtime.algorithmCoverage, coverage);
    assert.equal(check.outcome.status, outcome);
    if (operationStatus) {
      const admission = operationStatus === 'denied' ? rollback.artifact.recovery : replacement.artifact.candidate;
      assert.equal(runtime.operation.artifactRef, ref('', admission.sha256));
      assert.equal(runtime.operation.signerRef, ref('-signer', replacement.artifact.candidate.signer));
      assert.equal(runtime.operation.receiptSha256, hash(check.decisions[0].evidence));
      assert.equal(runtime.operation.signatureAlgorithm, coverage === 'observed' ? 'Ed25519' : undefined);
    }
    if (controlStatus) {
      assert.equal(runtime.control.artifactRef, ref('', blocked.artifact.candidate.sha256));
      assert.equal(runtime.control.signerRef, ref('-signer', blocked.artifact.candidate.signer));
      assert.equal(runtime.control.receiptSha256, hash(check.decisions[1].evidence));
      assert.equal(runtime.control.signatureAlgorithm, 'Ed25519');
    }
  }
}

function verifyArtifactSignatureTransition(packet, scope) {
  requireShape(packet, ['approval', 'report', 'pending', 'recovered']);
  const transition = signed(packet.report, 'trust-transition', scope);
  const [cohort] = transition.cohorts;
  const attempts = new Map(cohort.samples.map(sample => {
    const probe = openSignedEnvelope(transition.probeReceipts[sample.observationSha256], 'workflow-check', scope.trust.evidenceKeys).payload;
    return [probe.operationSha256, sample];
  }));
  for (const [operation, selection, result] of [
    ['settlement-ready', null, 'succeeded'],
    ['settlement-mismatch', null, 'failed'],
    ['settlement-policy-stale', 'ed25519', 'succeeded'],
    ['settlement-recovered', 'ed25519', 'succeeded'],
  ]) {
    const sample = attempts.get(hash(operation));
    assert.deepEqual([sample.selection, sample.result], [selection, result]);
  }
  for (const [view, status, outcome] of [['pending', 'hold', 'unverified'], ['recovered', 'meets-criteria', 'passed']]) {
    const health = signed(packet[view], 'workflow-health', scope);
    const expectedAt = Math.max(Date.now(), Date.parse(health.at));
    const evidence = verifyApprovedTransitionCoverage(packet.report, packet[view], packet.approval, scope, expectedAt);
    assert.deepEqual([evidence.workflow, evidence.purpose, evidence.verifierReceiptsVerified], ['settlement', 'artifact-signature', 4]);
    assert.deepEqual(evidence.totals, { attempts: 4, legacy: 0, successor: 2, hybrid: 0, other: 0, unknown: 2,
      succeeded: 3, failed: 1, inconclusive: 0 });
    const { readiness } = evidence;
    assert.equal(readiness.status, status);
    assert.equal(readiness.aggregate.adoptionPercent, 50);
    assert.equal(readiness.aggregate.meetsTarget, true);
    assert.deepEqual(readiness.cohorts.map(row => [row.latestAccepted, row.applicationOutcome, row.reasons]),
      [[true, outcome, view === 'pending' ? ['application-outcome-unverified'] : []]]);
    if (view === 'recovered') {
      const historical = verifyApprovedTransitionCoverage(packet.report, packet[view], packet.approval, scope, expectedAt, { assessAtWindowEnd: true });
      assert.equal(historical.readiness.status, 'hold', 'Later acknowledgment cannot clear the signed historical cutoff');
    }
  }
}

function verifyArtifactAlgorithmLookups(lookups, scope) {
  requireShape(lookups, ['denied', 'pending', 'current', 'absent', 'expired']);
  const cases = [
    ['denied', 'ed25519', ['checkout'], true],
    ['pending', 'ed25519', ['checkout', 'settlement'], false],
    ['current', 'ed25519', ['checkout', 'settlement'], false],
    ['absent', 'ml-dsa-65', [], false],
    ['expired', 'ed25519', [], true],
  ];
  for (const [name, algorithm, workflows, settlementGap] of cases) {
    const envelope = lookups[name];
    const payload = signed(envelope, 'trust-target-graph-impact', scope);
    const report = verifyTrustExport(envelope, 'trust-target-graph-impact', scope, new Map(), Math.max(Date.now(), Date.parse(payload.at)));
    assert.equal(report.coverageProtocol, 'artifact-signature');
    assert.equal(report.subject.ref, 'artifact-signature:' + algorithm);
    assert.equal(report.scanned, 2);
    assert.equal(report.truncated, false);
    assert.equal(report.matched, workflows.length);
    assert.deepEqual(report.workflowDependencies.map(row => row.workflow).sort(), workflows);
    for (const { graph } of payload.records) {
      const expected = graph.workflow === 'checkout' ? 'artifact-deployment' : 'verifier';
      assert.ok(graph.edges.some(edge => edge.relation === 'uses-algorithm' &&
        graph.nodes.find(node => node.id === edge.to)?.ref.toLowerCase() === report.subject.ref &&
        edge.sources.some(source => source.kind === expected && source.status === 'observed')));
    }
    for (const [id, needsRuntimeGap] of [['checkout', true], ['settlement', settlementGap]]) {
      const { gaps } = report.coverageWorkflows.find(row => row.workflow === id);
      assert.equal(gaps.some(gap => gap.reason === 'No current signed runtime artifact signature algorithm'), needsRuntimeGap);
      assert.ok(gaps.every(gap => gap.owner?.id === 'checkout'));
      if (id === 'settlement') assert.ok(gaps.some(gap => gap.reason === 'No current signed installed-artifact evidence'));
    }
  }
}

export function verifyArtifactRecovery(report, expectedSource, {
  requireArtifactImpact = false, requireMonitoringPolicyChange = false, requireArtifactIncidentContext = false, requireArtifactRuntime = false,
  requireArtifactSignerLookup = false, requireArtifactRuntimeSignerLookup = false, requireArtifactRuntimeRetirement = false,
  requireArtifactRetirementImpact = false, requireArtifactRuntimeCbom = false, requireArtifactSignatureTransition = false,
  requireArtifactAlgorithmLookup = false,
} = {}) {
  checkManifest(report, 'artifact-recovery', expectedSource, [1, 2]);
  if (requireArtifactImpact) assert.equal(report.schemaVersion, 2, 'Current package requires signed artifact impact evidence');
  const { manifest } = report;
  const scope = verificationScope(report.verification);
  assert.equal(scope.selected.targetId, manifest.target);
  const [blocked, rollback, replacement] = [report.blocked, report.rollback, report.replacement].map(document => {
    const result = releaseAtSource(document, scope, report.sourceRevision);
    assert.deepEqual(result.artifact.workflow, { id: manifest.workflow, version: manifest.version, path: manifest.path });
    return result;
  });
  assert.equal(blocked.status, 'blocked');
  assert.equal(blocked.artifact.candidate.reason, 'retired-signer');
  assert.match(blocked.artifact.candidate.sha256, /^[a-f0-9]{64}$/);
  assert.equal(blocked.deployedArtifact, null);
  assert.deepEqual(blocked.timeline.map(item => item.action), ['propose']);
  assert.equal(rollback.status, 'rolled-back');
  const mismatch = rollback.timeline.find(item => item.finding === 'deployed-artifact-mismatch' && item.status === 'rollback-required');
  const event = signed(report.rollback.events[mismatch.sequence - 1], 'release-event', scope);
  const { payload: mounted } = openSignedEnvelope(event.data.artifactDeployment, 'artifact-deployment', [scope.artifactPolicy.deployer]);
  assert.equal(mounted.artifactSha256, blocked.artifact.candidate.sha256);
  assert.equal(rollback.deployedArtifact.sha256, rollback.artifact.recovery.sha256);
  assert.equal(replacement.status, 'verified');
  assert.equal(replacement.artifact.candidate.status, 'accepted');
  assert.equal(replacement.deployedArtifact.sha256, replacement.artifact.candidate.sha256);
  assert.notEqual(replacement.deployedArtifact.sha256, blocked.artifact.candidate.sha256);
  const incidentContext = report.candidateDeploymentIncident || report.recoveredDeploymentIncident;
  let artifactIncidentPublisherVerified = false;
  if (requireArtifactIncidentContext || incidentContext) {
    assert.ok(report.candidateDeploymentIncident && report.recoveredDeploymentIncident, 'Current package requires both artifact incident checkpoints');
    const opened = verifyTrustExport(report.candidateDeploymentIncident, 'trust-incident', scope);
    const recovered = verifyTrustExport(report.recoveredDeploymentIncident, 'trust-incident', scope);
    assert.equal(opened.status, 'open');
    assert.equal(recovered.status, 'recovered');
    assert.equal(recovered.workflow, manifest.workflow);
    assert.equal(recovered.incident, opened.incident);
    assert.equal(opened.deploymentContext.changes.find(change => change.releaseId === replacement.releaseId).status, 'candidate');
    assert.deepEqual(recovered.deploymentContext.changes.filter(change => change.releaseId === rollback.releaseId).map(change => change.direction),
      ['promotion', 'rollback']);
    const linked = recovered.deploymentContext.changes.find(change => change.releaseId === replacement.releaseId);
    assert.equal(linked.status, 'decision-linked');
    assert.equal(linked.artifactSha256, replacement.deployedArtifact.sha256);
    assert.equal(linked.path, manifest.path);
    if (linked.publisherSha256) {
      assert.equal(linked.publisherSha256, replacement.artifact.candidate.signer);
      assert.equal(linked.artifactSignatureAlgorithm, 'Ed25519');
      assert.equal(linked.decision, 'accepted');
      const candidate = signed(report.candidateDeploymentIncident, 'trust-incident', scope);
      const path = candidate.checks.at(-1).paths.find(row => row.path.id === manifest.path);
      const decision = pathChecks(path)[0].decisions.find(item => item.purpose === 'operation');
      assert.equal(decision.decision.artifactSha256, linked.artifactSha256, 'The rejected publisher exercised the same bytes');
      assert.equal(decision.decision.artifactSignatureAlgorithm, linked.artifactSignatureAlgorithm);
      assert.equal(decision.decision.reason, 'retired-credential');
      assert.notEqual(decision.decision.credentialSha256, linked.publisherSha256);
      artifactIncidentPublisherVerified = true;
    } else {
      assert.equal(linked.decision, 'denied');
    }
  }
  const scopes = new Map([[manifest.target, scope]]);
  assert.equal(verifyTrustExport(report.heldRollout, 'trust-rollout', scope, scopes).status, 'awaiting-final-evidence');
  assert.equal(verifyTrustExport(report.rollout, 'trust-rollout', scope, scopes).retired, true);
  const held = signed(report.heldRollout, 'trust-rollout', scope);
  const final = signed(report.rollout, 'trust-rollout', scope);
  assert.equal(held.id, final.id);
  assert.equal(final.workflowId, manifest.workflow);
  assert.deepEqual(final.waves.map(wave => wave.id), [replacement.releaseId]);
  assert.deepEqual(held.consumerReadiness.map(row => row.status), ['loaded-different-digest', 'loaded-unknown']);
  assert.ok(final.consumerReadiness.every(row => row.status === 'ready'));
  if (requireMonitoringPolicyChange) assert.ok(report.monitoringPolicyChange, 'Current package requires a monitoring policy change checkpoint');
  if (report.monitoringPolicyChange) {
    const { switchedHealth, switchedPolicy, resumedMonitoring } = report.monitoringPolicyChange;
    verifyTrustExport(switchedHealth, 'workflow-health', scope);
    const health = signed(switchedHealth, 'workflow-health', scope);
    const switched = signed(switchedPolicy, 'trust-rollout', scope);
    const resumed = signed(resumedMonitoring, 'trust-rollout', scope);
    assert.equal(health.workflow, final.workflowId);
    assert.equal(health.version, final.version);
    assert.notEqual(health.policy, final.policy);
    assert.equal(switched.id, final.id);
    assert.equal(resumed.id, final.id);
    assert.ok(held.at <= health.at && health.at <= switched.at && switched.at < resumed.monitoringSince &&
      resumed.at < final.at, 'The policy switch and resumed monitoring must precede final verification');
    assert.equal(verifyTrustExport(switchedPolicy, 'trust-rollout', scope, scopes).status, 'held');
    assert.match(switched.blockedReason, /enable the candidate live policy/);
    assert.equal(verifyTrustExport(resumedMonitoring, 'trust-rollout', scope, scopes).status, 'awaiting-final-evidence');
    assert.equal(resumed.monitoringSince, final.monitoringSince);
    assert.equal(resumed.policy, final.policy);
    assert.ok(resumed.consumerReadiness.every(row => row.status === 'loaded-stale'));
  }
  if (report.inventory || report.health) {
    const coverage = verifyCbomCoverage(report.inventory, report.health, scope, Date.now(), report.replacement);
    assert.equal(coverage.artifactDeployment.release, replacement.releaseId);
    assert.equal(coverage.artifactDeployment.path, manifest.path);
  }
  if (report.rollbackInventory || report.rollbackHealth) {
    const coverage = verifyCbomCoverage(report.rollbackInventory, report.rollbackHealth, scope, Date.now(), report.rollback);
    assert.equal(coverage.artifactDeployment.release, rollback.releaseId);
    assert.equal(coverage.artifactDeployment.role, 'recovery');
  }
  if (report.schemaVersion === 2) {
    assert.equal(report.evidenceClass, 'fixture');
    const checkImpact = (document, release, ref, confidence) => {
      const payload = signed(document, 'trust-graph-impact', scope);
      if (confidence === 'unknown') {
        assert.equal(Date.parse(payload.at), Date.parse(release.deployedArtifact.observedAt) + scope.trust.maxObservationAgeSeconds * 1000,
          'The expired impact checkpoint must use the deployment freshness cutoff');
      }
      const verified = verifyTrustExport(document, 'trust-graph-impact', scope, scopes,
        Math.max(Date.now(), Date.parse(payload.at)));
      assert.equal(verified.workflow, manifest.workflow);
      assert.equal(payload.result.subject.ref, ref);
      assert.equal(verified.rootAffected, true);
      if (confidence === 'unknown') {
        assert.equal(verified.workflowDependency.confidence, 'unknown');
        assert.ok(verified.matchesByConfidence.unknown > 0);
      }
      const installed = payload.result.matches.find(match => match.node.kind === 'artifact' && match.node.ref === release.deployedArtifact.sha256);
      assert.equal(installed?.confidence, confidence);
      const endpoint = payload.result.matches.find(match => match.route.length === 2 && match.node.kind === 'service');
      assert.equal(endpoint?.confidence, confidence);
      assert.ok(endpoint.owner?.id);
      assert.ok(payload.graph.edges.find(edge => edge.id === installed.route[0]).sources.some(source => source.name === release.releaseId &&
        source.kind === 'artifact-deployment' && source.path === manifest.path));
    };
    checkImpact(report.rollbackImpact, rollback, rollback.artifact.recovery.signer, 'confirmed');
    checkImpact(report.replacementImpact, replacement, replacement.artifact.candidate.signer, 'confirmed');
    checkImpact(report.algorithmImpact, replacement, 'artifact-signature:Ed25519', 'confirmed');
    checkImpact(report.expiredImpact, replacement, replacement.artifact.candidate.signer, 'unknown');
  }
  if (requireArtifactSignerLookup) assert.ok(report.artifactSignerLookups, 'Current package requires signed target-wide artifact signer evidence');
  if (report.artifactSignerLookups) verifyArtifactSignerLookups(report, scope, blocked, rollback, replacement);
  if (requireArtifactRuntimeSignerLookup) assert.ok(report.artifactSignerLookups?.runtime, 'Current package requires signed runtime artifact signer evidence');
  if (report.artifactSignerLookups?.runtime) verifyArtifactRuntimeSignerLookups(report, scope, rollback, replacement);
  if (requireArtifactRuntime) assert.ok(report.artifactRuntime, 'Current package requires signed artifact runtime evidence');
  if (report.artifactRuntime) {
    assert.equal(report.evidenceClass, 'fixture');
    verifyArtifactRuntime(report.artifactRuntime, scope, replacement, rollback);
  }
  if (requireArtifactRuntimeRetirement) assert.ok(report.artifactRuntimeRetirement, 'Current package requires signed artifact runtime retirement evidence');
  if (requireArtifactRetirementImpact) assert.ok(report.artifactRuntimeRetirement?.impact, 'Current package requires signed artifact signer retirement impact');
  if (report.artifactRuntimeRetirement) {
    assert.equal(report.evidenceClass, 'fixture');
    verifyArtifactRuntimeRetirement(report.artifactRuntimeRetirement, scope, blocked, replacement, report.artifactRuntime.incident);
  }
  if (requireArtifactRuntimeCbom) assert.ok(report.artifactRuntimeCbom, 'Current package requires signed runtime artifact CBOM evidence');
  if (report.artifactRuntimeCbom) verifyArtifactRuntimeCbom(report.artifactRuntimeCbom, scope, blocked, rollback, replacement);
  if (requireArtifactSignatureTransition) assert.ok(report.artifactSignatureTransition, 'Current package requires signed artifact signature transition evidence');
  if (report.artifactSignatureTransition) verifyArtifactSignatureTransition(report.artifactSignatureTransition, scope);
  if (requireArtifactAlgorithmLookup) assert.ok(report.artifactAlgorithmLookups, 'Current package requires signed artifact algorithm impact');
  if (report.artifactAlgorithmLookups) verifyArtifactAlgorithmLookups(report.artifactAlgorithmLookups, scope);
  return { scenario: report.scenario, retiredSignerDenied: true,
    ...(report.artifactAlgorithmLookups && { artifactAlgorithmLookupVerified: true }),
    ...(report.artifactSignatureTransition && { artifactSignatureTransitionVerified: true }),
    ...(report.artifactRuntimeCbom && { artifactRuntimeCbomVerified: true }), rollbackVerified: true, replacementVerified: true,
    ...(report.artifactRuntimeRetirement && { artifactRuntimeRetirementVerified: true }),
    ...(report.artifactRuntimeRetirement?.impact && { artifactRetirementImpactVerified: true }),
    ...(report.artifactRuntime && { artifactRuntimeVerified: true }),
    ...(report.artifactSignerLookups && { artifactSignerLookupVerified: true }),
    ...(report.artifactSignerLookups?.runtime && { artifactRuntimeSignerLookupVerified: true }),
    ...(report.monitoringPolicyChange && { monitoringPolicyChangeVerified: true }),
    ...(report.schemaVersion === 2 && { signingKeyImpactVerified: true }),
    ...(report.inventory && { artifactInventoryVerified: true }),
    ...(report.rollbackInventory && { rollbackInventoryVerified: true }),
    ...(incidentContext && { artifactIncidentDeploymentContextVerified: true }),
    ...(artifactIncidentPublisherVerified && { artifactIncidentPublisherVerified: true }) };
}

function verifyRenewalRouting(report, scope, renewal) {
  const { before, after, receipt } = report.routing;
  const signedRouting = signed(receipt, 'certificate-renewal-routing-fixture', scope);
  const { rejected, hold, accepted } = signedRouting;
  assert.equal(signedRouting.schemaVersion, 1);
  assert.equal(signedRouting.evidenceClass, 'fixture');
  assert.equal(signedRouting.sourceRevision, report.sourceRevision);
  const scopeDigest = scope.selected.targetSha256;
  assert.equal(signedRouting.targetSha256, scopeDigest);
  assert.equal(signedRouting.jobId, renewal.jobId);
  assert.equal(signedRouting.beforeSha256, hash(before));
  assert.equal(signedRouting.afterSha256, hash(after));
  assert.equal(hold.reason, 'ownership-changed');
  assert.equal(rejected.status, 503);
  assert.equal(accepted.status, 204);
  const owners = [[before, rejected, 'payments', '/payments'], [after, accepted, 'unrelated', '/other']]
    .map(([document, delivery, route, endpoint]) => {
      verifyTrustExport(document, 'workflow-health', scope);
      const health = signed(document, 'workflow-health', scope);
      assert.equal(health.workflow, report.manifest.workflow);
      assert.equal(health.version, report.manifest.version);
      assert.equal(health.policy, report.manifest.policy);
      const { owner } = health.paths.find(item => item.path.id === report.manifest.path);
      const { event } = delivery;
      assert.equal(event.target, report.manifest.target);
      assert.equal(event.workflow, health.workflow);
      assert.equal(event.renewalJob, renewal.jobId);
      assert.equal(event.fingerprint, renewal.predecessorFingerprint);
      assert.equal(event.kind, 'certificate-renewal-urgent');
      assert.deepEqual(event.recipients, [owner.id]);
      assert.equal(event.findings.length, 1);
      assert.deepEqual(event.findings[0].supportGroup, owner);
      const identity = { scope: scopeDigest, job: renewal.jobId, workflow: health.workflow, kind: event.kind };
      if (event.routingSha256) {
        assert.equal(event.findings[0].path, report.manifest.path);
        assert.equal(event.routingSha256, renewalRoutingDigest(event.findings));
        Object.assign(identity, { recipients: event.recipients, routingSha256: event.routingSha256 });
      }
      assert.equal(event.id, hash(identity));
      assert.equal(delivery.path, endpoint);
      assert.equal(delivery.deliveryId, hash({ event: event.id, destination: 'webhook:' + route }));
      return { owner: owner.id, at: health.at };
    });
  assert.ok(owners[0].at <= owners[1].at && owners[1].at <= hold.at && hold.at <= accepted.event.at);
  assert.notEqual(owners[0].owner, owners[1].owner);
  assert.notEqual(rejected.event.id, accepted.event.id);
  assert.ok(accepted.event.routingSha256, 'The new notice must bind its current path and support group');
}

export function verifyShortCertificateRenewal(report, expectedSource, { requireRouting = false, requireProbeReceipts = false } = {}) {
  checkManifest(report, 'short-certificate-renewal', expectedSource);
  assert.equal(report.evidenceClass, 'fixture');
  const scope = verificationScope(report.verification);
  const { manifest } = report;
  assert.equal(manifest.target, scope.selected.targetId);
  const verified = verifyTrustExport(report.completion, 'certificate-renewal-completion', scope);
  assert.ok(verified.deadlineMet && verified.replacementValiditySeconds < verified.predecessorValiditySeconds,
    'The renewal must complete before expiry with a shorter-validity replacement');
  const { issuerEvidence } = signed(report.completion, 'certificate-renewal-completion', scope);
  const checkpoints = [report.providerOnly, report.applicationFailed, issuerEvidence].map(document => {
    const result = verifyTrustExport(document, 'issuer-action-report', scope);
    assert.equal(result.issuer, 'provider-applied');
    const { proposal, providerResult, observations, at } = signed(document, 'issuer-action-report', scope);
    assert.equal(proposal.id, verified.issuerActionId);
    assert.equal(providerResult.fingerprint, verified.replacementFingerprint);
    const match = observations.find(item => item.workflow === manifest.workflow && item.version === manifest.version && item.policy === manifest.policy);
    const path = match?.paths.find(item => item.path.id === manifest.path);
    assert.ok(path, 'Renewal checkpoint is outside the enrolled workflow and policy');
    const check = pathChecks(path).find(item => (item.vantage ?? null) === null);
    assert.ok(check, 'Renewal checkpoint omits the required client check');
    const observation = check.evidence && openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys).payload;
    return { client: result.client, at, observation };
  });
  const [issued, failed, recovered] = checkpoints;
  assert.ok(issued.at < failed.at && failed.at < recovered.at, 'Renewal checkpoints are out of order');
  assert.equal(issued.client, 'unverified');
  assert.equal(issued.observation, null, 'Issued-only checkpoint already includes a client observation');
  assert.equal(failed.client, 'unverified');
  assert.equal(recovered.client, 'verified');
  for (const checkpoint of [failed, recovered]) {
    assert.equal(checkpoint.observation.identitySha256, verified.replacementFingerprint);
    assert.equal(checkpoint.observation.trust, 'accepted');
  }
  assert.equal(failed.observation.operation, 'failed');
  assert.equal(recovered.observation.operation, 'passed');
  if (report.progress) {
    const checkpoints = ['application', 'lifetime', 'ready'].map(name => {
      const progress = verifyTrustExport(report.progress[name], 'certificate-renewal-progress', scope);
      assert.equal(progress.jobId, verified.jobId);
      assert.equal(progress.issuerActionId, verified.issuerActionId);
      assert.equal(progress.replacementFingerprint, verified.replacementFingerprint);
      assert.equal(progress.replacementValiditySeconds, verified.replacementValiditySeconds);
      return progress;
    });
    const [application, lifetime, ready] = checkpoints;
    assert.ok(failed.at <= application.at && application.at < lifetime.at && lifetime.at <= ready.at && ready.at <= verified.completedAt);
    assert.equal(application.client, 'unverified');
    assert.equal(application.clientChecks[0].replacementObserved, true);
    assert.equal(application.clientChecks[0].pathStatus, 'broken');
    assert.equal(lifetime.client, 'verified');
    assert.equal(lifetime.replacementLifetimeLimitMet, false);
    assert.equal(ready.replacementLifetimeLimitMet, true);
    assert.deepEqual(checkpoints.map(item => item.status), ['issued-awaiting-client', 'replacement-lifetime-exceeded', 'client-verified']);
  }
  if (requireProbeReceipts) assert.ok(report.progress?.unknownReceipt, 'Current package requires the signed renewal receipt hold');
  if (report.progress?.unknownReceipt) {
    const held = verifyTrustExport(report.progress.unknownReceipt, 'certificate-renewal-progress', scope);
    const [check] = held.clientChecks;
    const { timing } = verified;
    assert.equal(held.jobId, verified.jobId);
    assert.equal(held.issuerActionId, verified.issuerActionId);
    assert.equal(held.status, 'issued-awaiting-client');
    assert.equal(held.client, 'unverified');
    assert.equal(held.replacementFingerprint, verified.replacementFingerprint);
    assert.ok(failed.at <= held.at && held.at < timing.firstRetainedProbeAt, 'Renewal receipt hold is outside the fixture sequence');
    assert.equal(held.clientChecks.length, 1);
    assert.equal(check.workflow, manifest.workflow);
    assert.equal(check.path, manifest.path);
    assert.equal(check.observedIdentitySha256, verified.replacementFingerprint);
    assert.equal(check.replacementObserved, true);
    assert.equal(check.pathStatus, 'healthy');
    assert.equal(check.probeReceivedAt, null);
    assert.equal(check.blocker, 'probe-receipt-time-unknown');
    assert.ok(timing.firstRetainedProbeAt < timing.firstRequiredProbeReceiptAt &&
      timing.firstRequiredProbeReceiptAt === timing.lastRequiredProbeReceiptAt &&
      timing.lastRequiredProbeReceiptAt === timing.latestRequiredEvidenceAt &&
      timing.latestRequiredEvidenceAt <= verified.completedAt, 'Renewal completion omits the retained probe receipt time');
  }
  if (requireRouting) assert.ok(report.routing, 'Current package requires signed renewal routing evidence');
  if (report.routing) verifyRenewalRouting(report, scope, verified);
  return { scenario: report.scenario, evidenceClass: report.evidenceClass, workflow: manifest.workflow,
    ...(report.routing && { routingHandoffVerified: true }),
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    ...(verified.replacementLifetimeLimitMet && { maximumReplacementLifetimeHours: verified.maximumReplacementLifetimeHours,
      replacementLifetimeLimitMet: true }),
    shorterLifetimeVerified: true, heldOnFailedOperation: true, deadlineMet: true, completionVerified: true, timing: verified.timing,
    ...(report.progress && { signedProgressVerified: true }),
    ...(report.progress?.unknownReceipt && { heldOnUnknownProbeReceipt: true }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [directory, source, ...flags] = process.argv.slice(2);
  assert.ok(directory && flags.every(flag => ['--require-signed-cbom', '--require-short-renewal', '--require-renewal-routing', '--require-artifact-impact', '--require-artifact-incident-context', '--require-artifact-runtime', '--require-artifact-signer-lookup', '--require-artifact-runtime-signer-lookup', '--require-artifact-runtime-retirement', '--require-artifact-retirement-impact', '--require-artifact-runtime-cbom', '--require-artifact-signature-transition', '--require-artifact-algorithm-lookup', '--require-scoped-waves', '--require-dispatch-evidence', '--require-queued-withdrawal', '--require-emergency-dispatch', '--require-monitoring-policy-change', '--require-ca-retirement-controls', '--require-latest-transition-rollout', '--require-recorded-dispatch-holds', '--require-rollout-probe-receipts', '--require-renewal-probe-receipts', '--require-consumer-receipt-chronology', '--require-retirement-receipt-timing', '--require-recorded-completion-holds', '--require-rollout-first-use'].includes(flag)),
    'Usage: node test/control/verify-recovery-scenarios.mjs evidence-directory [source-commit] [--require-signed-cbom] [--require-short-renewal] [--require-renewal-routing] [--require-artifact-impact] [--require-artifact-incident-context] [--require-artifact-runtime] [--require-artifact-signer-lookup] [--require-artifact-runtime-signer-lookup] [--require-artifact-runtime-retirement] [--require-artifact-retirement-impact] [--require-artifact-runtime-cbom] [--require-artifact-signature-transition] [--require-artifact-algorithm-lookup] [--require-scoped-waves] [--require-dispatch-evidence] [--require-queued-withdrawal] [--require-emergency-dispatch] [--require-monitoring-policy-change] [--require-ca-retirement-controls] [--require-latest-transition-rollout] [--require-recorded-dispatch-holds] [--require-rollout-probe-receipts] [--require-renewal-probe-receipts] [--require-consumer-receipt-chronology] [--require-retirement-receipt-timing] [--require-recorded-completion-holds] [--require-rollout-first-use]');
  const read = name => JSON.parse(readFileSync(join(directory, name), 'utf8'));
  const requireSignedCbom = flags.includes('--require-signed-cbom');
  console.log(JSON.stringify(verifyEmergencyRotation(read('emergency-rotation.json'), source, { requireSignedCbom,
    requireScopedWaves: flags.includes('--require-scoped-waves'), requireDispatchEvidence: flags.includes('--require-dispatch-evidence'), requireQueuedWithdrawal: flags.includes('--require-queued-withdrawal'),
    requireEmergencyDispatch: flags.includes('--require-emergency-dispatch'),
    requireCaRetirementControls: flags.includes('--require-ca-retirement-controls'),
    requireLatestTransitionRollout: flags.includes('--require-latest-transition-rollout'),
    requireRecordedDispatchHolds: flags.includes('--require-recorded-dispatch-holds'),
    requireRolloutProbeReceipts: flags.includes('--require-rollout-probe-receipts'),
    requireConsumerReceiptChronology: flags.includes('--require-consumer-receipt-chronology'),
    requireRetirementReceiptTiming: flags.includes('--require-retirement-receipt-timing'),
    requireRecordedCompletionHolds: flags.includes('--require-recorded-completion-holds'),
    requireRolloutFirstUse: flags.includes('--require-rollout-first-use') })));
  console.log(JSON.stringify(verifyArtifactRecovery(read('artifact-recovery.json'), source,
    { requireArtifactImpact: flags.includes('--require-artifact-impact'), requireMonitoringPolicyChange: flags.includes('--require-monitoring-policy-change'),
      requireArtifactIncidentContext: flags.includes('--require-artifact-incident-context'), requireArtifactRuntime: flags.includes('--require-artifact-runtime'),
      requireArtifactSignerLookup: flags.includes('--require-artifact-signer-lookup'),
      requireArtifactRuntimeSignerLookup: flags.includes('--require-artifact-runtime-signer-lookup'),
      requireArtifactRuntimeRetirement: flags.includes('--require-artifact-runtime-retirement'),
      requireArtifactRetirementImpact: flags.includes('--require-artifact-retirement-impact'),
      requireArtifactRuntimeCbom: flags.includes('--require-artifact-runtime-cbom'),
      requireArtifactSignatureTransition: flags.includes('--require-artifact-signature-transition'),
      requireArtifactAlgorithmLookup: flags.includes('--require-artifact-algorithm-lookup') })));
  const renewal = 'short-certificate-renewal.json';
  const requireRouting = flags.includes('--require-renewal-routing');
  const requireProbeReceipts = flags.includes('--require-renewal-probe-receipts');
  if (requireRouting || requireProbeReceipts || flags.includes('--require-short-renewal') || existsSync(join(directory, renewal))) {
    console.log(JSON.stringify(verifyShortCertificateRenewal(read(renewal), source, { requireRouting, requireProbeReceipts })));
  }
}
