import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { replay, verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { consumerOutcome, consumerStageIntervals } from './trust-consumers.mjs';
import { compliantRotationLive } from './trust-emergency.mjs';
import { rolloutTransitionBlocker } from './trust-transition-coverage.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { measureWavePaths, unresolvedWaveConsumers } from './trust-wave-hold.mjs';

const latestTime = times => times.filter(Boolean).sort().at(-1) ?? null;
const duration = (from, to) => from && to ? Date.parse(to) - Date.parse(from) : null;

export function measureWaveConsumers(proof, requireOutcomes, scope) {
  const paths = new Map(proof.evidence.paths.map(item => [item.path.id, item]));
  const receipt = entry => ({
    stateAt: entry.event.stateAt, observedAt: entry.event.observedAt, receivedAt: entry.receivedAt ?? null,
    receiptSha256: hash(entry.evidence),
  });
  return (proof.consumerProof ?? []).map(row => {
    const { id, path, vantage, refresh } = row.rule;
    const observed = stage => row.stages[stage].status === 'observed' ? row.stages[stage].event.stateAt : null;
    const firstUse = row.firstUse ? { ...receipt(row.firstUse), operationSha256: row.firstUse.event.operationSha256 ?? null } : null;
    const stages = Object.fromEntries(Object.entries(row.stages).map(([stage, entry]) =>
      [stage, { status: entry.status, ...(entry.evidence && receipt(entry)) }]));
    const owner = paths.get(path);
    const applicationOutcome = requireOutcomes && row.status === 'ready' ? consumerOutcome(row, proof.evidence, proof, scope) : null;
    return { consumer: id, path, observer: vantage, supportGroup: owner?.owner ?? null, ownerSource: owner?.ownerSource ?? null,
      refresh, replacementSha256: row.expected, status: row.status, stages, firstUse,
      timing: consumerStageIntervals({ issuedAt: observed('issued'), distributedAt: observed('distributed'), loadedAt: observed('loaded'),
        exercisedAt: firstUse?.stateAt ?? null }),
      ...(applicationOutcome && { applicationOutcome }) };
  });
}

function measureWaveTransition(proof, scope, planner) {
  if (!proof) return { status: 'awaiting-live-evidence' };
  const reason = rolloutTransitionBlocker(proof, scope, planner);
  if (reason) return { status: 'held', reason };
  const { approval, report } = proof.transition;
  const { payload } = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]);
  const samples = payload.cohorts.flatMap(cohort => cohort.samples);
  const receipts = [approval.receivedAt, ...samples.flatMap(sample =>
    [sample.probeReceivedAt, ...(sample.verifierSha256 ? [sample.verifierReceivedAt] : [])])];
  return { status: 'verified', approvalReceivedAt: approval.receivedAt, windowClosedAt: payload.to,
    latestObservationAt: latestTime(samples.flatMap(sample => [sample.at, sample.verifierAt])),
    latestReceiptAt: receipts.every(Boolean) ? latestTime(receipts) : null };
}

function measureWave(rollout, wave, index, scope, waveScope) {
  const binding = wave.rotation ?? wave.workflowBinding;
  const { timeline } = replay(rollout.releaseExports[index].events, waveScope);
  const promotedAt = timeline.find(event => event.action === 'promote')?.at ?? null;
  const releaseVerifiedAt = wave.status === 'verified' ? timeline.at(-1).at : null;
  const proof = (rollout.rotationLive ?? rollout.waveLive)?.[index];
  const signedDecision = rollout.promotionDecisions[index];
  const decision = signedDecision ? openSignedEnvelope(signedDecision, 'trust-wave-decision', [scope.coordinator]).payload : null;
  const dispatchDocument = rollout.waveDispatches?.[index];
  const dispatch = dispatchDocument ? openSignedEnvelope(dispatchDocument, 'trust-wave-dispatch', [scope.coordinator]).payload : null;
  const rehearsal = decision ? decision.shadow :
    rollout.shadow?.target === wave.target ? rollout.shadow : null;
  const pairs = proof ? measureWavePaths(proof, binding) : rehearsal?.evidence.paths.flatMap(({ path, ...item }) =>
    pathChecks(item).map(check => ({ path: path.id, observer: check.vantage ?? null, status: 'awaiting-live-evidence',
      observedAt: null }))) ?? null;
  const consumers = unresolvedWaveConsumers(proof, binding, rollout.requireConsumerOutcomes, waveScope);
  const transitionGate = rollout.requireLatestTransition ? measureWaveTransition(proof, waveScope, rollout.actor) : null;
  const verified = Boolean(proof && compliantRotationLive(proof, binding) && !consumers.length &&
    (!transitionGate || transitionGate.status === 'verified'));
  const verifiedAt = verified ? proof.at : null;
  const stages = verified ? (proof.consumerProof ?? []).flatMap(row => Object.values(row.stages)) : [];
  const latestRequiredObservationAt = verified ? latestTime([
    ...pairs.map(pair => pair.requiredEvidenceAt), ...stages.map(stage => stage.event?.observedAt), transitionGate?.latestObservationAt,
  ]) : null;
  const receipts = verified ? [...pairs.map(pair => pair.requiredReceiptAt), ...stages.map(stage => stage.receivedAt),
    ...(transitionGate ? [transitionGate.latestReceiptAt] : [])] : [];
  const latestRequiredReceiptAt = receipts.length && receipts.every(Boolean) ? latestTime(receipts) : null;
  const evidenceAvailableAt = latestRequiredReceiptAt ?
    latestTime([latestRequiredObservationAt, latestRequiredReceiptAt, transitionGate?.windowClosedAt]) : null;
  return {
    target: wave.target, environment: waveScope.selected.environment, release: wave.id,
    workflowRevision: binding.version, policy: binding.policy, releaseStatus: wave.status,
    orderReceivedAt: decision?.approvedOrder?.receivedAt ?? null, promotedAt,
    dispatchedAt: dispatch?.at ?? null, dispatchOrderReceivedAt: dispatch?.approvedOrder?.receivedAt ?? null, releaseVerifiedAt,
    ...(binding.retiredCaControls && { caControlReceivedAt: decision?.approvedCaControl?.receivedAt ?? null,
      dispatchCaControlReceivedAt: dispatch?.approvedCaControl?.receivedAt ?? null }),
    monitoringSince: proof?.monitoringSince ?? null, eligibleSince: proof?.since ?? null,
    freshnessSeconds: proof?.maxAgeSeconds ?? null, requiredPairs: pairs?.length ?? null,
    verifiedPairs: pairs?.filter(pair => pair.status === 'verified').length ?? null, pairs,
    unresolvedPairs: pairs?.filter(pair => pair.status !== 'verified') ?? null, unresolvedConsumers: consumers,
    consumers: proof ? measureWaveConsumers(proof, rollout.requireConsumerOutcomes, waveScope) : null,
    ...(transitionGate && { transitionGate }),
    ...(rehearsal && { rehearsal: { at: rehearsal.at, pairs: measureWavePaths(rehearsal, binding),
      unresolvedConsumers: unresolvedWaveConsumers(rehearsal, binding, rollout.requireConsumerOutcomes, waveScope),
      consumers: measureWaveConsumers(rehearsal, rollout.requireConsumerOutcomes, waveScope) } }),
    latestRequiredObservationAt, latestRequiredReceiptAt, evidenceAvailableAt, verifiedAt,
    receiptTiming: latestRequiredReceiptAt ? 'known' : 'unknown',
    timeFromMonitoringToRetirementObservationMs: duration(proof?.monitoringSince, latestRequiredObservationAt),
    timeToRetirementObservationMs: duration(proof?.since, latestRequiredObservationAt),
    timeFromMonitoringToRetirementEvidenceMs: duration(proof?.monitoringSince, evidenceAvailableAt),
    timeToRetirementEvidenceMs: duration(proof?.since, evidenceAvailableAt),
  };
}

export function verifyRetirementMetrics(document, scope, waveScopes, now = Date.now()) {
  const verified = verifyTrustExport(document, 'trust-rollout', scope, waveScopes, now);
  const { payload } = openSignedEnvelope(document, 'trust-rollout', [scope.coordinator]);
  assert.ok(payload.waves.every(wave => {
    const binding = wave.rotation ?? wave.workflowBinding;
    return binding?.retiredIdentity;
  }), 'Retirement measurements require a scoped rollout with a retired identity in every wave');
  const waves = payload.waves.map((wave, index) => measureWave(payload, wave, index, scope, waveScopes.get(wave.target)));
  return { rollout: payload.id, workflow: payload.workflowId, measuredAt: payload.at, mode: payload.emergency ? 'emergency' : 'planned',
    coordinatorTarget: scope.selected.targetId, evidenceSha256: hash(document),
    status: verified.status, blockedReason: payload.blockedReason ?? null, hold: verified.hold ?? null,
    retirementVerified: verified.retired, verifiedAt: verified.retired ? payload.at : null, waves };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [filename, ...configFiles] = process.argv.slice(2);
    assert.ok(filename && configFiles.length,
      'Usage: node src/trust-retirement-metrics.mjs rollout.json primary-verification.json [other-target-verification.json ...]');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const scopes = configFiles.map(file => verificationScope(read(file)));
    const waveScopes = new Map(scopes.map(scope => [scope.selected.targetId, scope]));
    assert.equal(waveScopes.size, scopes.length, 'Supply one verification configuration per target');
    console.log(JSON.stringify(verifyRetirementMetrics(read(filename), scopes[0], waveScopes)));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
