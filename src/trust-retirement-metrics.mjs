import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { replay, verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { consumerOutcome } from './trust-consumers.mjs';
import { compliantRotationLive } from './trust-emergency.mjs';
import { pathChecks, verifiedPathRetirement } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const latestTime = times => times.filter(Boolean).sort().at(-1) ?? null;
const duration = (from, to) => from && to ? Date.parse(to) - Date.parse(from) : null;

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
  const paths = (proof ?? rehearsal)?.evidence.paths;
  const pairs = paths?.flatMap(({ path, ...item }) => pathChecks(item).map(check => {
    if (!proof) return { path: path.id, observer: check.vantage ?? null, status: 'awaiting-live-evidence', observedAt: null };
    const approved = binding.retiredCaControls?.find(control => control.path === path.id && control.observer === (check.vantage ?? null));
    const retired = (!binding.retiredCaControls || approved) && verifiedPathRetirement(check, binding.retiredIdentity, approved);
    const status = retired ? 'verified' : check.status !== 'healthy' ? check.status : 'retirement-unverified';
    return { path: path.id, observer: check.vantage ?? null, status,
      observedAt: check.observedAt ?? null, retirementControl: check.retirement?.outcome ?? null,
      requiredEvidenceAt: retired ? latestTime([check.observedAt, check.outcome?.observedAt,
        ...(check.decisions ?? []).map(receipt => receipt.observedAt)]) : null };
  })) ?? null;
  const unresolvedConsumers = Object.keys(binding.consumerTargets).map(consumer => {
    const row = proof?.consumerProof?.find(item => item.rule.id === consumer);
    if (rollout.requireConsumerOutcomes && row?.status === 'ready') {
      const outcome = consumerOutcome(row, proof.evidence, proof, waveScope);
      if (outcome.status !== 'passed') return { consumer, status: 'application-outcome-unverified', reason: outcome.reason };
    }
    return { consumer, status: row?.status ?? 'awaiting-live-evidence' };
  }).filter(row => row.status !== 'ready');
  const verified = Boolean(proof && compliantRotationLive(proof, binding) && !unresolvedConsumers.length);
  const verifiedAt = verified ? proof.at : null;
  const latestRequiredObservationAt = verified ? latestTime([
    ...pairs.map(pair => pair.requiredEvidenceAt),
    ...(proof.consumerProof ?? []).flatMap(row => Object.values(row.stages).map(stage => stage.event?.observedAt)),
  ]) : null;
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
    unresolvedPairs: pairs?.filter(pair => pair.status !== 'verified') ?? null, unresolvedConsumers,
    latestRequiredObservationAt, verifiedAt,
    timeFromMonitoringToRetirementEvidenceMs: duration(proof?.monitoringSince, latestRequiredObservationAt),
    timeToRetirementEvidenceMs: duration(proof?.since, latestRequiredObservationAt),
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
