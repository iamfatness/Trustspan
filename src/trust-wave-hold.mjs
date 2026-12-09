import { hash } from './release-state.mjs';
import { consumerOutcome } from './trust-consumers.mjs';
import { rotationExposures } from './trust-emergency.mjs';
import { pathChecks, verifiedPathRetirement } from './trust-vantages.mjs';

const latestTime = times => times.filter(Boolean).sort().at(-1) ?? null;

export function measureWavePaths(proof, binding) {
  return proof.evidence.paths.flatMap(item => pathChecks(item).map(check => {
    const path = item.path.id;
    const observer = check.vantage ?? null;
    const approved = binding.retiredCaControls?.find(control => control.path === path && control.observer === observer);
    const retired = binding.retiredIdentity !== null && (!binding.retiredCaControls || approved) &&
      verifiedPathRetirement(check, binding.retiredIdentity, approved);
    let status = check.status;
    if (retired) status = 'verified';
    else if (binding.retiredIdentity !== null && status === 'healthy') status = 'retirement-unverified';
    return { path, observer, status, supportGroup: item.owner ?? null, ownerSource: item.ownerSource ?? null,
      observedAt: check.observedAt ?? null, retirementControl: check.retirement?.outcome ?? null,
      requiredEvidenceAt: retired ? latestTime([check.observedAt, check.outcome?.observedAt,
        ...(check.decisions ?? []).map(receipt => receipt.observedAt)]) : null };
  }));
}

export function unresolvedWaveConsumers(proof, binding, requireOutcomes, scope) {
  if (!proof) return Object.keys(binding.consumerTargets).map(consumer => ({ consumer, status: 'awaiting-live-evidence' }));
  const exposures = new Map(rotationExposures(proof.consumerProof).map(row => [row.consumer, row]));
  const paths = new Map(proof.evidence.paths.map(item => [item.path.id, item]));
  return (proof.consumerProof ?? []).flatMap(row => {
    const { id, path, vantage } = row.rule;
    const item = paths.get(path);
    const ownership = { supportGroup: item?.owner ?? null, ownerSource: item?.ownerSource ?? null };
    if (row.status !== 'ready') return [{ ...exposures.get(id), ...ownership }];
    if (!requireOutcomes) return [];
    const outcome = consumerOutcome(row, proof.evidence, proof, scope);
    return outcome.status === 'passed' ? [] : [{ consumer: id, path, vantage, ...ownership,
      status: 'application-outcome-unverified', reason: outcome.reason }];
  });
}

export function measureWaveHold(rollout, waveScopes) {
  const hold = rollout.waveEvidenceHold ?? rollout.consumerOutcomeHold;
  if (!hold) return null;
  const { proof } = hold;
  const waiting = rollout.waves.find(wave => wave.id === hold.release);
  const observed = rollout.waves.find(wave => wave.target === proof.target);
  const binding = observed.rotation ?? observed.workflowBinding;
  return {
    release: waiting.id, destination: waiting.target,
    gate: rollout.queuedWithdrawal?.release === waiting.id ? 'dispatch' : 'promotion',
    criterion: hold.criterion ?? 'consumer-outcome', target: observed.target, lane: proof.lane, at: proof.at,
    reason: rollout.blockedReason, proofSha256: hash(proof), pairs: measureWavePaths(proof, binding),
    unresolvedConsumers: unresolvedWaveConsumers(proof, binding, rollout.requireConsumerOutcomes, waveScopes.get(observed.target)),
  };
}
