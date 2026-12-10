import { hash } from './release-state.mjs';
import { consumerOutcome, consumerOutcomeBlocker } from './trust-consumers.mjs';
import { rolloutProbeReceiptHoldReason, rotationExposures } from './trust-emergency.mjs';
import { rolloutTransitionBlocker } from './trust-transition-coverage.mjs';
import { pathChecks, verifiedPathRetirement } from './trust-vantages.mjs';

const latestTime = times => times.filter(Boolean).sort().at(-1) ?? null;

export function measureWavePaths(proof, binding) {
  return proof.evidence.paths.flatMap(item => pathChecks(item).map(check => {
    const path = item.path.id;
    const observer = check.vantage ?? null;
    const approved = binding.retiredCaControls?.find(control => control.path === path && control.observer === observer);
    const receiptRequired = proof.evidence.probeReceiptTimingRequired === true;
    const unknownReceipt = receiptRequired && check.evidence && typeof check.probeReceivedAt !== 'string';
    const retired = !unknownReceipt && binding.retiredIdentity !== null && (!binding.retiredCaControls || approved) &&
      verifiedPathRetirement(check, binding.retiredIdentity, approved);
    let status = check.status;
    if (unknownReceipt && status === 'healthy') status = 'probe-receipt-unknown';
    else if (retired) status = 'verified';
    else if (binding.retiredIdentity !== null && status === 'healthy') status = 'retirement-unverified';
    const receiptTimes = [check.probeReceivedAt, ...(check.outcome?.evidence ? [check.outcome.receivedAt] : []),
      ...(check.decisions ?? []).filter(decision => decision.evidence).map(decision => decision.receivedAt)];
    return { path, observer, status, supportGroup: item.owner ?? null, ownerSource: item.ownerSource ?? null,
      observedAt: check.observedAt ?? null, retirementControl: check.retirement?.outcome ?? null,
      ...(receiptRequired && { probeReceivedAt: check.probeReceivedAt ?? null }),
      requiredReceiptAt: retired && receiptTimes.every(Boolean) ? latestTime(receiptTimes) : null,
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
      status: 'application-outcome-unverified', reason: outcome.reason, applicationOutcome: outcome.status,
      ...(outcome.receiptHold && { receiptHold: outcome.receiptHold }) }];
  });
}

export function completionReceiptHold(proofs, scopeForTarget, { scanAllConsumers = true } = {}) {
  for (const proof of proofs) {
    const reason = rolloutProbeReceiptHoldReason(proof.target, proof.evidence);
    if (reason) return { proof, reason, criterion: 'probe-receipt-timing' };
  }
  for (const proof of proofs) {
    if (!proof.evidence?.consumerReceiptTimingRequired) continue;
    const reason = consumerOutcomeBlocker(proof, scopeForTarget(proof.target), { receiptOnly: true, scanAllConsumers });
    if (reason) return { proof, reason: proof.target + ' · ' + reason, criterion: 'consumer-outcome' };
  }
  return null;
}

export function completionConsumerOutcomeHold(proofs, scopeForTarget) {
  for (const proof of proofs) {
    const reason = consumerOutcomeBlocker(proof, scopeForTarget(proof.target));
    if (reason) return { proof, reason: 'Rollout held: ' + proof.target + ' · ' + reason, criterion: 'consumer-outcome' };
  }
  return null;
}

export function completionTransitionHold(proofs, scopeForTarget, actor) {
  for (const proof of proofs) {
    const reason = rolloutTransitionBlocker(proof, scopeForTarget(proof.target), actor);
    if (reason) return { proof, reason, criterion: 'latest-transition' };
  }
  return null;
}

export function matchesCompletionHoldReason(rollout, hold) {
  if (!hold) return false;
  if (hold.reason === rollout.blockedReason) return true;
  const prefix = 'Rollout held: ';
  return hold.criterion === 'consumer-outcome' && rollout.status === 'awaiting-final-evidence' &&
    !Object.hasOwn(rollout, 'completionHolds') && !Object.hasOwn(rollout, 'completionReceiptScan') &&
    hold.reason.startsWith(prefix) && rollout.blockedReason === hold.reason.slice(prefix.length);
}

export function completionHoldForRollout(rollout, scopeForTarget) {
  if (!['held', 'awaiting-final-evidence'].includes(rollout.status) ||
      !rollout.waves.every(wave => wave.status === 'verified')) return null;
  const proofs = rollout.rotationLive ?? rollout.waveLive ?? [];
  const hold = completionReceiptHold(proofs, scopeForTarget, { scanAllConsumers: rollout.completionReceiptScan === 'all-consumers' }) ??
    (rollout.requireConsumerOutcomes ? completionConsumerOutcomeHold(proofs, scopeForTarget) : null) ??
    (rollout.requireLatestTransition && completionTransitionHold(proofs, scopeForTarget, rollout.actor));
  return matchesCompletionHoldReason(rollout, hold) ? hold : null;
}

export function completionHoldId({ waves, release, criterion, reason }) {
  return hash({ waves: waves.map(wave => wave.release), release, criterion, reason });
}

export function measureWaveHold(rollout, waveScopes) {
  const current = rollout.waveEvidenceHold ?? rollout.consumerOutcomeHold;
  const completion = !current && completionHoldForRollout(rollout, target => waveScopes.get(target));
  if (!current && !completion) return null;
  const proof = current?.proof ?? completion.proof;
  const waiting = rollout.waves.find(wave => current ? wave.id === current.release : wave.target === proof.target);
  const observed = rollout.waves.find(wave => wave.target === proof.target);
  const binding = current?.criterion === 'baseline-live' ? { retiredIdentity: null, consumerTargets: {} } :
    observed.rotation ?? observed.workflowBinding;
  return {
    release: waiting.id, destination: waiting.target,
    gate: completion ? 'completion' : rollout.queuedWithdrawal?.release === waiting.id ? 'dispatch' : 'promotion',
    criterion: completion ? completion.criterion : current.criterion ?? 'consumer-outcome', target: observed.target, lane: proof.lane, at: proof.at,
    reason: rollout.blockedReason, proofSha256: hash(proof), pairs: measureWavePaths(proof, binding),
    unresolvedConsumers: unresolvedWaveConsumers(proof, binding, rollout.requireConsumerOutcomes, waveScopes.get(observed.target)),
  };
}
