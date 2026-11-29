import { isDeepStrictEqual } from 'node:util';

function result(id, scenarioId, expected, observed) {
  const verdict = observed === null ? 'unknown' : isDeepStrictEqual(expected, observed) ? 'pass' : 'fail';
  return { id, scenarioId, hopIds: ['sender-to-receiver'], verdict,
    reason: verdict === 'pass' ? 'matched' : verdict === 'unknown' ? 'missing-payment-evidence' : 'payment-outcome-changed',
    expected, observed, evidence: observed === null ? [] : ['payment.json#' + id] };
}

const integer = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
const bool = value => typeof value === 'boolean' ? value : null;
const verdicts = new Set(['duplicate', 'accepted', 'rejected']);

export function paymentEvidence(raw, policy) {
  const { receivers, tlsGroup } = policy.application;
  const seen = Array.isArray(raw?.receivers) ? raw.receivers : [];
  return {
    observedTlsGroup: raw?.observedTlsGroup === tlsGroup ? tlsGroup : null,
    receivers: receivers.map(name => {
      const candidates = seen.filter(row => row.receiver === name);
      if (candidates.length !== 1) return { name, stages: [], restart: null };
      const candidate = candidates[0];
      const received = Array.isArray(candidate.stages) ? candidate.stages : [];
      const stages = policy.scenarios.filter(stage => stage !== 'restart').flatMap(stage => {
        const matches = received.filter(row => row.stage === stage);
        if (matches.length !== 1) return [];
        const row = matches[0];
        return [{ stage, accepted: integer(row.accepted),
          replacementRejectedBeforeActivation: bool(row.replacementRejectedBeforeActivation),
          currentKeyAcceptedDuringOverlap: bool(row.currentKeyAcceptedDuringOverlap),
          oldKeyVerdict: integer(row.oldKeyVerdict) }];
      });
      const replay = candidate.restart?.replayVerdict;
      const next = candidate.restart?.newPaymentVerdict;
      const restart = verdicts.has(replay) && verdicts.has(next) ? { replay, next } : null;
      return { name, stages, restart };
    }),
  };
}

export function paymentRules(evidence, policy) {
  const { samplesPerStage, tlsGroup } = policy.application;
  return [
    result('payment.hybrid-transport', 'transport', tlsGroup, evidence.observedTlsGroup),
    ...evidence.receivers.flatMap(receiver => {
      const prefix = 'payment.' + receiver.name.toLowerCase() + '.';
      const stage = id => receiver.stages.find(row => row.stage === id);
      return [
        ...policy.scenarios.filter(id => id !== 'restart').map(id =>
          result(prefix + id + '.traffic', id, samplesPerStage, stage(id)?.accepted ?? null)),
        result(prefix + 'before.replacement-rejected', 'before', true, stage('before')?.replacementRejectedBeforeActivation ?? null),
        result(prefix + 'overlap.current-accepted', 'overlap', true, stage('overlap')?.currentKeyAcceptedDuringOverlap ?? null),
        result(prefix + 'retired.old-key-rejected', 'retired', 1, stage('retired')?.oldKeyVerdict ?? null),
        result(prefix + 'revoked.old-key-rejected', 'revoked', 1, stage('revoked')?.oldKeyVerdict ?? null),
        result(prefix + 'restart.replay-rejected', 'restart', { replay: 'duplicate', next: 'accepted' }, receiver.restart),
      ];
    }),
  ];
}
