import assert from 'node:assert/strict';
import { hash } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';

export const incidentPairKey = ({ path, vantage }) => hash({ path, vantage: vantage ?? null });

export function incidentCoverageDeadline(check) {
  return [check.expiresAt, check.outcome?.expiresAt, check.outcome?.coverageExpiresAt,
    ...(check.decisions ?? []).flatMap(item => [item.expiresAt, item.coverageExpiresAt])].filter(Boolean).sort()[0];
}

export function incidentFindingCutoff(check) {
  if (check.status === 'unverified') return incidentCoverageDeadline(check);
  return [check.observedAt, check.outcome?.status === 'failed' && check.outcome.observedAt,
    ...(check.decisions ?? []).filter(item => ['denied', 'policy-violation'].includes(item.status)).map(item => item.observedAt)]
    .filter(Boolean).sort().at(-1);
}

export function verifyIncidentFailureCutoffs(event, checkpoint, previous) {
  const checks = new Map(checkpoint.paths.flatMap(path => pathChecks(path).map(check =>
    [incidentPairKey({ path: path.path.id, vantage: check.vantage }), check])));
  const expected = new Map([...previous].map(([key, pair]) => [key, pair.since]));
  assert.ok(Array.isArray(event.findings) && event.findings.length, 'An open incident requires a finding in its signed checkpoint');
  for (const finding of event.findings) {
    const key = incidentPairKey(finding);
    const check = checks.get(key);
    assert.ok(check && check.status === finding.status && ['unverified', 'broken', 'policy-violation'].includes(check.status),
      'Incident finding differs from its signed path or observer checkpoint');
    if (checkpoint.transportFailureConfirmation === true && check.status === 'broken' &&
        check.outcome?.status !== 'failed' && !(check.decisions ?? []).some(decision => decision.status === 'denied')) {
      assert.ok(check.priorTransportFailure, 'Transport incident finding lacks its preceding signed failure');
    }
    const cutoff = incidentFindingCutoff(check);
    const time = Date.parse(cutoff);
    assert.ok(Number.isFinite(time) && new Date(time).toISOString() === cutoff && time <= Date.parse(event.at),
      'Incident finding has no eligible failure cutoff');
    if (!expected.has(key) || expected.get(key) < cutoff) expected.set(key, cutoff);
  }
  const actual = new Map(event.affected.map(pair => [incidentPairKey(pair), pair.since]));
  assert.deepEqual(actual, expected, 'Incident failure cutoffs differ from the signed path and observer checkpoints');
}
