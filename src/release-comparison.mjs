import { isDeepStrictEqual } from 'node:util';

const fields = ['schemaVersion', 'profile', 'scenarioVersion', 'targetId', 'topologyId', 'policySha256', 'fixtureSha256', 'adapter'];

const isProductRule = rule => !['baseline.comparison', 'release.execution'].includes(rule.id);

function groupRules(report) {
  const rules = report.rules.filter(rule => isProductRule(rule) &&
    (report.profile !== 'trust-chain-cutover' || rule.id !== 'trust-chain.cutover-b.recovery'));
  const byId = new Map(rules.map(rule => [rule.id, rule]));
  return byId.size === rules.length ? byId : null;
}

function stableObservation(rule) {
  const observed = rule.observed ?? null;
  if (rule.id !== 'rotation.incomplete-not-committed' || !observed) return observed;
  const { receivedBytes, ...stable } = observed;
  return stable;
}

export function compareReports(baseline, candidate) {
  const incompatible = reason => ({ status: 'incompatible', reason, baselineRunId: baseline?.runId ?? null, differences: [] });
  if (typeof baseline?.runId !== 'string' || baseline.verdict !== 'pass' || baseline.fixture !== 'reference' ||
    !Array.isArray(baseline.rules) || baseline.rules.some(rule => !rule || rule.verdict !== 'pass') ||
    typeof baseline.policySha256 !== 'string' || typeof baseline.fixtureSha256 !== 'string') {
    return incompatible('baseline-is-not-a-passing-reference');
  }
  const mismatches = fields.filter(field => baseline[field] === undefined || baseline[field] !== candidate[field]);
  if (mismatches.length) return { ...incompatible('baseline-identity-mismatch'), fields: mismatches };
  const before = groupRules(baseline);
  const after = groupRules(candidate);
  if (!before?.size || !after?.size || before.size !== after.size ||
    [...after.keys()].some(id => !before.has(id) || (['trust-chain-cutover', 'payment-signing-cutover'].includes(candidate.profile) &&
      (!isDeepStrictEqual(before.get(id).expected, after.get(id).expected) ||
       before.get(id).scenarioId !== after.get(id).scenarioId ||
       !isDeepStrictEqual(before.get(id).hopIds, after.get(id).hopIds))))) return incompatible('baseline-rule-set-mismatch');

  const differences = [];
  for (const [id, rule] of after) {
    const prior = before.get(id);
    const oldObservation = stableObservation(prior);
    const newObservation = stableObservation(rule);
    if (prior.verdict === rule.verdict && prior.reason === rule.reason &&
      isDeepStrictEqual(oldObservation, newObservation)) continue;
    differences.push({
      id, scenarioId: rule.scenarioId, hopIds: rule.hopIds,
      previous: { verdict: prior.verdict, reason: prior.reason, observed: oldObservation },
      current: { verdict: rule.verdict, reason: rule.reason, observed: newObservation },
      evidence: rule.evidence,
    });
  }
  return { status: 'compatible', baselineRunId: baseline.runId, differences };
}
