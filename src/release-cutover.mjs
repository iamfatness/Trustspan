import { isDeepStrictEqual } from 'node:util';

export const cutoverFixtures = new Set([
  'reference', 'stale-origin-trust', 'approved-origin-trust', 'missing-upstream-evidence',
]);

const hopIds = ['client-to-proxy', 'proxy-to-origin'];
const token = /^[a-f0-9]{32}$/;
const digest = /^[a-f0-9]{64}$/;
const word = /^[a-zA-Z0-9 ._:-]{1,80}$/;
const text = (value, pattern = word) => typeof value === 'string' && pattern.test(value) ? value : null;
const integer = value => Number.isSafeInteger(value) && value >= 0 ? value : null;

function tls(raw) {
  if (!raw || typeof raw !== 'object') return null;
  return {
    attemptId: text(raw.attemptId, token), source: text(raw.source), expectedIdentity: text(raw.expectedIdentity),
    outcome: text(raw.outcome), tlsVersion: raw.tlsVersion === 'TLS 1.3' ? 'TLSv1.3' : text(raw.tlsVersion),
    group: text(raw.group), fresh: raw.fresh === true, leafSha256: text(raw.leafSha256, digest),
    anchor: text(raw.anchor), anchorSha256: text(raw.anchorSha256, digest), trustRevision: text(raw.trustRevision),
  };
}

export function cutoverEvidence(rows, policy) {
  if (!Array.isArray(rows)) return [];
  return rows.filter(row => policy.scenarios.some(scenario => scenario.id === row?.scenarioId)).map(row => ({
    scenarioId: row.scenarioId, attemptId: text(row.attemptId, token), goVersion: text(row.goVersion, /^go\d[\w. -]{1,49}$/),
    clientToProxy: tls(row.clientToProxy), proxyToOrigin: tls(row.proxyToOrigin),
    priorUpstream: tls(row.priorUpstream),
    workload: row.workload && {
      outcome: text(row.workload.outcome), httpStatus: integer(row.workload.httpStatus),
      receiptVerified: row.workload.receiptVerified === true, bytes: integer(row.workload.bytes),
      sha256: text(row.workload.sha256, digest), elapsedMs: integer(row.workload.elapsedMs),
    },
  }));
}

function transport(scenario, policy, row, side) {
  const upstream = side === 'proxy';
  const value = upstream ? row?.proxyToOrigin : row?.clientToProxy;
  const expected = {
    outcome: upstream ? scenario.upstream : 'verified', identity: policy.topology.hops[hopIds[upstream ? 1 : 0]],
  };
  if (['verified', 'disallowed-group'].includes(expected.outcome)) {
    expected.tlsVersion = policy.transport.tlsVersion;
    expected.group = expected.outcome === 'verified' ? policy.transport.requiredGroup : 'X25519';
    expected.fresh = true;
    if (upstream) expected.anchor = scenario.anchor;
  }
  const linked = row?.attemptId && value?.attemptId === row.attemptId && value.source === side;
  if (!linked || !value.outcome || value.outcome === 'unknown') {
    return { expected, observed: null, reason: 'missing-correlated-tls-evidence' };
  }
  const observed = { outcome: value.outcome, identity: value.expectedIdentity };
  if (['verified', 'disallowed-group'].includes(value.outcome)) {
    Object.assign(observed, { tlsVersion: value.tlsVersion, group: value.group, fresh: value.fresh });
    if (upstream) observed.anchor = value.anchor;
  }
  if (expected.outcome !== observed.outcome) return { expected, observed, reason: value.outcome };
  if (!value.leafSha256 || (Object.hasOwn(observed, 'group') && (!value.group || !value.tlsVersion)) ||
      (observed.anchor && !value.anchorSha256) || !value.expectedIdentity) {
    return { expected, observed: null, reason: 'incomplete-verifier-evidence' };
  }
  return { expected, observed, reason: 'tls-policy-mismatch' };
}

function workload(scenario, row, application) {
  const status = { delivered: 200, 'gateway-error': 502, 'access-denied': 403, 'integrity-failed': 200 };
  const expected = { outcome: scenario.workload, httpStatus: status[scenario.workload] };
  const value = row?.workload;
  if (!row?.attemptId || !value?.outcome || value.outcome === 'no-response') {
    return { expected, observed: null, reason: 'missing-workload-evidence' };
  }
  const observed = { outcome: value.outcome, httpStatus: value.httpStatus };
  if (scenario.workload === 'delivered') {
    Object.assign(expected, { receiptVerified: true, bytes: application.bytes, sha256: application.sha256 });
    Object.assign(observed, { receiptVerified: value.receiptVerified, bytes: value.bytes, sha256: value.sha256 });
    if (value.outcome === 'delivered' && (value.bytes === null || !value.sha256)) {
      return { expected, observed: null, reason: 'missing-workload-integrity-evidence' };
    }
  }
  if (scenario.workload === 'integrity-failed') {
    expected.integrityMismatch = true;
    observed.integrityMismatch = value.httpStatus === 200 && value.bytes !== null && value.sha256 !== null &&
      (!value.receiptVerified || value.bytes !== application.bytes || value.sha256 !== application.sha256);
  }
  if (['gateway-error', 'access-denied'].includes(scenario.workload)) {
    expected.receiptVerified = false;
    observed.receiptVerified = value.receiptVerified;
  }
  return { expected, observed, reason: 'workload-outcome-changed' };
}

export function cutoverRules(rows, policy, fixture) {
  const attempts = new Map();
  for (const row of rows) {
    if (row.attemptId) attempts.set(row.attemptId, (attempts.get(row.attemptId) ?? 0) + 1);
  }
  return policy.scenarios.flatMap(scenario => {
    const matches = rows.filter(row => row.scenarioId === scenario.id);
    const row = matches.length === 1 && attempts.get(matches[0].attemptId) === 1 ? matches[0] : null;
    const evidence = row ? ['cutover.json#' + scenario.id] : [];
    const rule = (name, hops, { expected, observed, reason }) => {
      const verdict = observed === null ? 'unknown' : isDeepStrictEqual(expected, observed) ? 'pass' : 'fail';
      return { id: 'trust-chain.' + scenario.id + '.' + name, scenarioId: scenario.id, hopIds: hops,
        verdict, reason: verdict === 'pass' ? 'matched' : reason, expected, observed, evidence };
    };
    const revision = row?.proxyToOrigin?.source === 'proxy' && row.proxyToOrigin.attemptId === row.attemptId
      ? row.proxyToOrigin.trustRevision : null;
    const workloadRule = rule('workload', hopIds, workload(scenario, row, policy.application));
    const rules = [
      rule(hopIds[0], [hopIds[0]], transport(scenario, policy, row, 'client')),
      rule(hopIds[1], [hopIds[1]], transport(scenario, policy, row, 'proxy')),
      rule('trust-revision', [hopIds[1]], { expected: scenario.trustRevision, observed: revision,
        reason: revision === null ? 'missing-proxy-trust-revision' : 'unexpected-proxy-trust-revision' }),
      workloadRule,
    ];
    if (policy.timingBudgetMs !== undefined && scenario.workload === 'delivered') {
      const elapsedMs = workloadRule.verdict === 'pass' ? row.workload.elapsedMs : null;
      const missing = elapsedMs === null;
      rules.push({
        ...rule('workload-timing', hopIds, { expected: { withinBudget: true },
          observed: missing ? null : { withinBudget: elapsedMs <= policy.timingBudgetMs },
          reason: missing ? 'missing-successful-workload-timing' : 'workload-timing-budget-exceeded' }),
        timing: { stage: 'client-request-through-receipt', samples: missing ? 0 : 1, elapsedMs, maxElapsedMs: policy.timingBudgetMs },
      });
    }
    if (scenario.id === 'cutover-b' && fixture === 'approved-origin-trust') {
      const before = row?.priorUpstream;
      const verified = Boolean(before?.source === 'proxy' && before.attemptId && before.attemptId !== row.attemptId &&
        before.expectedIdentity === policy.topology.hops[hopIds[1]] && before.outcome === 'untrusted-chain' &&
        before.trustRevision === 'a-only' && before.leafSha256 && before.leafSha256 === row.proxyToOrigin?.leafSha256);
      rules.push(rule('recovery', [hopIds[1]], { expected: true, observed: before ? verified : null,
        reason: 'stale-attempt-unverified' }));
    }
    return rules;
  });
}

