import assert from 'node:assert/strict';
import { evidenceKeyId, openSignedEnvelope } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { evaluateDecision, matchDecisionRule, validateDecision, validateDecisionRequirements } from './trust-decisions.mjs';
import { matchOutcomeRule, validateOutcome, validateOutcomeRequirements } from './trust-outcomes.mjs';
import { validateVantages } from './trust-vantages.mjs';

export const runtimeCorrelationByteLimit = 1024 * 1024;
export const runtimeOperationRef = (rule, event) => hash({ path: rule.path, observer: rule.vantage, operationSha256: event.operationSha256 });

export function summarizeRuntimeCorrelation(probe, verifier, outcome, decisionRule, at, maxAgeSeconds, receivedAt) {
  return { probeAt: probe.observedAt, probeResult: receivedAt?.probe === null ? 'unverified' : probe.operation,
    ...(receivedAt && { receivedAt }),
    verifier: verifier ? { profile: verifier.profile, result: verifier.result, reason: verifier.reason,
      policyStatus: evaluateDecision(decisionRule, verifier, at, maxAgeSeconds) } : null,
    outcome: outcome ? { assertion: outcome.assertion, result: outcome.status, provenance: outcome.provenance } : null };
}

function verifyRules(report, scope) {
  const { correlationEvidence: enrollment } = report;
  requireShape(enrollment, ['schemaVersion', 'paths', 'locations', 'decisions', 'outcomes', 'maxAgeSeconds', 'reservedProbeKeys', 'receipts', 'truncated']);
  assert.ok([1, 2, 3].includes(enrollment.schemaVersion), 'Unsupported runtime operation evidence version');
  assert.ok(Number.isSafeInteger(enrollment.maxAgeSeconds) && enrollment.maxAgeSeconds >= 60 && enrollment.maxAgeSeconds <= 86400);
  assert.ok(typeof enrollment.truncated === 'boolean' && Array.isArray(enrollment.paths) && enrollment.paths.length <= 100);
  assert.ok(enrollment.paths.every(path => typeof path === 'string' && sha256.test(path)) && new Set(enrollment.paths).size === enrollment.paths.length);
  const paths = enrollment.paths.map(id => ({ id }));
  const keys = scope.trust.evidenceKeys;
  const enrolledKeys = new Set(keys.map(evidenceKeyId));
  const locations = validateVantages(enrollment.locations, paths, keys);
  const outcomes = validateOutcomeRequirements(enrollment.outcomes, paths, keys, locations);
  const decisions = validateDecisionRequirements(enrollment.decisions, paths, keys, locations, outcomes);
  assert.ok(Array.isArray(enrollment.reservedProbeKeys) && enrollment.reservedProbeKeys.every(key => enrolledKeys.has(key)));
  const reserved = new Set([...enrollment.reservedProbeKeys, ...Object.values(outcomes).map(rule => rule.signer),
    ...Object.values(decisions).map(rule => rule.signer), ...report.sources.map(row => row.rule.signer)]);
  for (const { rule } of report.sources) {
    assert.ok(enrollment.paths.includes(rule.path), 'Runtime correlation names an unenrolled path');
    assert.ok(locations[rule.path] ? locations[rule.path].some(item => item.id === rule.vantage) : rule.vantage === null,
      'Runtime correlation names an unenrolled observer location');
  }
  return { locations, decisions, outcomes, reserved };
}

function verifyCorrelationReceipts(receipts, item, source, report, scope, rules) {
  const { schemaVersion } = report.correlationEvidence;
  const timingRequired = schemaVersion >= 2;
  const roles = ['probe', 'verifier', 'outcome'];
  requireShape(receipts, [...roles, ...(timingRequired ? ['receivedAt'] : [])]);
  const { receivedAt } = receipts;
  if (timingRequired) {
    requireShape(receivedAt, roles);
    for (const role of ['verifier', 'outcome']) {
      if (receipts[role] === null) assert.equal(receivedAt[role], null, 'Runtime receipt time requires role-signed evidence');
    }
    if (receivedAt.probe === null) {
      assert.ok(receipts.verifier === null && receipts.outcome === null, 'Unverified probe timing cannot establish an operation result');
    }
  }
  const { path, vantage } = source;
  const binding = { targetSha256: report.targetSha256, workflow: report.workflow, version: report.version, policy: report.policy,
    path, vantage: vantage ?? undefined, lane: 'live', operationSha256: item.event.operationSha256 };
  function open(document, kind, role) {
    const { payload, signer } = openSignedEnvelope(document, kind, scope.trust.evidenceKeys);
    for (const [field, value] of Object.entries(binding)) {
      assert.equal(payload[field], value, 'Runtime operation receipt belongs to another operation or workflow scope');
    }
    const millis = Date.parse(payload.observedAt);
    assert.ok(Number.isFinite(millis) && new Date(millis).toISOString() === payload.observedAt &&
      payload.observedAt >= report.since && payload.observedAt <= report.at, 'Runtime operation receipt is outside the monitoring window');
    const recorded = receivedAt?.[role];
    if (timingRequired && !(role === 'probe' && recorded === null)) {
      const received = Date.parse(recorded);
      assert.ok(Number.isFinite(received) && recorded === new Date(received).toISOString() &&
        recorded <= report.at && millis <= received + 5000, 'Runtime ' + role + ' receipt is outside the reporting cutoff');
      if (schemaVersion >= 3) assert.ok(recorded >= report.since, 'Runtime ' + role + ' receipt predates this monitoring session');
    }
    return { payload, signer };
  }

  const { payload: probe, signer: observer } = open(receipts.probe, 'workflow-check', 'probe');
  const location = rules.locations[path]?.find(item => item.id === vantage);
  assert.ok(!rules.reserved.has(observer) && (!location || location.signer === observer),
    'Runtime correlation uses an ineligible observer');
  if (location?.endpoint) assert.deepEqual(probe.endpoint, location.endpoint, 'Runtime correlation probe uses a different endpoint');
  assert.equal(probe.schemaVersion, 1);
  assert.ok(['passed', 'failed', 'unverified'].includes(probe.operation), 'Invalid correlated probe result');

  let decision = null;
  const decisionRule = rules.decisions[path];
  if (receipts.verifier) {
    const { payload, signer } = open(receipts.verifier, 'workflow-verifier', 'verifier');
    validateDecision(payload);
    matchDecisionRule(payload, signer, decisionRule);
    assert.ok(payload.purpose === 'operation' && payload.result !== 'unverified', 'Runtime correlation requires a terminal operational decision');
    decision = payload;
  }
  const outcomeRule = rules.outcomes[path];
  let outcome = outcomeRule && receivedAt?.probe !== null ?
    { assertion: outcomeRule.assertion, status: 'missing', provenance: outcomeRule.provenance } : null;
  if (receipts.outcome) {
    const { payload, signer } = open(receipts.outcome, 'workflow-outcome', 'outcome');
    validateOutcome(payload);
    matchOutcomeRule(payload, signer, outcomeRule);
    const expiresAt = Date.parse(payload.observedAt) + report.correlationEvidence.maxAgeSeconds * 1000;
    outcome = { assertion: payload.assertion, status: expiresAt <= Date.parse(report.at) ? 'stale' : payload.result, provenance: payload.provenance };
  }
  const projection = summarizeRuntimeCorrelation(probe, decision, outcome, decisionRule, Date.parse(report.at),
    report.correlationEvidence.maxAgeSeconds, receivedAt);
  assert.deepEqual(item.correlated, projection,
    'Runtime operation correlation differs from the role-signed receipts');
  return { source: source.source, path, observer: vantage, eventSha256: item.event.id, operationSha256: probe.operationSha256,
    ...(receivedAt && { receivedAt }),
    probeResult: projection.probeResult, verifierResult: decision?.result ?? null, verifierPolicyStatus: projection.verifier?.policyStatus ?? null,
    outcomeResult: outcome?.status ?? null, outcomeProvenance: receipts.outcome ? outcome.provenance : null,
    probeReceiptSha256: hash(receipts.probe), verifierReceiptSha256: receipts.verifier ? hash(receipts.verifier) : null,
    outcomeReceiptSha256: receipts.outcome ? hash(receipts.outcome) : null };
}

export function verifyRuntimeCorrelations(report, scope, windowCoverage) {
  const rules = verifyRules(report, scope);
  const { receipts } = report.correlationEvidence;
  assert.ok(receipts && typeof receipts === 'object' && !Array.isArray(receipts) && Object.keys(receipts).length <= 1000 &&
    Buffer.byteLength(JSON.stringify(receipts)) <= runtimeCorrelationByteLimit, 'Runtime operation receipts exceed the report limit');
  const verifiedSources = new Set(windowCoverage.filter(row => row.status === 'receipt-verified').map(row => row.source));
  const used = new Set();
  const operationLinks = [];
  const operationReceiptTimingGaps = [];
  let unavailableOperationLinks = 0;
  for (const { rule, recent } of report.sources) {
    for (const item of recent) {
      if (!item.event.operationSha256) continue;
      const reference = runtimeOperationRef(rule, item.event);
      if (!verifiedSources.has(rule.source) || !Object.hasOwn(receipts, reference)) {
        unavailableOperationLinks++;
        continue;
      }
      used.add(reference);
      const link = verifyCorrelationReceipts(receipts[reference], item, rule, report, scope, rules);
      if (link.receivedAt?.probe === null) {
        const { source, path, observer, operationSha256, eventSha256, probeReceiptSha256 } = link;
        operationReceiptTimingGaps.push({ source, path, observer, operationSha256, eventSha256, probeReceiptSha256 });
        unavailableOperationLinks++;
      } else operationLinks.push(link);
    }
  }
  assert.equal(used.size, Object.keys(receipts).length, 'Unused runtime operation receipts');
  return { operationLinks, unavailableOperationLinks, operationReceiptsTruncated: report.correlationEvidence.truncated,
    ...(report.correlationEvidence.schemaVersion >= 2 && { operationReceiptTimingGaps }) };
}
