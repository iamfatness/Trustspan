import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import tls from 'node:tls';
import { digest, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { hash, requireShape } from '../../src/release-state.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage, verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';

export const hybridGroup = 'X25519MLKEM768';
export const transitionResponse = 'Checkout request accepted';
export const businessOutcomeRule = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const purpose = 'tls-key-establishment';
const selections = { legacy: ['x25519'], successor: ['mlkem768'], hybrid: [hybridGroup.toLowerCase()] };
export const businessCriteria = { schemaVersion: 2, purpose, minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 1,
  acceptedSelections: selections.hybrid, requireApplicationOutcome: true };

function businessTransitionOperations({ binding, observerFiles, endpoint, caFile, application, io, bindEndpoint = false,
  outcomeRule = businessOutcomeRule }, from) {
  async function observe(vantage, order) {
    await delay(2);
    const request = { ...binding, vantage, operationSha256: hash({ order, vantage, version: binding.version, from }) };
    const probe = await runTrustProbe({ ...request, signingKeyFile: observerFiles[vantage], url: endpoint, expectedStatus: 200,
      expectedBodySha256: digest(transitionResponse), caFile, bindEndpoint, disallowedIdentities: [] });
    await io.probe(probe);
    return request;
  }
  const outcome = (request, result) => io.outcome(signWorkflowOutcome({ ...request, ...outcomeRule,
    eventSha256: hash({ order: request.operationSha256, result }), observedAt: new Date().toISOString(), result }, application));
  const input = { workflow: binding.workflow, purpose, policy: binding.policy, lane: 'live', from, selections, includeReceipts: true };
  return { observe, outcome, input };
}

export async function captureBusinessTransition(context) {
  const { scope, binding: { workflow, version, policy }, monitoringSince, approver, io, evidenceClass, windowMs = 6000 } = context;
  const started = Date.now();
  const from = new Date(started).toISOString();
  const cutoff = started + windowMs;
  const to = new Date(cutoff).toISOString();
  const plan = { schemaVersion: 1, evidenceClass, workflow, version, policy, monitoringSince, from, to, selections };
  const approval = approveTransitionCriteria({ ...plan, criteria: businessCriteria }, scope, approver, started);
  const provenanceApproval = approveTransitionCriteria({ ...plan, criteria: { ...businessCriteria, schemaVersion: 3,
    requireLatestAcceptedSelection: true, outcomeProvenance: 'application' } }, scope, approver, started);
  const { observe, outcome, input } = businessTransitionOperations(context, from);
  const previousGroup = tls.DEFAULT_ECDH_CURVE;
  try {
    tls.DEFAULT_ECDH_CURVE = hybridGroup;
    await outcome(await observe('storefront', 'control-order'), 'passed');
    await outcome(await observe('settlement', 'failed-order'), 'failed');
    const failedReport = await io.transition({ ...input, to: null });
    const failedHealth = await io.health();
    await io.captureImpactLookups?.('failed');
    const pending = await observe('settlement', 'pending-order');
    assert.ok(Date.now() < cutoff, 'Collect the settlement probes before the approved cutoff');
    await delay(cutoff - Date.now() + 20);
    const report = await io.transition({ ...input, to });
    const pendingHealth = await io.health();
    await io.captureImpactLookups?.('pending');
    await outcome(pending, 'passed');
    const recoveredHealth = await io.health();
    await io.captureImpactLookups?.('recovered');
    await outcome(await observe('settlement', 'later-order'), 'passed');
    const laterHealth = await io.health();
    return { approval, provenanceApproval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth };
  } finally {
    tls.DEFAULT_ECDH_CURVE = previousGroup;
  }
}

export function verifyBusinessTransition(packet, scope, { evidenceClass = 'fixture', sourceRevision,
  expectedOutcomeProvenance } = {}) {
  const { approval, provenanceApproval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth } = packet;
  const review = (health, options, criteriaApproval = approval) => {
    const result = verifyApprovedTransitionCoverage(report, health, criteriaApproval, scope, Date.now(), options);
    assert.equal(result.approval.evidenceClass, evidenceClass);
    return result.readiness;
  };
  const pending = review(pendingHealth);
  const recovered = review(recoveredHealth);
  const historical = review(recoveredHealth, { assessAtWindowEnd: true });
  const newerOperation = review(laterHealth);
  const failed = verifyTransitionCoverage(failedReport, failedHealth, scope, Date.now(), businessCriteria).readiness;
  assert.deepEqual(pending.criteria, businessCriteria);
  if (sourceRevision) {
    for (const document of [failedHealth, pendingHealth, recoveredHealth, laterHealth]) {
      const { payload } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
      assert.equal(payload.coordinatorBuild?.sourceRevision, sourceRevision, 'Evidence was signed by a different build');
    }
  }
  for (const checkpoint of [pending, recovered, historical, newerOperation]) {
    assert.deepEqual(checkpoint.aggregate, { attempts: 3, successfulAcceptedAttempts: 3, adoptionPercent: 100, meetsTarget: true });
    const control = checkpoint.cohorts.find(cohort => cohort.observer === 'storefront');
    assert.equal(control.applicationOutcome, 'passed');
    assert.deepEqual(control.reasons, []);
  }
  for (const checkpoint of [pending, historical, newerOperation]) {
    assert.equal(checkpoint.status, 'hold');
    assert.deepEqual(checkpoint.cohorts.find(cohort => cohort.observer === 'settlement').reasons, ['application-outcome-unverified']);
  }
  assert.equal(recovered.status, 'meets-criteria');
  assert.equal(recovered.cohorts.find(cohort => cohort.observer === 'settlement').applicationOutcome, 'passed');
  assert.equal(failed.aggregate.adoptionPercent, 100);
  assert.equal(failed.status, 'hold');
  assert.deepEqual(failed.cohorts.find(cohort => cohort.observer === 'settlement').reasons, ['application-outcome-failed']);
  if (expectedOutcomeProvenance) assert.ok(provenanceApproval, 'Missing signed transition outcome provenance approval');
  let outcomeProvenance;
  if (provenanceApproval) {
    const strict = review(recoveredHealth, undefined, provenanceApproval);
    assert.equal(strict.criteria.outcomeProvenance, 'application');
    assert.deepEqual(strict.aggregate, recovered.aggregate);
    const observed = expectedOutcomeProvenance ?? 'application';
    const matched = observed === strict.criteria.outcomeProvenance;
    assert.equal(strict.status, matched ? 'meets-criteria' : 'hold');
    for (const cohort of strict.cohorts) {
      assert.equal(cohort.latestAccepted, true);
      assert.equal(cohort.applicationOutcomeProvenance, observed);
      assert.equal(cohort.applicationOutcome, matched ? 'passed' : 'provenance-mismatch');
      assert.deepEqual(cohort.reasons, matched ? [] : ['application-outcome-provenance-mismatch']);
    }
    outcomeProvenance = { required: strict.criteria.outcomeProvenance, observed, status: strict.status };
  }
  return { heldWithoutAcknowledgment: true, heldOnSignedFailure: true, verifiedSameOperation: true, historicalHoldPreserved: true,
    ...(outcomeProvenance && { outcomeProvenance }) };
}

const latestCriteria = { ...businessCriteria, schemaVersion: 3, minimumAdoptionPercent: 60,
  acceptedSelections: [...selections.successor, ...selections.hybrid], requireLatestAcceptedSelection: true };

export async function captureLatestTransition(context) {
  const { scope, binding: { workflow, version, policy }, monitoringSince, approver, io, evidenceClass } = context;
  const started = Date.now();
  const from = new Date(started).toISOString();
  const { observe, outcome, input } = businessTransitionOperations(context, from);
  const cutoffs = [1, 2, 3].map(offset => started + offset * 4000);
  const approvals = cutoffs.map(cutoff => approveTransitionCriteria({ schemaVersion: 1, evidenceClass, workflow, version, policy,
    monitoringSince, from, to: new Date(cutoff).toISOString(), selections, criteria: latestCriteria }, scope, approver, started));
  async function checkpoint(index) {
    const cutoff = cutoffs[index];
    assert.ok(Date.now() < cutoff, 'Collect the latest selection before the approved cutoff');
    await delay(cutoff - Date.now() + 20);
    return { approval: approvals[index], report: await io.transition({ ...input, to: new Date(cutoff).toISOString() }),
      health: await io.health() };
  }

  const previousGroup = tls.DEFAULT_ECDH_CURVE;
  async function negotiate(vantage, group, label) {
    tls.DEFAULT_ECDH_CURVE = group;
    return observe(vantage, label);
  }

  try {
    await outcome(await negotiate('storefront', hybridGroup, 'control-hybrid'), 'passed');
    await outcome(await negotiate('settlement', 'MLKEM768', 'settlement-successor'), 'passed');
    await outcome(await negotiate('settlement', hybridGroup, 'settlement-hybrid'), 'passed');
    const initial = await checkpoint(0);
    await outcome(await negotiate('settlement', 'X25519', 'settlement-regressed'), 'passed');
    const regressed = await checkpoint(1);
    await io.captureImpactLookups?.('regressed');
    const order = await negotiate('settlement', hybridGroup, 'settlement-restored');
    const pending = await checkpoint(2);
    await outcome(order, 'passed');
    return { initial, regressed, pending, restoredHealth: await io.health() };
  } finally {
    tls.DEFAULT_ECDH_CURVE = previousGroup;
  }
}

export function verifyLatestTransition(packet, scope, { evidenceClass, sourceRevision }) {
  requireShape(packet, ['initial', 'regressed', 'pending', 'restoredHealth']);
  function review(checkpoint, health = checkpoint.health, options) {
    requireShape(checkpoint, ['approval', 'report', 'health']);
    const result = verifyApprovedTransitionCoverage(checkpoint.report, health, checkpoint.approval, scope, Date.now(), options);
    assert.equal(result.approval.evidenceClass, evidenceClass);
    assert.deepEqual(result.readiness.criteria, latestCriteria);
    for (const [document, kind] of [[checkpoint.report, 'trust-transition'], [health, 'workflow-health']]) {
      const { payload } = openSignedEnvelope(document, kind, [scope.coordinator]);
      assert.equal(payload.coordinatorBuild?.sourceRevision, sourceRevision);
    }
    return result;
  }
  const initial = review(packet.initial);
  const regressed = review(packet.regressed);
  const pending = review(packet.pending);
  const restored = review(packet.pending, packet.restoredHealth);
  const originalCutoff = review(packet.regressed, packet.restoredHealth, { assessAtWindowEnd: true });
  const pendingCutoff = review(packet.pending, packet.restoredHealth, { assessAtWindowEnd: true });
  for (const result of [regressed, pending, restored]) {
    for (const key of ['targetSha256', 'workflow', 'workflowRevision', 'monitoringSince', 'policy', 'from']) {
      assert.equal(result[key], initial[key], 'Latest selection checkpoints differ from the approved monitoring scope');
    }
  }
  assert.ok(initial.to < regressed.to && regressed.to < pending.to);
  for (const [result, attempts, accepted] of [[initial, 3, 3], [regressed, 4, 3], [pending, 5, 4], [restored, 5, 4]]) {
    assert.equal(result.readiness.cohorts.length, 2);
    assert.deepEqual(result.readiness.aggregate, { attempts, successfulAcceptedAttempts: accepted,
      adoptionPercent: accepted * 100 / attempts, meetsTarget: true });
    const control = result.readiness.cohorts.find(row => row.observer === 'storefront');
    assert.equal(control.latestAccepted, true);
    assert.deepEqual(control.reasons, []);
  }
  assert.equal(initial.readiness.status, 'meets-criteria');
  assert.equal(regressed.readiness.status, 'hold');
  assert.deepEqual(regressed.totals, { attempts: 4, legacy: 1, successor: 1, hybrid: 2, other: 0, unknown: 0,
    succeeded: 4, failed: 0, inconclusive: 0 });
  const settlement = result => result.readiness.cohorts.find(row => row.observer === 'settlement');
  assert.equal(settlement(regressed).latestAccepted, false);
  assert.equal(settlement(regressed).meetsTarget, true);
  assert.ok(settlement(regressed).reasons.includes('latest-observation-not-accepted'));
  assert.equal(regressed.readiness.workflowHealthStatus, 'healthy');
  const { payload: regressedHealth } = openSignedEnvelope(packet.regressed.health, 'workflow-health', [scope.coordinator]);
  const legacy = pathChecks(regressedHealth.paths.find(item => item.path.id === settlement(regressed).path))
    .find(check => check.vantage === 'settlement');
  assert.equal(legacy.transport.keyExchange.toLowerCase(), selections.legacy[0]);
  assert.equal(legacy.outcome?.status, 'passed');
  for (const result of [pending, pendingCutoff]) {
    assert.equal(result.readiness.status, 'hold');
    assert.equal(settlement(result).latestAccepted, true);
    assert.deepEqual(settlement(result).reasons, ['application-outcome-unverified']);
  }
  assert.equal(restored.readiness.status, 'meets-criteria');
  assert.equal(settlement(restored).applicationOutcome, 'passed');
  assert.equal(originalCutoff.readiness.status, 'hold');
  assert.equal(settlement(originalCutoff).latestAccepted, false);
  return { legacySelectionHeld: true, legacyApplicationPassed: true, restoredSelectionHeldUntilAcknowledged: true,
    restoredCriteriaMet: true, historicalRegressionHeld: true, adoptionAtRegression: regressed.readiness.aggregate.adoptionPercent,
    coverageAtRegression: regressed.observerCoverage };
}
