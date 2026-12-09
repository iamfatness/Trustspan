import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import tls from 'node:tls';
import { digest, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage, verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';

export const hybridGroup = 'X25519MLKEM768';
export const transitionResponse = 'Checkout request accepted';
export const businessOutcomeRule = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const purpose = 'tls-key-establishment';
const selections = { legacy: ['x25519'], successor: ['mlkem768'], hybrid: [hybridGroup.toLowerCase()] };
export const businessCriteria = { schemaVersion: 2, purpose, minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 1,
  acceptedSelections: selections.hybrid, requireApplicationOutcome: true };

export async function captureBusinessTransition({ scope, binding, monitoringSince, approver, application, observerFiles,
  endpoint, caFile, io, evidenceClass, windowMs = 6000 }) {
  const { workflow, version, policy } = binding;
  const started = Date.now();
  const from = new Date(started).toISOString();
  const cutoff = started + windowMs;
  const to = new Date(cutoff).toISOString();
  const approval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass, workflow, version, policy,
    monitoringSince, from, to, selections, criteria: businessCriteria }, scope, approver, started);
  const previousGroup = tls.DEFAULT_ECDH_CURVE;
  async function observe(vantage, order) {
    await delay(2);
    const request = { ...binding, vantage, operationSha256: hash({ order, vantage, version, from }) };
    const probe = await runTrustProbe({ ...request, signingKeyFile: observerFiles[vantage], url: endpoint, expectedStatus: 200,
      expectedBodySha256: digest(transitionResponse), caFile, disallowedIdentities: [] });
    await io.probe(probe);
    return request;
  }
  const outcome = (request, result) => io.outcome(signWorkflowOutcome({ ...request, ...businessOutcomeRule,
    eventSha256: hash({ order: request.operationSha256, result }), observedAt: new Date().toISOString(), result }, application));
  const input = { workflow, purpose, policy, lane: 'live', from, selections, includeReceipts: true };
  try {
    tls.DEFAULT_ECDH_CURVE = hybridGroup;
    await outcome(await observe('storefront', 'control-order'), 'passed');
    await outcome(await observe('settlement', 'failed-order'), 'failed');
    const failedReport = await io.transition({ ...input, to: null });
    const failedHealth = await io.health();
    const pending = await observe('settlement', 'pending-order');
    assert.ok(Date.now() < cutoff, 'Collect the settlement probes before the approved cutoff');
    await delay(cutoff - Date.now() + 20);
    const report = await io.transition({ ...input, to });
    const pendingHealth = await io.health();
    await outcome(pending, 'passed');
    const recoveredHealth = await io.health();
    await outcome(await observe('settlement', 'later-order'), 'passed');
    const laterHealth = await io.health();
    return { approval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth };
  } finally {
    tls.DEFAULT_ECDH_CURVE = previousGroup;
  }
}

export function verifyBusinessTransition(packet, scope, { evidenceClass = 'fixture', sourceRevision } = {}) {
  const { approval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth } = packet;
  const review = (health, options) => {
    const result = verifyApprovedTransitionCoverage(report, health, approval, scope, Date.now(), options);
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
  return { heldWithoutAcknowledgment: true, heldOnSignedFailure: true, verifiedSameOperation: true, historicalHoldPreserved: true };
}
