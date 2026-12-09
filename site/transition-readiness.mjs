import assert from 'node:assert/strict';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { openTransitionApproval, verifyApprovedTransitionCoverage, verifyTransitionCoverage } from '../src/trust-transition-coverage.mjs';

export function transitionReadinessFixture({ verification, evidence }) {
  const scope = verificationScope(verification);
  const { payload, signer } = openSignedEnvelope(evidence, 'negotiated-tls-transition', [scope.coordinator]);
  assert.equal(signer, '5a2fbfb5b55cd46a6fcbce645a10eb6da44718527c4bbbcd234ed6ad52a740e8');
  assert.equal(payload.sourceRevision, '0312b3316f0653b4a48f6f69be7c133bba63a07e');
  assert.equal(payload.evidenceClass, 'fixture');
  const { approval, report, failedReport, failedHealth, pendingHealth, recoveredHealth, laterHealth } = payload.businessTransition;
  const { payload: plan } = openTransitionApproval(approval, scope);
  assert.equal(plan.evidenceClass, 'fixture');
  const review = (health, options) => verifyApprovedTransitionCoverage(report, health, approval, scope, Date.now(), options).readiness;
  const checkpoints = {
    failed: verifyTransitionCoverage(failedReport, failedHealth, scope, Date.now(), plan.criteria).readiness,
    pending: review(pendingHealth),
    recovered: review(recoveredHealth),
    cutoff: review(recoveredHealth, { assessAtWindowEnd: true }),
    differentOrder: review(laterHealth),
  };
  return {
    evidenceClass: plan.evidenceClass, workflow: plan.workflow, sourceRevision: payload.sourceRevision,
    window: { from: plan.from, to: plan.to }, checkpoints,
  };
}
