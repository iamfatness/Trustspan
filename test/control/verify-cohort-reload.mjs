import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, requireShape } from '../../src/release-state.mjs';
import { verifyCurrentConsumerReview, verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, revision, ...requirements] = process.argv.slice(2);
assert.ok(file && requirements.every(flag => ['--require-reload-receipts', '--require-first-use-order', '--require-consumer-enrollment'].includes(flag)),
  'Usage: node test/control/verify-cohort-reload.mjs evidence.json source-commit [--require-reload-receipts] [--require-first-use-order] [--require-consumer-enrollment]');
assert.match(revision, gitCommit);
const packet = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(packet.verification);
const { payload } = openSignedEnvelope(packet.evidence, 'pinned-consumer-cohort-reload', [scope.coordinator]);
requireShape(payload, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'plan', 'awaitingReload', 'failed',
  'pending', 'completed', 'differentOrder', 'expiredHealth',
  ...['unknownConsumer', 'unknownOnlyImpact', 'impactWithoutUnknownCoverage', 'graphImpact', 'unknownReceipt', 'receiptRecovery', 'lateUse',
    'missingConsumerEvidence']
    .filter(field => Object.hasOwn(payload, field))]);
assert.equal(payload.sourceRevision, revision);
assert.equal(payload.evidenceClass, 'fixture');
const { plan, awaitingReload, failed, pending, completed, differentOrder, expiredHealth, unknownConsumer } = payload;
if (unknownConsumer !== undefined) assert.equal(unknownConsumer, 'external-pin');
assert.equal(plan.schemaVersion, 2);
assert.deepEqual(failed.before, pending.before);
assert.deepEqual(failed.beforeImpact, pending.beforeImpact);
const cases = [failed, pending, { ...pending, workflowHealth: completed }, { ...pending, workflowHealth: differentOrder }];
const results = cases.map(evidence => verifyReloadReview(plan, evidence, scope));
const waiting = verifyReloadReview(plan, awaitingReload, scope);
const enrollment = results[2].consumerEnrollment;
if (requirements.includes('--require-consumer-enrollment')) {
  assert.equal(enrollment, 'verified', 'Current cohort fixtures require consumer enrollment bound to workflow health');
  if (unknownConsumer) assert.ok(payload.missingConsumerEvidence, 'Current Unknown predecessor fixture requires the missing-consumer replay');
}
if (payload.missingConsumerEvidence) {
  const { reload, current } = payload.missingConsumerEvidence;
  assert.equal(verifyTrustExport(reload.after, 'trust-consumer-report', scope).consumers, 2);
  assert.throws(() => verifyReloadReview(plan, reload, scope), /Consumer enrollment differs from signed workflow health/);
  assert.throws(() => verifyCurrentConsumerReview(current, scope), /Consumer enrollment differs from signed workflow health/);
}
assert.equal(waiting.consumerReadiness, 'held');
assert.equal(waiting.reloadMs, null);
assert.ok(waiting.consumerProgress.filter(row => row.id !== unknownConsumer)
  .every(row => row.after.status === 'previous-material-observed'));
assert.deepEqual(results.map(row => row.consumerReadiness),
  ['held', 'held', !unknownConsumer && enrollment === 'verified' ? 'verified' : 'held', 'held']);
const primary = result => result.consumerProgress.find(row => row.id === 'application-pin');
const settlement = result => result.consumerProgress.find(row => row.id === 'settlement-pin');
for (const result of results) {
  assert.equal(result.consumerProgress.length, unknownConsumer ? 3 : 2);
  if (unknownConsumer) {
    const row = result.consumerProgress.find(item => item.id === unknownConsumer);
    assert.equal(row.previousImpact, 'unknown');
    assert.equal(row.after.status, 'runtime-unknown');
    assert.equal(row.after.applicationOutcome.status, 'unverified');
    assert.equal(row.supportGroup, 'external');
  }
  assert.equal(primary(result).after.applicationOutcome.status, 'passed');
  assert.equal(primary(result).after.status, 'replacement-verified');
  assert.equal(settlement(result).after.status, 'replacement-verified');
  assert.equal(primary(result).supportGroup, 'frontline');
  assert.equal(settlement(result).supportGroup, 'settlement');
}
const outcomes = results.map(result => settlement(result).after.applicationOutcome);
assert.deepEqual(outcomes.map(row => row.status), ['failed', 'unverified', 'passed', 'unverified']);
assert.notEqual(outcomes[0].proof.operationSha256, outcomes[2].proof.operationSha256);
assert.match(outcomes[3].reason, /different operation/);
const hasReceiptHold = Object.hasOwn(payload, 'unknownReceipt');
if (requirements.includes('--require-reload-receipts')) assert.ok(hasReceiptHold, 'Current cohort fixtures require the signed receipt hold');
if (hasReceiptHold) {
  const held = verifyReloadReview(plan, { ...pending, workflowHealth: payload.unknownReceipt }, scope);
  const recovered = verifyReloadReview(plan, payload.receiptRecovery, scope);
  assert.ok(held.requireReceiptTiming && recovered.requireReceiptTiming);
  assert.equal(held.consumerReadiness, 'held');
  assert.equal(settlement(held).after.status, 'replacement-verified');
  assert.equal(settlement(held).supportGroup, 'settlement');
  const { receiptHold } = settlement(held).after.applicationOutcome;
  assert.equal(receiptHold.code, 'probe-receipt-time-unknown');
  assert.equal(receiptHold.operationSha256, outcomes[2].proof.operationSha256);
  assert.equal(receiptHold.applicationReceivedAt, outcomes[2].proof.applicationReceivedAt);
  assert.equal(receiptHold.probeReceivedAt, null);
  assert.equal(primary(held).after.applicationOutcome.status, 'passed');
  assert.equal(recovered.consumerReadiness, !unknownConsumer && recovered.consumerEnrollment === 'verified' ? 'verified' : 'held');
  const retry = settlement(recovered).after.applicationOutcome;
  assert.equal(retry.status, 'passed');
  assert.notEqual(retry.proof.operationSha256, receiptHold.operationSha256);
  assert.ok(retry.proof.probeReceivedAt > held.assessedAt && retry.proof.applicationReceivedAt > held.assessedAt);
}
if (requirements.includes('--require-first-use-order')) assert.ok(payload.lateUse, 'Current cohort fixtures require a late first-use receipt');
if (payload.lateUse) {
  const afterReceipt = verifyReloadReview(plan, payload.lateUse, scope);
  const beforeReceipt = verifyReloadReview(plan, payload.receiptRecovery, scope);
  const before = openSignedEnvelope(payload.receiptRecovery.after, 'trust-consumer-report', [scope.coordinator]).payload;
  const after = openSignedEnvelope(payload.lateUse.after, 'trust-consumer-report', [scope.coordinator]).payload;
  const row = report => report.consumers.find(item => item.rule.id === 'settlement-pin');
  const earlier = row(after).firstUse;
  assert.equal(after.firstUseOrder, 'state-time');
  assert.ok(earlier.event.observedAt > row(before).firstUse.event.observedAt);
  assert.ok(earlier.event.observedAt <= before.at && earlier.receivedAt > before.at && earlier.receivedAt <= after.at);
  const old = settlement(beforeReceipt).after;
  const updated = settlement(afterReceipt).after;
  assert.equal(updated.replacementTiming.firstExercisedAt, earlier.event.stateAt);
  assert.ok(updated.replacementTiming.firstUseMs < old.replacementTiming.firstUseMs);
  assert.equal(updated.replacementTiming.exercisedAt, old.replacementTiming.exercisedAt);
  assert.deepEqual(updated.applicationOutcome, old.applicationOutcome);
  assert.equal(afterReceipt.consumerReadiness, beforeReceipt.consumerReadiness);
}
const { payload: { at: expiredAt } } = openSignedEnvelope(expiredHealth, 'workflow-health', [scope.coordinator]);
const expired = verifyReloadReview(plan, { ...pending, workflowHealth: expiredHealth }, scope, Math.max(Date.now(), Date.parse(expiredAt)));
assert.equal(expired.consumerReadiness, 'held');
assert.ok(expired.consumerProgress.every(row => row.after.applicationOutcome.status === 'unverified'));
if (payload.impactWithoutUnknownCoverage) {
  assert.equal(verifyTrustExport(payload.impactWithoutUnknownCoverage, 'trust-impact', scope).unknownConsumerCoverage, undefined);
  assert.throws(() => verifyReloadReview(plan, { ...pending, afterImpact: payload.impactWithoutUnknownCoverage }, scope),
    /Impact omitted Unknown coverage for the signed consumer external-pin/);
  const gap = results[1].remainingGaps.find(item => item.consumer?.id === unknownConsumer);
  assert.ok(gap && gap.path === gap.consumer.path && gap.observer === gap.consumer.observer && gap.supportGroup === 'external');
}
if (payload.unknownOnlyImpact) {
  const coverage = verifyTrustExport(payload.unknownOnlyImpact, 'trust-impact', scope);
  assert.equal(coverage.workflows, 0);
  assert.equal(coverage.unknownConsumerCoverage, 1);
  assert.equal(verifyTrustExport(pending.afterImpact, 'trust-impact', scope).unknownConsumerCoverage, 1);
}
let targetGraphBuild;
if (payload.graphImpact) {
  const coverage = verifyTrustExport(payload.graphImpact, 'trust-target-graph-impact', scope);
  targetGraphBuild = coverage.coordinatorBuild;
  assert.equal(coverage.matched, 1);
  const gap = coverage.coverageWorkflows.find(row => row.workflow === 'returns').gaps[0];
  assert.equal(gap.consumer.id, 'returns-pin');
  assert.equal(gap.owner.id, 'returns-team');
}
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision: revision, workflow: plan.workflow,
  cohorts: results[2].consumerProgress.map(row => ({ consumer: row.id, supportGroup: row.supportGroup,
    replacementTiming: row.after.replacementTiming, applicationOutcome: row.after.applicationOutcome })),
  heldBeforeLoad: true, heldOnFailure: true, heldWhilePending: true, heldAfterExpiry: true,
  rejectedDifferentOrder: true, readiness: results[2].consumerReadiness, consumerEnrollment: enrollment,
  ...(payload.missingConsumerEvidence && { missingConsumerRejected: true }),
  ...(hasReceiptHold && { heldOnUnknownProbeReceipt: true, freshOrderReceiptVerified: true }),
  ...(payload.lateUse && { delayedFirstUseVerified: true }),
  ...(unknownConsumer && { heldForUnknownConsumer: unknownConsumer }),
  ...(payload.unknownOnlyImpact && { unknownImpactCoverageVerified: true }),
  ...(payload.impactWithoutUnknownCoverage && { reloadImpactCoverageReconciled: true }),
  ...(payload.graphImpact && { unmatchedWorkflowCoverageVerified: true }),
  ...(targetGraphBuild && { targetGraphBuild }) }));
