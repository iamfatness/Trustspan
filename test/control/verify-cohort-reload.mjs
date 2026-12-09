import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, requireShape } from '../../src/release-state.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, revision, ...extra] = process.argv.slice(2);
assert.ok(file && !extra.length, 'Usage: node test/control/verify-cohort-reload.mjs evidence.json source-commit');
assert.match(revision, gitCommit);
const packet = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(packet.verification);
const { payload } = openSignedEnvelope(packet.evidence, 'pinned-consumer-cohort-reload', [scope.coordinator]);
requireShape(payload, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'plan', 'awaitingReload', 'failed',
  'pending', 'completed', 'differentOrder', 'expiredHealth',
  ...['unknownConsumer', 'unknownOnlyImpact', 'graphImpact'].filter(field => Object.hasOwn(payload, field))]);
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
assert.equal(waiting.consumerReadiness, 'held');
assert.equal(waiting.reloadMs, null);
assert.ok(waiting.consumerProgress.filter(row => row.id !== unknownConsumer)
  .every(row => row.after.status === 'previous-material-observed'));
assert.deepEqual(results.map(row => row.consumerReadiness), ['held', 'held', unknownConsumer ? 'held' : 'verified', 'held']);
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
const { payload: { at: expiredAt } } = openSignedEnvelope(expiredHealth, 'workflow-health', [scope.coordinator]);
const expired = verifyReloadReview(plan, { ...pending, workflowHealth: expiredHealth }, scope, Math.max(Date.now(), Date.parse(expiredAt)));
assert.equal(expired.consumerReadiness, 'held');
assert.ok(expired.consumerProgress.every(row => row.after.applicationOutcome.status === 'unverified'));
if (payload.unknownOnlyImpact) {
  const coverage = verifyTrustExport(payload.unknownOnlyImpact, 'trust-impact', scope);
  assert.equal(coverage.workflows, 0);
  assert.equal(coverage.unknownConsumerCoverage, 1);
  assert.equal(verifyTrustExport(pending.afterImpact, 'trust-impact', scope).unknownConsumerCoverage, 1);
}
if (payload.graphImpact) {
  const coverage = verifyTrustExport(payload.graphImpact, 'trust-target-graph-impact', scope);
  assert.equal(coverage.matched, 1);
  const gap = coverage.coverageWorkflows.find(row => row.workflow === 'returns').gaps[0];
  assert.equal(gap.consumer.id, 'returns-pin');
  assert.equal(gap.owner.id, 'returns-team');
}
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision: revision, workflow: plan.workflow,
  cohorts: results[2].consumerProgress.map(row => ({ consumer: row.id, supportGroup: row.supportGroup,
    replacementTiming: row.after.replacementTiming, applicationOutcome: row.after.applicationOutcome })),
  heldBeforeLoad: true, heldOnFailure: true, heldWhilePending: true, heldAfterExpiry: true,
  rejectedDifferentOrder: true, readiness: results[2].consumerReadiness,
  ...(unknownConsumer && { heldForUnknownConsumer: unknownConsumer }),
  ...(payload.unknownOnlyImpact && { unknownImpactCoverageVerified: true }),
  ...(payload.graphImpact && { unmatchedWorkflowCoverageVerified: true }) }));
