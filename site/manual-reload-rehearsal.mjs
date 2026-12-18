import assert from 'node:assert/strict';
import { evidenceKeyId } from '../src/operator-evidence.mjs';
import { accessSessionKind } from '../src/release-identity.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyCurrentConsumerReview } from '../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

export function manualReloadRehearsal(packet) {
  const scope = verificationScope(packet.verification);
  assert.equal(evidenceKeyId(scope.coordinator), '677826f2f5c75f456fdf92b17d752d2452d80fb9c33a683251773a78d88d2456');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(scope.selected.environment, 'staging');
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild.sourceRevision, '1dc1cb7d25948f26fcfb9c0a391dce32b68a1cc7');
  const names = ['waiting', 'earlyProbe', 'differentLeaf', 'recovered'];
  const checkpoints = Object.fromEntries(names.map(name => {
    const review = verifyCurrentConsumerReview(packet.currentReviews[name], scope);
    assert.deepEqual(review.coordinatorBuild, session.coordinatorBuild);
    assert.equal(review.workflow, packet.plan.workflow);
    assert.equal(review.consumers.length, 1);
    const consumer = review.consumers[0];
    assert.equal(consumer.id, packet.plan.consumer);
    const { stageStatus, supportGroup, timing, applicationOutcome } = consumer;
    return [name, { at: review.at, stageStatus, supportGroup, timing, outcome: applicationOutcome.status, reason: applicationOutcome.reason }];
  }));
  return {
    evidenceClass: 'owned-staging', workflow: packet.plan.workflow, consumer: packet.plan.consumer,
    sourceRevision: session.coordinatorBuild.sourceRevision, checkpoints,
  };
}
