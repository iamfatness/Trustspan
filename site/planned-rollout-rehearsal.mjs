import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { evidenceKeyId, openSignedEnvelope } from '../src/operator-evidence.mjs';
import { replay, verificationScope } from '../src/release-journal.mjs';
import { requireShape } from '../src/release-state.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const sourceRevision = 'e7d29181735aa300d42f33eceac8c036d21bffd6';
const targets = ['rotation-east', 'rotation-west'];
const signers = ['7ded779c22ac80d48fb725abe4a4da95b8cc8f388c2d0431f75a6c57e58f078a',
  '447afe30c91c09c2f5cd48a4f0a48d6030253d6b6635ebb754ec407999f820d1'];

export function plannedRolloutRehearsal(packet) {
  requireShape(packet, ['schemaVersion', 'evidenceClass', 'sourceRevision', 'verification', 'checkpoints']);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.evidenceClass, 'fixture');
  assert.equal(packet.sourceRevision, sourceRevision);
  const scopes = packet.verification.map(verificationScope);
  assert.deepEqual(scopes.map(scope => scope.selected.targetId), targets);
  assert.deepEqual(scopes.map(scope => evidenceKeyId(scope.coordinator)), signers);
  const waveScopes = new Map(scopes.map(scope => [scope.selected.targetId, scope]));
  requireShape(packet.checkpoints, ['queued', 'wrongOrder', 'completed']);
  const checkpoints = {};
  const rollouts = [];
  for (const name of ['queued', 'wrongOrder', 'completed']) {
    const evidence = packet.checkpoints[name];
    const review = verifyTrustExport(evidence, 'trust-rollout', scopes[0], waveScopes);
    const { payload: rollout } = openSignedEnvelope(evidence, 'trust-rollout', [scopes[0].coordinator]);
    assert.ok(rollout.requireConsumerOutcomes && !rollout.emergency);
    assert.deepEqual(rollout.waves.map(wave => wave.target), targets);
    for (const [releases, waves] of [[rollout.releaseExports, rollout.waves], [rollout.recoveryExports, rollout.recoveries ?? []]]) {
      releases.forEach((release, index) => {
        const scope = waveScopes.get(waves[index].target);
        assert.equal(replay(release.events, scope).state.proposal.sourceCommit, sourceRevision);
      });
    }
    rollouts.push(rollout.id);
    checkpoints[name] = review;
  }
  assert.equal(new Set(rollouts).size, 1);
  const { queued, wrongOrder, completed } = checkpoints;
  assert.ok(queued.at < wrongOrder.at && wrongOrder.at < completed.at);
  assert.equal(queued.hold.gate, 'dispatch');
  assert.equal(wrongOrder.hold.gate, 'completion');
  assert.equal(completed.status, 'verified');
  assert.equal(completed.retired, true);
  assert.equal(completed.waveTargetsVerified, targets.length);
  assert.deepEqual(completed.dispatchHoldHistory[0], queued.dispatchHoldHistory[0]);
  assert.equal(wrongOrder.completionHoldHistory.length, 1);
  assert.equal(completed.completionHoldHistory.length, 2);
  const [wrongOrderHold, earlyReceiptHold] = completed.completionHoldHistory;
  assert.deepEqual(wrongOrderHold, wrongOrder.completionHoldHistory[0]);
  assert.equal(wrongOrderHold.proofSha256, wrongOrder.hold.proofSha256);
  assert.ok(wrongOrder.at < earlyReceiptHold.at && earlyReceiptHold.at < completed.at);
  assert.ok(earlyReceiptHold.unresolvedConsumers.some(consumer => consumer.receiptHold?.code === 'probe-receipt-outside-window'));
  return { sourceRevision, evidenceClass: packet.evidenceClass, checkpoints };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    assert.equal(process.argv.length, 3, 'Usage: node site/planned-rollout-rehearsal.mjs planned-rollout-review.json');
    const packet = JSON.parse(readFileSync(process.argv[2], 'utf8'));
    console.log(JSON.stringify(plannedRolloutRehearsal(packet)));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
