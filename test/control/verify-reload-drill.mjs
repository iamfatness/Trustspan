import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...extra] = process.argv.slice(2);
assert.ok(file && !extra.length, 'Usage: node test/control/verify-reload-drill.mjs evidence.json source-commit');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signedPayload = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const drill = signedPayload(evidence, 'process-reload-drill');
assert.equal(drill.schemaVersion, 1);
assert.equal(drill.evidenceClass, 'fixture');
assert.equal(drill.sourceRevision, sourceRevision);
assert.equal(drill.process, 'Linux Node.js loopback mTLS checkout');
assert.match(drill.oldDigest, /^[a-f0-9]{64}$/);
assert.match(drill.newDigest, /^[a-f0-9]{64}$/);
assert.notEqual(drill.oldDigest, drill.newDigest);

const expectedStates = [
  ['awaitingLoad', 'loaded-different-digest', drill.oldDigest, drill.oldDigest],
  ['awaitingUse', 'exercised-different-digest', drill.newDigest, drill.oldDigest],
  ['ready', 'ready', drill.newDigest, drill.newDigest],
  ['lostCollector', 'loaded-unknown', null, null],
];
let previous;
const observations = expectedStates.map(([name, status, loaded, exercised]) => {
  const document = drill.states[name];
  assert.equal(verifyTrustExport(document, 'trust-consumer-report', scope).ready, name === 'ready' ? 1 : 0);
  const state = signedPayload(document, 'trust-consumer-report');
  assert.equal(state.workflow, drill.workflow);
  assert.equal(state.version, drill.version);
  assert.equal(state.policy, drill.policy);
  assert.equal(state.consumers.length, 2);
  const consumer = state.consumers.find(row => row.rule.id === drill.consumer);
  const partner = state.consumers.find(row => row.rule.id === drill.partner);
  assert.equal(consumer.rule.refresh, 'manual');
  assert.ok(consumer.rule.vantage);
  assert.equal(partner.rule.runtime, null);
  assert.equal(partner.stages.exercised.status, 'source-unenrolled');
  assert.equal(consumer.status, status);
  assert.equal(consumer.stages.issued.event.digest, drill.newDigest);
  assert.equal(consumer.stages.distributed.event.digest, drill.newDigest);
  assert.equal(consumer.stages.loaded.event.digest, loaded);
  assert.equal(consumer.stages.exercised.event.digest, exercised);
  if (previous) {
    assert.ok(previous.at <= state.at);
    assert.equal(previous.since, state.since);
    assert.equal(previous.maxAgeSeconds, state.maxAgeSeconds);
    assert.deepEqual(previous.paths, state.paths);
    assert.deepEqual(previous.consumers.map(row => row.rule), state.consumers.map(row => row.rule));
  }
  previous = state;
  return { state, consumer, partner };
});

const [awaitingLoad, awaitingUse, ready, lostCollector] = observations;
assert.ok(Date.parse(lostCollector.consumer.stages.loaded.event.observedAt) >
  Date.parse(ready.consumer.stages.loaded.event.observedAt));
for (const [name, checkpoint, expectedMatches] of [
  ['before', awaitingLoad, [awaitingLoad.consumer.rule.path, awaitingLoad.partner.rule.path]],
  ['after', ready, [ready.partner.rule.path]],
]) {
  const document = drill.impact[name];
  assert.equal(verifyTrustExport(document, 'trust-impact', scope).consumerObserved ?? 0, name === 'before' ? 1 : 0);
  const impact = signedPayload(document, 'trust-impact');
  assert.equal(impact.subject.kind, 'consumer-digest');
  assert.equal(impact.subject.id, drill.oldDigest);
  assert.ok(impact.at >= checkpoint.state.at && impact.at <= (name === 'before' ? awaitingUse.state.at : lostCollector.state.at));
  const [workflow] = impact.workflows;
  assert.equal(impact.workflows.length, 1);
  assert.equal(workflow.workflow, drill.workflow);
  assert.equal(workflow.version, drill.version);
  assert.deepEqual(workflow.matches.map(match => match.path.id).sort(), [...expectedMatches].sort());
  const partner = workflow.matches.find(match => match.path.id === checkpoint.partner.rule.path);
  assert.equal(partner.confidence, 'potential');
  assert.equal(partner.owner.id, 'partner-support');
  assert.equal(partner.consumerAssociations[0].use, 'source-unenrolled');
  assert.ok(impact.gaps.some(gap => gap.path.id === partner.path.id));
  if (name === 'before') {
    const local = workflow.matches.find(match => match.path.id === checkpoint.consumer.rule.path);
    assert.equal(local.owner.id, 'payments-support');
    assert.equal(local.confidence, 'consumer-observed');
  }
}

const review = verifyReloadReview({ schemaVersion: 1, workflow: drill.workflow, version: drill.version,
  policy: drill.policy, consumer: drill.consumer, previousDigest: drill.oldDigest, replacementDigest: drill.newDigest,
}, { before: drill.states.awaitingLoad, after: drill.states.ready, beforeImpact: drill.impact.before, afterImpact: drill.impact.after }, scope);
assert.deepEqual(review.remainingImpact.map(item => [item.path, item.supportGroup, item.confidence]),
  [[ready.partner.rule.path, 'partner-support', 'potential']]);
assert.ok(review.remainingGaps.some(item => item.path === ready.partner.rule.path));
console.log(JSON.stringify({
  evidenceClass: drill.evidenceClass, sourceRevision, workflow: drill.workflow, version: drill.version,
  observer: ready.consumer.rule.vantage, freshnessSeconds: ready.state.maxAgeSeconds, sampledConsumers: 2, reloads: 1,
  distributionMs: review.distributionMs, reloadMs: review.reloadMs, firstUseMs: review.firstUseMs,
  partnerRuntimeUnknown: true, readinessClearedOnCollectorLoss: true,
}));
