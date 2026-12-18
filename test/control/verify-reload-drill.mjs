import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...flags] = process.argv.slice(2);
assert.ok(file && sourceRevision && flags.every(flag => ['--require-ca-impact', '--require-workflow-outcome', '--require-reload-receipts', '--require-cbom-bundles'].includes(flag)),
  'Usage: node test/control/verify-reload-drill.mjs evidence.json source-commit [--require-ca-impact] [--require-workflow-outcome] [--require-reload-receipts] [--require-cbom-bundles]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signedPayload = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const drill = signedPayload(evidence, 'process-reload-drill');
assert.equal(drill.schemaVersion, 1);
assert.equal(drill.evidenceClass, 'fixture');
assert.equal(drill.sourceRevision, sourceRevision);
if (flags.includes('--require-ca-impact')) assert.ok(drill.caGraph, 'Candidate reload evidence must include directed CA impact');
if (flags.includes('--require-cbom-bundles')) assert.ok(drill.cbomBundles, 'Candidate reload evidence must include bound workflow CBOM bundles');
if (flags.includes('--require-workflow-outcome')) assert.ok(drill.workflowHealth, 'Candidate reload evidence must include the signed workflow outcome');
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
if (drill.cbomBundles) {
  const states = [
    ['awaitingLoad', awaitingLoad, 2, 1], ['awaitingUse', awaitingUse, 3, 2], ['ready', ready, 2, 1], ['lostCollector', lostCollector, 1, 0],
  ];
  for (const [name, state, count, current] of states) {
    const packet = drill.cbomBundles[name];
    const review = verifyWorkflowCbomEvidence(packet, scope);
    const inventory = signedPayload(packet.inventory, 'trust-cbom');
    if (inventory.coordinatorBuild) assert.equal(inventory.coordinatorBuild.sourceRevision, sourceRevision);
    assert.equal(review.workflow, drill.workflow);
    assert.equal(review.workflowRevision, drill.version);
    assert.equal(review.policy, drill.policy);
    assert.ok(state.state.at <= review.at);
    const membership = review.consumerBundles;
    assert.equal(membership.verified, count);
    assert.equal(membership.current, current);
    assert.equal(membership.declaredOnly, 1);
    const expectedGaps = [
      { consumer: drill.partner, path: state.partner.rule.path, observer: null, load: 'source-unenrolled', use: 'source-unenrolled' },
      ...(name === 'lostCollector' ?
        [{ consumer: drill.consumer, path: state.consumer.rule.path, observer: state.consumer.rule.vantage, load: 'unknown', use: 'unknown' }] : []),
    ];
    assert.deepEqual(membership.gaps, expectedGaps);
  }
}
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

const plan = { schemaVersion: 1, workflow: drill.workflow, version: drill.version,
  policy: drill.policy, consumer: drill.consumer, previousDigest: drill.oldDigest, replacementDigest: drill.newDigest,
  requireWorkflowOutcome: flags.includes('--require-workflow-outcome') || flags.includes('--require-reload-receipts') };
const reviewEvidence = { before: drill.states.awaitingLoad, after: drill.states.ready, beforeImpact: drill.impact.before, afterImpact: drill.impact.after,
  ...(drill.workflowHealth && { workflowHealth: drill.workflowHealth }) };
const review = verifyReloadReview(plan, reviewEvidence, scope);
assert.deepEqual(review.remainingImpact.map(item => [item.path, item.supportGroup, item.confidence]),
  [[ready.partner.rule.path, 'partner-support', 'potential']]);
assert.ok(review.remainingGaps.some(item => item.path === ready.partner.rule.path));
if (drill.workflowHealth) {
  assert.equal(review.workflowOutcome.operationSha256, ready.consumer.stages.exercised.event.operationSha256);
  assert.equal(review.workflowOutcome.useSha256, hash(ready.consumer.stages.exercised.evidence));
}

if (flags.includes('--require-reload-receipts')) assert.ok(drill.unknownReceipt, 'Candidate reload evidence must include the signed receipt hold');
if (drill.unknownReceipt) {
  assert.equal(review.requireReceiptTiming, true);
  assert.ok(review.workflowOutcome.probeReceivedAt && review.workflowOutcome.applicationReceivedAt);
  const held = verifyReloadReview(plan, { ...reviewEvidence, workflowHealth: drill.unknownReceipt }, scope);
  assert.equal(held.consumerReadiness, 'held');
  assert.equal(held.workflowOutcome, undefined);
  assert.equal(held.consumerProgress.find(row => row.id === drill.consumer).after.status, 'replacement-verified');
  assert.equal(held.workflowOutcomeHold.receiptHold.code, 'probe-receipt-time-unknown');
  assert.equal(held.workflowOutcomeHold.receiptHold.operationSha256, review.workflowOutcome.operationSha256);
  assert.equal(held.workflowOutcomeHold.receiptHold.probeReceivedAt, null);
  assert.equal(held.workflowOutcomeHold.receiptHold.applicationReceivedAt, review.workflowOutcome.applicationReceivedAt);
}

if (drill.caGraph) {
  const phases = [
    ['before', awaitingLoad, 'confirmed', 'unknown', true],
    ['after', ready, 'unknown', 'unknown', false],
    ['replacement', ready, 'confirmed', null, true],
    ['stale', ready, 'unknown', null, true],
  ];
  let previousGraph;
  for (const [phase, checkpoint, local, external, hasLoadedProof] of phases) {
    const document = drill.caGraph[phase];
    const state = checkpoint.consumer.stages.loaded;
    const expiresAt = Date.parse(state.event.observedAt) + checkpoint.state.maxAgeSeconds * 1000;
    assert.equal(verifyTrustExport(document, 'trust-graph-impact', scope, new Map(), phase === 'stale' ? expiresAt : Date.now()).rootAffected, true);
    const record = signedPayload(document, 'trust-graph-impact');
    assert.equal(record.graph.workflow, drill.workflow);
    assert.equal(record.graph.version, drill.version);
    assert.equal(record.graph.policy, drill.policy);
    assert.equal(record.graph.truncated, false);
    assert.equal(record.input.action, 'revoke');
    assert.equal(record.input.direction, 'consumers');
    const { subject, matches } = record.result;
    assert.equal(subject.kind, 'certificate');
    const membership = phase === 'after' ? checkpoint.partner.rule.declaredBundle.members : state.event.bundleMembers;
    assert.ok(membership.includes(subject.ref));
    assert.ok(record.at >= checkpoint.state.at);
    if (previousGraph) {
      assert.ok(previousGraph.at <= record.at);
      if (phase !== 'replacement') assert.equal(previousGraph.result.subject.ref, subject.ref);
      else assert.notEqual(previousGraph.result.subject.ref, subject.ref);
    }
    previousGraph = record;
    const service = ref => matches.find(match => match.node.kind === 'service' && match.node.ref === ref);
    const checkout = service('checkout');
    const partner = service('settlement-partner');
    assert.equal(checkout?.confidence ?? null, local);
    assert.equal(partner?.confidence ?? null, external);
    if (checkout) assert.equal(checkout.owner.id, 'payments-support');
    if (partner) assert.equal(partner.owner.id, 'partner-support');
    assert.equal(matches.some(match => match.node.ref === drill.workflow + ':' + drill.consumer), phase !== 'after');
    const proof = record.graph.edges.find(edge => edge.to === subject.id && edge.sources.some(source =>
      source.kind === 'consumer' && source.reference === hash(state.evidence)));
    assert.equal(Boolean(proof), hasLoadedProof);
    if (phase === 'stale') assert.equal(Date.parse(record.at), expiresAt);
  }
}

console.log(JSON.stringify({
  evidenceClass: drill.evidenceClass, sourceRevision, workflow: drill.workflow, version: drill.version,
  observer: ready.consumer.rule.vantage, freshnessSeconds: ready.state.maxAgeSeconds, sampledConsumers: 2, reloads: 1,
  distributionMs: review.distributionMs, reloadMs: review.reloadMs, firstUseMs: review.firstUseMs,
  partnerRuntimeUnknown: true, readinessClearedOnCollectorLoss: true,
  ...(review.workflowOutcome && { workflowOutcome: review.workflowOutcome }),
  ...(drill.unknownReceipt && { heldOnUnknownProbeReceipt: true }),
  ...(drill.caGraph && { directedCaConsumersVerified: true }),
  ...(drill.cbomBundles && { consumerBundleReceiptsVerified: true }),
}));
