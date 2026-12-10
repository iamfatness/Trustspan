import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backup } from 'node:sqlite';
import { approvalFor, digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { approvalRequest, hash } from '../../src/release-state.mjs';
import { ReleaseStore } from '../../src/release-store.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { signRotationAuthorization } from '../../src/trust-emergency.mjs';
import { inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { TrustGraph } from '../../src/trust-graph.mjs';
import { impactReport } from '../../src/trust-impact.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustRollouts } from '../../src/trust-rollouts.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { profileEvidenceRetention, verifyEvidenceRetention } from '../../src/trust-retention.mjs';
import { verifyRetirementMetrics } from '../../src/trust-retirement-metrics.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyEmergencyRotation } from './verify-recovery-scenarios.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const fixture = ['east', 'west'].map(environment => {
  const observer = key();
  const application = key();
  const reviewer = key();
  const coordinator = key();
  const issuer = key();
  const delivery = key();
  const runtime = key();
  const id = 'rotation-' + environment;
  const manifest = { schemaVersion: 1, targetId: id, environment, topology: 'kubernetes-envoy', profile: 'gateway-tls',
    policySha256: hash(environment) };
  const config = { manifest, mode: 'deploy', deploymentBinding: hash('fixture ' + environment), coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment, targetSha256: target(manifest).targetSha256,
      evidenceKeys: [observer, application, issuer, delivery, runtime].map(pair => pair.publicKey), approvalKeys: [reviewer.publicKey],
      maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 120 } };
  return { id, config, scope: { ...verificationScope(config), privateKey: coordinator.privateKey }, reviewer, observer, application, issuer, delivery, runtime,
    policy: hash(id + ' candidate policy'), retired: hash(id + ' old certificate'), replacement: hash(id + ' replacement bundle') };
});
const [east, west] = fixture;
const targets = new Map(fixture.map(item => [item.id, item.scope]));
const store = new ReleaseStore(':memory:', targets);
const trust = new TrustOperations(store.db, targets);
const rollouts = new TrustRollouts(store, trust);
const topology = new TrustTopology(trust, () => null);
const graph = new TrustGraph(trust, topology, store);
const cbomFor = (ctx, now) => signCbom(inventoryCbom(trust, topology, ctx.id, now).bom, ctx.scope);
store.checkWorkflowPromotion = (...args) => rollouts.assertPromotion(...args);
store.recordWorkflowDispatchHold = (...args) => rollouts.recordDispatchHold(...args);
store.recordWorkflowPromotionHold = (...args) => rollouts.recordPromotionHold(...args);
store.checkWorkflowWithdrawal = state => rollouts.assertWithdrawal(state);
const operator = { id: 'rotation-operator', role: 'operator', targets: [...targets.keys()] };
const approver = { id: 'rotation-reviewer', role: 'approver', targets: operator.targets, approvalKeyId: evidenceKeyId(east.reviewer.publicKey) };
let now = Date.now() - 100_000;
const at = (offset = 0) => new Date(now + offset).toISOString();
const source = process.env.GITHUB_SHA ?? 'c'.repeat(40);
const previousGit = 'a'.repeat(40);
const nextGit = 'b'.repeat(40);
const previousRevision = hash(previousGit);
const nextRevision = hash(nextGit);

function measurementFor(ctx, phase, revision) {
  const challenge = nonce();
  return seal(measurement({ schemaVersion: 1, challenge, targetSha256: ctx.scope.selected.targetSha256, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) }, ctx.scope.selected, challenge,
  revision, at(), source, phase), ctx.observer.privateKey);
}
function submit(ctx, action, data, id = ctx.release, actor = operator.id) {
  return store.append({ id, target: ctx.id, actor, action, data, now, idempotency: hash(nonce()) });
}
function prepare(ctx, names, applicationOutcome = false) {
  const from = { id: 'entry:checkout', name: 'Checkout client in ' + ctx.id };
  const owner = { id: 'platform', name: 'Checkout operations' };
  const to = { id: ctx.id + '-api', name: 'Checkout API', ci: { id: ctx.id + '-ci', owner, support: owner } };
  ctx.path = hash({ from: from.id, to: to.id });
  const snapshot = trust.discover(ctx.id, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to,
    edges: [{ id: ctx.path, from, to, sources: ['configured-entry'] }] }], services: [from, to] }, now);
  ctx.names = names;
  const consumers = names.map(id => ({ id, path: ctx.path, vantage: null, store: id === 'pinned-verifier' ? 'certificate-pin' : 'static-bundle',
    refresh: id === 'west-runtime' ? 'automatic' : 'manual', issuer: evidenceKeyId(ctx.issuer.publicKey),
    distribution: evidenceKeyId(ctx.delivery.publicKey), runtime: evidenceKeyId(ctx.runtime.publicKey) }));
  ctx.outcome = applicationOutcome ? { assertion: 'settlement-recorded', source: 'checkout-ledger',
    provenance: 'application', signer: evidenceKeyId(ctx.application.publicKey) } : null;
  ctx.workflow = trust.confirm(ctx.id, 'checkout', operator.id, { snapshot: hash(snapshot), requiredPaths: [ctx.path],
    successCriterion: 'Authorize and settle a payment', maxAgeSeconds: 60, consumers,
    ...(ctx.outcome && { outcomes: { [ctx.path]: ctx.outcome } }) }, now);
  trust.monitor(ctx.id, 'checkout', operator.id, { version: ctx.workflow.version, policy: ctx.policy }, now);
  prepareRelease(ctx);
}
function prepareRelease(ctx) {
  const baseline = measurementFor(ctx, 'baseline', previousRevision);
  ctx.release = submit(ctx, 'propose', { baseline, candidate: measurementFor(ctx, 'promotion', nextRevision), sourceCommit: source,
    baselineGit: previousGit, candidateGit: nextGit, expectedRevision: nextRevision }, null).releaseId;
  const state = store.read(ctx.release).state;
  submit(ctx, 'approve', { baselineApproval: seal(approvalFor(baseline, ctx.scope.selected, ctx.scope.trust, now), ctx.reviewer.privateKey),
    approval: seal(approvalRequest(state, at()), ctx.reviewer.privateKey) }, ctx.release, approver.id);
}
function probe(ctx, lane, outcome = 'rejected', group = 'X25519MLKEM768', operationSha256, anchorControl) {
  now++;
  return trust.observe(ctx.id, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: ctx.scope.selected.targetSha256,
    workflow: 'checkout', version: ctx.workflow.version, policy: ctx.policy, path: ctx.path, lane, observedAt: at(),
    identitySha256: group === 'X25519' && outcome !== 'rejected' ? ctx.retired : hash(ctx.id + ' replacement certificate'),
    trust: 'accepted', operation: 'passed',
    ...(operationSha256 && { operationSha256 }), detail: 'Checkout synthetic result',
    retirement: { identitySha256: ctx.retired, outcome, ...(anchorControl && { anchorControl }) },
    ...(anchorControl && { endpoint: { hostname: ctx.id + '.example', port: 443 } }),
    transport: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: group,
      ...(anchorControl && { trustAnchorSha256: anchorControl.candidateAnchorSha256 }),
      publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null, signatureOid: '1.2.840.113549.1.1.11' } }, ctx.observer.privateKey), now);
}
function stages(ctx, lane, consumer, effective = ctx.replacement, operationSha256, pendingExercise) {
  for (const [stage, digest, signer] of [['issued', ctx.replacement, ctx.issuer], ['distributed', ctx.replacement, ctx.delivery],
    ['loaded', effective, ctx.runtime], ['exercised', effective, ctx.runtime]]) {
    if (stage === 'exercised' && effective === null) continue;
    now++;
    const document = signConsumerEvidence({ targetSha256: ctx.scope.selected.targetSha256,
      workflow: 'checkout', version: ctx.workflow.version, policy: ctx.policy, path: ctx.path, lane, vantage: null,
      consumer, stage, digest, observedAt: at(), stateAt: digest ? at() : null, validUntil: null,
      ...(stage === 'exercised' && operationSha256 && { operationSha256 }) }, signer.privateKey);
    if (stage === 'exercised' && pendingExercise) pendingExercise.push(document);
    else trust.observeConsumer(ctx.id, 'checkout', document, now);
  }
}
function checkout(ctx, lane, { correlate = true, retirement = 'rejected', group = 'X25519MLKEM768', result = 'passed', anchorControl,
  probeBeforeLoad = false, outcomeReceiptDelayMs = 0, exerciseReceiptDelayMs = 0 } = {}) {
  const operationSha256 = hash({ lane, at: at(), target: ctx.id });
  const observe = () => probe(ctx, lane, retirement, group, operationSha256, anchorControl);
  let observation = probeBeforeLoad ? observe() : null;
  const pendingExercise = exerciseReceiptDelayMs ? [] : null;
  if (correlate) {
    for (const consumer of ctx.names) stages(ctx, lane, consumer, ctx.replacement, operationSha256, pendingExercise);
  }
  if (!probeBeforeLoad) observation = observe();
  if (result) {
    const { assertion, source, provenance } = ctx.outcome;
    now++;
    const document = signWorkflowOutcome({ targetSha256: ctx.scope.selected.targetSha256,
      workflow: 'checkout', version: ctx.workflow.version, path: ctx.path, policy: ctx.policy, lane,
      assertion, source, provenance, operationSha256, eventSha256: hash({ operationSha256, result }),
      observedAt: at(), result }, ctx.application.privateKey);
    now += outcomeReceiptDelayMs;
    trust.observeOutcome(ctx.id, 'checkout', document, now);
  }
  if (pendingExercise) {
    now += exerciseReceiptDelayMs;
    for (const document of pendingExercise) trust.observeConsumer(ctx.id, 'checkout', document, now);
    now += 5;
    for (const document of pendingExercise) trust.observeConsumer(ctx.id, 'checkout', document, now);
  }
  return observation;
}

function checkoutWithEarlyReceipt(ctx, lane, kind = 'probe') {
  const receivedAt = at();
  const observation = checkout(ctx, lane);
  const changed = kind === 'probe' ?
    store.db.prepare('UPDATE trust_checks SET received_at=? WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?')
      .run(receivedAt, ctx.scope.selected.targetSha256, 'checkout', ctx.workflow.version, ctx.path, observation.observedAt) :
    store.db.prepare('UPDATE trust_outcomes SET received_at=? WHERE scope=? AND workflow=? AND version=? AND path=? AND operation=?')
      .run(receivedAt, ctx.scope.selected.targetSha256, 'checkout', ctx.workflow.version, ctx.path, observation.operationSha256);
  assert.equal(changed.changes, 1);
}

function exportConsumerReceiptHold(plan, scopes, gate, target, destination, code = 'probe-receipt-outside-window') {
  const document = rollouts.export(plan.id, operator, now);
  const review = verifyTrustExport(document, 'trust-rollout', east.scope, scopes, now);
  assert.equal(review.status, 'held');
  assert.equal(review.retired, false);
  assert.equal(review.hold.gate, gate);
  assert.equal(review.hold.criterion, 'consumer-outcome');
  assert.equal(review.hold.target, target.id);
  assert.equal(review.hold.destination, destination.id);
  assert.equal(review.hold.pairs[0].supportGroup.id, 'platform');
  assert.ok(review.hold.unresolvedConsumers.some(row => row.supportGroup?.id === 'platform' && row.receiptHold?.code === code));
  return document;
}

function authorize(request, reason, duration) {
  return signRotationAuthorization(request, reason, at(), at(duration), east.reviewer.privateKey);
}
function apply(ctx) {
  const state = store.pending().find(item => item.releaseId === ctx.release);
  assert.ok(state, 'Fixture wave must be queued');
  store.assertDispatch(state, now);
  now++;
  submit(ctx, 'receipt', { operationId: state.intent.operationId, requestedGit: nextGit, observedGit: nextGit,
    outcome: 'applied' }, ctx.release, 'deployment-worker');
  now++;
  submit(ctx, 'observe', { observation: measurementFor(ctx, 'deployment', nextRevision) });
  now++;
  assert.equal(submit(ctx, 'complete', {}).status, 'verified');
}

function exerciseLatestTransitionRollout() {
  const scopes = new Map(fixture.map(ctx => [ctx.id, ctx.scope]));
  const policy = hash('planned latest TLS selection');
  for (const ctx of fixture) {
    ctx.policy = policy;
    ctx.retired = hash('retirement with the transition test');
    prepare(ctx, [], true);
    now++;
  }
  const plan = rollouts.create(east.id, 'checkout', operator, { version: east.workflow.version, policy, since: at(),
    waves: [east.release, west.release], retiredIdentity: east.retired, requireLatestTransition: true }, now);
  const selections = { legacy: ['x25519'], successor: [], hybrid: ['x25519mlkem768'] };
  function approve(ctx, from, to) {
    const enrolled = trust.workflow(ctx.id, 'checkout');
    return approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture', workflow: 'checkout', version: enrolled.version,
      policy: enrolled.policy, monitoringSince: enrolled.monitoringSince, from, to, selections,
      criteria: { schemaVersion: 3, purpose: 'tls-key-establishment', minimumAdoptionPercent: 60, minimumAttemptsPerCohort: 1,
        acceptedSelections: selections.hybrid, requireLatestAcceptedSelection: true, requireApplicationOutcome: true } },
    ctx.scope, ctx.reviewer.privateKey, now);
  }
  const update = (ctx, approval, principal = { ...approver, approvalKeyId: evidenceKeyId(ctx.reviewer.publicKey) }) =>
    rollouts.authorizeTransition(plan.id, principal, { target: ctx.id, approval }, now);

  checkout(east, 'rehearsal');
  assert.throws(() => update(east, approve(east, at(1), at(60))), /Verify the wave deployment/);
  submit(east, 'promote', {});
  apply(east);
  checkout(east, 'live');
  checkout(west, 'rehearsal');
  assert.throws(() => submit(west, 'promote', {}), /signed transition approval is required/);

  const from = at(1);
  const ends = [20, 40, 80].map(offset => at(offset));
  const [first, regression, restored] = ends.map(to => approve(east, from, to));
  assert.throws(() => update(east, first, operator), /Independent approver access/);
  assert.throws(() => update(east, first, { ...approver, approvalKeyId: evidenceKeyId(west.reviewer.publicKey) }),
    /signed by a different approver/);
  update(east, first);
  assert.throws(() => submit(west, 'promote', {}), /observation window is still open/);
  now += 2;
  checkout(east, 'live');
  checkout(east, 'live');
  now = Date.parse(ends[0]) + 1;
  submit(west, 'promote', {});
  const queued = store.pending().find(item => item.releaseId === west.release);
  assert.ok(queued);
  update(east, regression);
  checkout(east, 'live', { group: 'X25519' });
  now = Date.parse(ends[1]) + 1;
  const holdAt = at();
  const preview = verifyTrustExport(rollouts.export(plan.id, operator, now), 'trust-rollout', east.scope, scopes, now);
  assert.equal(preview.transitionHoldVerified, true);
  assert.equal(preview.dispatchHoldHistory, undefined, 'A review does not record a dispatch attempt');
  assert.throws(() => store.assertDispatch(queued, now), /latest-observation-not-accepted/);
  assert.throws(() => store.assertDispatch(queued, ++now), /latest-observation-not-accepted/);
  const dispatchHold = rollouts.export(plan.id, operator, now);
  const held = verifyTrustExport(dispatchHold, 'trust-rollout', east.scope, scopes, now);
  assert.equal(held.transitionHoldVerified, true);
  assert.equal(held.status, 'held');
  assert.equal(held.dispatchHoldHistory.length, 1);
  assert.equal(held.dispatchHoldHistory[0].at, holdAt);
  assert.equal(held.dispatchHoldHistory[0].operationId, queued.intent.operationId);
  const { payload: hold } = openSignedEnvelope(dispatchHold, 'trust-rollout', [east.scope.coordinator]);
  assert.equal(hold.transitionHold.proof.evidence.state, 'healthy');
  const { report, health, approval } = hold.transitionHold.proof.transition;
  const { readiness } = verifyApprovedTransitionCoverage(report, health, approval.document, east.scope, now);
  assert.equal(readiness.aggregate.meetsTarget, true);
  assert.equal(readiness.cohorts[0].latestAccepted, false);
  assert.equal(hold.waveDispatches[1], null);
  assert.equal(hold.queuedWithdrawal.release, west.release);
  assert.throws(() => verifyTrustExport(seal({ ...hold, blockedReason: 'Unrelated hold' }, east.scope.privateKey),
    'trust-rollout', east.scope, scopes, now), /transition hold does not match/);

  update(east, restored);
  checkout(east, 'live');
  now = Date.parse(ends[2]) + 1;
  apply(west);
  checkout(west, 'live');
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover/);
  const completionHold = rollouts.export(plan.id, operator, now);
  const completionReview = verifyTrustExport(completionHold, 'trust-rollout', east.scope, scopes, now);
  assert.match(completionReview.blockedReason, /rotation-west.*signed transition approval is required/);
  assert.equal(completionReview.hold.criterion, 'latest-transition');
  assert.equal(completionReview.hold.gate, 'completion');
  assert.equal(completionReview.hold.target, west.id);
  const [eastBeforeApproval, westBeforeApproval] = verifyRetirementMetrics(completionHold, east.scope, scopes, now).waves;
  assert.equal(eastBeforeApproval.transitionGate.status, 'verified');
  assert.ok(eastBeforeApproval.verifiedAt);
  assert.equal(westBeforeApproval.transitionGate.status, 'held');
  assert.equal(westBeforeApproval.verifiedAt, null);
  assert.equal(completionReview.completionHoldHistory[0].proofSha256, completionReview.hold.proofSha256);
  const { payload: activeHold } = openSignedEnvelope(completionHold, 'trust-rollout', [east.scope.coordinator]);
  assert.throws(() => verifyTrustExport(seal({ ...activeHold, blockedReason: 'Incorrect completion blocker' }, east.scope.privateKey),
    'trust-rollout', east.scope, scopes, now), /Completion transition hold differs from signed/);
  const westFrom = at(1);
  const [westHoldEnd, westEnd] = [30, 60].map(offset => at(offset));
  const [westRegression, westRestored] = [westHoldEnd, westEnd].map(to => approve(west, westFrom, to));
  update(west, westRegression);
  now += 2;
  checkout(west, 'live');
  checkout(west, 'live');
  checkout(west, 'live', { group: 'X25519' });
  now = Date.parse(westHoldEnd) + 1;
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover/);
  const completionRegression = rollouts.export(plan.id, operator, now);
  const regressionReview = verifyTrustExport(completionRegression, 'trust-rollout', east.scope, scopes, now);
  assert.equal(regressionReview.hold.criterion, 'latest-transition');
  assert.match(regressionReview.hold.reason, /rotation-west.*latest-observation-not-accepted/);
  const westRegressionTiming = verifyRetirementMetrics(completionRegression, east.scope, scopes, now).waves[1];
  assert.equal(westRegressionTiming.verifiedPairs, westRegressionTiming.requiredPairs);
  assert.deepEqual(westRegressionTiming.transitionGate, { status: 'held', reason: regressionReview.hold.reason });
  assert.equal(westRegressionTiming.verifiedAt, null);
  assert.equal(westRegressionTiming.timeToRetirementEvidenceMs, null);
  assert.equal(regressionReview.completionHoldHistory.length, 2);
  update(west, westRestored);
  checkout(west, 'live');
  now = Date.parse(westEnd) + 1;
  assert.equal(rollouts.view(rollouts.read(plan.id, operator), false, now).blockedReason, null);
  assert.equal(rollouts.complete(plan.id, operator, now).status, 'complete');
  const completed = rollouts.export(plan.id, operator, now);
  const done = verifyTrustExport(completed, 'trust-rollout', east.scope, scopes, now);
  assert.equal(done.transitionGateVerified, true);
  assert.equal(done.waveDispatchesVerified, 2);
  assert.deepEqual(done.dispatchHoldHistory, held.dispatchHoldHistory);
  assert.equal(done.dispatchHoldHistory[0].criterion, 'latest-transition');
  assert.deepEqual(done.completionHoldHistory, regressionReview.completionHoldHistory);
  const measured = verifyRetirementMetrics(completed, east.scope, scopes, now);
  assert.equal(measured.retirementVerified, true);
  const westRetirement = measured.waves[1];
  assert.equal(westRetirement.transitionGate.status, 'verified');
  assert.equal(westRetirement.transitionGate.windowClosedAt, new Date(westEnd).toISOString());
  assert.ok(westRetirement.transitionGate.latestReceiptAt <= westRetirement.latestRequiredReceiptAt);
  assert.ok(westRetirement.latestRequiredReceiptAt < westRetirement.transitionGate.windowClosedAt);
  assert.equal(westRetirement.evidenceAvailableAt, westRetirement.transitionGate.windowClosedAt);
  assert.equal(westRetirement.verifiedAt, measured.measuredAt);
  const { payload: changed } = openSignedEnvelope(completed, 'trust-rollout', [east.scope.coordinator]);
  const [unapprovedHold, approvedHold] = changed.completionHolds;
  const { payload: approvedEntry } = openSignedEnvelope(approvedHold, 'trust-rollout-completion-hold', [east.scope.coordinator]);
  delete approvedEntry.proof.transition;
  const changedHold = seal(approvedEntry, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal({ ...changed, completionHolds: [unapprovedHold, changedHold] }, east.scope.privateKey),
    'trust-rollout', east.scope, scopes, now), /Recorded completion hold differs from signed live evidence/);
  const [recorded] = changed.dispatchHolds;
  const { payload: record } = openSignedEnvelope(recorded, 'trust-wave-dispatch-hold', [east.scope.coordinator]);
  const falseOperation = seal({ ...record, operationId: record.operationId + '-changed' }, east.scope.privateKey);
  const falseReason = seal({ ...record, reason: 'Incorrect hold reason' }, east.scope.privateKey);
  for (const [dispatchHolds, expected] of [
    [[falseOperation], /different deployment operation/],
    [[falseReason], /does not match its signed proof/],
    [[recorded, recorded], /repeats a recorded dispatch hold/],
  ]) {
    assert.throws(() => verifyTrustExport(seal({ ...changed, dispatchHolds }, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
      expected);
  }
  const { payload: dispatch } = openSignedEnvelope(changed.waveDispatches[1], 'trust-wave-dispatch', [east.scope.coordinator]);
  const { payload: laterReport } = openSignedEnvelope(dispatch.preceding[0].transition.report, 'trust-transition', [east.scope.coordinator]);
  laterReport.at = new Date(Date.parse(dispatch.at) + 1).toISOString();
  dispatch.preceding[0].transition.report = seal(laterReport, east.scope.privateKey);
  changed.waveDispatches[1] = seal(dispatch, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(changed, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Transition report is outside this rollout decision/);
  delete dispatch.preceding[0].transition;
  changed.waveDispatches[1] = seal(dispatch, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(changed, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /signed transition approval is required/);
  return { evidenceClass: 'fixture', dispatchHold, completionHold, completionRegression, completed };
}

function verifySingleTargetRollout() {
  const ctx = east;
  prepareRelease(ctx);
  const previousPolicy = hash('single wave baseline policy');
  trust.monitor(ctx.id, 'checkout', operator.id, { version: ctx.workflow.version, policy: previousPolicy }, ++now);
  checkout({ ...ctx, policy: previousPolicy }, 'live', { correlate: false });
  const single = rollouts.create(ctx.id, 'checkout', operator, { version: ctx.workflow.version, policy: ctx.policy,
    since: at(), waves: [ctx.release], retiredIdentity: null, requireConsumerOutcomes: true,
    consumerTargets: Object.fromEntries(ctx.names.map(name => [name, ctx.replacement])) }, now);
  checkout(ctx, 'rehearsal', { probeBeforeLoad: true });
  assert.throws(() => submit(ctx, 'promote', {}), /signed workflow check predates the replacement load/);
  const held = rollouts.export(single.id, operator, now);
  const heldReview = verifyTrustExport(held, 'trust-rollout', ctx.scope, new Map([[ctx.id, ctx.scope]]), now);
  assert.equal(heldReview.consumerOutcomeHoldVerified, true);
  assert.equal(heldReview.hold.criterion, 'consumer-outcome');
  assert.equal(heldReview.hold.pairs[0].status, 'healthy');
  assert.equal(heldReview.hold.unresolvedConsumers[0].status, 'application-outcome-unverified');
  checkout(ctx, 'rehearsal');
  submit(ctx, 'promote', {});
  apply(ctx);
  trust.monitor(ctx.id, 'checkout', operator.id, { version: ctx.workflow.version, policy: ctx.policy }, ++now);
  checkout(ctx, 'live');
  rollouts.complete(single.id, operator, now);
  const document = rollouts.export(single.id, operator, now);
  const verified = verifyTrustExport(document, 'trust-rollout', ctx.scope, new Map([[ctx.id, ctx.scope]]), now);
  assert.equal(verified.waveTargetsVerified, 1);
  assert.equal(verified.waveDispatchesVerified, 1);
  const { payload } = openSignedEnvelope(document, 'trust-rollout', [ctx.scope.coordinator]);
  const { payload: dispatch } = openSignedEnvelope(payload.waveDispatches[0], 'trust-wave-dispatch', [ctx.scope.coordinator]);
  assert.equal(dispatch.baseline.policy, previousPolicy);
  assert.equal(dispatch.baseline.consumerProof, null);
  assert.equal(Object.hasOwn(dispatch.baseline, 'firstUseOrder'), false);
  assert.equal(dispatch.shadow.firstUseOrder, 'state-time');
}

function exerciseApprovedCaRollout(emergency = false) {
  const policy = hash({ retirement: 'regional CA', emergency });
  const retiredIdentity = hash('regional retired CA');
  const controls = new Map();
  for (const ctx of fixture) {
    ctx.policy = policy;
    ctx.retired = retiredIdentity;
    now++;
    prepare(ctx, [], true);
    controls.set(ctx.id, { endpointSha256: hash(ctx.id + ' approved retired endpoint'),
      leafSha256: hash(ctx.id + ' approved retired leaf'), candidateAnchorSha256: hash(ctx.id + ' successor CA') });
  }
  const waveRetiredCaControls = Object.fromEntries(fixture.map(ctx => {
    const { endpointSha256, leafSha256 } = controls.get(ctx.id);
    return [ctx.id, [{ path: ctx.path, observer: null, endpointSha256, leafSha256 }]];
  }));
  const input = { version: east.workflow.version, policy, since: at(), waves: fixture.map(ctx => ctx.release), retiredIdentity, waveRetiredCaControls,
    ...(emergency && { emergency: fixture.map(ctx => ({ version: ctx.workflow.version, policy, retiredIdentity, consumerTargets: {} })) }) };
  const wrongCoverage = structuredClone(input);
  wrongCoverage.waveRetiredCaControls[east.id][0].observer = 'other-observer';
  assert.throws(() => rollouts.create(east.id, 'checkout', operator, wrongCoverage, now), /every required path and observer/);

  const plan = rollouts.create(east.id, 'checkout', operator, input, now);
  if (emergency) {
    const order = rollouts.rotationRequest(plan.id, approver, 'order', now);
    rollouts.authorizeRotation(plan.id, approver, authorize(order, 'Approve the emergency CA transition across both targets', 60_000), now);
  }
  const approve = (duration = 30_000) => {
    const request = rollouts.rotationRequest(plan.id, approver, 'ca-control', now);
    return rollouts.authorizeRotation(plan.id, approver, authorize(request, 'Approve the controlled CA retirement witness', duration), now);
  };
  const proof = (ctx, lane, overrides) => checkout(ctx, lane, { correlate: false,
    anchorControl: { ...controls.get(ctx.id), ...overrides } });
  const exported = () => rollouts.export(plan.id, operator, now);
  const verify = document => verifyTrustExport(document, 'trust-rollout', east.scope, targets, now);
  const clearProbeReceipt = store.db.prepare('UPDATE trust_checks SET received_at=NULL WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?');
  const simulateLegacyProbe = ({ targetSha256, workflow, version, path, observedAt }) =>
    assert.equal(clearProbeReceipt.run(targetSha256, workflow, version, path, observedAt).changes, 1);
  const receiptTiming = {};

  proof(east, 'rehearsal');
  assert.throws(() => submit(east, 'promote', {}), /independent, current CA control approval/);
  const firstRequest = rollouts.rotationRequest(plan.id, approver, 'ca-control', now);
  assert.throws(() => rollouts.authorizeRotation(plan.id, approver,
    authorize({ ...firstRequest, release: west.release }, 'Approving a different release for the same controls', 30_000), now),
  /different CA control or release/);
  approve(10);
  proof(east, 'rehearsal', { endpointSha256: hash('other control endpoint') });
  assert.throws(() => submit(east, 'promote', {}), /reject the scoped retired identity in rehearsal/);
  const endpointHold = exported();
  proof(east, 'rehearsal');
  submit(east, 'promote', {});
  const queued = () => store.pending().find(state => state.releaseId === east.release);
  now += 20;
  assert.throws(() => store.assertDispatch(queued(), now), /current CA control approval/);
  approve();
  proof(east, 'rehearsal', { leafSha256: hash('other retired leaf') });
  assert.throws(() => store.assertDispatch(queued(), now), /reject the scoped retired identity in rehearsal/);
  const dispatchHold = exported();
  assert.equal(verify(dispatchHold).waveEvidenceHoldVerified, true);
  const dispatchMetrics = verifyRetirementMetrics(dispatchHold, east.scope, targets, now);
  assert.equal(dispatchMetrics.hold.criterion, 'shadow-retirement');
  assert.equal(dispatchMetrics.hold.gate, 'dispatch');
  assert.equal(dispatchMetrics.hold.pairs[0].status, 'retirement-unverified');
  simulateLegacyProbe(proof(east, 'rehearsal'));
  assert.throws(() => store.assertDispatch(queued(), now), /Probe receipt time is Unknown/);
  receiptTiming.dispatch = exported();
  const receiptDispatch = verify(receiptTiming.dispatch);
  assert.equal(receiptDispatch.hold.gate, 'dispatch');
  assert.equal(receiptDispatch.hold.pairs[0].status, 'probe-receipt-unknown');
  assert.ok(receiptDispatch.dispatchHoldHistory.some(hold => hold.criterion === 'shadow-paths' &&
    hold.reason.includes('Probe receipt time is Unknown')));
  proof(east, 'rehearsal');
  apply(east);
  assert.throws(() => rollouts.authorizeRotation(plan.id, approver,
    authorize(firstRequest, 'Earlier wave authorization cannot approve this release', 30_000), now), /different CA control or release/);

  approve();
  proof(west, 'rehearsal');
  proof(east, 'live', { leafSha256: hash('other retired leaf at the preceding target') });
  assert.throws(() => submit(west, 'promote', {}), /rotation-east needs current live replacement and retired-identity rejection/);
  const precedingHold = exported();
  const openHold = openSignedEnvelope(precedingHold, 'trust-rollout', [east.scope.coordinator]).payload;
  const liveField = emergency ? 'rotationLive' : 'waveLive';
  assert.equal(openHold[liveField].length, 1, 'A later wave hold must retain the signed live evidence from the preceding wave');
  assert.equal(openHold[liveField][0].target, east.id);
  const { hold } = verifyRetirementMetrics(precedingHold, east.scope, targets, now);
  assert.equal(hold.criterion, 'preceding-live');
  assert.equal(hold.destination, west.id);
  assert.equal(hold.target, east.id);
  assert.equal(hold.pairs[0].status, 'retirement-unverified');
  if (!emergency) {
    const added = seal({ ...openHold, waveLive: [...openHold.waveLive, openHold.waveLive[0]] }, east.scope.privateKey);
    assert.throws(() => verify(added), /Planned live evidence must cover the deployed wave prefix/);
  }
  simulateLegacyProbe(proof(east, 'live'));
  assert.throws(() => submit(west, 'promote', {}), /rotation-east.*Probe receipt time is Unknown/);
  receiptTiming.preceding = exported();
  const receiptPredecessor = verify(receiptTiming.preceding).hold;
  assert.equal(receiptPredecessor.target, east.id);
  assert.equal(receiptPredecessor.destination, west.id);
  proof(east, 'live');
  simulateLegacyProbe(proof(west, 'rehearsal'));
  assert.throws(() => submit(west, 'promote', {}), /rotation-west.*Probe receipt time is Unknown/);
  receiptTiming.promotion = exported();
  assert.equal(verify(receiptTiming.promotion).hold.pairs[0].status, 'probe-receipt-unknown');
  proof(west, 'rehearsal');
  if (!emergency) {
    const oldPolicy = hash('live incumbent policy');
    trust.monitor(west.id, 'checkout', operator.id, { version: west.workflow.version, policy: oldPolicy }, now);
    west.policy = oldPolicy;
    simulateLegacyProbe(checkout(west, 'live', { correlate: false, retirement: 'unverified' }));
    west.policy = policy;
    assert.throws(() => submit(west, 'promote', {}), /rotation-west.*Probe receipt time is Unknown/);
    receiptTiming.baseline = exported();
    const baselineReceipt = verify(receiptTiming.baseline).hold;
    assert.equal(baselineReceipt.criterion, 'baseline-live');
    assert.equal(baselineReceipt.lane, 'live');
    west.policy = oldPolicy;
    checkout(west, 'live', { correlate: false, retirement: 'unverified' });
    west.policy = policy;
  }
  submit(west, 'promote', {});
  apply(west);
  trust.monitor(west.id, 'checkout', operator.id, { version: west.workflow.version, policy }, now);
  proof(west, 'live', { endpointSha256: hash('other retired endpoint during live checks') });
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover and retirement evidence is required/);
  const completionHold = exported();
  simulateLegacyProbe(proof(west, 'live'));
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover and retirement evidence is required/);
  receiptTiming.completion = exported();
  const receiptCompletion = verify(receiptTiming.completion);
  assert.equal(receiptCompletion.hold.gate, 'completion');
  assert.equal(receiptCompletion.hold.pairs[0].status, 'probe-receipt-unknown');
  assert.equal(receiptCompletion.retired, false);
  proof(west, 'live');
  assert.equal(rollouts.complete(plan.id, operator, now).status, 'complete');
  const completed = exported();
  assert.equal(verify(completed).caRetirementControlsVerified, true);

  const altered = openSignedEnvelope(completed, 'trust-rollout', [east.scope.coordinator]).payload;
  const dispatch = openSignedEnvelope(altered.waveDispatches[1], 'trust-wave-dispatch', [east.scope.coordinator]).payload;
  dispatch.approvedCaControl = openSignedEnvelope(altered.waveDispatches[0], 'trust-wave-dispatch', [east.scope.coordinator]).payload.approvedCaControl;
  altered.waveDispatches[1] = seal(dispatch, east.scope.privateKey);
  assert.throws(() => verify(seal(altered, east.scope.privateKey)), /different CA control or release/);
  const missingGate = openSignedEnvelope(completed, 'trust-rollout', [east.scope.coordinator]).payload;
  delete missingGate[liveField][1].evidence.probeReceiptTimingRequired;
  assert.throws(() => verify(seal(missingGate, east.scope.privateKey)), /omits the rollout probe receipt requirement/);
  return { evidenceClass: 'fixture', endpointHold, dispatchHold, precedingHold, completionHold, completed, receiptTiming };
}

try {
  prepare(east, ['pinned-verifier', 'reload-process', 'partner-bundle'], true);
  prepare(west, ['west-runtime'], true);
  for (const ctx of fixture) checkout(ctx, 'live', { correlate: false, retirement: 'unverified', group: 'X25519' });
  const externalPartner = { kind: 'partner', ref: 'checkout-settlement-partner', name: 'External settlement partner' };
  graph.configure(east.id, 'checkout', operator.id, { version: east.workflow.version, revision: null, sources: [], declared: [
    { from: { kind: 'service', ref: east.id + '-api', name: 'Checkout API' }, to: externalPartner, relation: 'calls' },
  ] }, now);
  const preflightGraph = graph.view(east.id, 'checkout', now);
  const graphProof = graph.report(east.id, 'checkout', { revision: preflightGraph.revision, subject: preflightGraph.root,
    direction: 'dependencies', action: 'rotate' }, now).evidence;
  const before = fixture.map(ctx => ({ target: ctx.id, cbom: cbomFor(ctx, now),
    impact: impactReport(trust, topology, ctx.id, { kind: 'certificate', id: ctx.retired }, now).evidence }));
  const plan = rollouts.create(east.id, 'checkout', operator, { version: east.workflow.version, policy: east.policy, since: at(),
    waves: fixture.map(ctx => ctx.release), retiredIdentity: east.retired, requireConsumerOutcomes: true, emergency: fixture.map(ctx => ({ version: ctx.workflow.version,
      policy: ctx.policy, retiredIdentity: ctx.retired, consumerTargets: Object.fromEntries(ctx.names.map(name => [name, ctx.replacement])) })) }, now);
  const scopes = new Map(fixture.map(ctx => [ctx.id, ctx.scope]));
  assert.throws(() => submit(east, 'promote', {}), /independent, current emergency order/);
  const order = rollouts.rotationRequest(plan.id, approver, 'order', now);
  assert.equal(order.requireConsumerOutcomes, true);
  const legacyOrder = { ...order };
  assert.equal(order.consumerReceiptTimingRequired, true);
  delete legacyOrder.consumerReceiptTimingRequired;
  assert.throws(() => rollouts.authorizeRotation(plan.id, approver,
    authorize(legacyOrder, 'Approval without the consumer receipt policy', 30_000), now), /different emergency scope/);
  delete legacyOrder.requireConsumerOutcomes;
  assert.throws(() => rollouts.authorizeRotation(plan.id, approver,
    authorize(legacyOrder, 'Approval without the application outcome gate', 30_000), now), /different emergency scope/);
  assert.throws(() => rollouts.authorizeRotation(plan.id, operator, authorize(order, 'Internal approval is invalid', 30_000), now), /Independent approver/);
  const limitedApprover = { ...approver, targets: [east.id] };
  for (const inaccessible of [plan.id, hash('unknown rollout')]) {
    assert.throws(() => rollouts.rotationRequest(inaccessible, limitedApprover, 'order', now), { message: 'Unknown trust rollout' });
    assert.throws(() => rollouts.export(inaccessible, limitedApprover, now), { message: 'Unknown trust rollout' });
  }
  rollouts.authorizeRotation(plan.id, approver, authorize(order, 'Validate east before switching west', 90_000), now);
  assert.throws(() => rollouts.rotationRequest(plan.id, approver, 'exception', now), /passing shadow/);
  checkoutWithEarlyReceipt(east, 'rehearsal');
  assert.throws(() => submit(east, 'promote', {}), /probe receipt falls outside/);
  const emergencyReceiptTiming = {
    promotion: exportConsumerReceiptHold(plan, scopes, 'promotion', east, east),
  };
  checkout(east, 'rehearsal', { correlate: false });
  stages(east, 'rehearsal', east.names[0], east.retired);
  stages(east, 'rehearsal', east.names[1], east.retired);
  stages(east, 'rehearsal', east.names[2], null);
  checkout(west, 'rehearsal');
  const held = rollouts.export(plan.id, operator, now);
  assert.equal(verifyTrustExport(held, 'trust-rollout', east.scope, scopes, now).status, 'held');
  const request = rollouts.rotationRequest(plan.id, approver, 'exception', now);
  assert.equal(request.requireConsumerOutcomes, true);
  assert.deepEqual(request.exposures.map(item => item.status), ['loaded-unknown', 'loaded-different-digest', 'loaded-different-digest']);
  assert.throws(() => authorize(request, 'Too long for this exposure', 16 * 60_000), /permitted window/);
  rollouts.authorizeRotation(plan.id, approver, authorize(request, 'Short rehearsal permission for the three named gaps', 1000), now);
  now += 1000;
  assert.throws(() => submit(east, 'promote', {}), /partner-bundle.*pinned-verifier.*reload-process/);
  const approved = authorize(request, 'Allow east corrective wave while the verifier, process and partner are serviced', 30_000);
  rollouts.authorizeRotation(plan.id, approver, approved, now);
  stages(east, 'rehearsal', east.names[0], hash('unexpected older version'));
  assert.throws(() => submit(east, 'promote', {}), /pinned-verifier/);
  stages(east, 'rehearsal', east.names[0], east.retired);
  submit(east, 'promote', {});
  const expiredWave = store.pending().find(state => state.releaseId === east.release);
  now += 30_000;
  assert.throws(() => store.assertDispatch(expiredWave, now), /Emergency approval expired/);
  const expiredException = rollouts.export(plan.id, operator, now);
  const { payload: heldByException } = openSignedEnvelope(expiredException, 'trust-rollout', [east.scope.coordinator]);
  assert.equal(heldByException.status, 'held');
  assert.equal(heldByException.waveDispatches[0], null);
  rollouts.withdraw(plan.id, operator, { release: expiredWave.releaseId, operationId: expiredWave.intent.operationId }, hash(nonce()), ++now);
  prepareRelease(east);
  rollouts.replaceWave(plan.id, operator, { previous: expiredWave.releaseId, replacement: east.release }, ++now);
  checkout(east, 'rehearsal', { correlate: false });
  stages(east, 'rehearsal', east.names[0], east.retired);
  stages(east, 'rehearsal', east.names[1], east.retired);
  stages(east, 'rehearsal', east.names[2], null);
  const replacementException = rollouts.rotationRequest(plan.id, approver, 'exception', now);
  assert.equal(replacementException.release, east.release);
  rollouts.authorizeRotation(plan.id, approver,
    authorize(replacementException, 'Approve corrective work for the replacement release while consumers are serviced', 20_000), now);
  submit(east, 'promote', {});
  apply(east);
  checkout(east, 'live', { correlate: false });
  stages(east, 'live', east.names[0], east.retired);
  stages(east, 'live', east.names[1], east.retired);
  stages(east, 'live', east.names[2], null);
  assert.throws(() => submit(west, 'promote', {}), /rotation-east needs current live replacement/);
  const interveningHold = rollouts.export(plan.id, operator, now);
  assert.equal(verifyTrustExport(interveningHold, 'trust-rollout', east.scope, scopes, now).retired, false);
  checkout(east, 'live', { retirement: 'accepted' });
  assert.throws(() => submit(west, 'promote', {}), /retired-identity rejection/);
  const incident = trust.view(east.id, now).workflows[0].incident;
  assert.ok(incident.open);
  trust.respond(east.id, 'checkout', operator.id, { incident: incident.id, request: randomUUID(), type: 'acknowledged', note: '' }, ++now);
  trust.respond(east.id, 'checkout', operator.id, { incident: incident.id, request: randomUUID(), type: 'mitigation',
    note: 'Updated the pinned verifier, reloaded the process, and confirmed the partner bundle before rechecking the retired identity.' }, ++now);
  checkout(east, 'live');
  const response = trust.exportIncident(east.id, 'checkout', incident.id, now);
  assert.equal(verifyTrustExport(response, 'trust-incident', east.scope, scopes, now).recoveryVerified, true);
  checkoutWithEarlyReceipt(east, 'live');
  assert.throws(() => submit(west, 'promote', {}), /rotation-east.*probe receipt falls outside/);
  emergencyReceiptTiming.preceding = exportConsumerReceiptHold(plan, scopes, 'promotion', east, west);
  checkout(east, 'live');
  submit(west, 'promote', {});
  checkoutWithEarlyReceipt(west, 'rehearsal');
  assert.throws(() => store.assertDispatch(store.pending().find(state => state.releaseId === west.release), now), /probe receipt falls outside/);
  emergencyReceiptTiming.dispatch = exportConsumerReceiptHold(plan, scopes, 'dispatch', west, west);
  checkout(west, 'rehearsal');
  apply(west);
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover/);
  const emergencyOutcomeHolds = {};
  for (const [name, result, expected] of [['missing', null, 'unverified'], ['failed', 'failed', 'failed']]) {
    checkout(west, 'live', { result });
    const preview = rollouts.reviewEvidence(plan.id, operator, now).review;
    assert.equal(preview.completionHoldHistory?.length ?? 0, name === 'missing' ? 0 : 1);
    assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover/);
    const { evidence, review } = rollouts.reviewEvidence(plan.id, operator, now);
    assert.equal(review.status, 'held');
    assert.equal(review.hold.gate, 'completion');
    assert.equal(review.hold.criterion, 'consumer-outcome');
    assert.equal(review.hold.target, west.id);
    assert.equal(review.hold.unresolvedConsumers[0].applicationOutcome, expected);
    const recorded = review.completionHoldHistory.at(-1);
    assert.equal(recorded.actor, operator.id);
    assert.equal(recorded.proofSha256, review.hold.proofSha256);
    assert.throws(() => rollouts.complete(plan.id, operator, ++now), /Fresh post-cutover/);
    assert.deepEqual(rollouts.reviewEvidence(plan.id, operator, now).review.completionHoldHistory, review.completionHoldHistory);
    emergencyOutcomeHolds[name] = evidence;
  }
  checkoutWithEarlyReceipt(west, 'live', 'application');
  assert.throws(() => rollouts.complete(plan.id, operator, now), /Fresh post-cutover/);
  emergencyReceiptTiming.completion = exportConsumerReceiptHold(plan, scopes, 'completion', west, west, 'application-receipt-outside-window');
  checkout(west, 'live', { exerciseReceiptDelayMs: 700 });
  assert.equal(rollouts.complete(plan.id, operator, now).status, 'complete');
  const completed = rollouts.export(plan.id, operator, now);
  const verifiedEmergency = verifyTrustExport(completed, 'trust-rollout', east.scope, scopes, now);
  assert.equal(verifiedEmergency.retired, true);
  assert.equal(verifiedEmergency.waveDispatchesVerified, 2);
  assert.equal(verifiedEmergency.completionHoldHistory.length, 3);
  assert.deepEqual(verifiedEmergency.completionHoldHistory.map(record => record.unresolvedConsumers[0].applicationOutcome),
    ['unverified', 'failed', 'unverified']);
  const { payload: replacedProof } = openSignedEnvelope(completed, 'trust-rollout', [east.scope.coordinator]);
  assert.equal(replacedProof.recoveryDispatches[0], null);
  const { payload: dispatchProof } = openSignedEnvelope(replacedProof.waveDispatches[0], 'trust-wave-dispatch', [east.scope.coordinator]);
  const differentValidException = {
    actor: approver.id, receivedAt: dispatchProof.at,
    document: signRotationAuthorization(replacementException, 'Different valid approval for the same proposed exception',
      dispatchProof.at, at(10_000), east.reviewer.privateKey),
  };
  replacedProof.waveDispatches[0] = seal({ ...dispatchProof, exception: differentValidException }, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(replacedProof, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /original wave exception/);
  const after = fixture.map(ctx => {
    const report = transitionReport(trust, ctx.id, { workflow: 'checkout', purpose: 'tls-key-establishment',
      lane: 'live', policy: null, from: at(-60_000), to: null, selections: { legacy: ['X25519'], successor: [], hybrid: ['X25519MLKEM768'] } }, now);
    assert.equal(verifyTrustExport(report.evidence, 'trust-transition', ctx.scope, scopes, now).totals.legacy, 1);
    assert.ok(report.totals.hybrid >= 1);
    return { target: ctx.id, cbom: cbomFor(ctx, now), transition: report.evidence };
  });
  for (const record of before) assert.equal(verifyTrustExport(record.impact, 'trust-impact', scopes.get(record.target), scopes, now).observed, 1);
  const current = openSignedEnvelope(completed, 'trust-rollout', [east.scope.coordinator]).payload;
  [current.rotationLive[0], current.rotationLive[1]] = [current.rotationLive[1], current.rotationLive[0]];
  assert.throws(() => verifyTrustExport(seal(current, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now), /rotation-east/);
  const rotation = {
    schemaVersion: 2, scenario: 'emergency-rotation', sourceRevision: source,
    environment: 'Two isolated coordinator target fixtures with distinct signed workflow observations and release journals',
    manifest: { workflow: 'checkout', targets: fixture.map(ctx => ctx.id), externalPartner: externalPartner.ref,
      consumers: { pinned: east.names[0], reload: east.names[1], external: east.names[2] },
      faults: ['Pinned predecessor', 'Missed process reload', 'Unavailable partner runtime evidence', 'Retired identity still accepted'],
      expected: 'Hold the next wave until required paths verify replacement use and reject the retired identity.',
      verifier: 'node test/control/verify-recovery-scenarios.mjs evidence-directory source-commit --require-signed-cbom --require-scoped-waves --require-dispatch-evidence --require-queued-withdrawal --require-emergency-dispatch' },
    verification: fixture.map(ctx => ctx.config), before, graphProof, held, expiredException, interveningHold, response, completed, after,
    consumerReceiptTiming: { emergency: emergencyReceiptTiming }, emergencyOutcomeHolds,
  };
  const { payload: mismatchedCbom } = openSignedEnvelope(after[0].cbom, 'trust-cbom', [east.scope.coordinator]);
  const certificate = mismatchedCbom.bom.components.find(item =>
    item.hashes?.some(entry => entry.content === hash(east.id + ' replacement certificate')));
  certificate.hashes[0].content = east.retired;
  const mismatchedAfter = [{ ...after[0], cbom: seal(mismatchedCbom, east.scope.privateKey) }, after[1]];
  assert.throws(() => verifyEmergencyRotation({ ...rotation, after: mismatchedAfter }, source, { requireSignedCbom: true }),
    /Inventory path certificate differs from the signed observation/);

  const policy = hash('planned regional candidate');
  const retiredIdentity = hash('planned regional predecessor');
  for (const ctx of fixture) {
    ctx.policy = policy;
    ctx.retired = retiredIdentity;
    now++;
    prepare(ctx, ctx.id === west.id ? [...ctx.names, 'west-signer'] : ctx.names, true);
  }
  const waveConsumerTargets = Object.fromEntries(fixture.map(ctx =>
    [ctx.id, Object.fromEntries(ctx.names.map(name => [name, ctx.replacement]))]));
  const planned = rollouts.create(east.id, 'checkout', operator, { version: east.workflow.version,
    policy, since: at(), waves: fixture.map(ctx => ctx.release), retiredIdentity, waveConsumerTargets, requireConsumerOutcomes: true }, now);
  assert.throws(() => submit(east, 'promote', {}), /rotation-east needs passing shadow/);
  checkout(east, 'rehearsal', { result: null });
  assert.throws(() => submit(east, 'promote', {}), /rotation-east needs passing shadow/);
  checkout(east, 'rehearsal', { correlate: false });
  assert.throws(() => submit(east, 'promote', {}), /signed workflow check refers to a different operation/);
  checkoutWithEarlyReceipt(east, 'rehearsal');
  assert.throws(() => submit(east, 'promote', {}), /probe receipt falls outside/);
  const plannedReceiptTiming = {
    promotion: exportConsumerReceiptHold(planned, scopes, 'promotion', east, east),
  };
  checkout(east, 'rehearsal');
  submit(east, 'promote', {});
  apply(east);
  checkout(east, 'live');
  const beforePromotion = store.export(west.release);
  const priorHolds = verifyTrustExport(rollouts.export(planned.id, operator, now), 'trust-rollout', east.scope, scopes, now).promotionHoldHistory;
  assert.ok(priorHolds.every(hold => hold.target !== west.id), 'A review does not record a promotion attempt');
  assert.throws(() => submit(west, 'promote', { invalid: true }), /Unexpected or missing fields/);
  assert.throws(() => submit(west, 'promote', {}), /rotation-west needs passing shadow/);
  assert.throws(() => submit(west, 'promote', {}), /rotation-west needs passing shadow/);
  assert.deepEqual(store.export(west.release), beforePromotion, 'Held promotion leaves the approved release and journal unchanged');
  const destinationHold = rollouts.export(planned.id, operator, now);
  const verifiedDestinationHold = verifyTrustExport(destinationHold, 'trust-rollout', east.scope, scopes, now);
  assert.equal(verifiedDestinationHold.status, 'held');
  assert.equal(verifiedDestinationHold.waveEvidenceHoldVerified, true);
  assert.equal(verifiedDestinationHold.promotionHoldHistory.length, priorHolds.length + 1);
  const recordedPromotion = verifiedDestinationHold.promotionHoldHistory.find(hold => hold.target === west.id);
  assert.equal(recordedPromotion.actor, operator.id);
  assert.equal(recordedPromotion.at, at());
  assert.equal(recordedPromotion.criterion, 'shadow-paths');
  assert.equal(recordedPromotion.checkpoint.head, hash(beforePromotion.events.at(-1)));
  assert.equal(recordedPromotion.checkpoint.sequence, beforePromotion.events.length);
  assert.equal(recordedPromotion.pairs[0].supportGroup.id, 'platform');
  const { hold: shadowHold } = verifyRetirementMetrics(destinationHold, east.scope, scopes, now);
  assert.equal(shadowHold.criterion, 'shadow-paths');
  assert.equal(shadowHold.lane, 'rehearsal');
  assert.equal(shadowHold.gate, 'promotion');
  assert.equal(shadowHold.destination, west.id);
  assert.equal(shadowHold.release, west.release);
  assert.equal(shadowHold.pairs[0].status, 'unverified');
  assert.deepEqual(shadowHold.pairs[0].supportGroup, { id: 'platform', name: 'Checkout operations' });
  const { payload: destination } = openSignedEnvelope(destinationHold, 'trust-rollout', [east.scope.coordinator]);
  const review = candidate => verifyTrustExport(seal(candidate, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now);
  assert.throws(() => review({ ...destination, blockedReason: 'An unrelated warning' }), /hold does not match its signed proof/);
  assert.throws(() => review({ ...destination, waveEvidenceHold: { ...destination.waveEvidenceHold, release: east.release } }),
    /hold must belong to the wave awaiting promotion or dispatch/);
  const westHold = destination.promotionHolds.find(document =>
    openSignedEnvelope(document, 'trust-wave-promotion-hold', [east.scope.coordinator]).payload.release === west.release);
  const { payload: westAttempt } = openSignedEnvelope(westHold, 'trust-wave-promotion-hold', [east.scope.coordinator]);
  const changedCheckpoint = seal({ ...westAttempt, checkpoint: { ...westAttempt.checkpoint, head: hash('unrelated journal') } }, east.scope.privateKey);
  assert.throws(() => review({ ...destination, promotionHolds: [changedCheckpoint] }), /approved release checkpoint/);
  assert.throws(() => review({ ...destination, promotionHolds: [westHold, westHold] }), /repeats a recorded promotion hold/);
  checkout(east, 'live', { result: 'failed' });
  assert.throws(() => submit(west, 'promote', {}), /rotation-east/);
  const precedingPromotionHold = review(openSignedEnvelope(rollouts.export(planned.id, operator, now),
    'trust-rollout', [east.scope.coordinator]).payload).promotionHoldHistory.find(hold => hold.criterion === 'preceding-live');
  assert.equal(precedingPromotionHold.target, west.id);
  assert.equal(precedingPromotionHold.affectedTarget, east.id);
  assert.equal(precedingPromotionHold.lane, 'live');
  checkout(east, 'live');
  checkout(west, 'rehearsal', { result: 'failed' });
  assert.throws(() => submit(west, 'promote', {}), /rotation-west needs passing shadow/);
  checkout(west, 'rehearsal');
  stages(west, 'rehearsal', west.names[0], west.retired);
  assert.throws(() => submit(west, 'promote', {}), /loaded different digest/);
  const consumerHold = rollouts.export(planned.id, operator, now);
  const { hold: consumerHoldMetrics } = verifyRetirementMetrics(consumerHold, east.scope, scopes, now);
  assert.equal(consumerHoldMetrics.criterion, 'shadow-consumers');
  assert.equal(consumerHoldMetrics.unresolvedConsumers[0].consumer, west.names[0]);
  assert.equal(consumerHoldMetrics.unresolvedConsumers[0].stages.loaded.status, 'different-digest');
  checkout(west, 'rehearsal');
  submit(west, 'promote', {});
  checkout(west, 'rehearsal', { correlate: false });
  assert.throws(() => store.assertDispatch(store.pending().find(state => state.releaseId === west.release), now),
    /signed workflow check refers to a different operation/);
  const dispatchHold = rollouts.export(planned.id, operator, now);
  const queued = openSignedEnvelope(dispatchHold, 'trust-rollout', [east.scope.coordinator]).payload;
  assert.equal(queued.waveDispatches[1], null);
  assert.ok(queued.promotionDecisions[1]);
  assert.equal(queued.consumerOutcomeHold.release, west.release);
  assert.equal(queued.consumerOutcomeHold.proof.evidence.state, 'healthy');
  const verifiedDispatchHold = verifyTrustExport(dispatchHold, 'trust-rollout', east.scope, scopes, now);
  const dispatchReview = rollouts.reviewEvidence(planned.id, operator, now);
  assert.deepEqual(dispatchReview.review, verifiedDispatchHold);
  assert.deepEqual(dispatchReview.evidence, dispatchHold);
  assert.deepEqual(dispatchReview.consumerTiming.map(wave => wave.target), [east.id]);
  assert.throws(() => rollouts.reviewEvidence(planned.id, { ...operator, targets: [east.id] }, now), /Unknown trust rollout/);
  const recordedDispatchHold = verifiedDispatchHold.dispatchHoldHistory[0];
  assert.equal(recordedDispatchHold.pairs[0].path, west.path);
  assert.equal(recordedDispatchHold.pairs[0].supportGroup.id, 'platform');
  assert.equal(recordedDispatchHold.unresolvedConsumers[0].consumer, west.names[0]);
  assert.match(recordedDispatchHold.unresolvedConsumers[0].reason, /different operation/);
  assert.equal(verifiedDispatchHold.status, 'held');
  assert.equal(verifiedDispatchHold.consumerOutcomeHoldVerified, true);
  assert.equal(verifiedDispatchHold.dispatchHoldHistory[0].criterion, 'consumer-outcome');
  const { hold: dispatchMetrics } = verifyRetirementMetrics(dispatchHold, east.scope, scopes, now);
  assert.equal(dispatchMetrics.criterion, 'consumer-outcome');
  assert.equal(dispatchMetrics.gate, 'dispatch');
  assert.equal(dispatchMetrics.unresolvedConsumers[0].status, 'application-outcome-unverified');
  assert.throws(() => verifyTrustExport(seal({ ...queued, blockedReason: 'No application result' }, east.scope.privateKey),
    'trust-rollout', east.scope, scopes, now), /hold does not match the signed runtime and application receipts/);
  const withdrawn = store.pending().find(state => state.releaseId === west.release);
  const withdrawalRequest = { release: withdrawn.releaseId, operationId: withdrawn.intent.operationId };
  assert.throws(() => rollouts.withdraw(planned.id, { ...operator, targets: [west.id] }, withdrawalRequest, hash(nonce()), now), { message: 'Unknown trust rollout' });
  assert.throws(() => rollouts.withdraw(planned.id, operator, { ...withdrawalRequest, operationId: 'another operation' }, hash(nonce()), now),
    /Withdrawal belongs to a different operation/);
  now += 60_001;
  assert.throws(() => store.assertDispatch(withdrawn, now), /stale|expired|window/i);
  const expiredApproval = rollouts.export(planned.id, operator, now);
  const withdrawalKey = hash(nonce());
  assert.equal(rollouts.withdraw(planned.id, operator, withdrawalRequest, withdrawalKey, ++now).waves[1].status, 'expired');
  assert.throws(() => store.assertDispatch(withdrawn, now), /queued promotion changed/);
  prepareRelease(west);
  rollouts.replaceWave(planned.id, operator, { previous: withdrawn.releaseId, replacement: west.release }, ++now);
  assert.equal(rollouts.withdraw(planned.id, operator, withdrawalRequest, withdrawalKey, now).waves[1].id, west.release);
  checkout(east, 'live');
  checkout(east, 'live', { correlate: false });
  checkout(west, 'rehearsal');
  assert.throws(() => submit(west, 'promote', {}), /rotation-east.*different operation/);
  const precedingHold = rollouts.export(planned.id, operator, now);
  assert.equal(openSignedEnvelope(precedingHold, 'trust-rollout', [east.scope.coordinator]).payload.consumerOutcomeHold.proof.lane, 'live');
  assert.equal(verifyTrustExport(precedingHold, 'trust-rollout', east.scope, scopes, now).consumerOutcomeHoldVerified, true);
  checkoutWithEarlyReceipt(east, 'live');
  assert.throws(() => submit(west, 'promote', {}), /rotation-east.*probe receipt falls outside/);
  plannedReceiptTiming.preceding = exportConsumerReceiptHold(planned, scopes, 'promotion', east, west);
  checkout(east, 'live');
  submit(west, 'promote', {});
  const admitted = store.pending().find(state => state.releaseId === west.release);
  checkoutWithEarlyReceipt(west, 'rehearsal', 'application');
  assert.throws(() => store.assertDispatch(admitted, now), /application outcome receipt falls outside/i);
  plannedReceiptTiming.dispatch = exportConsumerReceiptHold(planned, scopes, 'dispatch', west, west, 'application-receipt-outside-window');
  checkout(west, 'rehearsal');
  store.assertDispatch(admitted, now);
  assert.throws(() => rollouts.withdraw(planned.id, operator,
    { release: admitted.releaseId, operationId: admitted.intent.operationId }, hash(nonce()), now), /already been admitted/);
  apply(west);
  assert.throws(() => rollouts.complete(planned.id, operator, now), /Fresh post-cutover/);
  const completionHold = rollouts.export(planned.id, operator, now);
  assert.equal(verifyTrustExport(completionHold, 'trust-rollout', east.scope, scopes, now).status, 'awaiting-final-evidence');
  checkout(west, 'live');
  checkout(west, 'live', { correlate: false });
  assert.throws(() => rollouts.complete(planned.id, operator, now), /Fresh post-cutover/);
  const { evidence: unrelatedOperation, review: wrongOrder } = rollouts.reviewEvidence(planned.id, operator, now);
  assert.equal(wrongOrder.status, 'held');
  assert.equal(wrongOrder.hold.gate, 'completion');
  assert.equal(wrongOrder.hold.criterion, 'consumer-outcome');
  assert.equal(wrongOrder.hold.destination, west.id);
  const [affected] = wrongOrder.hold.unresolvedConsumers;
  assert.equal(affected.consumer, west.names[0]);
  assert.equal(affected.path, west.path);
  assert.equal(affected.supportGroup.id, 'platform');
  assert.match(affected.reason, /different operation/);
  const forgedCompletion = openSignedEnvelope(unrelatedOperation, 'trust-rollout', [east.scope.coordinator]).payload;
  const legacyHold = seal({ ...forgedCompletion, status: 'awaiting-final-evidence' }, east.scope.privateKey);
  assert.deepEqual(verifyTrustExport(legacyHold, 'trust-rollout', east.scope, scopes, now).hold, wrongOrder.hold);
  const legacyReason = forgedCompletion.blockedReason.replace(/^Rollout held: /, '');
  const legacyCompletion = { ...forgedCompletion, status: 'awaiting-final-evidence', blockedReason: legacyReason };
  delete legacyCompletion.completionHolds;
  delete legacyCompletion.completionReceiptScan;
  const archivedHold = seal(legacyCompletion, east.scope.privateKey);
  assert.deepEqual(verifyTrustExport(archivedHold, 'trust-rollout', east.scope, scopes, now).hold, { ...wrongOrder.hold, reason: legacyReason });
  const forgedReason = seal({ ...forgedCompletion, blockedReason: 'The replacement is still loading' }, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(forgedReason, 'trust-rollout', east.scope, scopes, now),
    /Completion outcome hold differs from signed live evidence/);
  forgedCompletion.status = 'verified';
  forgedCompletion.retired = true;
  assert.throws(() => verifyTrustExport(seal(forgedCompletion, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /signed workflow check refers to a different operation/);
  checkoutWithEarlyReceipt(west, 'live');
  stages(west, 'live', west.names[0], west.replacement, hash('different settled order'));
  assert.throws(() => rollouts.complete(planned.id, operator, now), /Fresh post-cutover/);
  plannedReceiptTiming.completion = exportConsumerReceiptHold(planned, scopes, 'completion', west, west);
  const mixedHold = verifyTrustExport(plannedReceiptTiming.completion, 'trust-rollout', east.scope, scopes, now);
  assert.match(mixedHold.hold.reason, /west-signer.*probe receipt falls outside/);
  assert.deepEqual(mixedHold.hold.unresolvedConsumers.map(({ consumer, receiptHold, reason }) =>
    [consumer, receiptHold?.code ?? reason]), [
    ['west-runtime', 'The signed workflow check refers to a different operation'],
    ['west-signer', 'probe-receipt-outside-window'],
  ]);
  const { payload: earlyCompletion } = openSignedEnvelope(plannedReceiptTiming.completion, 'trust-rollout', [east.scope.coordinator]);
  assert.throws(() => verifyTrustExport(seal({ ...earlyCompletion, status: 'verified', retired: true }, east.scope.privateKey),
    'trust-rollout', east.scope, scopes, now), /west-runtime.*different operation/);
  const oldReason = 'Rollout held: ' + west.id + ' · west-runtime · The signed workflow check refers to a different operation';
  const oldHold = { ...earlyCompletion, blockedReason: oldReason, completionHolds: [...earlyCompletion.completionHolds] };
  assert.throws(() => verifyTrustExport(seal(oldHold, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Completion receipt hold differs from signed live evidence/);
  delete oldHold.completionReceiptScan;
  const { payload: oldAttempt } = openSignedEnvelope(oldHold.completionHolds.at(-1), 'trust-rollout-completion-hold', [east.scope.coordinator]);
  delete oldAttempt.completionReceiptScan;
  oldHold.completionHolds = [seal({ ...oldAttempt, reason: oldReason }, east.scope.privateKey)];
  const historicalHold = verifyTrustExport(seal(oldHold, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now);
  assert.equal(historicalHold.hold.reason, oldReason);
  assert.equal(historicalHold.completionHoldHistory.at(-1).reason, oldReason);
  checkout(west, 'live', { outcomeReceiptDelayMs: 500 });
  const beforeFirstUseReceipt = rollouts.export(planned.id, operator, now);
  const { payload: beforeUse } = openSignedEnvelope(beforeFirstUseReceipt, 'trust-rollout', [east.scope.coordinator]);
  const [consumerBefore] = beforeUse.waveLive[1].consumerProof;
  const earlierUseAt = consumerBefore.stages.loaded.event.stateAt;
  const delayedUse = signConsumerEvidence({ ...consumerBefore.stages.exercised.event,
    stateAt: earlierUseAt, observedAt: earlierUseAt, operationSha256: hash('earlier order under the same load') }, west.runtime.privateKey);
  now += 7;
  trust.observeConsumer(west.id, 'checkout', delayedUse, now);
  assert.equal(rollouts.complete(planned.id, operator, now).status, 'complete');
  const plannedCompletion = rollouts.export(planned.id, operator, now);
  const verified = verifyTrustExport(plannedCompletion, 'trust-rollout', east.scope, scopes, now);
  const finalReview = rollouts.reviewEvidence(planned.id, operator, now);
  assert.deepEqual(finalReview.evidence, plannedCompletion);
  assert.deepEqual(finalReview.review, verified);
  const offlineTiming = verifyRetirementMetrics(plannedCompletion, east.scope, scopes, now).waves
    .map(({ target, consumers }) => ({ target, consumers }));
  assert.deepEqual(finalReview.consumerTiming, offlineTiming);
  assert.ok(verified.promotionHoldHistory.some(hold => hash(hold) === hash(recordedPromotion)));
  assert.ok(verified.promotionHoldHistory.some(hold => hash(hold) === hash(precedingPromotionHold)));
  assert.equal(verified.dispatchHoldHistory.length, 2);
  assert.deepEqual(verified.dispatchHoldHistory[0], verifiedDispatchHold.dispatchHoldHistory[0]);
  assert.equal(verified.dispatchHoldHistory[0].operationId, withdrawn.intent.operationId);
  assert.equal(verified.waveTargetsVerified, 2);
  assert.equal(verified.waveDispatchesVerified, 2);
  assert.equal(verified.retired, true);
  assert.equal(verified.completionHoldHistory.length, 2);
  assert.deepEqual(verified.completionHoldHistory[0], wrongOrder.completionHoldHistory[0]);
  const { payload: badHistory } = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]);
  const { payload: badHold } = openSignedEnvelope(badHistory.completionHolds[0], 'trust-rollout-completion-hold', [east.scope.coordinator]);
  badHistory.completionHolds[0] = seal({ ...badHold, reason: 'The replacement is still loading' }, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(badHistory, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Recorded completion hold differs from signed live evidence/);
  badHold.waves[0].sequence = 1;
  badHistory.completionHolds[0] = seal(badHold, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(badHistory, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Recorded completion hold requires a verified deployment in each wave/);
  const invalidStageReceipt = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  const exercise = invalidStageReceipt.waveLive[1].consumerProof[0].stages.exercised;
  exercise.receivedAt = at(1);
  assert.throws(() => verifyTrustExport(seal(invalidStageReceipt, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Consumer receipt is outside the signed evidence window/);
  const invalidFirstUse = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  const consumerAfter = invalidFirstUse.waveLive[1].consumerProof[0];
  assert.equal(consumerAfter.firstUse.event.stateAt, earlierUseAt);
  assert.deepEqual(consumerAfter.stages.exercised, consumerBefore.stages.exercised);
  consumerAfter.firstUse.receivedAt = at(1);
  assert.throws(() => verifyTrustExport(seal(invalidFirstUse, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Consumer receipt is outside the signed evidence window/);
  delete consumerAfter.firstUse;
  assert.throws(() => verifyTrustExport(seal(invalidFirstUse, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Supply the first-use projection/);
  const missingReceiptPolicy = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  const missingPolicyProof = openSignedEnvelope(missingReceiptPolicy.promotionDecisions[1], 'trust-wave-decision', [east.scope.coordinator]).payload;
  delete missingPolicyProof.shadow.evidence.consumerReceiptTimingRequired;
  missingReceiptPolicy.promotionDecisions[1] = seal(missingPolicyProof, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(missingReceiptPolicy, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Wave evidence omits the consumer receipt timing requirement/);
  const misrouted = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  const westDecision = openSignedEnvelope(misrouted.promotionDecisions[1], 'trust-wave-decision', [east.scope.coordinator]).payload;
  westDecision.shadow = westDecision.preceding[0];
  misrouted.promotionDecisions[1] = seal(westDecision, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(misrouted, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now), /rotation-west/);
  const missing = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  missing.waveDispatches[1] = null;
  assert.throws(() => verifyTrustExport(seal(missing, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /Signed dispatch evidence is missing/);
  const swapped = openSignedEnvelope(plannedCompletion, 'trust-rollout', [east.scope.coordinator]).payload;
  const westDispatch = openSignedEnvelope(swapped.waveDispatches[1], 'trust-wave-dispatch', [east.scope.coordinator]).payload;
  westDispatch.operationId = east.release + '-3';
  swapped.waveDispatches[1] = seal(westDispatch, east.scope.privateKey);
  assert.throws(() => verifyTrustExport(seal(swapped, east.scope.privateKey), 'trust-rollout', east.scope, scopes, now),
    /different deployment operation/);
  rotation.consumerReceiptTiming.planned = plannedReceiptTiming;
  rotation.plannedRollout = { evidenceClass: 'fixture', destinationHold, consumerHold, dispatchHold, expiredApproval, completionHold,
    unrelatedOperation, beforeFirstUseReceipt, completed: plannedCompletion };
  const footprintDir = mkdtempSync(join(tmpdir(), 'trustspan-rollout-footprint-'));
  try {
    const snapshot = join(footprintDir, 'rollout.sqlite');
    await backup(store.db, snapshot);
    const input = { snapshot, sha256: digest(readFileSync(snapshot)), before: at() };
    const profiles = await Promise.all(fixture.map(async ({ scope }) =>
      verifyEvidenceRetention(await profileEvidenceRetention(input, scope, now), scope, now)));
    for (const [family, expected] of [['rollout-promotion-decisions', 6], ['rollout-dispatch-decisions', 4],
      ['rollout-completions', 2], ['rollout-completion-holds', 5]]) {
      assert.equal(profiles[0].counts[family].all.records, expected);
      assert.ok(profiles[0].counts[family].all.bytes > 0);
      assert.deepEqual(profiles[1].counts[family].all, { records: 0, bytes: 0 });
    }
    assert.equal(profiles[0].counts['rollout-completions'].older.records, 1);
    assert.ok(profiles[0].counts['rollout-promotion-holds'].older.records >= verified.promotionHoldHistory.length);
    assert.deepEqual(profiles[1].counts['rollout-promotion-holds'].all, { records: 0, bytes: 0 });
    assert.ok(profiles[0].counts['rollout-dispatch-holds'].older.records > 0);
    assert.deepEqual(profiles[1].counts['rollout-dispatch-holds'].all, { records: 0, bytes: 0 });
  } finally {
    rmSync(join(footprintDir, 'rollout.sqlite'), { force: true });
    rmdirSync(footprintDir);
  }
  verifySingleTargetRollout();
  rotation.caRetirementRollouts = { planned: exerciseApprovedCaRollout(), emergency: exerciseApprovedCaRollout(true) };
  rotation.latestTransitionRollout = exerciseLatestTransitionRollout();
  verifyEmergencyRotation(rotation, source, { requireSignedCbom: true, requireScopedWaves: true,
    requireDispatchEvidence: true, requireQueuedWithdrawal: true, requireEmergencyDispatch: true, requireCaRetirementControls: true,
    requireLatestTransitionRollout: true, requireRecordedDispatchHolds: true, requireRolloutProbeReceipts: true, requireConsumerReceiptChronology: true,
    requireRetirementReceiptTiming: true, requireRecordedCompletionHolds: true, requireRolloutFirstUse: true });
  const { completionHolds, ...withoutCompletionHolds } = openSignedEnvelope(rotation.completed,
    'trust-rollout', [east.scope.coordinator]).payload;
  assert.ok(completionHolds.length);
  assert.throws(() => verifyEmergencyRotation({ ...rotation, completed: seal(withoutCompletionHolds, east.scope.privateKey) },
    source, { requireRecordedCompletionHolds: true }), /Retain every distinct completion attempt after recovery/);
  if (process.env.TRUSTSPAN_ROTATION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ROTATION_EVIDENCE, JSON.stringify(rotation, null, 2) + '\n');
  console.log('Emergency and planned rotation verified destination gates, signed dispatch rechecks, post-cutover checks, and offline retirement.');
} finally {
  store.close();
}
