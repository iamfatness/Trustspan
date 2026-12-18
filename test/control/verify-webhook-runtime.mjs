import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyRiskNotification } from '../../src/trust-risk-evidence.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { verifyApprovedTransitionCoverage, verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';

const [file, revision, ...flags] = process.argv.slice(2);
assert.ok(file && revision && flags.every(flag => ['--require-owned-staging', '--require-webhook-signer-lookup',
  '--require-webhook-advisory', '--require-webhook-algorithm-lookup', '--require-webhook-signature-cbom',
  '--require-webhook-signature-transition', '--require-transition-verifier-cutoff'].includes(flag)),
  'Usage: node test/control/verify-webhook-runtime.mjs evidence.json source-commit [--require-owned-staging] [--require-webhook-signer-lookup] [--require-webhook-advisory] [--require-webhook-algorithm-lookup] [--require-webhook-signature-cbom] [--require-webhook-signature-transition] [--require-transition-verifier-cutoff]');
assert.match(revision, /^[a-f0-9]{40}$/);
const { verification, evidence, checkpoints, session } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const ownedStaging = Boolean(session);
if (flags.includes('--require-owned-staging')) assert.ok(ownedStaging, 'Missing signed owned-staging session');
if (ownedStaging) {
  assert.equal(scope.selected.environment, 'staging');
  const verified = verifyTrustExport(session, accessSessionKind, scope);
  assert.equal(verified.role, 'reviewer');
  assert.equal(verified.coordinatorBuild?.sourceRevision, revision);
}
const fixture = ownedStaging ? checkpoints : signed(evidence, 'webhook-runtime-recovery');
assert.equal(fixture.schemaVersion, 1);
if (!ownedStaging) {
  assert.equal(fixture.evidenceClass, 'fixture');
  assert.equal(fixture.sourceRevision, revision);
}
const { workflow, version, policy, path, telemetrySource } = fixture;
for (const digest of [version, policy, path]) assert.match(digest, sha256);

function snapshot(document) {
  verifyTrustExport(document, 'workflow-health', scope);
  const health = signed(document, 'workflow-health');
  if (ownedStaging) assert.equal(health.coordinatorBuild?.sourceRevision, revision);
  assert.equal(health.workflow, workflow);
  assert.equal(health.version, version);
  assert.equal(health.policy, policy);
  assert.deepEqual(health.paths.map(item => item.path.id), [path]);
  return health;
}

function verifyRuntime(document, expected) {
  const verified = verifyTrustExport(document, 'trust-runtime-report', scope);
  const report = signed(document, 'trust-runtime-report');
  if (ownedStaging) assert.equal(report.coordinatorBuild?.sourceRevision, revision);
  assert.equal(report.workflow, workflow);
  assert.equal(report.version, version);
  assert.equal(report.policy, policy);
  assert.equal(report.sources.length, 1);
  const [row] = report.sources;
  assert.equal(row.rule.source, telemetrySource);
  assert.equal(row.rule.profile, 'webhook');
  assert.equal(row.rule.path, path);
  assert.equal(row.status, 'degraded');
  assert.equal(verified.windowCoverage[0].status, 'receipt-verified');
  assert.equal(verified.heartbeatCoverage[0].status, 'receipt-verified');
  assert.equal(row.recent.length, expected.length);
  assert.equal(verified.operationLinks.length, expected.length);
  const outcomes = new Map();
  for (const [operation, result, reason, algorithm, verifier, outcome] of expected) {
    const operationSha256 = hash(operation);
    const item = row.recent.find(candidate => candidate.event.operationSha256 === operationSha256);
    assert.deepEqual([item.result, item.reason, item.event.algorithm, item.event.lifetimeSeconds], [result, reason, algorithm, null]);
    const link = verified.operationLinks.find(candidate => candidate.eventSha256 === item.event.id);
    assert.equal(link.operationSha256, operationSha256);
    assert.equal(link.probeResult, result === 'passed' ? 'passed' : 'failed');
    assert.equal(link.verifierResult, verifier);
    assert.equal(link.outcomeResult, outcome);
    outcomes.set(operation, link);
  }
  return outcomes;
}

const baseline = snapshot(fixture.baseline);
assert.equal(baseline.paths[0].status, 'healthy');
assert.equal(baseline.paths[0].outcome.status, 'passed');
assert.equal(baseline.paths[0].decisions[1].decision.reason, 'retired-credential');
const activeSigner = baseline.paths[0].decisions[0].decision.credentialSha256;
const retiredSigner = baseline.requiredDecisions[path].retiredCredentialSha256;
assert.match(activeSigner, sha256);
assert.match(retiredSigner, sha256);
assert.notEqual(activeSigner, retiredSigner);
const attemptResults = [
  ['before', 'passed', 'accepted', 'ed25519', 'accepted', 'passed'],
  ['repeat', 'failed', 'replay-denied', 'ed25519', 'denied', 'failed'],
  ['other_endpoint', 'failed', 'invalid-signature', null, 'denied', 'failed'],
  ['changed_body', 'failed', 'invalid-signature', null, 'denied', 'failed'],
  ['expired', 'failed', 'expired', 'ed25519', 'denied', 'failed'],
  ['future', 'failed', 'expired', 'ed25519', 'denied', 'failed'],
  ['retired', 'failed', 'signer-denied', 'ed25519', 'denied', 'failed'],
  ['inbox_unavailable', 'unknown', 'unobserved', 'ed25519', null, 'missing'],
];
const degraded = verifyRuntime(fixture.degraded, attemptResults);
assert.equal(degraded.get('before').probeReceiptSha256, hash(baseline.paths[0].evidence));
const recovered = verifyRuntime(fixture.recovered, [...attemptResults, ['recovered', 'passed', 'accepted', 'ed25519', 'accepted', 'passed']]);
const unverified = snapshot(fixture.unverifiedRetirement);
assert.equal(unverified.paths[0].decisions[1].status, 'unverified');
assert.equal(unverified.paths[0].decisions[1].decision.reason, 'challenge-inconclusive');
assert.equal(unverified.paths[0].decisions[1].decision.credentialSha256, retiredSigner);
const pending = snapshot(fixture.pending);
assert.ok(unverified.at < pending.at);
assert.deepEqual(unverified.incident, pending.incident);
assert.equal(unverified.paths[0].operationSha256, pending.paths[0].operationSha256);
assert.equal(pending.paths[0].decisions[0].status, 'accepted');
assert.equal(pending.paths[0].decisions[1].status, 'rejected');
assert.equal(pending.paths[0].outcome.status, 'missing');
assert.ok(pending.incident.open);

assert.equal(verifyTrustExport(fixture.recovery, 'trust-incident', scope).recoveryVerified, true);
const incident = signed(fixture.recovery, 'trust-incident');
if (ownedStaging) assert.equal(incident.coordinatorBuild?.sourceRevision, revision);
assert.equal(incident.workflow, workflow);
assert.equal(incident.id, pending.incident.id);
const closed = incident.checks.at(-1).paths[0];
const link = recovered.get('recovered');
assert.equal(closed.operationSha256, link.operationSha256);
assert.equal(closed.operationSha256, pending.paths[0].operationSha256);
assert.equal(closed.decisions[0].decision.credentialSha256, activeSigner);
assert.equal(closed.decisions[1].decision.credentialSha256, retiredSigner);
assert.equal(closed.decisions[1].decision.reason, 'retired-credential');
assert.equal(hash(closed.outcome.evidence), link.outcomeReceiptSha256);
assert.equal(hash(closed.decisions[0].evidence), link.verifierReceiptSha256);
assert.equal(hash(closed.evidence), link.probeReceiptSha256);
function verifySignerLookups(lookups) {
  requireShape(lookups, ['unobserved', 'baseline', 'denied', 'inboxUnavailable', 'inconclusive', 'pendingActive', 'pendingRetired', 'recovered', 'absent']);
  const noAcceptance = 'No current accepted webhook signing decision';
  const noControl = 'No current conclusive webhook retirement check';
  const recoveredAt = closed.outcome.receivedAt;
  for (const [name, signer, match, acceptance, attempt, retirement, application, reason, checkpoint] of [
    ['unobserved', activeSigner, 0, 'unknown', null, null, null, noAcceptance, null],
    ['baseline', activeSigner, 1, 'matched', ['accepted', 'authorized', 'before'], null, 'passed', null, baseline],
    ['denied', retiredSigner, 1, 'unknown', ['denied', 'retired-credential', 'retired'], 'unknown', 'failed', noAcceptance, null],
    ['inboxUnavailable', activeSigner, 0, 'unknown', ['unverified', 'source-unavailable', 'inbox_unavailable'], null, 'missing', noAcceptance, null],
    ['inconclusive', retiredSigner, 1, 'different-key', null, 'unknown', null, noControl, unverified],
    ['pendingActive', activeSigner, 1, 'matched', ['accepted', 'authorized', 'recovered'], null, 'missing', null, pending],
    ['pendingRetired', retiredSigner, 1, 'different-key', null, 'rejected', null, null, pending],
    ['recovered', activeSigner, 1, 'matched', ['accepted', 'authorized', 'recovered'], null, 'passed', null, null],
    ['absent', hash('Unseen webhook signing key'), 0, 'different-key', null, null, null, null, null],
  ]) {
    const document = lookups[name];
    const payload = signed(document, 'trust-target-graph-impact');
    const result = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    assert.deepEqual(payload.input, { scope: 'target', direction: 'consumers', action: 'revoke', webhookSignerSha256: signer });
    assert.equal(result.coverageProtocol, 'webhook-signer');
    assert.deepEqual([result.scanned, result.matched, result.truncated], [1, match, false]);
    if (ownedStaging) assert.equal(result.coordinatorBuild?.sourceRevision, revision);
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.deepEqual([graph.workflow, graph.version, graph.policy, graph.monitoringSince], [workflow, version, policy, baseline.since]);
    assert.equal(result.webhookSigners.length, 1);
    const [row] = result.webhookSigners[0].bindings;
    assert.deepEqual([row.path, row.vantage, row.verifier, row.owner.id], [path, null, baseline.requiredDecisions[path].source, baseline.paths[0].owner.id]);
    assert.deepEqual([row.accepted, row.retirement, row.applicationOutcome?.status ?? null], [acceptance, retirement, application]);
    assert.deepEqual(result.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
      match ? [[workflow, graph.owner.id, acceptance === 'matched' ? 'confirmed' : 'unknown']] : []);
    assert.deepEqual(result.coverageWorkflows.flatMap(item => item.gaps.map(gap => [item.workflow, gap.path, gap.owner.id, gap.reason])),
      reason ? [[workflow, path, row.owner.id, reason]] : []);
    const health = snapshot(graph.documents[graph.webhookSignerLookup.healthSha256]);
    assert.equal(result.at, health.at);
    const [check] = health.paths;
    if (checkpoint) {
      assert.ok(result.at >= checkpoint.at);
      assert.deepEqual(check.evidence, checkpoint.paths[0].evidence);
      assert.deepEqual(check.outcome.evidence, checkpoint.paths[0].outcome.evidence);
      assert.deepEqual(check.decisions.map(item => item.evidence), checkpoint.paths[0].decisions.map(item => item.evidence));
    }
    if (name === 'unobserved') assert.equal(check.evidence, null);
    if (name === 'recovered' || name === 'absent') {
      assert.ok(result.at >= recoveredAt);
      assert.deepEqual(check.evidence, closed.evidence);
      assert.deepEqual(check.outcome.evidence, closed.outcome.evidence);
    }
    if (attempt) {
      const operation = check.decisions.find(item => item.purpose === 'operation');
      assert.deepEqual([row.attempt.status, row.attempt.reason, row.attempt.operationSha256, row.attempt.evidenceSha256, row.attempt.receivedAt],
        [attempt[0], attempt[1], hash(attempt[2]), hash(operation.evidence), operation.receivedAt]);
      assert.deepEqual(row.applicationOutcome, { status: application,
        evidenceSha256: check.outcome.evidence ? hash(check.outcome.evidence) : null, receivedAt: check.outcome.receivedAt });
    } else {
      assert.equal(row.attempt, null);
    }
    if (retirement === 'rejected' || name === 'inconclusive') {
      const control = check.decisions.find(item => item.purpose === 'retirement');
      assert.equal(row.retirementEvidenceSha256, hash(control.evidence));
    }
  }
  return true;
}

function verifyAlgorithmLookups(lookups) {
  requireShape(lookups, ['unobserved', 'denied', 'pending', 'recovered', 'nonmatch', ...(!ownedStaging ? ['expired', 'sharedVerifier'] : [])]);
  const unknown = 'No current signed and received webhook signature decision';
  const cases = [
    ['unobserved', 'ed25519', 0, unknown, 'missing', null],
    ['denied', 'ed25519', 0, unknown, 'failed', 'changed_body'],
    ['pending', 'ed25519', 1, null, 'missing', 'recovered'],
    ['recovered', 'ed25519', 1, null, 'passed', 'recovered'],
    ['nonmatch', 'ed448', 0, null, 'passed', 'recovered'],
    ...(!ownedStaging ? [['expired', 'ed25519', 0, unknown, 'stale', 'recovered']] : []),
  ];
  for (const [name, algorithm, matches, reason, outcome, label] of cases) {
    const document = lookups[name];
    const payload = signed(document, 'trust-target-graph-impact');
    const report = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    assert.equal(payload.input.algorithmRef.toLowerCase(), 'webhook-signature:' + algorithm);
    assert.equal(report.subject.ref, 'webhook-signature:' + algorithm);
    assert.equal(report.coverageProtocol, 'webhook-signature');
    assert.deepEqual([report.scanned, report.matched, report.affectedWorkflows, report.truncated], [1, matches, matches, false]);
    if (ownedStaging) assert.equal(report.coordinatorBuild?.sourceRevision, revision);
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    const health = snapshot(graph.documents[graph.webhookAlgorithmLookup.healthSha256]);
    const [check] = health.paths;
    const operation = check.decisions.find(item => item.purpose === 'operation');
    assert.equal(check.operationSha256 ?? null, label ? hash(label) : null);
    assert.equal(check.outcome.status, outcome);
    const gaps = report.coverageWorkflows.flatMap(item => item.gaps);
    assert.deepEqual(gaps.map(gap => [gap.path, gap.vantage, gap.owner.id, gap.reason]),
      reason ? [[path, null, baseline.paths[0].owner.id, reason]] : []);
    if (reason && operation?.evidence) assert.equal(gaps[0].evidenceSha256, hash(operation.evidence));
    assert.deepEqual(report.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
      matches ? [[workflow, graph.owner.id, 'confirmed']] : []);
    if (matches) {
      assert.equal(operation.decision.webhookSignatureAlgorithm, 'Ed25519');
      assert.equal(typeof operation.receivedAt, 'string');
      assert.equal(graph.workflowEvidenceReceiptTimes[hash(operation.evidence)], operation.receivedAt);
    }
  }
  if (!ownedStaging) {
    const shared = verifyTrustExport(lookups.sharedVerifier, 'trust-target-graph-impact', scope);
    assert.deepEqual([shared.scanned, shared.matched, shared.affectedWorkflows, shared.truncated], [2, 1, 1, false]);
    assert.deepEqual(shared.workflowDependencies.map(item => item.workflow), [workflow]);
    const archivePath = hash({ from: 'entry:webhook-archive', to: 'archive-inbox' });
    assert.deepEqual(shared.coverageWorkflows.flatMap(item => item.gaps.map(gap => [item.workflow, gap.path, gap.owner.id, gap.reason])),
      [['webhook-archive', archivePath, 'archive-support', unknown]]);
  }
  return true;
}

function verifyWebhookCbom(packets) {
  requireShape(packets, ['unobserved', 'denied', 'pending', 'recovered', ...(!ownedStaging ? ['expired'] : [])]);
  const cases = [
    ['unobserved', 'unknown', 'missing'],
    ['denied', 'unknown', 'failed'],
    ['pending', 'observed', 'missing'],
    ['recovered', 'observed', 'passed'],
    ...(!ownedStaging ? [['expired', 'unknown', 'stale']] : []),
  ];
  for (const [label, status, outcome] of cases) {
    const packet = packets[label];
    const review = verifyWorkflowCbomEvidence(packet, scope);
    const health = snapshot(packet.health);
    const [check] = health.paths;
    assert.ok(review.workflowHealthBound && review.workflowScoped);
    assert.deepEqual([review.workflow, review.workflowRevision, review.policy, review.at], [workflow, version, policy, health.at]);
    const [{ path: actualPath, observer, supportGroup, webhookSignature }] = review.pairs;
    assert.deepEqual([actualPath, observer, supportGroup], [path, null, baseline.paths[0].owner.id]);
    assert.equal(check.outcome.status, outcome);
    const expected = { source: baseline.requiredDecisions[path].source, status };
    if (status === 'observed') {
      const [decision] = check.decisions;
      assert.equal(check.operationSha256, closed.operationSha256);
      assert.match(webhookSignature.algorithmRef, /^urn:trustspan:webhook-signature:[a-f0-9]{64}$/);
      Object.assign(expected, { algorithm: 'Ed25519', algorithmRef: webhookSignature.algorithmRef,
        operationSha256: check.operationSha256, probeReceiptSha256: hash(check.evidence), probeReceivedAt: check.probeReceivedAt,
        verifierReceiptSha256: hash(decision.evidence), verifierReceivedAt: decision.receivedAt });
    }
    assert.deepEqual(webhookSignature, expected);
  }
  return true;
}

function verifySignatureTransition(proof) {
  requireShape(proof, ['initialAttempts', 'approval', 'report', 'pending', 'recovered',
    ...(Object.hasOwn(proof, 'beforeReceipt') ? ['beforeReceipt'] : [])]);
  const earlier = verifyTrustExport(proof.initialAttempts, 'trust-transition', scope);
  const attemptManifest = signed(proof.initialAttempts, 'trust-transition');
  assert.equal(attemptManifest.purpose, 'webhook-signature');
  assert.deepEqual(earlier.totals, { attempts: 8, legacy: 0, successor: ownedStaging ? 1 : 0, hybrid: 0, other: 0,
    unknown: ownedStaging ? 7 : 8, succeeded: 1, failed: 6, inconclusive: 1 });
  const [earlierCohort] = attemptManifest.cohorts;
  assert.deepEqual([earlierCohort.path, earlierCohort.vantage], [path, null]);
  const samples = new Map(earlierCohort.samples.map(sample => {
    const { payload } = openSignedEnvelope(attemptManifest.probeReceipts[sample.observationSha256], 'workflow-check', scope.trust.evidenceKeys);
    return [payload.operationSha256, sample];
  }));
  assert.equal(samples.size, 8);
  const previous = samples.get(hash('before'));
  const tampered = samples.get(hash('changed_body'));
  const unavailable = samples.get(hash('inbox_unavailable'));
  assert.deepEqual([previous.result, previous.selection], ['succeeded', ownedStaging ? 'ed25519' : null]);
  assert.deepEqual([tampered.result, tampered.selection, tampered.verifierOutcome], ['failed', null, 'invalid-signature']);
  assert.deepEqual([unavailable.result, unavailable.selection, unavailable.verifierOutcome], ['inconclusive', null, 'source-unavailable']);
  assert.ok([previous, tampered, unavailable].every(item => item.verifierSha256 && item.verifierReceivedAt));

  const transition = signed(proof.report, 'trust-transition');
  const beforeAck = snapshot(proof.pending);
  const afterAck = snapshot(proof.recovered);
  if (ownedStaging) {
    assert.equal(transition.coordinatorBuild.sourceRevision, revision);
    assert.deepEqual(attemptManifest.coordinatorBuild, transition.coordinatorBuild);
  }
  const [pendingCheck] = beforeAck.paths;
  const [recoveredCheck] = afterAck.paths;
  assert.equal(pendingCheck.outcome.status, 'missing');
  assert.equal(recoveredCheck.outcome.status, 'passed');
  assert.equal(pendingCheck.operationSha256, closed.operationSha256);
  assert.equal(recoveredCheck.operationSha256, closed.operationSha256);
  assert.deepEqual([pendingCheck.evidence, pendingCheck.decisions[0]], [recoveredCheck.evidence, recoveredCheck.decisions[0]]);
  assert.equal(hash(recoveredCheck.outcome.evidence), link.outcomeReceiptSha256);
  assert.ok(transition.to <= beforeAck.at && beforeAck.at < recoveredCheck.outcome.receivedAt);
  assert.equal(transition.cohorts.length, 1);
  const [cohort] = transition.cohorts;
  assert.deepEqual([cohort.path, cohort.vantage, cohort.samples.length], [path, null, 1]);
  const [sample] = cohort.samples;
  assert.deepEqual([sample.selection, sample.result, sample.observationSha256, sample.probeReceivedAt, sample.verifierSha256, sample.verifierReceivedAt],
    ['ed25519', 'succeeded', hash(recoveredCheck.evidence), recoveredCheck.probeReceivedAt, hash(recoveredCheck.decisions[0].evidence),
      recoveredCheck.decisions[0].receivedAt]);
  if (proof.beforeReceipt) {
    const early = signed(proof.beforeReceipt, 'trust-transition');
    const review = verifyTransitionCoverage(proof.beforeReceipt, proof.recovered, scope);
    if (ownedStaging) assert.deepEqual(early.coordinatorBuild, transition.coordinatorBuild);
    assert.equal(early.purpose, transition.purpose);
    assert.equal(early.from, transition.from);
    assert.ok(early.to < sample.verifierReceivedAt && sample.verifierReceivedAt <= transition.to);
    const [pendingCohort] = early.cohorts;
    assert.deepEqual([pendingCohort.path, pendingCohort.vantage, pendingCohort.samples.length], [path, null, 1]);
    const [unverifiedSample] = pendingCohort.samples;
    assert.deepEqual([unverifiedSample.observationSha256, unverifiedSample.probeReceivedAt, unverifiedSample.selection,
      unverifiedSample.result, unverifiedSample.verifierOutcome],
    [sample.observationSha256, sample.probeReceivedAt, null, 'inconclusive', 'missing-decision']);
    assert.equal(review.verifierReceiptsVerified, 0);
  }
  const approvalResults = [[proof.pending, 'hold', 'unverified'], [proof.recovered, 'meets-criteria', 'passed']];
  for (const [health, readiness, application] of approvalResults) {
    const review = verifyApprovedTransitionCoverage(proof.report, health, proof.approval, scope);
    assert.equal(review.approval.evidenceClass, ownedStaging ? 'owned-staging' : 'fixture');
    assert.equal(review.verifierReceiptsVerified, 1);
    assert.equal(review.readiness.aggregate.adoptionPercent, 100);
    assert.equal(review.readiness.status, readiness);
    assert.deepEqual(review.readiness.cohorts.map(row => [row.latestAccepted, row.applicationOutcome]), [[true, application]]);
  }
  const historical = verifyApprovedTransitionCoverage(proof.report, proof.recovered, proof.approval, scope, Date.now(), { assessAtWindowEnd: true });
  assert.equal(historical.readiness.status, 'hold');
  assert.ok(historical.readiness.cohorts[0].reasons.includes('application-outcome-unverified'));
  return true;
}

function verifyAdvisoryDispatch(proof) {
  assert.ok(ownedStaging, 'Webhook advisory receiver proof requires an owned-staging session');
  requireShape(proof, ['document', 'receiverReceipt', 'receiverPublicKey']);
  const delivered = verifyRiskNotification(proof.document, scope);
  const payload = signed(proof.document, 'trust-risk-notification');
  const group = 'checkout-support';
  const route = 'stage-webhook-owner';
  assert.deepEqual([delivered.advisory, delivered.workflow, delivered.workflowRevision, delivered.policy, delivered.status],
    ['staging-webhook-ed25519', workflow, version, policy, 'delivered']);
  assert.deepEqual(delivered.delivery.recipientGroupsConfirmed, [group]);
  assert.equal(delivered.delivery.acceptedDestinations.length, 1);
  assert.equal(delivered.delivery.dispatches.length, 1);
  const [acceptance] = delivered.delivery.acceptedDestinations;
  const [dispatch] = delivered.delivery.dispatches;
  assert.equal(acceptance.route, route);
  assert.equal(dispatch.matches.length, 1);
  const [match] = dispatch.matches;
  assert.deepEqual([match.path, match.purpose, match.algorithm, match.probeReceiptStatus, match.verifierReceiptStatus],
    [path, 'webhook-signature', 'ED25519', 'verified', 'verified']);
  assert.equal(match.evidenceSha256, link.probeReceiptSha256);
  assert.equal(match.verifierReceiptSha256, link.verifierReceiptSha256);
  const dispatchHealth = snapshot(payload.delivery.dispatchProofs[dispatch.evidenceSha256]);
  const [operation] = dispatchHealth.paths;
  assert.equal(operation.operationSha256, closed.operationSha256);
  assert.equal(hash(operation.outcome.evidence), link.outcomeReceiptSha256);

  const receiver = createPublicKey(proof.receiverPublicKey);
  const receiverId = evidenceKeyId(receiver);
  assert.ok(scope.trust.evidenceKeys.map(evidenceKeyId).includes(receiverId), 'The staging receiver key must be enrolled');
  const operationSigners = [
    openSignedEnvelope(operation.evidence, 'workflow-check', scope.trust.evidenceKeys).signer,
    openSignedEnvelope(operation.decisions[0].evidence, 'workflow-verifier', scope.trust.evidenceKeys).signer,
    openSignedEnvelope(operation.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys).signer,
  ];
  assert.ok(![...operationSigners, ...[scope.coordinator, ...scope.trust.approvalKeys].map(evidenceKeyId)].includes(receiverId),
    'The HTTPS receiver must sign independently of the workflow and coordinator');
  const kind = 'staging-webhook-advisory-acceptance';
  const { payload: receipt } = openSignedEnvelope(proof.receiverReceipt, kind, [receiver]);
  assert.match(receipt.receiverPod, /^[a-f0-9-]{36}$/);
  assert.equal(receipt.at, new Date(receipt.at).toISOString());
  assert.ok(acceptance.attemptedAt <= receipt.at && receipt.at <= acceptance.acceptedAt);
  assert.deepEqual(receipt, { schemaVersion: 1, kind, sourceRevision: revision, receiverPod: receipt.receiverPod,
    target: scope.selected.targetId, workflow, notification: delivered.notification, advisorySha256: payload.record.revision,
    workflowRevision: version, policy, route, group, endpointSha256: acceptance.endpointSha256,
    deliveryId: acceptance.deliveryId, at: receipt.at });
  return true;
}

if (flags.includes('--require-webhook-signature-transition')) assert.ok(fixture.signatureTransition, 'Missing signed webhook signature transition');
if (flags.includes('--require-transition-verifier-cutoff')) assert.ok(fixture.signatureTransition?.beforeReceipt,
  'Missing signed transition before the verifier decision arrived');
const webhookSignatureTransitionVerified = fixture.signatureTransition && verifySignatureTransition(fixture.signatureTransition);
if (flags.includes('--require-webhook-signature-cbom')) assert.ok(fixture.cbomCheckpoints, 'Missing signed webhook signature CBOM checkpoints');
const webhookSignatureCbomVerified = fixture.cbomCheckpoints && verifyWebhookCbom(fixture.cbomCheckpoints);
if (flags.includes('--require-webhook-algorithm-lookup')) assert.ok(fixture.algorithmLookups, 'Missing signed webhook algorithm impact reports');
const webhookAlgorithmLookupVerified = fixture.algorithmLookups && verifyAlgorithmLookups(fixture.algorithmLookups);
if (flags.includes('--require-webhook-advisory')) assert.ok(fixture.advisoryDispatch, 'Missing signed webhook advisory dispatch and acceptance');
const webhookAdvisoryDispatchVerified = fixture.advisoryDispatch && verifyAdvisoryDispatch(fixture.advisoryDispatch);
if (flags.includes('--require-webhook-signer-lookup')) assert.ok(fixture.signerLookups, 'Missing signed webhook signer lookup reports');
const webhookSignerLookupVerified = fixture.signerLookups && verifySignerLookups(fixture.signerLookups);
console.log(JSON.stringify({ evidenceClass: ownedStaging ? 'owned-staging' : 'fixture', sourceRevision: revision, workflow, webhookRuntimeVerified: true,
  duplicateDenialVerified: true, expiredRetirementWasUnknown: true, retiredPublisherDenialVerified: true, pendingOutcomeVerified: true, recoveryVerified: true,
  ...(webhookSignerLookupVerified && { webhookSignerLookupVerified }), ...(webhookAdvisoryDispatchVerified && { webhookAdvisoryDispatchVerified }),
  ...(webhookAlgorithmLookupVerified && { webhookAlgorithmLookupVerified }), ...(webhookSignatureCbomVerified && { webhookSignatureCbomVerified }),
  ...(webhookSignatureTransitionVerified && { webhookSignatureTransitionVerified }),
  ...(fixture.signatureTransition?.beforeReceipt && { transitionVerifierCutoffVerified: true }) }));
