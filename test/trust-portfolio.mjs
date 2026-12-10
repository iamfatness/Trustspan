import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { verifyIncidentMetrics } from '../src/trust-incident-metrics.mjs';
import { signWorkflowPortfolioReview, verifySignedPortfolioReview, verifyWorkflowPortfolio } from '../src/trust-portfolio.mjs';
import { verifyWorkflowCoverage } from '../src/trust-workflow-coverage.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';

const keyPair = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const end = Date.now() - 5_000;
const time = offset => new Date(end + offset).toISOString();
const from = time(-120_000);
const to = time(0);
const workflow = 'checkout';
const policy = hash('portfolio fixture policy');
const coordinator = keyPair();
const east = keyPair();
const west = keyPair();
const approval = keyPair();
const selections = { legacy: ['x25519'], successor: ['mlkem768'], hybrid: ['x25519mlkem768'] };
const transitionInput = { workflow, purpose: 'tls-key-establishment', lane: 'live', policy, from, to, selections, includeReceipts: true };
const criteria = { schemaVersion: 1, purpose: transitionInput.purpose,
  acceptedSelections: [...selections.successor, ...selections.hybrid], minimumAdoptionPercent: 20, minimumAttemptsPerCohort: 1 };

function verification(targetId) {
  const manifest = { schemaVersion: 1, targetId, environment: targetId, topology: 'operator-runner', profile: 'gateway-tls',
    policySha256: policy };
  return { manifest, mode: 'report', coordinatorKey: coordinator.publicKey, deploymentBinding: null,
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
      evidenceKeys: [east.publicKey, west.publicKey], approvalKeys: [approval.publicKey],
      maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120 } };
}

const store = new DatabaseSync(':memory:');
const complete = verification('checkout-east');
const delayed = verification('checkout-west');
const rolloutTarget = verification('checkout-rollout');
const handoffTarget = verification('checkout-handoff');
const lateProbeTarget = verification('checkout-late-probe');
const scopes = [complete, delayed, rolloutTarget, handoffTarget, lateProbeTarget].map(entry => [entry.manifest.targetId, { ...verificationScope(entry), privateKey: coordinator.privateKey }]);
const trust = new TrustOperations(store, new Map(scopes));
const ingress = { id: 'entry:checkout', name: 'Customer ingress' };
const support = { id: 'checkout-operations', name: 'Checkout operations' };
const pathSupport = { id: 'checkout-api-support', name: 'Checkout API support' };
const checkout = { id: 'checkout-api', name: 'Checkout API', ci: { id: 'checkout-api', support, owner: support } };
const path = { id: hash({ from: ingress.id, to: checkout.id }), from: ingress, to: checkout, sources: ['configured-entry'] };
const directory = mkdtempSync(join(tmpdir(), 'trustspan-portfolio-'));

function enroll(config, locations, supportGroup) {
  const targetId = config.manifest.targetId;
  const start = end - 130_000;
  const enrolledPath = { ...path, to: { ...checkout, ci: { ...checkout.ci, support: supportGroup } } };
  const snapshot = trust.discover(targetId, { workflows: [{ id: workflow, name: 'Checkout', entry: checkout, edges: [enrolledPath] }],
    unmatched: [] }, start);
  const { version } = trust.confirm(targetId, workflow, 'fixture-operator', { snapshot: hash(snapshot),
    requiredPaths: [path.id], successCriterion: 'Checkout acknowledged', maxAgeSeconds: 60,
    vantages: { [path.id]: locations.map(([id, key]) => ({ id, signer: evidenceKeyId(key.publicKey) })) },
  }, start);
  trust.monitor(targetId, workflow, 'fixture-operator', { version, policy }, start);
  const transitionApproval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture', workflow, version, policy,
    monitoringSince: new Date(start).toISOString(), from, to, selections, criteria }, verificationScope(config), approval.privateKey, start);
  let activePolicy = policy;
  return {
    check(offset, [vantage, observer], group, passing = true, observedOffset = offset) {
      const document = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: config.trust.targetSha256,
        workflow, version, path: path.id, policy: activePolicy, lane: 'live', vantage, observedAt: time(observedOffset),
        identitySha256: hash('fixture-checkout-leaf'), trust: 'accepted', operation: passing ? 'passed' : 'failed',
        detail: passing ? 'Fixture checkout acknowledged' : 'Fixture checkout acknowledgment failed',
        transport: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: group,
          publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null, signatureOid: '1.2.840.113549.1.1.11' },
      }, observer.privateKey);
      return trust.observe(targetId, workflow, document, end + offset);
    },
    incidentId(offset) { return trust.view(targetId, end + offset).workflows[0].incident.id; },
    incident(id, offset) { return trust.exportIncident(targetId, workflow, id, end + offset); },
    switchPolicy(nextPolicy, offset) {
      trust.monitor(targetId, workflow, 'fixture-operator', { version, policy: nextPolicy }, end + offset);
      activePolicy = nextPolicy;
    },
    health(offset = 0) { return trust.healthReport(targetId, workflow, end + offset); },
    incidentWindow(windowFrom = from, windowTo = to, includeCarryIn = true, includeCheckpoints = false) {
      return trust.incidentWindow(targetId, workflow, windowFrom, windowTo, Math.max(end, Date.parse(windowTo)),
        { includeCarryIn, includeCheckpoints });
    },
    evidence(input = transitionInput) {
      return { verification: config, health: trust.healthReport(targetId, workflow, end),
        transition: transitionReport(trust, targetId, input, end).evidence, ...(input === transitionInput && { transitionApproval }) };
    },
  };
}

try {
  const edge = ['edge-observer', east];
  const pinned = ['pinned-observer', west];
  const active = enroll(complete, [edge], pathSupport);
  const waiting = enroll(delayed, [edge, pinned], null);
  active.check(-80_000, edge, 'X25519');
  active.check(-40_000, edge, 'X25519', false);
  active.check(-39_000, edge, 'X25519', false, -39_500);
  const recovered = active.incidentId(-39_000);
  const earlyReport = active.incident(recovered, -39_000);
  const routes = [
    { id: 'checkout-team', type: 'webhook', group: pathSupport.id, url: 'https://team.fixture.invalid/notice' },
    { id: 'checkout-backup', type: 'webhook', backup: true, url: 'https://backup.fixture.invalid/notice' },
  ];
  const attempts = [];
  const deliver = offset => trust.deliver(complete.manifest.targetId, { routes }, async (url, { body }) => {
    const { kind } = JSON.parse(body);
    attempts.push({ kind, host: url.hostname });
    return new Response(null, { status: kind === 'trust-incident-opened' && url.hostname === 'team.fixture.invalid' ? 503 : 204 });
  }, end + offset);
  await deliver(-38_000);
  const backupOnly = active.incident(recovered, -38_000);
  active.check(-20_000, edge, 'MLKEM768');
  waiting.check(-127_000, edge, 'X25519', false);
  waiting.check(-126_000, edge, 'X25519', false);
  const unresolved = waiting.incidentId(-126_000);
  waiting.check(-100_000, pinned, 'X25519');
  waiting.check(-10_000, edge, 'X25519MLKEM768');
  assert.equal(waiting.incidentId(-10_000), unresolved);
  const first = { ...active.evidence(), incidentWindow: active.incidentWindow(), incidents: [active.incident(recovered, 0)] };
  const second = waiting.evidence();
  second.incidentWindow = waiting.incidentWindow();
  const mismatchedTransition = waiting.evidence({ ...transitionInput, selections: { ...selections, legacy: ['secp256r1'] } });
  const clippedTransition = waiting.evidence({ ...transitionInput, from: time(-119_000) });
  waiting.check(500, pinned, 'MLKEM768');
  assert.equal(trust.view(delayed.manifest.targetId, end + 500).workflows[0].incident.open, false);
  second.incidents = [waiting.incident(unresolved, 1_000)];

  const input = { schemaVersion: 1, evidenceClass: 'fixture', from, to, workflows: [first, second] };
  const result = verifyWorkflowPortfolio(input);

  const handoffTargetId = handoffTarget.manifest.targetId;
  const handoffScope = verificationScope(handoffTarget);
  const handoffWorkflow = enroll(handoffTarget, [edge], pathSupport);
  handoffWorkflow.check(-10_000, edge, 'X25519', false);
  handoffWorkflow.check(-9_000, edge, 'X25519', false);
  const handoffIncident = handoffWorkflow.incidentId(-9_000);
  const handoffRoutes = { routes: [...routes, { id: 'checkout-ops', type: 'webhook', group: support.id,
    url: 'https://operations.fixture.invalid/notice' }] };
  const deliverHandoff = offset => trust.deliver(handoffTargetId, handoffRoutes, async () => new Response(null, { status: 204 }),
    end + offset);
  await deliverHandoff(-8_000);
  const reassign = (group, previousAssignment, offset) => trust.respond(handoffTargetId, workflow, 'fixture-operator', {
    incident: handoffIncident, request: randomUUID(), type: 'reassigned', note: 'Fixture support handoff', group, previousAssignment,
  }, end + offset);
  const assignment = reassign(support.id, null, -4_000);
  const partial = handoffWorkflow.incident(handoffIncident, -3_000);
  const handoffBaseline = { verification: handoffTarget, health: handoffWorkflow.health(), incidentWindow: handoffWorkflow.incidentWindow() };
  await deliverHandoff(1_000);
  reassign(pathSupport.id, assignment.request, 1_250);
  await deliverHandoff(1_500);
  const handoffExport = handoffWorkflow.incident(handoffIncident, 2_000);
  const measureHandoffs = (document, cutoff) => verifyIncidentMetrics(document, handoffScope, Date.now(), { asOf: time(cutoff) }).measurements;
  assert.deepEqual(measureHandoffs(handoffExport, -4_001).handoffs, []);
  const atAssignment = measureHandoffs(handoffExport, -4_000);
  assert.deepEqual(atAssignment.assignedGroup, support);
  assert.equal(atAssignment.handoffs[0].status, 'unconfirmed-at-cutoff');
  assert.equal(atAssignment.handoffs[0].confirmedAt, null);
  const acrossPartial = measureHandoffs(partial, 0);
  assert.equal(acrossPartial.coveredThroughCutoff, false);
  assert.equal(acrossPartial.handoffs[0].status, 'unknown');
  const accepted = measureHandoffs(handoffExport, 1_000);
  assert.equal(accepted.handoffs[0].confirmedAt, time(1_000));
  assert.equal(accepted.handoffs[0].elapsedMs, 5_000);
  const latest = measureHandoffs(handoffExport, 2_000);
  assert.deepEqual(latest.assignedGroup, pathSupport);
  assert.deepEqual(latest.handoffs.map(row => [row.group.id, row.status]), [[support.id, 'confirmed'], [pathSupport.id, 'confirmed']]);

  const handoffPacket = { ...input, includeResponseHandoffs: true,
    workflows: [first, { ...handoffBaseline, incidents: [handoffExport] }] };
  const handoffReview = verifyWorkflowPortfolio(handoffPacket, Date.now(), { requireEarlierSessions: true });
  const { handoffNotice } = handoffReview.incidents.measurements;
  assert.equal(handoffNotice.records, 1);
  assert.equal(handoffNotice.confirmed, 0);
  assert.equal(handoffNotice.unconfirmedAtCutoff, 1);
  assert.deepEqual(handoffNotice.timing, { samples: 0, medianMs: null });
  const measuredIncident = handoffReview.workflows.find(row => row.target === handoffTargetId).incidents[0];
  assert.deepEqual(measuredIncident.measurements.assignedGroup, support);
  assert.equal(measuredIncident.measurements.handoffs.length, 1);
  assert.equal(measuredIncident.measurements.handoffs[0].confirmedAt, null);
  assert.throws(() => verifyWorkflowPortfolio({ ...handoffPacket, includeResponseHandoffs: false }), /true or omit it/);
  assert.equal(result.incidents.measurements.handoffNotice, undefined);

  const rollout = enroll(rolloutTarget, [edge, pinned], pathSupport);
  rollout.check(-10_000, edge, 'MLKEM768');
  rollout.check(-9_000, pinned, 'X25519MLKEM768');
  rollout.check(-1_000, pinned, 'X25519');
  const rolloutScope = verificationScope(rolloutTarget);
  const { payload: rolloutHealth } = openSignedEnvelope(rollout.health(), 'workflow-health', [rolloutScope.coordinator]);
  const latestCriteria = { ...criteria, schemaVersion: 3, requireLatestAcceptedSelection: true, requireApplicationOutcome: false };
  const approveLatest = (windowEnd, rules = latestCriteria) => approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture',
    workflow, version: rolloutHealth.version, policy, monitoringSince: rolloutHealth.since, from, to: windowEnd, selections, criteria: rules },
  rolloutScope, approval.privateKey, end - 130_000);
  const latestApproval = approveLatest(to);
  const strictRollout = { ...rollout.evidence(), transitionApproval: latestApproval };
  const approvedReadiness = (entry, atWindowEnd = false) => verifyApprovedTransitionCoverage(entry.transition, entry.health,
    entry.transitionApproval, rolloutScope, Date.now(), { assessAtWindowEnd: atWindowEnd }).readiness;
  const legacyReadiness = approvedReadiness(rollout.evidence());
  const latestHold = approvedReadiness(strictRollout);
  assert.equal(legacyReadiness.status, 'meets-criteria');
  assert.equal(latestHold.aggregate.meetsTarget, true);
  assert.equal(latestHold.status, 'hold');
  assert.deepEqual(latestHold.cohorts.find(row => row.observer === pinned[0]).reasons, ['latest-observation-not-accepted']);
  assert.equal(latestHold.cohorts.find(row => row.observer === edge[0]).latestAccepted, true);
  assert.throws(() => approveLatest(to, { ...latestCriteria, requireLatestAcceptedSelection: false }), /require the latest accepted selection/);
  const beforeRegression = time(-2_000);
  const earlierRollout = { ...rollout.evidence({ ...transitionInput, to: beforeRegression }), health: rollout.health(-2_000),
    transitionApproval: approveLatest(beforeRegression) };
  assert.equal(approvedReadiness(earlierRollout).status, 'meets-criteria');
  assert.equal(approvedReadiness({ ...earlierRollout, health: strictRollout.health }, true).status, 'meets-criteria');
  assert.equal(approvedReadiness({ ...earlierRollout, health: strictRollout.health }).status, 'hold');
  rollout.check(100, pinned, 'MLKEM768', true, -500);
  const fixedHealth = rollout.health(200);
  assert.equal(approvedReadiness({ ...strictRollout, health: fixedHealth }, true).status, 'hold');
  assert.equal(approvedReadiness({ ...strictRollout, health: fixedHealth }).status, 'hold');
  const fixedWindow = time(200);
  const fixed = { ...strictRollout, health: fixedHealth, transitionApproval: approveLatest(fixedWindow),
    transition: transitionReport(trust, rolloutTarget.manifest.targetId, { ...transitionInput, to: fixedWindow }, end + 200).evidence };
  assert.equal(approvedReadiness(fixed).status, 'meets-criteria');
  const combined = approvedReadiness({ ...fixed, transitionApproval: approveLatest(fixedWindow,
    { ...latestCriteria, requireApplicationOutcome: true }) });
  assert.equal(combined.status, 'hold');
  assert.ok(combined.cohorts.every(row => row.latestAccepted && row.reasons.includes('application-outcome-not-enrolled')));
  const lateTimeline = enroll(lateProbeTarget, [edge, pinned], pathSupport);
  const lateProbeScope = verificationScope(lateProbeTarget);
  lateTimeline.check(-9_000, pinned, 'X25519MLKEM768');
  const lateTimelineIncident = lateTimeline.incidentId(-9_000);
  lateTimeline.check(0, edge, 'MLKEM768', true, -100);
  const timelyHealth = lateTimeline.health();
  const { payload: cutoffHealth } = openSignedEnvelope(timelyHealth, 'workflow-health', [lateProbeScope.coordinator]);
  const lateProbeApproval = (windowEnd, rules = latestCriteria) => approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture',
    workflow, version: cutoffHealth.version, policy, monitoringSince: cutoffHealth.since, from, to: windowEnd,
    selections, criteria: rules }, lateProbeScope, approval.privateKey, end - 130_000);
  lateTimeline.check(100, pinned, 'X25519', true, -500);
  const lateProbeHealth = lateTimeline.health(200);
  const historicalReport = transitionReport(trust, lateProbeTarget.manifest.targetId, transitionInput, end + 200).evidence;
  const atCutoff = verifyApprovedTransitionCoverage(historicalReport, timelyHealth, lateProbeApproval(to), lateProbeScope, Date.now(),
    { assessAtWindowEnd: true });
  assert.equal(atCutoff.readiness.status, 'meets-criteria');
  const reconstruct = (report = historicalReport, health = lateProbeHealth) =>
    verifyApprovedTransitionCoverage(report, health, lateProbeApproval(to), lateProbeScope, Date.now(), { assessAtWindowEnd: true });
  const reconstructed = reconstruct();
  assert.deepEqual(reconstructed.readiness.cohorts, atCutoff.readiness.cohorts);
  assert.equal(reconstructed.readiness.status, 'meets-criteria');
  assert.equal(reconstructed.readiness.workflowHealthCapturedAt, time(200));
  assert.equal(reconstructed.totals.attempts, 2);
  assert.equal(reconstructed.totals.legacy, 0);
  const currentReport = transitionReport(trust, lateProbeTarget.manifest.targetId, { ...transitionInput, to: fixedWindow }, end + 200).evidence;
  const later = verifyApprovedTransitionCoverage(currentReport, lateProbeHealth, lateProbeApproval(fixedWindow), lateProbeScope);
  assert.equal(later.totals.legacy, 1);
  assert.equal(later.readiness.status, 'hold');
  assert.deepEqual(later.readiness.cohorts.find(row => row.observer === pinned[0]).reasons, ['latest-observation-not-accepted']);
  const atDecision = verifyApprovedTransitionCoverage(historicalReport, lateProbeHealth, lateProbeApproval(to), lateProbeScope);
  assert.equal(atDecision.readiness.status, 'hold');
  assert.equal(atDecision.readiness.assessedAt, time(200));

  const { payload: inconsistent } = openSignedEnvelope(historicalReport, 'trust-transition', [lateProbeScope.coordinator]);
  const edgeSample = inconsistent.cohorts.find(row => row.vantage === edge[0]).samples[0];
  assert.equal(edgeSample.probeReceivedAt, to);
  edgeSample.probeReceivedAt = time(-1);
  assert.throws(() => reconstruct(seal(inconsistent, coordinator.privateKey), timelyHealth), /different receipt times for the same probe/);

  const { payload: previousReport } = openSignedEnvelope(historicalReport, 'trust-transition', [lateProbeScope.coordinator]);
  delete previousReport.probeReceiptCutoff;
  for (const cohort of previousReport.cohorts) {
    delete cohort.probeReceiptTimeUnknown;
    for (const sample of cohort.samples) delete sample.probeReceivedAt;
  }
  const previous = seal(previousReport, coordinator.privateKey);
  assert.equal(reconstruct(previous, timelyHealth).readiness.status, 'meets-criteria');
  assert.equal(reconstruct(previous).readiness.status, 'hold');

  const lateProbePortfolio = { ...input, workflows: [first, { verification: lateProbeTarget, health: lateProbeHealth,
    transition: historicalReport, transitionApproval: lateProbeApproval(to), incidentWindow: lateTimeline.incidentWindow(),
    incidents: [lateTimeline.incident(lateTimelineIncident, 200)] }] };
  const latePortfolioReview = verifyWorkflowPortfolio(lateProbePortfolio);
  assert.equal(latePortfolioReview.transition.readiness.meetsCriteria, 2);
  assert.equal(latePortfolioReview.transition.readiness.held, 0);
  const lateWorkflow = latePortfolioReview.workflows.find(row => row.target === lateProbeTarget.manifest.targetId);
  const lateCoverage = lateWorkflow.coverage.gaps.find(gap => gap.observer === pinned[0]);
  assert.equal(lateCoverage.status, 'unverified');
  assert.equal(lateCoverage.receipts[0].receiptTiming, 'after-cutoff');

  const latestHoldPortfolio = { ...input, workflows: [{ ...strictRollout, health: fixedHealth }, first] };
  const heldPortfolio = verifyWorkflowPortfolio(latestHoldPortfolio);
  assert.equal(heldPortfolio.transition.readiness.held, 1);
  assert.equal(heldPortfolio.transition.readiness.meetsCriteria, 1);
  assert.equal(result.evidenceClassSource, 'reviewer-declared');
  assert.deepEqual(result.scope, { source: 'submitted-workflows', workflowCount: 2 });
  assert.deepEqual(result.coverage, { requiredPairs: 3, coveredPairs: 2, coveredPercent: 200 / 3 });
  assert.equal(result.incidents.records, 2);
  assert.equal(result.incidents.verifiedWindows, 2);
  assert.equal(result.incidents.carryInWindows, 2);
  assert.equal(result.incidents.earlierSessionWindows, 2);
  assert.equal(result.incidents.openedWithinWindow, 1);
  assert.equal(result.incidents.carriedIn, 1);
  assert.equal(result.incidents.unresolvedAtWindowEnd, 1);
  assert.equal(result.incidents.unresolvedInSubmittedEvidence, 1);
  assert.equal(result.incidents.recoveredWithinWindow, 1);
  assert.equal(result.incidents.recoveryTimingSamples, 1);
  assert.ok(result.incidents.medianRecoveryMs > 0);
  const measured = result.incidents.measurements;
  assert.deepEqual(measured.detection, {
    failure: { samples: 1, medianMs: 500 }, coverageGap: { samples: 0, medianMs: null }, unknown: 0,
  });
  assert.deepEqual(measured.openingNotice, {
    records: 1, confirmed: 1, unconfirmedAtCutoff: 0, unknown: 0, recipientGroupNotices: 1, confirmedRecipientGroupNotices: 0,
    noticesWithBackupAcceptance: 1, noticesWithSharedAcceptance: 0, timing: { samples: 1, medianMs: 1_000 },
  });
  assert.equal(measured.recoveryNotice.confirmed, 0);
  assert.equal(measured.recoveryNotice.unconfirmedAtCutoff, 1);
  const cutoffMetrics = verifyIncidentMetrics(backupOnly, verificationScope(complete), Date.now(), { asOf: time(-38_000) });
  assert.equal(cutoffMetrics.measurements.opening.backupAcceptedAt, time(-38_000));
  assert.deepEqual(cutoffMetrics.measurements.opening.recipients,
    [{ group: pathSupport.id, status: 'unknown', acceptedAt: null, elapsedMs: null }]);
  assert.ok(cutoffMetrics.measurements.opening.routesAtCutoff.some(row => row.status === 'destination-rejected'));
  assert.equal(result.transition.totals.legacy, 4);
  assert.equal(result.transition.totals.successor, 1);
  assert.equal(result.transition.totals.hybrid, 1);
  assert.equal(result.transition.measuredWorkflows, 2);
  assert.deepEqual(result.transition.readiness, { meetsCriteria: 1, held: 1, notApplicable: 0, unknown: 0 });
  const delayedRow = result.workflows.find(row => row.target === 'checkout-west');
  const activeCoverage = verifyWorkflowCoverage(first.health, verificationScope(complete));
  assert.deepEqual(activeCoverage.pairs[0].supportGroup, pathSupport);
  assert.equal(activeCoverage.pairs[0].ownerSource, 'path');
  const staleGap = delayedRow.coverage.gaps.find(gap => gap.observer === pinned[0]);
  assert.equal(staleGap.staleEvidence, true);
  assert.equal(staleGap.staleAt, time(-40_000));
  assert.deepEqual(staleGap.supportGroup, support);
  assert.equal(staleGap.ownerSource, 'workflow-fallback');
  const fallbackGap = delayedRow.coverage.gaps.find(gap => gap.observer === edge[0]);
  assert.equal(fallbackGap.staleEvidence, false);
  assert.equal(fallbackGap.ownerFallback, true);
  assert.deepEqual(fallbackGap.supportGroup, support);
  assert.equal(delayedRow.coverage.coveredPairs, 1);
  assert.equal(delayedRow.transition.observerCoverage.find(row => row.observer === pinned[0]).freshness, 'stale');
  assert.equal(delayedRow.transition.readiness.aggregate.meetsTarget, true);
  assert.ok(delayedRow.transition.readiness.cohorts.find(cohort => cohort.observer === pinned[0]).reasons.includes('stale'));
  assert.equal(delayedRow.transition.approval.sha256, hash(second.transitionApproval));
  assert.equal(delayedRow.incidents[0].verifiedRecoveryAt, null);
  assert.equal(delayedRow.incidents[0].carriedIn, true);

  const enrollment = config => ({ targetSha256: config.trust.targetSha256, workflow, verificationSha256: hash(config) });
  const thirdEnrollment = enrollment(verification('checkout-third'));
  const roster = { ...input, workflows: [enrollment(delayed), enrollment(complete)] };
  const scopedReview = (reviewerRoster, packet = input) => verifyWorkflowPortfolio(packet, Date.now(), { roster: reviewerRoster });
  const scoped = scopedReview(roster);
  assert.deepEqual(scoped.scope, { source: 'reviewer-roster', workflowCount: 2, rosterSha256: hash(roster) });
  assert.deepEqual(scoped.incidents, result.incidents);
  assert.deepEqual(scoped.coverage, result.coverage);
  assert.throws(() => scopedReview({ ...roster, workflows: [...roster.workflows, thirdEnrollment] }), /Missing workflows [a-f0-9]{64}:checkout/);
  assert.throws(() => scopedReview({ ...roster, workflows: [roster.workflows[0], thirdEnrollment] }), /Unexpected workflows [a-f0-9]{64}:checkout/);
  assert.throws(() => scopedReview({ ...roster, workflows: [roster.workflows[0], roster.workflows[0]] }), /Duplicate target and workflow in reviewer roster/);
  assert.throws(() => scopedReview({ ...roster, from: time(-120_001) }), /window differs from the reviewer roster/);
  assert.throws(() => scopedReview({ ...roster, evidenceClass: 'owned-staging' }), /evidence class differs from the reviewer roster/);
  const modifiedEnrollment = { ...complete, trust: { ...complete.trust, maxApprovalAgeSeconds: 121 } };
  const replacedVerification = { ...input, workflows: [{ ...first, verification: modifiedEnrollment }, second] };
  assert.deepEqual(verifyWorkflowPortfolio(replacedVerification).coverage, result.coverage);
  assert.throws(() => scopedReview(roster, replacedVerification), /Verification file differs from the reviewer roster/);

  const review = workflows => verifyWorkflowPortfolio({ ...input, workflows });
  await deliver(1_500);
  assert.deepEqual(attempts, [
    { kind: 'trust-incident-opened', host: 'team.fixture.invalid' },
    { kind: 'trust-incident-opened', host: 'backup.fixture.invalid' },
    { kind: 'trust-incident-recovered', host: 'team.fixture.invalid' },
    { kind: 'trust-incident-recovered', host: 'backup.fixture.invalid' },
  ]);
  const lateIncident = active.incident(recovered, 2_000);
  const lateNoticePortfolio = { ...input, workflows: [{ ...first, incidents: [lateIncident] }, second] };
  const lateNoticeReview = verifyWorkflowPortfolio(lateNoticePortfolio);
  assert.deepEqual(lateNoticeReview.incidents.measurements, measured);
  const lateNotice = verifyIncidentMetrics(lateIncident, verificationScope(complete), Date.now(), { asOf: time(1_500) });
  assert.equal(lateNotice.measurements.recovery.confirmedAt, time(1_500));
  assert.deepEqual(lateNotice.measurements.recovery.recipients,
    [{ group: pathSupport.id, status: 'confirmed', acceptedAt: time(1_500), elapsedMs: 21_500 }]);
  assert.equal(lateNotice.measurements.opening.routesAtCutoff, null);
  const noFutureRouting = verifyIncidentMetrics(backupOnly, verificationScope(complete), Date.now(), { asOf: time(-38_001) });
  assert.equal(noFutureRouting.measurements.opening.confirmedAt, null);
  assert.equal(noFutureRouting.measurements.opening.backupAcceptedAt, null);
  const { payload: repeatedNotice } = openSignedEnvelope(lateIncident, 'trust-incident', [verificationScope(complete).coordinator]);
  repeatedNotice.deliveries.push(repeatedNotice.deliveries[0]);
  assert.throws(() => verifyIncidentMetrics(seal(repeatedNotice, coordinator.privateKey), verificationScope(complete), Date.now(), { asOf: to }),
    /repeated delivery evidence/);
  const lateWest = { ...second, health: waiting.health(500) };
  const postCutoff = { ...input, workflows: [first, lateWest] };
  const afterWindow = verifyWorkflowPortfolio(postCutoff);
  assert.equal(verifyWorkflowCoverage(lateWest.health, verificationScope(delayed)).coveredPairs, 2);
  assert.deepEqual(afterWindow.coverage, result.coverage);
  assert.equal(afterWindow.incidents.unresolvedAtWindowEnd, 1);
  const { coverage: westAtCutoff } = afterWindow.workflows.find(row => row.target === 'checkout-west');
  assert.equal(westAtCutoff.at, to);
  assert.equal(westAtCutoff.capturedAt, time(500));
  assert.equal(westAtCutoff.capturedStatus, 'healthy');
  assert.equal(westAtCutoff.status, 'unverified');
  const laterProbe = westAtCutoff.gaps.find(gap => gap.observer === pinned[0]);
  assert.equal(laterProbe.status, 'unverified');
  assert.equal(laterProbe.missingEvidence, true);
  assert.equal(laterProbe.receipts[0].freshness, 'future');

  const lateEast = { ...first, health: active.health(41_000) };
  const lateNow = end + 41_000;
  const delayedReadiness = verifyApprovedTransitionCoverage(lateEast.transition, lateEast.health,
    lateEast.transitionApproval, verificationScope(complete), lateNow).readiness;
  assert.equal(delayedReadiness.status, 'hold');
  const compared = verifyWorkflowPortfolio({ ...input, workflows: [lateEast, second] }, lateNow);
  const readinessAtCutoff = compared.workflows.find(row => row.target === 'checkout-east').transition.readiness;
  assert.equal(readinessAtCutoff.assessedAt, to);
  assert.equal(readinessAtCutoff.workflowHealthCapturedAt, time(41_000));
  assert.equal(readinessAtCutoff.status, 'meets-criteria');

  assert.throws(() => review([first, first]), /each target and workflow only once/);
  assert.throws(() => review([first, { ...second, health: first.health }]));
  assert.throws(() => review([first, { ...second, incidents: first.incidents }]));
  assert.throws(() => review([first, { ...second, incidents: [...second.incidents, ...second.incidents] }]), /Duplicate incident/);
  assert.throws(() => review([first, { ...second, incidents: [] }]), /incident exports differ from the signed window/);
  assert.throws(() => review([{ ...first, incidents: [earlyReport] }, second]), /evidence must cover the signed window/);
  assert.throws(() => review([first, { ...second, incidentWindow: first.incidentWindow }]));
  assert.throws(() => review([first, { ...second, incidentWindow: waiting.incidentWindow(time(-5000)) }]),
    /Incident window differs from the portfolio window/);
  assert.throws(() => waiting.incidentWindow(time(-131_000)), /current monitoring session/);
  assert.throws(() => review([first, mismatchedTransition]), /classify the same cryptographic selections/);
  assert.throws(() => review([first, clippedTransition]), /cover the full portfolio window/);
  assert.throws(() => review([first, { ...second, transitionApproval: first.transitionApproval }]), /approval targets another environment/);
  assert.throws(() => verifyWorkflowPortfolio({ ...input, evidenceClass: 'owned-staging' }), /different portfolio evidence class/);
  assert.throws(() => review([first, { ...second, transition: undefined }]), /requires its signed report/);
  assert.throws(() => verifyWorkflowPortfolio({ ...input, to: time(1) }), /at the end of the portfolio window/);
  const oneMeasured = review([first, { verification: delayed, health: second.health }]);
  assert.equal(oneMeasured.transition.measuredWorkflows, 1);
  assert.deepEqual(oneMeasured.transition.readiness, { meetsCriteria: 1, held: 0, notApplicable: 0, unknown: 1 });
  const { transitionApproval: unusedApproval, ...countsOnly } = second;
  const withoutCriteria = review([first, countsOnly]);
  assert.deepEqual(withoutCriteria.transition.totals, result.transition.totals);
  assert.deepEqual(withoutCriteria.transition.readiness, oneMeasured.transition.readiness);
  assert.equal(oneMeasured.incidents.reportingWorkflows, 1);
  assert.equal(oneMeasured.incidents.verifiedWindows, 1);
  assert.equal(oneMeasured.incidents.unresolvedAtWindowEnd, null);
  assert.equal(oneMeasured.incidents.unresolvedInSubmittedEvidence, 0);
  assert.throws(() => verifyWorkflowPortfolio({ ...input, workflows: [first, { verification: delayed, health: second.health }] },
    Date.now(), { requireIncidentWindows: true }), /Every workflow requires a verified incident window/);
  assert.equal(oneMeasured.workflows.find(row => row.target === 'checkout-west').incidents, null);
  const noOpeningsFrom = time(-5000);
  const noOpenings = verifyWorkflowPortfolio({ ...input, from: noOpeningsFrom, workflows: [
    { verification: complete, health: first.health, incidentWindow: active.incidentWindow(noOpeningsFrom, to, false) },
    { verification: delayed, health: second.health, incidentWindow: waiting.incidentWindow(noOpeningsFrom, to, false) },
  ] });
  assert.equal(noOpenings.incidents.records, 0);
  assert.equal(noOpenings.incidents.verifiedWindows, 2);
  assert.equal(noOpenings.incidents.carryInWindows, 0);
  assert.equal(noOpenings.incidents.unresolvedAtWindowEnd, null);
  assert.ok(noOpenings.workflows.every(row => row.incidents.length === 0));
  const settledWindow = { from: time(750), to: time(1_000) };
  const emptyBacklog = verifyWorkflowPortfolio({ ...input, ...settledWindow, workflows: [
    { verification: complete, health: active.health(1_000), incidentWindow: active.incidentWindow(settledWindow.from, settledWindow.to) },
    { verification: delayed, health: waiting.health(1_000), incidentWindow: waiting.incidentWindow(settledWindow.from, settledWindow.to) },
  ] }, Date.now(), { requireCarryIn: true });
  assert.equal(emptyBacklog.incidents.records, 0);
  assert.equal(emptyBacklog.incidents.unresolvedAtWindowEnd, 0);

  const { payload: oldIncident } = openSignedEnvelope(first.incidents[0], 'trust-incident', [verificationScope(complete).coordinator]);
  for (const event of oldIncident.events) {
    delete event.affected;
    delete event.noticeSequence;
  }
  delete oldIncident.deliveries;
  const olderReview = verifyWorkflowPortfolio({ ...input, workflows: [
    { ...first, incidents: [seal(oldIncident, coordinator.privateKey)] }, second,
  ] });
  assert.equal(olderReview.incidents.recoveredWithinWindow, 1);
  assert.equal(olderReview.incidents.recoveryTimingSamples, 0);
  assert.equal(olderReview.incidents.measurements.detection.unknown, 1);
  assert.equal(olderReview.incidents.measurements.openingNotice.unknown, 1);
  assert.equal(olderReview.incidents.medianRecoveryMs, null);
  const closedAtStart = time(-20_000);
  const carried = (fromTime, includeEast) => verifyWorkflowPortfolio({ ...input, from: fromTime, workflows: [
    { verification: complete, health: first.health, incidentWindow: active.incidentWindow(fromTime),
      incidents: includeEast ? first.incidents : [] },
    { verification: delayed, health: second.health, incidentWindow: waiting.incidentWindow(fromTime), incidents: second.incidents },
  ] }, Date.now(), { requireCarryIn: true });
  assert.equal(carried(time(-30_000), true).incidents.recoveredWithinWindow, 1);
  assert.equal(carried(time(-30_000), true).incidents.carriedIn, 2);
  assert.equal(carried(closedAtStart, false).incidents.carriedIn, 1);
  assert.throws(() => verifyWorkflowPortfolio({ ...input, workflows: [first,
    { verification: delayed, health: second.health, incidentWindow: waiting.incidentWindow(from, to, false) },
  ] }, Date.now(), { requireCarryIn: true }), /Every workflow requires signed carry-in coverage/);

  const revisedPolicy = hash('replacement portfolio policy');
  active.check(1_500, edge, 'MLKEM768', false);
  active.check(1_501, edge, 'MLKEM768', false);
  const carriedAcrossPolicy = active.incidentId(1_501);
  active.switchPolicy(revisedPolicy, 1_600);
  assert.throws(() => review([{ verification: complete, health: active.health(1_601) }, second]),
    /Workflow monitoring started after the portfolio window ended/);
  const afterSwitch = toOffset => {
    const windowFrom = time(1_620);
    const windowTo = time(toOffset);
    return { ...input, from: windowFrom, to: windowTo, workflows: [
      { verification: complete, health: active.health(toOffset), incidentWindow: active.incidentWindow(windowFrom, windowTo, true, true),
        incidents: [active.incident(carriedAcrossPolicy, toOffset)] },
      { verification: delayed, health: waiting.health(toOffset), incidentWindow: waiting.incidentWindow(windowFrom, windowTo, true, true) },
    ] };
  };
  const whilePending = afterSwitch(1_800);
  const carryInAcrossPolicy = verifyWorkflowPortfolio(whilePending, Date.now(), { requireEarlierSessions: true });
  assert.equal(carryInAcrossPolicy.incidents.earlierSessionWindows, 2);
  assert.equal(carryInAcrossPolicy.incidents.carriedIn, 1);
  assert.equal(carryInAcrossPolicy.incidents.fromEarlierSessions, 1);
  assert.equal(carryInAcrossPolicy.incidents.unresolvedAtWindowEnd, 1);
  const pending = carryInAcrossPolicy.workflows.find(row => row.target === 'checkout-east');
  assert.equal(pending.policy, revisedPolicy);
  assert.equal(pending.incidents[0].fromEarlierSession, true);
  assert.throws(() => verifyWorkflowPortfolio({ ...whilePending, workflows: [
    { ...whilePending.workflows[0], incidents: [] }, whilePending.workflows[1],
  ] }), /incident exports differ from the signed window/);

  active.check(2_100, edge, 'MLKEM768');
  const afterRecovery = afterSwitch(2_200);
  const verifiedAcrossPolicy = verifyWorkflowPortfolio(afterRecovery, Date.now(), { requireEarlierSessions: true });
  assert.equal(verifiedAcrossPolicy.incidents.fromEarlierSessions, 1);
  assert.equal(verifiedAcrossPolicy.incidents.recoveredWithinWindow, 1);
  assert.equal(verifiedAcrossPolicy.incidents.unresolvedAtWindowEnd, 0);
  assert.equal(verifiedAcrossPolicy.incidents.medianRecoveryMs, 599);
  const checkpointRoster = { ...roster, from: afterRecovery.from, to: afterRecovery.to, requireIncidentCheckpoints: true };
  const checkpointReview = scopedReview(checkpointRoster, afterRecovery);
  assert.equal(checkpointReview.scope.requireIncidentCheckpoints, true);
  assert.ok(checkpointReview.workflows.every(row => row.incidentWindow.checkpointsVerified === true));
  const [recoveredEntry, emptyEntry] = afterRecovery.workflows;
  const { payload: archivedEmptyWindow } = openSignedEnvelope(emptyEntry.incidentWindow, 'workflow-incident-window',
    [verificationScope(delayed).coordinator]);
  assert.deepEqual(archivedEmptyWindow.incidents, []);
  delete archivedEmptyWindow.includesCheckpoints;
  const legacyEmptyWindow = { ...afterRecovery, workflows: [recoveredEntry,
    { ...emptyEntry, incidentWindow: seal(archivedEmptyWindow, coordinator.privateKey) }] };
  assert.equal(verifyWorkflowPortfolio(legacyEmptyWindow).incidents.unresolvedAtWindowEnd, 0);
  assert.throws(() => scopedReview(checkpointRoster, legacyEmptyWindow), /requires a signed incident window with checkpoint digests/);
  const recoveredAfterCutoff = verifyWorkflowPortfolio({ ...whilePending, workflows: [
    { ...whilePending.workflows[0], incidents: afterRecovery.workflows[0].incidents }, whilePending.workflows[1],
  ] }, Date.now(), { requireEarlierSessions: true });
  assert.equal(recoveredAfterCutoff.incidents.recoveredWithinWindow, 0);
  assert.equal(recoveredAfterCutoff.incidents.unresolvedAtWindowEnd, 1);
  const { payload: wrongWindow } = openSignedEnvelope(afterRecovery.workflows[0].incidentWindow, 'workflow-incident-window',
    [verificationScope(complete).coordinator]);
  assert.equal(wrongWindow.includesCheckpoints, true);
  wrongWindow.incidents[0].openingCheckpointSha256 = hash('substituted opening from an earlier session');
  assert.throws(() => verifyWorkflowPortfolio({ ...afterRecovery, workflows: [
    { ...afterRecovery.workflows[0], incidentWindow: seal(wrongWindow, coordinator.privateKey) }, afterRecovery.workflows[1],
  ] }), /Incident window opening checkpoint differs/);
  const { payload: wrongClosing } = openSignedEnvelope(recoveredEntry.incidentWindow, 'workflow-incident-window',
    [verificationScope(complete).coordinator]);
  wrongClosing.incidents[0].closingCheckpointSha256 = hash('substituted recovery at the same cutoff');
  assert.throws(() => scopedReview(checkpointRoster, { ...afterRecovery, workflows: [
    { ...recoveredEntry, incidentWindow: seal(wrongClosing, coordinator.privateKey) }, emptyEntry,
  ] }), /Incident window recovery checkpoint differs/);

  const { payload: wrongRecovery } = openSignedEnvelope(afterRecovery.workflows[0].incidents[0], 'trust-incident',
    [verificationScope(complete).coordinator]);
  const { checks } = wrongRecovery;
  checks.at(-1).policy = policy;
  const recoveryProbe = checks.at(-1).paths[0].locations[0];
  const { payload: oldPolicyProbe } = openSignedEnvelope(recoveryProbe.evidence, 'workflow-check', verificationScope(complete).trust.evidenceKeys);
  recoveryProbe.evidence = seal({ ...oldPolicyProbe, policy }, east.privateKey);
  assert.throws(() => verifyWorkflowPortfolio({ ...afterRecovery, workflows: [
    { ...afterRecovery.workflows[0], incidents: [seal(wrongRecovery, coordinator.privateKey)] }, afterRecovery.workflows[1],
  ] }), /reporting session differs from signed workflow health/);

  const archivedWindows = input.workflows.map(row => {
    const { payload } = openSignedEnvelope(row.incidentWindow, 'workflow-incident-window', [verificationScope(row.verification).coordinator]);
    delete payload.includesEarlierSessions;
    return { ...row, incidentWindow: seal(payload, coordinator.privateKey) };
  });
  const sameSessionOnly = verifyWorkflowPortfolio({ ...input, workflows: archivedWindows });
  assert.equal(sameSessionOnly.incidents.carryInWindows, 2);
  assert.equal(sameSessionOnly.incidents.unresolvedAtWindowEnd, null);
  assert.throws(() => verifyWorkflowPortfolio({ ...input, workflows: archivedWindows }, Date.now(), { requireEarlierSessions: true }),
    /requires signed carry-in coverage across monitoring sessions/);

  function writePacket(packet, name) {
    const files = packet.workflows.map(({ incidents, ...row }, index) => {
      const folder = name + '-' + index;
      mkdirSync(join(directory, folder));
      const write = (label, document) => {
        const relative = folder + '/' + label + '.json';
        writeFileSync(join(directory, relative), JSON.stringify(document));
        return relative;
      };
      return { ...Object.fromEntries(Object.entries(row).map(([label, document]) => [label, write(label, document)])),
        ...(incidents && { incidents: incidents.map((document, index) => write('incident-' + index, document)) }) };
    });
    const manifest = join(directory, name + '.json');
    writeFileSync(manifest, JSON.stringify({ ...packet, workflows: files }));
    return { manifest, files };
  }
  const offlineReview = (manifest, ...flags) => JSON.parse(execFileSync(process.execPath,
    ['src/trust-portfolio.mjs', manifest, ...flags], { encoding: 'utf8' }));
  const { manifest, files } = writePacket(input, 'portfolio-input');
  const handoffManifest = writePacket(handoffPacket, 'handoff-cutoff');
  assert.deepEqual(offlineReview(handoffManifest.manifest, '--require-earlier-sessions'), handoffReview);
  const offline = offlineReview(manifest, '--require-incident-windows', '--require-carry-in', '--require-earlier-sessions');
  assert.deepEqual(offline, result);
  const rosterPath = join(directory, 'reviewer-roster.json');
  writeFileSync(rosterPath, JSON.stringify(roster));
  assert.deepEqual(offlineReview(manifest, '--roster', rosterPath, '--require-earlier-sessions'), scoped);
  const reviewer = keyPair();
  const reviewKeyFile = join(directory, 'reviewer-public.pem');
  const attestationFile = join(directory, 'signed-review.json');
  writeFileSync(reviewKeyFile, reviewer.publicKey);
  const signingKeyFile = join(directory, 'reviewer-private.pem');
  writeFileSync(signingKeyFile, reviewer.privateKey, { mode: 0o600 });
  const attestation = offlineReview(manifest, '--roster', rosterPath, '--sign-review', signingKeyFile);
  const crossSessionRecovered = writePacket(afterRecovery, 'cross-session-recovered');
  const checkpointRosterPath = join(directory, 'incident-checkpoint-roster.json');
  const checkpointAttestationPath = join(directory, 'incident-checkpoint-signed-review.json');
  writeFileSync(checkpointRosterPath, JSON.stringify(checkpointRoster));
  assert.throws(() => signWorkflowPortfolioReview(legacyEmptyWindow, checkpointRoster, reviewer.privateKey),
    /requires a signed incident window with checkpoint digests/);
  const checkpointAttestation = offlineReview(crossSessionRecovered.manifest, '--roster', checkpointRosterPath,
    '--sign-review', signingKeyFile);
  writeFileSync(checkpointAttestationPath, JSON.stringify(checkpointAttestation));
  const offlineCheckpointReview = offlineReview(crossSessionRecovered.manifest, '--roster', checkpointRosterPath,
    '--verify-review', checkpointAttestationPath, '--reviewer-key', reviewKeyFile);
  assert.deepEqual(offlineCheckpointReview.review, checkpointReview);
  assert.equal(offlineCheckpointReview.packetSha256, hash(afterRecovery));
  const handoffRoster = { ...roster, workflows: [enrollment(complete), enrollment(handoffTarget)] };
  const handoffRosterPath = join(directory, 'handoff-roster.json');
  writeFileSync(handoffRosterPath, JSON.stringify(handoffRoster));
  const handoffAttestation = offlineReview(handoffManifest.manifest, '--roster', handoffRosterPath, '--sign-review', signingKeyFile);
  const lateProbeManifest = writePacket(lateProbePortfolio, 'late-probe-transition');
  const lateProbeRoster = { ...roster, workflows: lateProbePortfolio.workflows.map(row => ({
    ...enrollment(row.verification), transitionApprovalSha256: hash(row.transitionApproval),
  })) };
  const { transitionApproval: pinnedApproval, ...withoutApproval } = lateProbePortfolio.workflows[1];
  const omittedApproval = { ...lateProbePortfolio, workflows: [first, withoutApproval] };
  assert.equal(verifyWorkflowPortfolio(omittedApproval).transition.readiness.unknown, 1);
  const alternateApproval = lateProbeApproval(to, { ...latestCriteria, minimumAttemptsPerCohort: 2 });
  assert.notEqual(hash(alternateApproval), hash(pinnedApproval));
  const substitutedApproval = { ...lateProbePortfolio, workflows: [first, { ...withoutApproval, transitionApproval: alternateApproval }] };
  assert.equal(verifyWorkflowPortfolio(substitutedApproval).transition.readiness.held, 1);
  for (const packet of [omittedApproval, substitutedApproval]) {
    assert.throws(() => scopedReview(lateProbeRoster, packet), /Transition approval differs from the reviewer roster/);
    assert.throws(() => signWorkflowPortfolioReview(packet, lateProbeRoster, reviewer.privateKey),
      /Transition approval differs from the reviewer roster/);
  }
  const lateProbeRosterPath = join(directory, 'late-probe-roster.json');
  writeFileSync(lateProbeRosterPath, JSON.stringify(lateProbeRoster));
  const lateProbeAttestation = offlineReview(lateProbeManifest.manifest, '--roster', lateProbeRosterPath, '--sign-review', signingKeyFile);
  const lateProbeAttestationPath = join(directory, 'late-probe-signed-review.json');
  writeFileSync(lateProbeAttestationPath, JSON.stringify(lateProbeAttestation));
  const lateProbeReview = offlineReview(lateProbeManifest.manifest, '--roster', lateProbeRosterPath,
    '--verify-review', lateProbeAttestationPath, '--reviewer-key', reviewKeyFile);
  assert.deepEqual(lateProbeReview.review.transition, latePortfolioReview.transition);
  assert.equal(lateProbeReview.packetSha256, hash(lateProbePortfolio));

  rmSync(signingKeyFile);
  const handoffAttestationPath = join(directory, 'handoff-signed-review.json');
  writeFileSync(handoffAttestationPath, JSON.stringify(handoffAttestation));
  const verifiedHandoffAttestation = offlineReview(handoffManifest.manifest, '--roster', handoffRosterPath,
    '--verify-review', handoffAttestationPath, '--reviewer-key', reviewKeyFile);
  assert.deepEqual(verifiedHandoffAttestation.review.incidents.measurements.handoffNotice, handoffNotice);
  assert.equal(verifiedHandoffAttestation.packetSha256, hash(handoffPacket));
  writeFileSync(attestationFile, JSON.stringify(attestation));
  const verifiedAttestation = offlineReview(manifest, '--roster', rosterPath, '--verify-review', attestationFile,
    '--reviewer-key', reviewKeyFile);
  assert.deepEqual(verifiedAttestation.review, scoped);
  assert.equal(verifiedAttestation.packetSha256, hash(input));
  assert.equal(verifiedAttestation.attestationSha256, hash(attestation));
  assert.throws(() => verifySignedPortfolioReview(attestation, input, roster, keyPair().publicKey), /Untrusted signer/);
  assert.throws(() => verifySignedPortfolioReview(attestation, postCutoff, roster, reviewer.publicKey), /inputs differ from the signed review/);
  assert.throws(() => verifySignedPortfolioReview(attestation, input, { ...roster, workflows: [...roster.workflows].reverse() },
    reviewer.publicKey), /roster differs from the signed review/);
  assert.throws(() => verifySignedPortfolioReview(attestation, input, roster, reviewer.publicKey,
    Date.parse(verifiedAttestation.signedAt) - 1), /dated in the future/);
  assert.throws(() => signWorkflowPortfolioReview(input, roster, coordinator.privateKey), /requires a separate signing key/);
  assert.throws(() => signWorkflowPortfolioReview(input, roster, east.privateKey), /requires a separate signing key/);
  assert.throws(() => signWorkflowPortfolioReview(input, roster, approval.privateKey), /requires a separate signing key/);
  assert.throws(() => signWorkflowPortfolioReview(input, undefined, reviewer.privateKey), /requires a reviewer roster/);
  assert.throws(() => signWorkflowPortfolioReview({ ...input, workflows: archivedWindows }, roster, reviewer.privateKey),
    /requires signed carry-in coverage across monitoring sessions/);
  const alteredReport = { ...scoped, incidents: { ...scoped.incidents, unresolvedAtWindowEnd: 0 } };
  const inaccurateAttestation = seal({ schemaVersion: 1, kind: 'workflow-portfolio-review-attestation',
    signedAt: verifiedAttestation.signedAt, packetSha256: hash(input), review: alteredReport }, reviewer.privateKey);
  assert.throws(() => verifySignedPortfolioReview(inaccurateAttestation, input, roster, reviewer.publicKey), /recomputed review/);
  const lateNoticeManifest = writePacket(lateNoticePortfolio, 'post-cutoff-notices');
  assert.deepEqual(offlineReview(lateNoticeManifest.manifest, '--require-earlier-sessions'), lateNoticeReview);
  const postCutoffManifest = writePacket(postCutoff, 'post-cutoff-capture');
  assert.deepEqual(offlineReview(postCutoffManifest.manifest, '--require-earlier-sessions'), afterWindow);
  const incomplete = join(directory, 'incomplete-portfolio-input.json');
  const { verification: lateVerification, health: lateHealth } = files[1];
  writeFileSync(incomplete, JSON.stringify({ ...input, workflows: [files[0], { verification: lateVerification, health: lateHealth }] }));
  const incompleteReview = offlineReview(incomplete);
  assert.deepEqual(incompleteReview, oneMeasured);
  const crossSessionOpen = writePacket(whilePending, 'cross-session-open');
  assert.deepEqual(offlineReview(crossSessionOpen.manifest, '--require-earlier-sessions'), carryInAcrossPolicy);
  assert.deepEqual(offlineReview(crossSessionRecovered.manifest, '--require-earlier-sessions'), verifiedAcrossPolicy);
  const strictManifest = writePacket(latestHoldPortfolio, 'latest-selection-hold');
  assert.deepEqual(offlineReview(strictManifest.manifest), heldPortfolio);
  if (process.env.TRUSTSPAN_PORTFOLIO_EVIDENCE) cpSync(directory, process.env.TRUSTSPAN_PORTFOLIO_EVIDENCE, { recursive: true });
  console.log('Verified the independent review signature, reviewer roster, cutoff-based coverage and readiness, and recovery across monitoring sessions.');
} finally {
  store.close();
  rmSync(directory, { recursive: true, force: true });
}
