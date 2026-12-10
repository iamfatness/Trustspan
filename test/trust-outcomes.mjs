import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';
import { legacyIncidentDeadlineMetrics, verifyIncidentMetrics } from '../src/trust-incident-metrics.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyWorkflowCoverage } from '../src/trust-workflow-coverage.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const probe = key();
const outcomes = key();
const coordinator = key();
const now = Date.now();
const time = offset => new Date(now + offset).toISOString();
const target = 'stage';
const scope = { selected: { targetId: target, targetSha256: hash(target) }, coordinator: coordinator.publicKey, privateKey: coordinator.privateKey,
  trust: { evidenceKeys: [probe.publicKey, outcomes.publicKey] } };
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, new Map([[target, scope]]));
const group = { id: 'owner', name: 'Store Operations' };
const entry = { id: 'store-api', name: 'Store API', ci: { id: 'store-ci', owner: group, support: group } };
const from = { id: 'entry:store', name: 'Customer' };
const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
const snapshot = trust.discover(target, { workflows: [{ id: 'store', name: 'Store', entry, edges: [path] }] }, now);
const outcome = { source: 'settlement-service', assertion: 'order-settled', provenance: 'application', signer: evidenceKeyId(outcomes.publicKey) };
const workflow = trust.confirm(target, 'store', 'tester', { snapshot: hash(snapshot), requiredPaths: [path.id],
  successCriterion: 'Order settled', maxAgeSeconds: 60, outcomes: { [path.id]: outcome } }, now);
const policy = hash('policy');
trust.monitor(target, workflow.id, 'tester', { version: workflow.version, policy }, now);
const binding = { targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version, path: path.id, policy };
function check(operation, offset, lane = 'live', received = offset) {
  return trust.observe(target, workflow.id, seal({ schemaVersion: 1, kind: 'workflow-check', ...binding, lane,
    identitySha256: hash('server-certificate'), trust: 'accepted', operation: 'passed', detail: 'HTTPS passed',
    operationSha256: hash(operation), observedAt: time(offset) }, probe.privateKey), now + received);
}
function publish(operation, offset, lane = 'live', event = `${operation}-${lane}-${offset}`, received = offset) {
  return trust.observeOutcome(target, workflow.id, signWorkflowOutcome({ ...binding, lane, source: outcome.source, assertion: outcome.assertion,
    provenance: outcome.provenance, result: 'passed', observedAt: time(offset), operationSha256: hash(operation),
    eventSha256: hash(event) }, outcomes.privateKey), now + received);
}

publish('initial-attempt', 1);
assert.equal(trust.view(target, now + 1).workflows[0].health.state, 'unverified');
check('initial-attempt', 2);
assert.equal(trust.view(target, now + 2).workflows[0].health.state, 'healthy');
const coverageAt = offset => verifyWorkflowCoverage(trust.healthReport(target, workflow.id, now + offset), scope, now + offset);
assert.equal(coverageAt(60000).coveredPairs, 1);
const expiredOutcome = coverageAt(60001).pairs[0];
assert.equal(expiredOutcome.staleAt, time(60001));
assert.deepEqual(expiredOutcome.receipts.map(({ kind, freshness, expiresAt }) => [kind, freshness, expiresAt]), [
  ['probe', 'current', time(60002)], ['application-outcome', 'stale', time(60001)],
]);
assert.throws(() => publish('unrelated', 3, 'live', 'initial-attempt-live-1'), /Conflicting reuse/);

const release = { timeline: [{ at: time(0) }], state: { releaseId: 'a'.repeat(32), target, status: 'approved',
  proposalSha256: hash('proposal'), proposal: { candidateGit: 'b'.repeat(40) } } };
const rollouts = new TrustRollouts({ db, read: () => release, export: () => ({ fixture: true }) }, trust);
const principal = { id: 'tester', targets: [target] };
const plan = rollouts.create(target, workflow.id, principal, { version: workflow.version, policy, since: time(0),
  waves: [release.state.releaseId], retiredIdentity: null }, now + 3);
check('trial', 4, 'rehearsal');
publish('trial', 5, 'live');
assert.throws(() => rollouts.assertPromotion(release.state, now + 5), /fresh passing/);
const unverified = trust.rehearse(target, workflow.id, policy, time(0), now + 5);
assert.equal(verifyTrustExport(unverified, 'workflow-rehearsal', scope, new Map(), now + 5).status, 'unverified');
publish('trial', 6, 'rehearsal');
rollouts.assertPromotion(release.state, now + 6);
const verified = trust.rehearse(target, workflow.id, policy, time(0), now + 6);
assert.equal(verifyTrustExport(verified, 'workflow-rehearsal', scope, new Map(), now + 6).status, 'healthy');
release.state.status = 'verified';
release.timeline.push({ at: time(7) });
check('post-action', 8);
assert.equal(rollouts.view(plan, false, now + 8).status, 'awaiting-final-evidence');
publish('post-action', 9);
assert.equal(rollouts.view(plan, false, now + 9).status, 'verified');

check('silent-application', 60000);
check('still-silent', 60012);
const view = trust.view(target, now + 60012).workflows[0];
assert.equal(view.health.paths[0].trust, 'accepted');
assert.equal(view.health.paths[0].outcome.coverageExpiresAt, time(60009));
const silentOutcome = coverageAt(60012).pairs[0];
assert.equal(silentOutcome.missingEvidence, true);
assert.equal(silentOutcome.staleAt, null);
assert.deepEqual(silentOutcome.receipts[1], { kind: 'application-outcome', observedAt: null, expiresAt: null,
  coverageDeadline: time(60009), freshness: 'missing' });
const silence = trust.healthReport(target, workflow.id, now + 60012);
assert.equal(verifyWorkflowCoverage(silence, scope, now + 60012).applicationCoverageBasisVerified, true);
const { payload: silentHealth } = openSignedEnvelope(silence, 'workflow-health', [coordinator.publicKey]);
const { coverageBasis } = silentHealth.paths[0].outcome;
const { payload: priorOrder } = openSignedEnvelope(coverageBasis.outcome, 'workflow-outcome', [outcomes.publicKey]);
assert.equal(priorOrder.operationSha256, hash('post-action'));
assert.equal(coverageBasis.probeReceivedAt, time(8));
assert.equal(coverageBasis.outcomeReceivedAt, time(9));
const verifyAlteredSilence = change => {
  const changed = structuredClone(silentHealth);
  change(changed.paths[0].outcome, changed);
  return verifyWorkflowCoverage(seal(changed, coordinator.privateKey), scope, now + 60012);
};
assert.throws(() => verifyAlteredSilence(projected => { projected.coverageExpiresAt = time(60010); }),
  /Application coverage deadline differs from its signed basis/);
assert.throws(() => verifyAlteredSilence(projected => { delete projected.coverageBasis; }),
  /Application coverage omitted its signed deadline basis/);
assert.throws(() => verifyAlteredSilence(projected => { projected.coverageBasis.probe = silentHealth.paths[0].evidence; }),
  /Application deadline basis refers to another probe operation/);
assert.throws(() => verifyAlteredSilence(projected => {
  projected.coverageBasis.probe = silentHealth.paths[0].evidence;
  projected.coverageBasis.outcome = signWorkflowOutcome({ ...priorOrder,
    operationSha256: silentHealth.paths[0].operationSha256 }, outcomes.privateKey);
}), /The coverage basis cannot replace the current operation outcome/);
assert.throws(() => verifyAlteredSilence(projected => { projected.coverageBasis.probeReceivedAt = time(60013); }),
  /Deadline basis probe receipt is outside the workflow evidence cutoff/);
const lateBasis = structuredClone(silentHealth);
lateBasis.paths[0].outcome.coverageBasis.outcomeReceivedAt = time(60010);
const historicalSilence = verifyWorkflowCoverage(seal(lateBasis, coordinator.privateKey), scope, now + 60012, { windowEnd: time(60009) });
assert.equal(historicalSilence.pairs[0].receipts[1].coverageDeadline, null);
const archivedSilence = verifyAlteredSilence((projected, packet) => {
  delete projected.coverageBasis;
  delete packet.applicationCoverageBasis;
});
assert.equal(archivedSilence.applicationCoverageBasisVerified, undefined);
assert.deepEqual(view.incident.affected, [{ path: path.id, since: time(60009) }]);
assert.ok(view.incident.open, 'Fresh probes cannot extend missing application coverage');
check('clock-ahead', 60020, 'live', 60013);
assert.equal(trust.view(target, now + 60013).workflows[0].health.paths[0].observedAt, time(60012),
  'A future-dated probe must stay out of the current snapshot');
publish('clock-ahead', 60025, 'live', 'clock-ahead-ack', 60020);
assert.equal(trust.view(target, now + 60020).workflows[0].health.paths[0].outcome.status, 'missing',
  'A future-dated acknowledgment must stay out of the current snapshot');
trust.tick(target, now + 60024);
assert.equal(trust.view(target, now + 60024).workflows[0].incident.open, true);
trust.tick(target, now + 60025);
const recovered = trust.exportIncident(target, workflow.id, view.incident.id, now + 60025);
const metrics = verifyIncidentMetrics(recovered, scope, now + 60025);
assert.equal(metrics.verifiedRecoveryAt, time(60025));
assert.equal(metrics.openingCutoffVerified, true);
assert.equal(metrics.observedAt, time(60009));
assert.equal(metrics.observedBasis, 'coverage-gap-deadline');
assert.equal(metrics.recoveryMs, 16);
assert.equal(metrics.recoveryCoverage.coveredPairs, 1);
assert.equal(metrics.openingCoverage.pairs[0].receipts[1].coverageDeadline, time(60009));
assert.deepEqual(metrics.openingCoverageDeadlines, [{ path: path.id, observer: null, deadline: time(60009),
  sources: [{ kind: 'application-outcome', basis: 'signed-prior-operation', at: time(9), receivedAt: time(9),
    evidenceSha256: hash(coverageBasis.outcome), probeEvidenceSha256: hash(coverageBasis.probe) }] }]);
const legacyMetrics = legacyIncidentDeadlineMetrics(metrics);
assert.deepEqual(legacyMetrics, { ...metrics, openingCoverageDeadlines: [{
  path: path.id, observer: null, deadline: time(60009), sources: [{ kind: 'application-outcome' }],
}] });
const { payload: gapIncident } = openSignedEnvelope(recovered, 'trust-incident', [coordinator.publicKey]);
const verifyAlteredGap = change => {
  const changed = structuredClone(gapIncident);
  change(changed);
  return verifyIncidentMetrics(seal(changed, coordinator.privateKey), scope, now + 60025);
};
assert.throws(() => verifyAlteredGap(packet => {
  packet.checks[0].paths[0].outcome.coverageExpiresAt = time(60010);
  for (const event of packet.events) event.affected[0].since = time(60010);
}), /Application coverage deadline differs from its signed basis/);
assert.throws(() => verifyAlteredGap(packet => {
  packet.checks[0].paths[0].expiresAt = time(60008);
  for (const event of packet.events) event.affected[0].since = time(60008);
}), /Probe freshness deadline differs from the workflow policy/);
assert.throws(() => verifyAlteredGap(packet => { delete packet.checks[0].applicationCoverageBasis; }),
  /Incident coverage basis requires its enrolled receipt proofs/);
assert.throws(() => verifyAlteredGap(packet => {
  packet.checks[0].paths[0].outcome.expiresAt = time(60008);
  for (const event of packet.events) event.affected[0].since = time(60008);
}), /A missing outcome cannot have a receipt expiry/);
const archivedGap = verifyAlteredGap(packet => {
  for (const checkpoint of packet.checks) {
    delete checkpoint.incidentCoverageBasis;
    delete checkpoint.applicationCoverageBasis;
    delete checkpoint.paths[0].outcome.coverageBasis;
  }
});
assert.equal(archivedGap.openingCutoffVerified, true);
assert.equal(archivedGap.openingCoverageDeadlines, undefined);
const { payload: changedTimeline } = openSignedEnvelope(recovered, 'trust-incident', [coordinator.publicKey]);
for (const event of changedTimeline.events) event.affected[0].since = time(60008);
assert.throws(() => verifyIncidentMetrics(seal(changedTimeline, coordinator.privateKey), scope, now + 60025), /Incident failure cutoffs differ/);
const { payload: missingOpening } = openSignedEnvelope(recovered, 'trust-incident', [coordinator.publicKey]);
missingOpening.checks[0] = null;
const partial = verifyIncidentMetrics(seal(missingOpening, coordinator.privateKey), scope, now + 60025);
assert.equal(partial.openingCutoffVerified, false);
assert.equal(partial.recoveryMs, null);
assert.equal(partial.verifiedRecoveryAt, time(60025));

const newPolicy = hash('new policy');
trust.monitor(target, workflow.id, 'tester', { version: workflow.version, policy: newPolicy }, now + 60026);
trust.tick(target, now + 120026);
const emptyIncident = trust.view(target, now + 120026).workflows[0].incident;
const emptyReport = trust.exportIncident(target, workflow.id, emptyIncident.id, now + 120026);
assert.deepEqual(verifyIncidentMetrics(emptyReport, scope, now + 120026).openingCoverageDeadlines, [{
  path: path.id, observer: null, deadline: time(120026),
  sources: [{ kind: 'probe', basis: 'monitoring-start', at: time(60026) },
    { kind: 'application-outcome', basis: 'monitoring-start', at: time(60026) }],
}]);
db.close();
console.log('Verified correlated outcomes, delivery order, source deduplication, lane isolation, rollout gates, and stale application coverage.');
