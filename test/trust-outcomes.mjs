import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, seal } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const probe = key();
const outcomes = key();
const coordinator = key();
const now = Date.now();
const time = offset => new Date(now + offset).toISOString();
const target = 'stage';
const scope = { selected: { targetSha256: hash(target) }, coordinator: coordinator.publicKey, privateKey: coordinator.privateKey,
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
function check(operation, offset, lane = 'live') {
  return trust.observe(target, workflow.id, seal({ schemaVersion: 1, kind: 'workflow-check', ...binding, lane,
    identitySha256: hash('server-certificate'), trust: 'accepted', operation: 'passed', detail: 'HTTPS passed',
    operationSha256: hash(operation), observedAt: time(offset) }, probe.privateKey), now + offset);
}
function publish(operation, offset, lane = 'live', event = `${operation}-${lane}-${offset}`) {
  return trust.observeOutcome(target, workflow.id, signWorkflowOutcome({ ...binding, lane, source: outcome.source, assertion: outcome.assertion,
    provenance: outcome.provenance, result: 'passed', observedAt: time(offset), operationSha256: hash(operation),
    eventSha256: hash(event) }, outcomes.privateKey), now + offset);
}

publish('initial-attempt', 1);
assert.equal(trust.view(target, now + 1).workflows[0].health.state, 'unverified');
check('initial-attempt', 2);
assert.equal(trust.view(target, now + 2).workflows[0].health.state, 'healthy');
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
assert.deepEqual(view.incident.affected, [{ path: path.id, since: time(60009) }]);
assert.ok(view.incident.open, 'Fresh probes cannot extend missing application coverage');
db.close();
console.log('Verified correlated outcomes, delivery order, source deduplication, lane isolation, rollout gates, and stale application coverage.');
