import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';
import { cbomReference, delegatedIdentityProperty, inventoryCbom, signCbom } from '../src/trust-cbom.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from '../src/trust-cbom-coverage.mjs';
import { signDecision } from '../src/trust-decisions.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';
import { verifyTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { verifyWorkflowCoverage } from '../src/trust-workflow-coverage.mjs';
import { verifyIncidentMetrics } from '../src/trust-incident-metrics.mjs';

const generate = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const probe = generate();
const verifier = generate();
const coordinator = generate();
const now = Date.now();
const time = offset => new Date(now + offset).toISOString();
const scope = { selected: { targetId: 'checkout-stage', targetSha256: hash('checkout-stage'), environment: 'delegated-transition-fixture' },
  coordinator: coordinator.publicKey, privateKey: coordinator.privateKey,
  trust: { evidenceKeys: [probe.publicKey, verifier.publicKey] } };
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, new Map([['checkout-stage', scope]]));
const owner = { id: 'payments', name: 'Payments' };
const entry = { id: 'gateway', name: 'Checkout', ci: { id: 'gateway-ci', owner, support: owner } };
const from = { id: 'entry:checkout', name: 'Customer' };
const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
const relatedWorkflows = ['payments-east', 'payments-west'].map(id => {
  const ingress = { ...from, id: 'entry:' + id };
  return { id, name: id, entry, edges: [{ ...path, from: ingress, id: hash({ from: ingress.id, to: entry.id }) }] };
});
const graph = trust.discover('checkout-stage', { workflows: [{ id: 'checkout', name: 'Checkout', entry, edges: [path] },
  ...relatedWorkflows] }, now);
const successor = hash('successor-grant');
const retiredCredentialSha256 = hash('retired-grant');
const issuerSha256 = hash('issuer');
const audienceSha256 = hash('checkout-audience');
const target = 'checkout-stage';
const rule = { profile: 'delegated-action', action: 'settle-order', source: 'checkout-verifier', signer: evidenceKeyId(verifier.publicKey),
  issuerSha256, audienceSha256, retiredCredentialSha256 };
const initial = { snapshot: hash(graph), requiredPaths: [path.id], successCriterion: 'Order settled', maxAgeSeconds: 60 };
assert.throws(() => trust.confirm(target, 'checkout', 'operator', { ...initial,
  vantages: { [path.id]: [{ id: 'edge', signer: rule.signer }] }, decisions: { [path.id]: rule } }, now), /distinct enrolled signing key/);
const workflow = trust.confirm(target, 'checkout', 'operator', { ...initial, decisions: { [path.id]: rule } }, now);
const policy = hash('policy');
trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy }, now);
const binding = { targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version, path: path.id, policy };
function check(operation, offset, lane = 'live', received = offset, selectedBinding = binding) {
  return trust.observe(target, selectedBinding.workflow, seal({ schemaVersion: 1, kind: 'workflow-check', ...selectedBinding, lane,
    observedAt: time(offset), identitySha256: hash('tls-cert'), trust: 'accepted', operation: 'passed', detail: 'HTTPS passed',
    operationSha256: hash(operation) }, probe.privateKey), now + received);
}
function publish(operation, offset, overrides = {}, key = verifier.privateKey, selectedBinding = binding) {
  const event = { ...selectedBinding, lane: 'live', source: rule.source, profile: rule.profile, action: rule.action, issuerSha256, audienceSha256,
    actorSha256: hash('agent'), principalSha256: hash('customer'), credentialSha256: successor, purpose: 'operation',
    operationSha256: hash(operation), eventSha256: hash(`${operation}-${offset}`), observedAt: time(offset),
    result: 'accepted', reason: 'authorized', ...overrides };
  return trust.observeDecision(target, selectedBinding.workflow, signDecision(event, key), now + offset);
}
const rejection = { purpose: 'retirement', credentialSha256: retiredCredentialSha256, result: 'denied', reason: 'revoked' };
const health = offset => trust.view(target, now + offset).workflows[0];
check('first', 1);
assert.throws(() => publish('first', 2, {}, probe.privateKey), /enrolled source/);
assert.throws(() => publish('first', 2, { ...rejection, credentialSha256: successor }), /negative control/);
publish('first', 2);
assert.equal(health(2).health.state, 'unverified');
publish('first', 3, rejection);
assert.equal(health(3).health.state, 'healthy');

const release = { timeline: [{ at: time(0) }], state: { releaseId: 'a'.repeat(32), target, status: 'approved', proposalSha256: hash('proposal'),
  proposal: { candidateGit: 'b'.repeat(40) } } };
const rollouts = new TrustRollouts({ db, read: () => release }, trust);
rollouts.create(target, workflow.id, { id: 'operator', targets: [target] },
  { version: workflow.version, policy, since: time(0), waves: [release.state.releaseId], retiredIdentity: null }, now + 3);
check('trial', 4, 'rehearsal');
publish('trial', 5, { lane: 'rehearsal' });
publish('trial', 6, rejection);
assert.throws(() => rollouts.assertPromotion(release.state, now + 6), /fresh passing/);
publish('trial', 7, { ...rejection, lane: 'rehearsal' });
rollouts.assertPromotion(release.state, now + 7);
assert.equal(verifyTrustExport(trust.rehearse(target, workflow.id, policy, time(0), now + 7), 'workflow-rehearsal', scope,
  new Map(), now + 7).status, 'healthy');

check('misconfigured', 8);
publish('misconfigured', 9, { audienceSha256: hash('wrong-audience') });
assert.equal(health(9).health.state, 'policy-violation');
check('inconclusive', 10);
publish('inconclusive', 11);
publish('inconclusive', 12, { ...rejection, reason: 'invalid-signature' });
assert.equal(health(12).health.paths[0].decisions[1].status, 'unverified');
assert.ok(health(12).incident.open);
check('retired-accepted', 13);
publish('retired-accepted', 14);
publish('retired-accepted', 15, { ...rejection, result: 'accepted', reason: 'authorized' });
assert.equal(health(15).health.state, 'policy-violation');
assert.throws(() => publish('retired-accepted', 16, rejection), /terminal decision/);
check('late-probe', 14, 'live', 16);
publish('late-probe', 17);
publish('late-probe', 18, rejection);
assert.equal(health(18).incident.affected[0].since, time(15));
assert.ok(health(18).incident.open, 'A late probe cannot bypass the latest known failure');
check('recover', 19);
publish('recover', 20);
publish('recover', 21, rejection);
const recovered = health(21).incident;
assert.equal(recovered.open, false);
const incident = trust.exportIncident(target, workflow.id, recovered.id, now + 21);
const incidentReview = verifyTrustExport(incident, 'trust-incident', scope, new Map(), now + 21);
assert.equal(incidentReview.recoveryVerified, true);
const { payload: sequencedIncident } = openSignedEnvelope(incident, 'trust-incident', [scope.coordinator]);
assert.equal(sequencedIncident.deliveries.length, 2, 'Refined failure cutoffs do not enqueue duplicate incident notices');
assert.deepEqual(incidentReview.noticeSequence, { firstRecorded: 1, lastRecorded: sequencedIncident.deliveries.length, legacyNotices: 0 });
const cbomAt = offset => inventoryCbom(trust, { map: () => ({ certificates: [] }) }, target, now + offset).bom;
const signedHealth = trust.healthReport(target, workflow.id, now + 21);
const recoveredInventory = cbomAt(21);
const review = (inventory, offset = 21) => verifyCbomCoverage(signCbom(inventory, scope), signedHealth, scope, now + offset);
const accepted = review(recoveredInventory).pairs[0].verifiers;
assert.deepEqual(accepted.map(({ purpose, status, runtimeUse }) => [purpose, status, runtimeUse]),
  [['operation', 'accepted', true], ['retirement', 'rejected', false]]);
assert.equal(accepted[0].credentialRef, cbomReference(scope.selected.targetSha256, 'credential', successor));
assert.equal(accepted[1].credentialRef, cbomReference(scope.selected.targetSha256, 'credential', retiredCredentialSha256));
const staleProbe = review(cbomAt(60_019), 60_019).pairs[0].verifiers;
assert.deepEqual(staleProbe.map(({ purpose, status, runtimeUse }) => [purpose, status, runtimeUse]),
  [['operation', 'accepted', false], ['retirement', 'rejected', false]]);
const regenerated = structuredClone(recoveredInventory);
const pathService = regenerated.services.find(row => row.properties.some(prop => prop.name === 'trustspan:verifier-evidence'));
regenerated.dependencies.find(row => row.ref === pathService['bom-ref']).dependsOn.push(accepted[1].credentialRef);
assert.throws(() => review(regenerated), /credential runtime dependencies differ/);
const substituted = structuredClone(recoveredInventory);
substituted.services[0].properties.find(item => item.name === 'trustspan:verifier-evidence').value =
  'delegated-action:operation:accepted:' + accepted[1].credentialRef;
assert.throws(() => review(substituted), /verifier decisions differ/);
const expiredInventory = cbomAt(60_021);
const laterHealth = trust.healthReport(target, workflow.id, now + 60_020);
const later = verifyCbomCoverage(signCbom(expiredInventory, scope), laterHealth, scope, now + 60_021).pairs[0].verifiers;
assert.deepEqual(later.map(({ status, runtimeUse }) => [status, runtimeUse]), [['stale', false], ['stale', false]]);
const lateCoverage = verifyWorkflowCoverage(laterHealth, scope, now + 60_020).pairs[0];
assert.equal(lateCoverage.staleAt, time(60_019));
assert.deepEqual(lateCoverage.receipts.map(({ kind, purpose, freshness, expiresAt }) => [kind, purpose ?? null, freshness, expiresAt]), [
  ['probe', null, 'stale', time(60_019)], ['verifier-decision', 'operation', 'stale', time(60_020)],
  ['verifier-decision', 'retirement', 'current', time(60_021)],
]);
const omitted = openSignedEnvelope(incident, 'trust-incident', [coordinator.publicKey]).payload;
omitted.checks.at(-1).paths[0].decisions.pop();
assert.throws(() => verifyTrustExport(seal(omitted, coordinator.privateKey), 'trust-incident', scope, new Map(), now + 21), /omits a required/);
check('silent-source', 60025);
assert.equal(health(60025).health.state, 'unverified');
assert.ok(health(60025).incident.open);

const cutoff = now + 60025;
const purpose = 'delegated-credential';
const transition = transitionReport(trust, target, { workflow: workflow.id, purpose, lane: 'live', policy,
  from: time(0), to: time(60025), selections: { legacy: [retiredCredentialSha256], successor: [successor], hybrid: [] },
  includeReceipts: true }, cutoff);
const checked = verifyTrustExport(transition.evidence, 'trust-transition', scope, new Map(), cutoff);
assert.equal(checked.probeReceiptsVerified, 7);
assert.equal(checked.verifierReceiptsVerified, 6);
assert.equal(checked.totals.unknown, 1, 'A missing verifier receipt remains Unknown despite transport success');
assert.equal(checked.totals.failed, 1, 'An accepted decision for the wrong audience fails policy');
const delegateHealth = trust.healthReport(target, workflow.id, cutoff);
const verifierCoverage = verifyWorkflowCoverage(delegateHealth, scope, cutoff);
assert.equal(verifierCoverage.verifierCoverageBasisVerified, true);
assert.deepEqual(verifierCoverage.pairs[0].receipts.filter(item => item.kind === 'verifier-decision')
  .map(({ purpose, freshness, coverageDeadline }) => [purpose, freshness, coverageDeadline]), [
  ['operation', 'missing', time(60_020)], ['retirement', 'missing', time(60_021)],
]);
const { payload: silentHealth } = openSignedEnvelope(delegateHealth, 'workflow-health', [coordinator.publicKey]);
const [op, retired] = silentHealth.paths[0].decisions;
assert.equal(op.coverageBasis.probeReceivedAt, time(19));
assert.equal(op.coverageBasis.decisionReceivedAt, time(20));
assert.equal(retired.coverageBasis.decisionReceivedAt, time(21));
const changeCoverage = change => {
  const altered = structuredClone(silentHealth);
  change(altered.paths[0].decisions);
  return verifyWorkflowCoverage(seal(altered, coordinator.privateKey), scope, cutoff);
};
assert.throws(() => changeCoverage(records => { records[0].coverageBasis = retired.coverageBasis; }),
  /Verifier deadline basis differs from the required decision purpose/);
assert.throws(() => changeCoverage(records => { records[1].coverageExpiresAt = time(60_020); }),
  /Verifier coverage deadline differs from its signed basis/);
assert.throws(() => changeCoverage(records => { records[0].coverageBasis.decisionReceivedAt = time(60_026); }),
  /Deadline basis decision receipt is outside the workflow evidence cutoff/);
assert.throws(() => changeCoverage(records => { records[0].coverageBasis.probe = silentHealth.paths[0].evidence; }),
  /Verifier deadline basis refers to another probe operation/);
const readiness = verifyTransitionCoverage(transition.evidence, delegateHealth, scope, cutoff, {
  schemaVersion: 1, purpose, acceptedSelections: [successor], minimumAdoptionPercent: 70, minimumAttemptsPerCohort: 7,
}).readiness;
assert.equal(readiness.aggregate.meetsTarget, true);
assert.equal(readiness.status, 'hold');
assert.deepEqual(readiness.cohorts[0].reasons, ['no-current-accepted-selection']);

const altered = openSignedEnvelope(transition.evidence, 'trust-transition', [coordinator.publicKey]).payload;
const replaced = altered.cohorts[0].samples.find(sample => sample.at === time(19));
const earlier = altered.cohorts[0].samples.find(sample => sample.at === time(1));
replaced.verifierSha256 = earlier.verifierSha256;
replaced.verifierAt = earlier.verifierAt;
assert.throws(() => verifyTrustExport(seal(altered, coordinator.privateKey), 'trust-transition', scope, new Map(), cutoff),
  /another transition probe operation/);
delete altered.verifierReceipts[earlier.verifierSha256];
assert.throws(() => verifyTrustExport(seal(altered, coordinator.privateKey), 'trust-transition', scope, new Map(), cutoff),
  /Missing or mismatched transition verifier receipt/);

const differentEnrollment = openSignedEnvelope(delegateHealth, 'workflow-health', [coordinator.publicKey]).payload;
differentEnrollment.requiredDecisions[path.id].action = 'read-order';
assert.throws(() => verifyTransitionCoverage(transition.evidence,
  seal(differentEnrollment, coordinator.privateKey), scope, cutoff), /Verifier decision is outside|Transition verifier rules differ/);

const partner = generate();
const webhook = { ...rule, profile: 'signed-webhook', source: 'partner-webhook-verifier', action: 'receive-order',
  issuerSha256: evidenceKeyId(partner.publicKey), retiredCredentialSha256: null };
const webhookWorkflow = trust.confirm(target, workflow.id, 'operator', { ...initial, decisions: { [path.id]: webhook } }, now + 60026);
const receipt = { schemaVersion: 1, kind: 'fixture-webhook', operationSha256: hash('partner-operation'), documentSha256: hash('partner-order') };
const partnerRequest = seal(receipt, partner.privateKey);
const parsed = openSignedEnvelope(partnerRequest, 'fixture-webhook', [partner.publicKey]).payload;
const webhookBinding = { ...binding, version: webhookWorkflow.version, lane: 'live', operationSha256: parsed.operationSha256 };
trust.observe(target, webhookWorkflow.id, seal({ ...webhookBinding, schemaVersion: 1, kind: 'workflow-check', observedAt: time(60027),
  identitySha256: hash('tls-cert'), trust: 'accepted', operation: 'passed', detail: 'HTTPS passed' }, probe.privateKey), now + 60027);
trust.observeDecision(target, webhookWorkflow.id, signDecision({ ...webhookBinding, source: webhook.source, profile: webhook.profile,
  action: webhook.action, purpose: 'operation', credentialSha256: webhook.issuerSha256, issuerSha256: webhook.issuerSha256, audienceSha256,
  eventSha256: hash('webhook-event-id'), observedAt: time(60028), result: 'accepted', reason: 'authorized' }, verifier.privateKey), now + 60028);
assert.equal(health(60028).health.state, 'healthy');
const webhookIncident = trust.exportIncident(target, webhookWorkflow.id, health(60028).incident.id, now + 60028);
assert.equal(verifyTrustExport(webhookIncident, 'trust-incident', scope, new Map(), now + 60028).recoveryVerified, true);
const webhookTransition = transitionReport(trust, target, { workflow: webhookWorkflow.id, purpose: 'webhook-credential', lane: 'live',
  policy, from: time(60026), to: time(60028), selections: { legacy: [], successor: [webhook.issuerSha256], hybrid: [] },
  includeReceipts: true }, now + 60028);
const webhookCoverage = verifyTransitionCoverage(webhookTransition.evidence,
  trust.healthReport(target, webhookWorkflow.id, now + 60028), scope, now + 60028);
assert.equal(webhookCoverage.verifierReceiptsVerified, 1);
assert.equal(webhookCoverage.totals.successor, 1);

const [east, west] = relatedWorkflows.map(({ id, edges: [edge] }) => {
  const current = trust.confirm(target, id, 'operator', { ...initial, requiredPaths: [edge.id],
    decisions: { [edge.id]: rule } }, now + 60030);
  trust.monitor(target, id, 'operator', { version: current.version, policy }, now + 60030);
  return { ...binding, workflow: id, version: current.version, path: edge.id };
});
const denied = { credentialSha256: retiredCredentialSha256, result: 'denied', reason: 'revoked' };
for (const [current, offset] of [[east, 60031], [west, 60033]]) {
  check(current.workflow, offset, 'live', offset, current);
  publish(current.workflow, offset + 1, denied, verifier.privateKey, current);
}
const readInbox = () => trust.incidentInbox([target], { target, state: 'open', owner: '', search: 'payments-', offset: 0 }).incidents;
const original = readInbox().find(row => row.workflow === east.workflow);
const acknowledgment = { incident: original.id, request: '1d33b61b-8a84-4628-bdfb-ae0537249a96', type: 'acknowledged', note: '' };
trust.respond(target, east.workflow, 'operator', acknowledgment, now + 60035);
assert.ok(readInbox().every(row => row.sharedCause?.reason === 'revoked'));
db.exec('CREATE TABLE trust_incident_signals AS SELECT * FROM trust_incident_current_signals;' +
  'DELETE FROM trust_incident_current_signals;');
const upgraded = new TrustOperations(db, new Map([[target, scope]]));
assert.ok(readInbox().every(row => !row.sharedCause), 'Historic signals cannot confirm a relationship during an upgrade');
upgraded.tick(target, now + 60035);
assert.ok(readInbox().every(row => row.sharedCause?.reason === 'revoked'), 'A monitoring tick rebuilds the group from signed evidence');

check('changed-denial', 60036, 'live', 60036, east);
publish('changed-denial', 60037, { ...denied, reason: 'scope-denied' }, verifier.privateKey, east);
assert.ok(readInbox().every(row => row.open && !row.sharedCause));
const changed = trust.incidentResponse(target, east.workflow, original.id, now + 60037);
assert.deepEqual(changed.response.relationships.matches.map(match => [match.workflow, match.confidence]), [[west.workflow, 'suspected']]);
assert.deepEqual(changed.actions.map(action => action.type), ['acknowledged']);
assert.ok(changed.events.some(event => event.findings.some(finding => finding.detail.includes('revoked'))));
trust.tick(target, now + 121000);
assert.deepEqual(trust.incidentResponse(target, east.workflow, original.id, now + 121000).response.relationships.matches, []);
check('clock-ahead', 121001, 'live', 121001, east);
publish('clock-ahead', 121002, { observedAt: time(121005) }, verifier.privateKey, east);
publish('clock-ahead', 121003, { ...rejection, observedAt: time(121005) }, verifier.privateKey, east);
const eastAt = offset => trust.view(target, now + offset).workflows.find(row => row.id === east.workflow);
assert.equal(eastAt(121004).incident.open, true);
assert.deepEqual(eastAt(121004).health.paths[0].decisions.map(row => row.status), ['missing', 'missing']);
trust.tick(target, now + 121005);
assert.equal(eastAt(121005).incident.open, false);

const pinnedRule = { ...rule, actorSha256: hash('agent'), principalSha256: hash('customer') };
const enrollDecisions = decision => trust.confirm(target, workflow.id, 'operator',
  { ...initial, decisions: { [path.id]: decision } }, now + 121006);
assert.throws(() => enrollDecisions({ ...rule, actorSha256: pinnedRule.actorSha256 }), /missing fields/);
assert.throws(() => enrollDecisions({ ...webhook, actorSha256: pinnedRule.actorSha256, principalSha256: pinnedRule.principalSha256 }),
  /Unexpected or missing fields/);
const pinnedWorkflow = enrollDecisions(pinnedRule);
assert.notEqual(pinnedWorkflow.version, webhookWorkflow.version);
const pinned = { ...binding, version: pinnedWorkflow.version };
const scopedHealth = offset => verifyTrustExport(trust.healthReport(target, workflow.id, now + offset), 'workflow-health', scope,
  new Map(), now + offset);
const scopedCbom = offset => {
  const captureAt = now + offset;
  const health = trust.healthReport(target, workflow.id, captureAt);
  const { bom } = inventoryCbom(trust, null, target, captureAt, undefined, [], false, { workflowId: workflow.id });
  const inventory = signCbom(bom, scope, undefined, undefined, { workflowHealthSha256: hash(health) });
  return { schemaVersion: 1, kind: 'workflow-cbom-evidence', inventory, health };
};
const inventoryAt = offset => verifyWorkflowCbomEvidence(scopedCbom(offset), scope, now + offset).pairs[0];
const expectedActor = cbomReference(scope.selected.targetSha256, 'delegated-agent', pinnedRule.actorSha256);
const expectedPrincipal = cbomReference(scope.selected.targetSha256, 'represented-principal', pinnedRule.principalSha256);
assert.deepEqual(inventoryAt(121006).delegatedIdentity,
  { actorRef: expectedActor, principalRef: expectedPrincipal, source: rule.source, coverage: 'unknown' });
for (const [field, label, offset] of [['actorSha256', 'Acting agent', 121007], ['principalSha256', 'Represented principal', 121010]]) {
  check(field, offset, 'live', offset, pinned);
  publish(field, offset + 1, { [field]: hash('Unexpected ' + label) }, verifier.privateKey, pinned);
  assert.equal(scopedHealth(offset + 1).status, 'policy-violation');
  assert.match(health(offset + 1).health.paths[0].detail, new RegExp(label + ' differs from enrollment'));
  const { delegatedIdentity, verifiers } = inventoryAt(offset + 1);
  assert.equal(delegatedIdentity.coverage, 'unknown');
  assert.equal(delegatedIdentity.presented.status, 'policy-violation');
  assert.equal(verifiers[0].runtimeUse, false);
  const ref = field === 'actorSha256' ? 'actorRef' : 'principalRef';
  assert.notEqual(delegatedIdentity.presented[ref], delegatedIdentity[ref]);
}
const mismatchedInventory = scopedCbom(121011);
const claimed = openSignedEnvelope(mismatchedInventory.inventory, 'trust-cbom', [coordinator.publicKey]).payload;
const identityProperty = claimed.bom.services[0].properties.find(item => item.name === delegatedIdentityProperty);
identityProperty.value = JSON.stringify({ ...JSON.parse(identityProperty.value), coverage: 'observed' });
assert.throws(() => verifyWorkflowCbomEvidence({ ...mismatchedInventory, inventory: seal(claimed, coordinator.privateKey) }, scope, now + 121011),
  /CBOM delegated identity differs from the signed enrollment or receipt/);
check('wrong-retirement-principal', 121013, 'live', 121013, pinned);
publish('wrong-retirement-principal', 121014, {}, verifier.privateKey, pinned);
publish('wrong-retirement-principal', 121015, { ...rejection, principalSha256: hash('other customer') }, verifier.privateKey, pinned);
assert.equal(health(121015).health.paths[0].decisions[1].status, 'unverified');
const scopedIncident = scopedHealth(121015).incident;
assert.equal(scopedIncident.open, true);
check('scoped-recovery', 121016, 'live', 121016, pinned);
publish('scoped-recovery', 121017, {}, verifier.privateKey, pinned);
publish('scoped-recovery', 121018, rejection, verifier.privateKey, pinned);
const scopedRecovery = trust.exportIncident(target, workflow.id, scopedIncident.id, now + 121018);
assert.equal(verifyTrustExport(scopedRecovery, 'trust-incident', scope, new Map(), now + 121018).recoveryVerified, true);
const recoveredIdentity = inventoryAt(121018).delegatedIdentity;
assert.equal(recoveredIdentity.coverage, 'observed');
assert.equal(recoveredIdentity.presented.actorRef, expectedActor);
assert.equal(recoveredIdentity.presented.principalRef, expectedPrincipal);
assert.deepEqual(inventoryAt(181016).delegatedIdentity,
  { actorRef: expectedActor, principalRef: expectedPrincipal, source: rule.source, coverage: 'unknown' });
check('verifier-outage', 181019, 'live', 181019, pinned);
publish('verifier-outage', 181020, { result: 'unverified', reason: 'source-unavailable' }, verifier.privateKey, pinned);
const outageHealth = trust.healthReport(target, workflow.id, now + 181020);
const outageCoverage = verifyWorkflowCoverage(outageHealth, scope, now + 181020);
const outageDecision = outageCoverage.pairs[0].receipts.find(item => item.kind === 'verifier-decision' && item.purpose === 'operation');
assert.equal(outageCoverage.verifierCoverageBasisVerified, true);
assert.equal(outageCoverage.status, 'unverified');
assert.equal(outageDecision.freshness, 'current');
assert.equal(outageDecision.coverageDeadline, time(181017));
const outageIncident = trust.exportIncident(target, workflow.id, health(181020).incident.id, now + 181020);
const outageMetrics = verifyIncidentMetrics(outageIncident, scope, now + 181020, { asOf: time(181020) });
assert.equal(outageMetrics.observedAt, time(181017));
const { payload: alteredOutage } = openSignedEnvelope(outageIncident, 'trust-incident', [coordinator.publicKey]);
const [operationBasis, retirementBasis] = alteredOutage.checks[0].paths[0].decisions;
const priorOperation = operationBasis.coverageBasis;
assert.deepEqual(outageMetrics.openingCoverageDeadlines, [{ path: path.id, observer: null, deadline: time(181017),
  sources: [{ kind: 'verifier-decision', purpose: 'operation', basis: 'signed-prior-operation', at: time(121017),
    receivedAt: priorOperation.decisionReceivedAt, evidenceSha256: hash(priorOperation.decision),
    probeEvidenceSha256: hash(priorOperation.probe) }] }]);
operationBasis.coverageBasis = retirementBasis.coverageBasis;
assert.throws(() => verifyIncidentMetrics(seal(alteredOutage, coordinator.privateKey), scope, now + 181020),
  /Verifier deadline basis differs from the required decision purpose/);
db.close();
console.log('Verified signed decisions, delegated identity scope, current shared causes across upgrade, rollout holds, recovery, and verifier staleness.');
