import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { discoverWorkflows, fetchDiscovery } from '../src/trust-discovery.mjs';
import { verifyIncidentMetrics } from '../src/trust-incident-metrics.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyWorkflowCoverage } from '../src/trust-workflow-coverage.mjs';
import { digest, evidenceKeyId, openSignedEnvelope, seal } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';

const cmdbId = name => hash(name).slice(0, 32);
const reference = name => ({ value: cmdbId(name), display_value: name });
const ci = (name, external) => ({ sys_id: cmdbId(name), name, correlation_id: external,
  owned_by: reference(name + ' owner'), support_group: reference(name + ' support'),
  change_control: reference(name + ' changes'), business_criticality: { value: '1', display_value: 'Critical' } });
const records = [ci('checkout', 'SERVICE-checkout'), ci('payments', 'SERVICE-payments'), ci('settlement', '')];
const now = Date.now();
const time = offset => new Date(now + offset).toISOString();
const config = {
  entries: [{ id: 'checkout', name: 'Checkout', entity: 'SERVICE-checkout', route: '/checkout' }],
  dynatrace: { origin: 'https://dynatrace.example', tokenEnv: 'DYNATRACE_TEST_TOKEN', topologyQuery: 'topology', traceQuery: 'traces' },
  serviceNow: { origin: 'https://servicenow.example', tokenEnv: 'SERVICENOW_TEST_TOKEN', ciIds: records.map(item => item.sys_id) },
};
const topology = [{ from: 'SERVICE-checkout', to: 'SERVICE-payments', fromName: 'Checkout', toName: 'Payment API' },
  { from: 'SERVICE-checkout', to: 'SERVICE-edge', toName: 'Tax service' }];
const spanRows = [
  { trace: 'trace-1', span: 'span-root', entity: 'SERVICE-checkout', route: '/checkout', name: 'Checkout', at: time(-1000) },
  { trace: 'trace-1', span: 'span-1', parent: 'span-root', at: time(-1000) },
  { trace: 'trace-1', span: 'span-2', parent: 'span-1', entity: 'SERVICE-payments', name: 'Payment API', at: time(-1000) },
  { trace: 'trace-2', span: 'span-other', entity: 'SERVICE-checkout', route: '/health', name: 'Checkout' },
  { trace: 'trace-2', span: 'span-other-2', parent: 'span-other', entity: 'SERVICE-internal', name: 'Internal' },
];
const requests = [];
const env = { DYNATRACE_TEST_TOKEN: 'dynatrace-fixture', SERVICENOW_TEST_TOKEN: 'servicenow-fixture' };
const fetcher = async (value, options) => {
  const url = new URL(value);
  requests.push(url);
  if (url.host === 'dynatrace.example') {
    assert.equal(options.headers.authorization, 'Bearer dynatrace-fixture');
    if (url.pathname.endsWith(':execute')) {
      return Response.json({ state: 'SUCCEEDED', requestToken: JSON.parse(options.body).query });
    }
    const query = url.searchParams.get('request-token');
    assert.ok(['topology', 'traces'].includes(query));
    return Response.json({ state: 'SUCCEEDED', result: { records: query === 'topology' ? topology : spanRows } });
  }
  assert.equal(options.headers.authorization, 'Bearer servicenow-fixture');
  if (url.pathname.endsWith('cmdb_rel_ci')) {
    return Response.json({ result: [{ parent: records[1].sys_id, child: records[2].sys_id, type: reference('Depends on') }] });
  }
  return Response.json({ result: records });
};
const discoveryData = await fetchDiscovery(config, { fetcher, env });
const graph = discoverWorkflows(config, discoveryData);
assert.equal(requests.length, 6);
assert.equal(graph.workflows.length, 1);
const draft = graph.workflows[0];
assert.equal(draft.entry.ci.owner.name, 'checkout owner');
const payment = draft.edges.find(edge => edge.to.id === 'SERVICE-payments');
assert.deepEqual(payment.sources, ['trace', 'topology']);
assert.equal(payment.to.ci.support.name, 'payments support');
assert.ok(!draft.edges.some(edge => edge.to.id === 'SERVICE-internal'), 'Other routes cannot create trace evidence for Checkout');
assert.ok(draft.edges.some(edge => edge.to.ci?.name === 'settlement' && edge.sources[0] === 'cmdb'));
assert.ok(graph.unmatched.some(item => item.name === 'Tax service'));
const relationType = cmdbId('Depends on');
const expanded = await fetchDiscovery({ ...config, serviceNow: { ...config.serviceNow, ciIds: [records[1].sys_id],
  relationshipDepth: 1, relationshipTypeIds: [relationType] } }, { env, fetcher: async (url, options) => {
  const request = new URL(url);
  if (request.hostname !== 'servicenow.example') return fetcher(url, options);
  if (request.pathname.endsWith('cmdb_rel_ci')) {
    return Response.json({ result: [{ parent: records[1].sys_id, child: records[2].sys_id, type: reference('Depends on') },
      { parent: records[1].sys_id, child: records[0].sys_id, type: reference('Unrelated relationship') }] });
  }
  return Response.json({ result: records });
} });
assert.deepEqual(expanded.cmdb.map(record => record.name), ['payments', 'settlement']);

const observer = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const coordinator = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const receiver = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const target = 'stage-east';
const scope = { selected: { targetId: target, targetSha256: hash(target), environment: 'stage' }, coordinator: coordinator.publicKey,
  privateKey: coordinator.privateKey, trust: { evidenceKeys: [observer.publicKey, receiver.publicKey] } };
const db = new DatabaseSync(':memory:');
db.exec('PRAGMA foreign_keys=ON');
const trust = new TrustOperations(db, new Map([[target, scope]]));
const snapshot = trust.discover(target, graph, now);
assert.throws(() => trust.bind(target, 'operator', { snapshot: hash(snapshot), entity: 'SERVICE-edge', ci: cmdbId('other') }), /outside/);
assert.equal(trust.bind(target, 'operator', { snapshot: hash(snapshot), entity: 'SERVICE-edge', ci: cmdbId('payments') }).ci,
  cmdbId('payments'));
assert.equal(trust.bindings(target)['SERVICE-edge'], cmdbId('payments'));
const requiredPaths = draft.edges.filter(edge => edge.to.name !== 'Tax service').map(edge => edge.id);
const settlementPath = draft.edges.find(edge => edge.to.ci?.name === 'settlement').id;
const otherPaths = requiredPaths.filter(path => path !== payment.id);
const input = { snapshot: hash(snapshot), requiredPaths, successCriterion: 'Payment was authorized and settlement queued', maxAgeSeconds: 60 };
assert.throws(() => trust.confirm(target, 'checkout', 'operator', { ...input, snapshot: hash('old') }, now), /Discovery changed/);
const workflow = trust.confirm(target, 'checkout', 'operator', input, now);
assert.equal(trust.confirm(target, 'checkout', 'operator', input, now + 1).version, workflow.version);
const policy = hash('candidate');
const retiredIdentity = hash('retired');
const observe = (path, offset, { lane = 'live', check = 'healthy', retirement, key = observer.privateKey } = {}) => {
  const record = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
    workflow: 'checkout', version: workflow.version, path, policy, lane, observedAt: time(offset),
    identitySha256: hash('replacement'), trust: check === 'broken' ? 'rejected' : 'accepted',
    operation: check === 'healthy' ? 'passed' : 'unverified', detail: 'Fixture check', ...(retirement && { retirement }) }, key);
  return trust.observe(target, 'checkout', record, now + offset);
};
trust.monitor(target, 'checkout', 'operator', { version: workflow.version, policy }, now);
for (const path of requiredPaths) observe(path, 1, { lane: 'rehearsal' });
assert.equal(trust.view(target, now + 2).workflows[0].health.state, 'unverified', 'Rehearsal cannot satisfy live checks');
const rehearsal = trust.rehearse(target, 'checkout', policy, time(0), now + 2);
assert.equal(openSignedEnvelope(rehearsal, 'workflow-rehearsal', [coordinator.publicKey]).payload.state, 'healthy');
assert.equal(verifyTrustExport(rehearsal, 'workflow-rehearsal', scope, new Map(), now + 2).status, 'healthy');
assert.throws(() => observe(payment.id, 3, { key: coordinator.privateKey }), /signer/);
for (const path of requiredPaths) observe(path, 4);
assert.equal(trust.view(target, now + 5).workflows[0].health.state, 'healthy');
observe(payment.id, 6, { check: 'broken' });
assert.equal(trust.view(target, now + 7).workflows[0].incident, null);
observe(payment.id, 8, { check: 'broken' });
const incident = trust.view(target, now + 9).workflows[0].incident;
assert.ok(incident.open);
assert.deepEqual(incident.recipients, [cmdbId('payments support')]);
const { response: opened } = trust.incidentResponse(target, 'checkout', incident.id, now + 9);
assert.deepEqual(opened.requirements.map(row => [row.path, row.status]), [[payment.id, 'broken']]);
assert.deepEqual(opened.otherRequirements.map(row => [row.path, row.status]), otherPaths.map(path => [path, 'healthy']));
observe(payment.id, 8, { check: 'broken' });
assert.equal(db.prepare('SELECT count(*) AS count FROM trust_notifications').get().count, 1);
observe(settlementPath, 9, { check: 'unverified' });
observe(payment.id, 10);
const { response: held, events: heldEvents } = trust.incidentResponse(target, 'checkout', incident.id, now + 10);
assert.equal(heldEvents.at(-1).open, true);
assert.deepEqual(held.requirements.map(row => [row.path, row.status]), [[payment.id, 'verified']]);
assert.deepEqual(held.otherRequirements.map(row => [row.path, row.status]),
  otherPaths.map(path => [path, path === settlementPath ? 'unverified' : 'healthy']));
assert.equal(held.otherRequirements.find(row => row.path === settlementPath).supportGroup, 'settlement support');
observe(settlementPath, 11);
assert.equal(trust.view(target, now + 12).workflows[0].incident.open, false);
assert.equal(trust.history(target, 'checkout', policy, payment.id, now + 12).incidents.length, 2);
const { response: recovered } = trust.incidentResponse(target, 'checkout', incident.id, now + 70_000);
assert.deepEqual(recovered.requirements.map(row => [row.path, row.status]), [[payment.id, 'verified']]);
assert.deepEqual(recovered.otherRequirements.map(row => [row.path, row.status]), otherPaths.map(path => [path, 'healthy']));
const events = [];
const signedRoute = { routes: [{ id: 'trust', type: 'webhook', url: 'https://notify.example/trust', receiptSigner: evidenceKeyId(receiver.publicKey) }] };
let initialDeliveryId;
await trust.deliver(target, signedRoute, async (_, options) => {
  initialDeliveryId = options.headers['idempotency-key'];
  assert.equal(options.headers['x-trustspan-incident-sequence'], '1');
  return new Response(null, { status: 204 });
}, now + 12);
const withoutReceipt = openSignedEnvelope(trust.exportIncident(target, 'checkout', incident.id, now + 12),
  'trust-incident', [coordinator.publicKey]).payload.deliveries[0];
assert.equal(withoutReceipt.confirmedAt, undefined);
assert.equal(withoutReceipt.routeStates[0].status, 'confirmation-missing');
const accept = receivedAt => async (_, options) => {
  const notice = JSON.parse(options.body);
  assert.equal(options.headers['x-trustspan-incident'], notice.id);
  assert.equal(options.headers['x-trustspan-incident-sequence'], String(notice.noticeSequence));
  events.push({ delivery: options.headers['idempotency-key'], ...notice });
  const context = JSON.parse(Buffer.from(options.headers['x-trustspan-receipt-context'], 'base64url').toString());
  const receipt = seal({ ...context, receivedAt }, receiver.privateKey);
  return new Response(null, { status: 204, headers: { 'x-trustspan-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64url') } });
};
await trust.deliver(target, signedRoute, accept(time(12)), now + 30013);
await trust.deliver(target, signedRoute, accept(time(30014)), now + 30014);
assert.deepEqual(events.map(item => item.kind), ['trust-incident-opened', 'trust-incident-recovered']);
assert.equal(events[0].id, events[1].id);
assert.equal(events[0].delivery, initialDeliveryId);
assert.notEqual(events[0].delivery, events[1].delivery);
const signedDelivery = trust.exportIncident(target, 'checkout', incident.id, now + 30014);
const noticeReview = verifyIncidentMetrics(signedDelivery, scope, now + 30014);
assert.equal(noticeReview.recoveryNotice, 'confirmed');
assert.deepEqual(events.map(notice => notice.noticeSequence), [1, 2]);
assert.deepEqual(noticeReview.noticeSequence, { firstRecorded: 1, lastRecorded: 2, legacyNotices: 0 });
const { payload: changedOrder } = openSignedEnvelope(signedDelivery, 'trust-incident', [scope.coordinator]);
changedOrder.deliveries.reverse();
assert.throws(() => verifyTrustExport(seal(changedOrder, coordinator.privateKey), 'trust-incident', scope, new Map(), now + 30014),
  /missing or out of sequence/);
changedOrder.deliveries.reverse();
delete changedOrder.deliveries[1].noticeSequence;
assert.throws(() => verifyTrustExport(seal(changedOrder, coordinator.privateKey), 'trust-incident', scope, new Map(), now + 30014),
  /Sequenced incident history is incomplete/);

const east = '1'.repeat(32);
const west = '2'.repeat(32);
const otherTarget = 'stage-west';
const otherObserver = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const otherScope = { ...scope, selected: { ...scope.selected, targetId: otherTarget, targetSha256: hash(otherTarget) }, trust: { evidenceKeys: [otherObserver.publicKey] } };
trust.targets.set(otherTarget, otherScope);
const otherSnapshot = trust.discover(otherTarget, graph, now + 14);
const otherWorkflow = trust.confirm(otherTarget, 'checkout', 'operator',
  { ...input, snapshot: hash(otherSnapshot), successCriterion: 'West checkout settles the order' }, now + 14);
trust.monitor(otherTarget, 'checkout', 'operator', { version: otherWorkflow.version, policy }, now + 14);
const observeWest = (offset, lane) => {
  for (const path of requiredPaths) {
    trust.observe(otherTarget, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: otherScope.selected.targetSha256,
      workflow: 'checkout', version: otherWorkflow.version, path, policy, lane, observedAt: time(offset),
      identitySha256: hash('west replacement'), trust: 'accepted', operation: 'passed', detail: 'West checkout completed',
      retirement: { identitySha256: retiredIdentity, outcome: 'rejected' } }, otherObserver.privateKey), now + offset);
  }
};
const releases = new Map([[east, target], [west, otherTarget]].map(([id, name]) => [
  id, { timeline: [{ at: time(0) }], state: { releaseId: id, target: name, status: 'approved',
    targetSha256: hash(name), proposalSha256: hash(id), proposal: { candidateGit: 'a'.repeat(40) } } },
]));
const releaseStore = { db, read: id => releases.get(id), export: id => ({ fixture: id }) };
let rollouts = new TrustRollouts(releaseStore, trust);
const principal = { id: 'operator', targets: [target, 'stage-west'] };
const plan = rollouts.create(target, 'checkout', principal,
  { version: workflow.version, policy, since: time(0), waves: [east, west], retiredIdentity }, now + 15);
assert.throws(() => rollouts.assertPromotion(releases.get(east).state, now + 16), /retired identity in rehearsal/);
for (const path of requiredPaths) observe(path, 17, { lane: 'rehearsal', retirement: { identitySha256: retiredIdentity, outcome: 'rejected' } });
rollouts.assertPromotion(releases.get(east).state, now + 18);
// The mock has no signed releases. The release-store fixture covers dispatch evidence for new plans.
const scopedPlan = rollouts.read(plan.id, principal);
delete scopedPlan.dispatchEvidence;
delete scopedPlan.dispatchApprovalRequired;
db.prepare('UPDATE trust_rollouts SET document=? WHERE id=?').run(JSON.stringify(scopedPlan), plan.id);
assert.throws(() => rollouts.assertPromotion(releases.get(west).state, now + 18), /preceding wave/);
releases.get(east).state.status = 'verified';
releases.get(east).timeline.push({ at: time(20) });
rollouts = new TrustRollouts(releaseStore, trust);
assert.throws(() => rollouts.assertPromotion(releases.get(west).state, now + 21), /needs current live replacement/);
for (const path of requiredPaths) observe(path, 22, { retirement: { identitySha256: retiredIdentity, outcome: 'rejected' } });
assert.throws(() => rollouts.assertPromotion(releases.get(west).state, now + 23), /stage-west needs passing shadow/);
observeWest(22, 'rehearsal');
rollouts.assertPromotion(releases.get(west).state, now + 23);
assert.deepEqual(rollouts.list({ targets: [target] }), []);
releases.get(west).state.status = 'rolled-back';
releases.get(west).timeline.push({ at: time(24) });
const replacement = '3'.repeat(32);
const revised = structuredClone(releases.get(west));
revised.state = { ...revised.state, releaseId: replacement, status: 'approved', proposalSha256: hash(replacement) };
releases.set(replacement, revised);
rollouts.replaceWave(plan.id, principal, { previous: west, replacement }, now + 25);
assert.throws(() => rollouts.assertPromotion(revised.state, now + 25), /stage-west needs passing shadow/);
observeWest(26, 'rehearsal');
rollouts.assertPromotion(revised.state, now + 27);
revised.state.status = 'verified';
revised.timeline.push({ at: time(28) });
assert.equal(rollouts.view(rollouts.read(plan.id), false, now + 28).status, 'awaiting-final-evidence');
observeWest(29, 'live');
assert.equal(rollouts.complete(plan.id, principal, now + 30).status, 'complete');
const exported = rollouts.export(plan.id, principal, now + 31);
assert.equal(openSignedEnvelope(exported, 'trust-rollout', [coordinator.publicKey]).payload.status, 'verified');

const ambiguousData = { ...discoveryData, cmdb: [...discoveryData.cmdb,
  { ...payment.to.ci, id: cmdbId('conflicting payments CI'), name: 'Conflicting payments CI' }] };
const ambiguous = trust.discover(target, discoverWorkflows(config, ambiguousData), now + 32);
assert.equal(ambiguous.unmatched.find(item => item.id === payment.to.id).reason, 'ambiguous-ci');
observe(payment.id, 33, { check: 'broken' });
observe(payment.id, 34, { check: 'broken' });
const fallbackIncident = trust.view(target, now + 34).workflows[0].incident;
assert.equal(fallbackIncident.open, true);
assert.deepEqual(fallbackIncident.recipients, [draft.entry.ci.support.id]);
const fallbackDeliveries = [];
const fixtureRoutes = [
  { id: 'workflow', type: 'webhook', group: draft.entry.ci.support.id, url: 'https://notify.example/workflow' },
  { id: 'payments', type: 'webhook', group: payment.to.ci.support.id, url: 'https://notify.example/payments' },
];
const deliverFallback = offset => trust.deliver(target, { routes: fixtureRoutes }, async (url, options) => {
  const { id, kind } = JSON.parse(options.body);
  assert.equal(id, fallbackIncident.id);
  fallbackDeliveries.push([url.pathname, kind]);
  return new Response(null, { status: 204 });
}, now + offset);
await deliverFallback(34);
const reviewIncident = () => verifyIncidentMetrics(trust.exportIncident(target, 'checkout', fallbackIncident.id, now + 38), scope, now + 38);
const fallback = reviewIncident().openingCoverage.pairs.find(pair => pair.path === payment.id);
assert.equal(fallback.ownershipIssue, 'ambiguous-ci');
assert.equal(fallback.ownerSource, 'workflow-fallback');
assert.equal(fallback.supportGroup.id, draft.entry.ci.support.id);
const ambiguousHealth = openSignedEnvelope(trust.healthReport(target, 'checkout', now + 34), 'workflow-health', [coordinator.publicKey]).payload;
ambiguousHealth.paths.find(item => item.path.id === payment.id).ownerSource = 'path';
assert.throws(() => verifyWorkflowCoverage(seal(ambiguousHealth, coordinator.privateKey), scope, now + 34),
  /Ambiguous ownership requires workflow fallback/);
trust.bind(target, 'operator', { snapshot: hash(ambiguous), entity: payment.to.id, ci: payment.to.ci.id }, now + 35);
trust.discover(target, discoverWorkflows({ ...config, bindings: trust.bindings(target) }, ambiguousData), now + 36);
observe(payment.id, 37);
await deliverFallback(38);
const updatedIncident = reviewIncident();
assert.equal(updatedIncident.verifiedRecoveryAt, time(37));
assert.equal(updatedIncident.openingCutoffVerified, true);
assert.equal(updatedIncident.observedAt, time(34));
assert.equal(updatedIncident.observedBasis, 'opening-failure-cutoff');
assert.equal(updatedIncident.openingNotice, 'confirmed');
assert.equal(updatedIncident.recoveryNotice, 'confirmed');
assert.deepEqual(fallbackDeliveries, [['/workflow', 'trust-incident-opened'], ['/workflow', 'trust-incident-recovered']]);
assert.equal(updatedIncident.openingCoverage.pairs.find(pair => pair.path === payment.id).ownershipIssue, 'ambiguous-ci');
const corrected = updatedIncident.recoveryCoverage.pairs.find(pair => pair.path === payment.id);
assert.equal(corrected.ownershipIssue, undefined);
assert.equal(corrected.ownerSource, 'path');
assert.equal(corrected.supportGroup.id, payment.to.ci.support.id);

trust.tick(target, now + 60040);
assert.equal(trust.view(target, now + 60040).workflows[0].health.state, 'unverified');
assert.ok(trust.view(target, now + 60040).workflows[0].incident.open);
assert.equal(rollouts.view(rollouts.read(plan.id), false, now + 60040).status, 'complete');
assert.deepEqual(rollouts.export(plan.id, principal, now + 60040), exported);
db.close();

const westObserver = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const signer = key => digest(key.export({ type: 'spki', format: 'der' }));
const locations = [{ id: 'east-client', signer: signer(observer.publicKey) }, { id: 'west-client', signer: signer(westObserver.publicKey) }];
const locationScope = { ...scope, trust: { evidenceKeys: [observer.publicKey, westObserver.publicKey] } };
const locatedDb = new DatabaseSync(':memory:');
const located = new TrustOperations(locatedDb, new Map([[target, locationScope]]));
located.discover(target, graph, now);
const required = { [payment.id]: locations };
assert.throws(() => located.confirm(target, 'checkout', 'operator', { ...input, vantages: { [payment.id]:
  [locations[0], { ...locations[1], signer: locations[0].signer }] } }, now), /different observer keys/);
const enrolled = located.confirm(target, 'checkout', 'operator', { ...input, vantages: required }, now);
located.monitor(target, 'checkout', 'operator', { version: enrolled.version, policy }, now);
function report(path, offset, { vantage, key = observer.privateKey, lane = 'live', failed = false, received = offset, retirement, group } = {}) {
  return located.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
    workflow: 'checkout', version: enrolled.version, path, policy, lane, observedAt: time(offset),
    identitySha256: hash('replacement'), trust: 'accepted', operation: failed ? 'failed' : 'passed', detail: 'Fixture business outcome',
    ...(vantage && { vantage }), ...(retirement && { retirement }), ...(group && { transport: { protocol: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: group, publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null,
      signatureOid: '1.2.840.113549.1.1.11' } }) }, key), now + received);
}
const eastCheck = { vantage: 'east-client' };
const westCheck = { vantage: 'west-client', key: westObserver.privateKey };
const healthAt = offset => located.view(target, now + offset).workflows[0];
const coverageAt = offset => verifyWorkflowCoverage(located.healthReport(target, 'checkout', now + offset), locationScope, now + offset);
assert.throws(() => report(payment.id, 2, { vantage: 'west-client' }), /enrolled observer/);
assert.throws(() => report(payment.id, 2), /enrolled observer/);
for (const path of requiredPaths) report(path, 2, path === payment.id ? eastCheck : {});
assert.equal(healthAt(3).health.state, 'unverified');
const missingCoverage = coverageAt(3);
const requiredPairs = requiredPaths.length + 1;
assert.equal(missingCoverage.requiredPairs, requiredPairs);
assert.equal(missingCoverage.coveredPairs, requiredPairs - 1);
assert.equal(missingCoverage.coveredPercent, (requiredPairs - 1) * 100 / requiredPairs);
assert.equal(missingCoverage.unknownPairs, 1);
assert.equal(missingCoverage.staleEvidencePairs, 0);
assert.equal(missingCoverage.pairs.find(pair => pair.observer === 'west-client').missingEvidence, true);
report(payment.id, 2, westCheck);
assert.equal(healthAt(3).health.state, 'healthy');
assert.equal(coverageAt(3).coveredPercent, 100);
for (const path of requiredPaths) report(path, 4, { lane: 'rehearsal', ...(path === payment.id && eastCheck) });
const singleRelease = { timeline: [{ at: time(0) }], state: { releaseId: east, target, status: 'approved', proposalSha256: hash(east),
  proposal: { candidateGit: 'b'.repeat(40) } } };
const locatedRollout = new TrustRollouts({ db: locatedDb, read: () => singleRelease, export: () => ({ fixture: east }) }, located);
const locatedPlan = locatedRollout.create(target, 'checkout', { id: 'operator', targets: [target] },
  { version: enrolled.version, policy, since: time(0), waves: [east], retiredIdentity }, now + 5);
assert.throws(() => locatedRollout.assertPromotion(singleRelease.state, now + 5), /fresh passing/);
report(payment.id, 4, { ...westCheck, lane: 'rehearsal' });
locatedRollout.assertPromotion(singleRelease.state, now + 6);
const locatedRehearsal = located.rehearse(target, 'checkout', policy, time(0), now + 6);
assert.equal(verifyTrustExport(locatedRehearsal, 'workflow-rehearsal', locationScope, new Map(), now + 6).status, 'healthy');
const omitted = openSignedEnvelope(locatedRehearsal, 'workflow-rehearsal', [coordinator.publicKey]).payload;
omitted.paths.find(item => item.path.id === payment.id).locations.pop();
assert.throws(() => verifyTrustExport(seal(omitted, coordinator.privateKey), 'workflow-rehearsal', locationScope, new Map(), now + 6),
  /every required observer location/);
report(payment.id, 8, { ...westCheck, failed: true, received: 9 });
assert.equal(healthAt(9).incident, null);
report(payment.id, 10, { ...westCheck, failed: true });
assert.deepEqual(healthAt(11).health.paths.find(item => item.path.id === payment.id).locations.map(check => check.status), ['healthy', 'broken']);
assert.equal(healthAt(11).incident.findings[0].vantage, 'west-client');
assert.equal(coverageAt(11).coveredPercent, 100, 'Fresh failure evidence still supplies coverage');
report(payment.id, 12, eastCheck);
assert.ok(healthAt(13).incident.open);
const beforeRecoveryReceipt = located.healthReport(target, 'checkout', now + 15);
report(payment.id, 14, { ...westCheck, received: 18 });
assert.deepEqual(located.healthReport(target, 'checkout', now + 15), beforeRecoveryReceipt,
  'A later recovery event must not appear in the prior signed health checkpoint');
const firstRecovery = healthAt(19).incident;
assert.equal(firstRecovery.open, false);
const finalReceipt = located.exportIncident(target, 'checkout', firstRecovery.id, now + 19);
const verifiedReceipt = verifyTrustExport(finalReceipt, 'trust-incident', locationScope, new Map(), now + 19);
assert.equal(verifiedReceipt.recoveryVerified, true);
assert.equal(verifiedReceipt.recoveryProbeTimingVerified, true);
assert.equal(verifiedReceipt.openingTransportConfirmations.length, 1);
const [westConfirmation] = verifiedReceipt.openingTransportConfirmations;
assert.equal(westConfirmation.observer, 'west-client');
assert.equal(westConfirmation.priorObservedAt, time(8));
assert.equal(westConfirmation.priorReceivedAt, time(9));
assert.equal(westConfirmation.confirmedObservedAt, time(10));
assert.equal(westConfirmation.confirmedReceivedAt, time(10));
assert.equal(westConfirmation.receiptTimingVerified, true);
const { payload: unconfirmed } = openSignedEnvelope(finalReceipt, 'trust-incident', [coordinator.publicKey]);
const openingWest = unconfirmed.checks[0].paths.find(item => item.path.id === payment.id).locations.find(check => check.vantage === 'west-client');
const verifyOpening = () => verifyTrustExport(seal(unconfirmed, coordinator.privateKey), 'trust-incident', locationScope, new Map(), now + 19);
const originalProof = openingWest.priorTransportFailure;
delete openingWest.priorTransportFailure;
assert.throws(verifyOpening, /lacks its preceding signed failure/);
openingWest.priorTransportFailure = { ...originalProof, evidence: openingWest.evidence };
assert.throws(verifyOpening, /requires an earlier failed probe/);
openingWest.priorTransportFailure = { ...originalProof, receivedAt: time(11) };
assert.throws(verifyOpening, /Preceding probe receipt is outside the workflow evidence cutoff/);
openingWest.priorTransportFailure = { ...originalProof, receivedAt: null };
assert.equal(verifyOpening().openingTransportConfirmations[0].receiptTimingVerified, false);
const { payload: alteredReceipt } = openSignedEnvelope(finalReceipt, 'trust-incident', [coordinator.publicKey]);
const closedCheckpoint = alteredReceipt.checks.at(-1);
const recoveredWest = closedCheckpoint.paths.find(item => item.path.id === payment.id).locations.find(check => check.vantage === 'west-client');
assert.equal(recoveredWest.observedAt, time(14));
assert.equal(recoveredWest.probeReceivedAt, time(18));
recoveredWest.probeReceivedAt = time(19);
assert.throws(() => verifyTrustExport(seal(alteredReceipt, coordinator.privateKey), 'trust-incident', locationScope, new Map(), now + 19),
  /Probe receipt is outside the workflow evidence cutoff/);
const afterRecoveryReceipt = located.healthReport(target, 'checkout', now + 19);
const atCutoff = verifyWorkflowCoverage(afterRecoveryReceipt, locationScope, now + 19, { windowEnd: time(15) });
const westAtCutoff = atCutoff.pairs.find(pair => pair.observer === 'west-client');
assert.equal(westAtCutoff.status, 'unverified');
assert.equal(westAtCutoff.receipts[0].observedAt, time(14));
assert.equal(westAtCutoff.receipts[0].receiptTiming, 'after-cutoff');
assert.equal(westAtCutoff.receipts[0].receivedAt, time(18));
for (const path of requiredPaths) report(path, 59990, path === payment.id ? { ...eastCheck, group: 'X25519MLKEM768' } : {});
located.tick(target, now + 60014);
const stale = healthAt(60014).health.paths.find(item => item.path.id === payment.id).locations[1];
assert.equal(stale.status, 'unverified');
assert.equal(stale.expiresAt, time(60014));
const staleIncident = located.exportIncident(target, 'checkout', healthAt(60014).incident.id, now + 60014);
assert.deepEqual(verifyIncidentMetrics(staleIncident, locationScope, now + 60014).openingCoverageDeadlines,
  [{ path: payment.id, observer: 'west-client', deadline: time(60014), sources: [{
    kind: 'probe', basis: 'signed-probe', at: time(14), receivedAt: time(18), evidenceSha256: hash(stale.evidence),
  }] }]);
const staleCoverage = coverageAt(60014);
assert.equal(staleCoverage.coveredPairs, requiredPairs - 1);
assert.equal(staleCoverage.unknownPairs, 0);
assert.equal(staleCoverage.staleEvidencePairs, 1);
const stalePair = staleCoverage.pairs.find(pair => pair.observer === 'west-client');
const liveCoverage = healthAt(60014).coverage;
assert.equal(liveCoverage.at, staleCoverage.at);
assert.deepEqual(liveCoverage.pairs, staleCoverage.pairs);
assert.equal(stalePair.staleEvidence, true);
assert.equal(stalePair.staleAt, stale.expiresAt);
assert.equal(stalePair.receipts[0].observedAt, stale.observedAt);
assert.equal(stalePair.receipts[0].expiresAt, stale.expiresAt);
const expiredHealth = openSignedEnvelope(located.healthReport(target, 'checkout', now + 60014), 'workflow-health', [coordinator.publicKey]).payload;
const expiredPath = expiredHealth.paths.find(item => item.path.id === payment.id);
expiredPath.locations.find(item => item.vantage === 'west-client').status = 'healthy';
expiredPath.status = expiredHealth.state = 'healthy';
assert.throws(() => verifyWorkflowCoverage(seal(expiredHealth, coordinator.privateKey), locationScope, now + 60014), /Passing evidence had expired/);
const transitionInput = { workflow: 'checkout', purpose: 'tls-key-establishment', lane: 'live', policy: null, from: time(-100),
  to: null, selections: { legacy: ['X25519'], successor: ['MLKEM768'], hybrid: ['X25519MLKEM768'] } };
const transition = transitionReport(located, target, transitionInput, now + 60014);
assert.equal(transition.lowerBound, time(0));
assert.equal(transition.totals.hybrid, 1);
assert.equal(transition.totals.unknown, transition.totals.attempts - 1);
assert.equal(transition.cohorts.find(item => item.vantage === 'west-client').freshness, 'stale');
assert.equal(transition.cohorts.find(item => item.vantage === 'east-client').freshness, 'current');
assert.equal(verifyTrustExport(transition.evidence, 'trust-transition', locationScope, new Map(), now + 60014).stale, 1);
assert.equal(transitionReport(located, target, { ...transitionInput, lane: 'rehearsal', policy }, now + 60014).totals.attempts,
  transition.cohorts.length, 'Rehearsals have their own signed probe population');
assert.throws(() => transitionReport(located, target, { ...transitionInput,
  selections: { legacy: ['X25519'], successor: ['x25519'], hybrid: [] } }, now + 60014), /only one category/);
report(payment.id, 40000, { ...westCheck, received: 60015 });
assert.ok(healthAt(60015).incident.open, 'Evidence preceding the unverified period cannot prove recovery');
report(payment.id, 60016, westCheck);
assert.equal(healthAt(60017).incident.open, false);
singleRelease.state.status = 'verified';
singleRelease.timeline.push({ at: time(60018) });
const retire = { identitySha256: retiredIdentity, outcome: 'rejected' };
for (const path of requiredPaths) report(path, 60019, { ...(path === payment.id && eastCheck), retirement: retire });
report(payment.id, 60019, westCheck);
assert.equal(locatedRollout.view(locatedPlan, false, now + 60020).status, 'awaiting-final-evidence');
report(payment.id, 60021, { ...westCheck, retirement: retire });
assert.equal(locatedRollout.view(locatedPlan, false, now + 60022).status, 'verified');

report(payment.id, 60023, { ...westCheck, failed: true });
report(payment.id, 60024, { ...westCheck, failed: true });
const preUpgrade = healthAt(60024).incident;
assert.equal(preUpgrade.noticeSequence, 1);
const { noticeSequence: _legacySequence, ...legacyOpening } = preUpgrade;
const scopeDigest = scope.selected.targetSha256;
const oldNotice = { kind: 'trust-incident-opened', target, ...legacyOpening };
const currentNotice = { kind: 'trust-incident-opened', target, ...preUpgrade };
locatedDb.prepare('UPDATE trust_incidents SET document=? WHERE scope=? AND workflow=?').run(JSON.stringify(legacyOpening), scopeDigest, 'checkout');
locatedDb.prepare("UPDATE trust_incident_events SET document=? WHERE scope=? AND json_extract(document,'$.id')=?")
  .run(JSON.stringify(legacyOpening), scopeDigest, preUpgrade.id);
locatedDb.prepare('UPDATE trust_incident_checks SET event=? WHERE scope=? AND event=?').run(hash(legacyOpening), scopeDigest, hash(preUpgrade));
locatedDb.prepare('UPDATE trust_notifications SET id=?,document=? WHERE id=?')
  .run(hash(oldNotice), JSON.stringify(oldNotice), hash(currentNotice));
report(payment.id, 60025, { ...eastCheck, failed: true });
report(payment.id, 60026, { ...eastCheck, failed: true });
report(payment.id, 60027, eastCheck);
report(payment.id, 60028, westCheck);
const acrossUpgrade = located.exportIncident(target, 'checkout', preUpgrade.id, now + 60029);
const lateNotices = openSignedEnvelope(acrossUpgrade, 'trust-incident', [coordinator.publicKey]).payload.deliveries;
assert.deepEqual(lateNotices.map(row => [row.kind, row.noticeSequence]), [
  ['trust-incident-opened', undefined], ['trust-incident-updated', 2],
  ['trust-incident-updated', 3], ['trust-incident-recovered', 4],
]);
assert.equal(lateNotices[0].id, hash(oldNotice));
assert.deepEqual(verifyTrustExport(acrossUpgrade, 'trust-incident', locationScope, new Map(), now + 60029).noticeSequence,
  { firstRecorded: 2, lastRecorded: 4, legacyNotices: 1 });
locatedDb.close();
console.log('Verified discovery, ambiguous ownership fallback and correction, isolated observer locations, incident scope, rollout gates, and signed evidence.');
