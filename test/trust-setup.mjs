import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { TrustSetup } from '../src/trust-setup.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustTopology } from '../src/trust-topology.mjs';
import { TrustGraph } from '../src/trust-graph.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { hash } from '../src/release-state.mjs';
import { openSignedEnvelope, seal } from '../src/operator-evidence.mjs';

const db = new DatabaseSync(':memory:');
const east = 'east';
const west = 'west';
const key = generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' } });
const coordinator = generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const scopes = new Map([east, west].map(id => [id, { selected: { targetSha256: hash(id) },
  coordinator: coordinator.publicKey, privateKey: coordinator.privateKey,
  trust: { evidenceKeys: [createPublicKey(key.publicKey)] } }]));
const admin = { id: 'admin', role: 'admin', targets: [east] };
const operator = { id: 'operator', role: 'operator', targets: [east, west] };
const reviewer = { id: 'reviewer', role: 'reviewer', targets: [west] };
const consoleOrigin = 'https://trustspan.fixture.example';
const webhookOrigin = 'https://events.fixture.example';
const setup = new TrustSetup(db, scopes, new Map(), { storageKey: randomBytes(32).toString('hex'),
  allowedOrigins: [consoleOrigin, webhookOrigin].join(',') });
assert.equal(setup.can(admin, west, 'integrations'), false);
assert.equal(setup.can(operator, east, 'topology'), true);
assert.equal(setup.can(operator, east, 'integrations'), false);
assert.throws(() => setup.grant(east, admin.id, { principal: reviewer.id, integrations: true, topology: true }, [admin, operator, reviewer]));
setup.grant(east, admin.id, { principal: operator.id, integrations: true, topology: false }, [admin, operator, reviewer]);
assert.equal(setup.can(operator, east, 'integrations'), true);
assert.equal(setup.can(operator, east, 'topology'), false);
assert.equal(setup.can(operator, west, 'topology'), true);

const ciId = hash('checkout-ci').slice(0, 32);
const group = hash('checkout-support').slice(0, 32);
const config = {
  entry: { id: 'checkout', name: 'Checkout', entity: '', route: '' },
  dynatrace: { origin: 'https://fixture.apps.dynatrace.com', authMode: 'bearer', resource: '', topologyQuery: '', traceQuery: '',
    syntheticQuery: '' },
  serviceNow: { origin: 'https://fixture.service-now.com', authMode: 'oauth', ciIds: [ciId], relationshipDepth: 0,
    relationshipTypeIds: [], fields: { owner: 'owned_by', support: 'support_group', change: 'change_control', criticality: 'business_criticality' } },
  refreshSeconds: 300,
  notifications: [{ id: 'operations', type: 'teams', group }, { id: 'all-support', type: 'slack', group: '' }],
};
const credentials = { dynatraceToken: 'fixture-token', serviceNowClientId: 'fixture-client', serviceNowClientSecret: 'fixture-secret',
  'route:operations': 'https://fixture.logic.azure.com/workflows/sample?sig=fixture-only',
  'route:all-support': 'https://hooks.slack.com/services/T1/B1/fixture-only' };
const configured = setup.save(east, operator.id, { revision: null, config, credentials });
const safeView = JSON.stringify(configured);
assert.doesNotMatch(safeView, /fixture-token|fixture-client|fixture-secret|fixture-only/);
const stored = setup.row(east);
assert.doesNotMatch(JSON.stringify(stored), /fixture-token|fixture-client|fixture-secret|fixture-only/);
assert.equal(setup.effective(east).env.TRUSTSPAN_UI_DT_TOKEN, 'fixture-token');
assert.equal(setup.effective(east).serviceNow.oauth.clientIdEnv, 'TRUSTSPAN_UI_SN_CLIENT_ID');
assert.equal(setup.effective(west), undefined);
for (const storageKey of [undefined, randomBytes(32).toString('hex')]) {
  const unavailable = new TrustSetup(db, scopes, new Map(), { storageKey, allowedOrigins: [consoleOrigin, webhookOrigin].join(',') });
  const safe = unavailable.view(east);
  assert.equal(safe.credentialsUnavailable, true);
  assert.equal(safe.revision, configured.revision);
  assert.deepEqual(safe.credentials, []);
  const connection = unavailable.effective(east);
  assert.equal(connection.credentialsUnavailable, true);
  assert.deepEqual(connection.env, {});
  assert.equal(connection.notifications, undefined);
  assert.deepEqual(connection.dynatrace, setup.effective(east).dynatrace);
  assert.deepEqual(connection.serviceNow, setup.effective(east).serviceNow);
  assert.throws(() => unavailable.save(east, operator.id, { revision: configured.revision, config, credentials }),
    /storage key|TRUSTSPAN_INTEGRATIONS_STORAGE_KEY/);
  assert.deepEqual(unavailable.row(east), stored);
}
assert.throws(() => setup.save(east, operator.id, { revision: null, config, credentials }), /Settings changed/);
assert.throws(() => setup.save(east, operator.id, { revision: configured.revision, credentials: {},
  config: { ...config, dynatrace: { ...config.dynatrace, origin: 'https://other.apps.dynatrace.com' } } }), /credentials/);
assert.throws(() => setup.save(east, operator.id, { revision: configured.revision, credentials,
  config: { ...config, dynatrace: { ...config.dynatrace, origin: 'https://127.0.0.1' } } }), /allowlist/);

const trust = new TrustOperations(db, scopes);
const leaf = hash('observed-certificate');
const issuer = hash('observed-issuer');
const topology = new TrustTopology(trust, () => ({ coverage: 'current', observedAt: new Date().toISOString(),
  report: { active: { hybrid: { authentication: { chain: [{ sha256: leaf, role: 'leaf' }, { sha256: issuer, role: 'anchor' }] } } } } }));
trust.topology = topology;
const owner = { id: hash('owner').slice(0, 32), name: 'Checkout owner' };
const ci = { id: ciId, name: 'Checkout CI', owner, support: { id: group, name: 'Checkout support' } };
const gateway = { id: 'SERVICE-checkout', name: 'Checkout gateway', ci };
const ingress = { id: 'entry:checkout', name: 'Checkout entry', ci };
const path = { id: hash({ from: ingress.id, to: gateway.id }), from: ingress, to: gateway, sources: ['configured-entry'], lastSeen: null };
const raw = { workflows: [{ id: 'checkout', name: 'Checkout', entry: gateway, edges: [path] }],
  unmatched: [], ciRecords: [ci], ciOptions: [{ id: ciId, name: ci.name }], services: [gateway] };
trust.discover(east, raw);
const edit = (kind, id, value) => topology.edit(east, admin.id, { revision: topology.map(east).revision, kind, id, value });
edit('service', 'manual:partner', { name: 'Settlement partner', ci: ciId });
edit('service', gateway.id, { name: 'Checkout ingress', ci: ciId });
edit('path', '', { workflow: 'checkout', from: gateway.id, to: 'manual:partner', hidden: false });
const declared = hash('manual certificate');
edit('certificate', '', { fingerprint: declared, service: 'manual:partner' });
trust.discover(east, raw, Date.now() + 30);
const effective = trust.snapshot(east);
assert.equal(effective.workflows[0].entry.name, 'Checkout ingress');
assert.ok(effective.workflows[0].edges.some(item => item.to.id === 'manual:partner' && item.sources.includes('manual')));
assert.equal(topology.map(west).services.length, 0);
const workflow = trust.confirm(east, 'checkout', admin.id, { snapshot: hash(effective), requiredPaths: [path.id],
  successCriterion: 'Checkout completed', maxAgeSeconds: 90 });
const policy = hash('policy');
trust.monitor(east, workflow.id, operator.id, { version: workflow.version, policy });
const record = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scopes.get(east).selected.targetSha256,
  workflow: workflow.id, version: workflow.version, path: path.id, policy, lane: 'live', observedAt: new Date().toISOString(),
  identitySha256: leaf, trust: 'accepted', operation: 'passed', detail: 'Verified.' }, key.privateKey);
trust.observe(east, workflow.id, record);
const graph = new TrustGraph(trust, topology);
const graphView = graph.view(east, workflow.id);
const graphExport = graph.report(east, workflow.id, { revision: graphView.revision, subject: graphView.root,
  direction: 'dependencies', action: 'change-policy' }).evidence;
verifyTrustExport(graphExport, 'trust-graph-impact', scopes.get(east));
const graphPayload = openSignedEnvelope(graphExport, 'trust-graph-impact', [coordinator.publicKey]).payload;
const declarationSource = graphPayload.graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'manual');
assert.equal(declarationSource.status, 'declared');
const receipt = graphPayload.graph.documents[declarationSource.reference];
const declaration = openSignedEnvelope(receipt, 'trust-path-declaration', [coordinator.publicKey]).payload;
assert.equal(declaration.actor, admin.id);
assert.equal(declaration.at, declarationSource.at);
assert.equal(declaration.to, 'manual:partner');
delete graphPayload.graph.documents[declarationSource.reference];
assert.throws(() => verifyTrustExport(seal(graphPayload, coordinator.privateKey), 'trust-graph-impact', scopes.get(east)),
  /Manual path declaration receipt is missing/);
const map = topology.map(east);
for (const [fingerprint, role] of [[leaf, 'observed'], [issuer, 'matching-signed-inventory'], [declared, 'manual']]) {
  assert.ok(map.certificates.find(item => item.sha256 === fingerprint).services.some(item => item.source === role));
}
edit('service', gateway.id, null);
assert.equal(trust.snapshot(east).workflows[0].entry.name, gateway.name);

const event = { kind: 'trust-incident-opened', workflow: 'checkout', name: 'Checkout', recipients: [group],
  findings: [{ from: 'Checkout', to: 'Payments', status: 'broken', detail: 'Fixture rejection' }] };
db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
  .run(hash(event), scopes.get(east).selected.targetSha256, Date.now(), JSON.stringify(event));
const delivered = new Map();
await trust.deliver(east, setup.effective(east).notifications, async (url, request) => {
  delivered.set(url.hostname, JSON.parse(request.body));
  return new Response(null, { status: 202 });
});
assert.equal(delivered.get('fixture.logic.azure.com').attachments[0].content.type, 'AdaptiveCard');
assert.match(delivered.get('hooks.slack.com').text, /Fixture rejection/);
assert.equal(delivered.get('hooks.slack.com').blocks, undefined);
for (const bad of ['http://trustspan.fixture.example', consoleOrigin + '/wrong', consoleOrigin + '?token=wrong',
  consoleOrigin + '#wrong', 'https://person:secret@trustspan.fixture.example', 'https://unlisted.example']) {
  assert.throws(() => setup.save(east, operator.id, { revision: configured.revision, credentials: {},
    config: { ...config, incidentOrigin: bad } }), /console origin|allowlist/);
}
const withLink = setup.save(east, operator.id, { revision: configured.revision,
  credentials: { 'route:relay': webhookOrigin + '/alerts' },
  config: { ...config, incidentOrigin: consoleOrigin + '/', notifications: [...config.notifications, { id: 'relay', type: 'webhook', group }] },
});
assert.equal(withLink.config.incidentOrigin, consoleOrigin);
const savedByOlderConsole = setup.save(east, operator.id, { revision: withLink.revision, credentials: {},
  config: { ...config, notifications: withLink.config.notifications } });
assert.equal(savedByOlderConsole.config.incidentOrigin, consoleOrigin);

const linkedEvent = { ...event, target: east, id: hash('incident') };
const sentAt = Date.now();
db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
  .run(hash(linkedEvent), scopes.get(east).selected.targetSha256, sentAt, JSON.stringify(linkedEvent));
const expectedUrl = consoleOrigin + '/incidents?target=' + east + '&workflow=checkout&incident=' + linkedEvent.id;
await trust.deliver(east, setup.effective(east).notifications, async (url, request) => {
  delivered.set(url.hostname, JSON.parse(request.body));
  return new Response(null, { status: 202 });
}, sentAt);
assert.deepEqual(delivered.get('fixture.logic.azure.com').attachments[0].content.actions,
  [{ type: 'Action.OpenUrl', title: 'Open incident', url: expectedUrl }]);
assert.deepEqual(delivered.get('hooks.slack.com').blocks[0].elements[0].elements.at(-1),
  { type: 'link', text: 'Open incident', url: expectedUrl });
assert.equal(delivered.get('events.fixture.example').incidentUrl, expectedUrl);
assert.doesNotMatch(JSON.stringify(delivered.get('hooks.slack.com')), /fixture-only|fixture-token|fixture-secret/);

const backup = { id: 'incident-backup', type: 'webhook', group: '', backup: true };
const backupSettings = { ...savedByOlderConsole.config, notifications: [...savedByOlderConsole.config.notifications, backup] };
const saveRoutes = notifications => setup.save(east, operator.id, { revision: savedByOlderConsole.revision,
  credentials: { 'route:incident-backup': webhookOrigin + '/backup' }, config: { ...backupSettings, notifications } });
assert.throws(() => saveRoutes([...savedByOlderConsole.config.notifications, { ...backup, group }]), /applies to all support groups/);
assert.throws(() => saveRoutes([...backupSettings.notifications, { ...backup, id: 'second-backup' }]), /one incident backup/);
assert.equal(saveRoutes(backupSettings.notifications).config.notifications.at(-1).backup, true);
const outageEvent = { ...linkedEvent, id: hash('primary delivery unavailable') };
const outageDelivery = hash(outageEvent);
db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
  .run(outageDelivery, scopes.get(east).selected.targetSha256, sentAt, JSON.stringify(outageEvent));
const attempts = [];
const receiver = async (url, request) => {
  if (url.pathname !== '/backup' && url.hostname !== 'fixture.logic.azure.com') return new Response(null, { status: 202 });
  attempts.push([url.pathname, request.headers['idempotency-key']]);
  const backupSucceeded = url.pathname === '/backup' && attempts.filter(([path]) => path === '/backup').length > 1;
  return new Response(null, { status: backupSucceeded ? 202 : 503 });
};
await trust.deliver(east, setup.effective(east).notifications, receiver, sentAt);
assert.equal(db.prepare('SELECT reason FROM trust_notification_failures WHERE id=?').get(outageDelivery).reason, 'retrying');
const restarted = new TrustOperations(db, scopes);
await restarted.deliver(east, setup.effective(east).notifications, receiver, sentAt + 31_000);
assert.equal(attempts.length, 4);
assert.deepEqual(attempts.slice(0, 2), attempts.slice(2));
assert.ok(db.prepare('SELECT confirmed_at FROM trust_notifications WHERE id=?').get(outageDelivery).confirmed_at);
const storedBackup = JSON.parse(db.prepare('SELECT document FROM trust_notifications WHERE id=?').get(outageDelivery).document).deliveryBackup;
assert.equal(storedBackup.reason, 'primary-unavailable');
assert.equal(storedBackup.deliveryId, attempts[1][1]);
assert.equal(restarted.notificationStatus.forEvent(outageDelivery).find(route => route.name === 'operations').status, 'destination-rejected');

const backupOnly = { routes: setup.effective(east).notifications.routes.filter(route => route.backup) };
const unrouted = { ...outageEvent, id: hash('no primary route for this incident') };
const advisory = { ...outageEvent, id: hash('unrouted advisory'), kind: 'risk-advisory' };
const queued = db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
for (const document of [unrouted, advisory]) {
  queued.run(hash(document), scopes.get(east).selected.targetSha256, sentAt, JSON.stringify(document));
}
const backupRequests = [];
const backupReceiver = async (url, request) => {
  backupRequests.push([url.pathname, JSON.parse(request.body).id]);
  return new Response(null, { status: 202 });
};
await restarted.deliver(east, backupOnly, backupReceiver, sentAt + 32_000);
await restarted.deliver(east, backupOnly, backupReceiver, sentAt + 32_000);
assert.deepEqual(backupRequests, [['/backup', unrouted.id]]);
assert.equal(db.prepare('SELECT reason FROM trust_notification_failures WHERE id=?').get(hash(advisory)).reason, 'unrouted');
const savedConnection = setup.view(east);
const replacement = setup.save(east, operator.id, { revision: savedConnection.revision, config: savedConnection.config,
  credentials: { dynatraceToken: 'fixture-new-dynatrace-secret' } });
const history = setup.integrationHistory(east);
const reviewedHistory = verifyTrustExport(history, 'trust-integration-history', scopes.get(east));
const latestChange = reviewedHistory.changes.at(-1);
assert.equal(reviewedHistory.currentRevision, replacement.revision);
assert.equal(latestChange.priorRevision, savedConnection.revision);
assert.deepEqual(latestChange.changedConfiguration, []);
assert.deepEqual(latestChange.changedCredentials, ['dynatraceToken']);
assert.doesNotMatch(JSON.stringify(reviewedHistory), /fixture-new-dynatrace-secret|fixture-token|fixture-only|https:\/\//);
assert.throws(() => verifyTrustExport(history, 'trust-integration-history', scopes.get(west)), /another target/);
const { payload: brokenChain } = openSignedEnvelope(history, 'trust-integration-history', [coordinator.publicKey]);
brokenChain.changes.splice(brokenChain.changes.length - 2, 1);
assert.throws(() => verifyTrustExport(seal(brokenChain, coordinator.privateKey), 'trust-integration-history', scopes.get(east)),
  /missing or reordered change/);
const legacyRevision = hash('previously installed source');
db.prepare('INSERT INTO trust_setup VALUES (?,?,?,?)').run(scopes.get(west).selected.targetSha256, legacyRevision,
  JSON.stringify(config), setup.secretBox(west, credentials));
assert.deepEqual(verifyTrustExport(setup.integrationHistory(west), 'trust-integration-history', scopes.get(west)).changes, []);
const afterMigration = setup.save(west, operator.id, { revision: legacyRevision, config, credentials: {} });
const legacyHistory = verifyTrustExport(setup.integrationHistory(west), 'trust-integration-history', scopes.get(west));
assert.equal(legacyHistory.olderHistoryUnknown, true);
assert.equal(legacyHistory.currentRevision, afterMigration.revision);
assert.equal(legacyHistory.changes[0].priorRevision, legacyRevision);
db.close();
console.log('Verified scoped RBAC, encrypted connector settings, signed certificate links, and authenticated incident links in Slack, Teams, and generic webhook payloads.');
