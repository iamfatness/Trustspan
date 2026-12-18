import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import { discoveryWorker } from '../src/trust-integrations.mjs';
import { discoverWorkflows, discoveryFailureIssues, fetchDiscovery, preflightDynatrace, preflightServiceNow, reviewPilotConnectors,
  verifyPilotConnectorEntry } from '../src/trust-discovery.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { discoveryStatusSummary } from '../console/trust-settings.js';
import { openSignedEnvelope, seal } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';
import { notificationHealthKind } from '../src/trust-notification-status.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const targets = ['north', 'south', 'east', 'west', 'central', 'sandbox'];
const config = { refreshSeconds: 60, entries: [], notifications: { routes: [] } };
const due = new Set(targets.slice(0, 5));
const scans = [];
const discoveries = [];
const attempts = [];
const inFlight = new Map();
let writable = true;
let blocked;
const workerDatabase = new DatabaseSync(':memory:');
const workerTrust = new TrustOperations(workerDatabase, new Map(targets.map(id => [id, { selected: { targetSha256: id } }])));
const worker = discoveryWorker({
  tick: target => scans.push(target),
  bindings: () => ({}),
  recordDiscoveryAttempt(target, ...attempt) {
    discoveries.push(target);
    return workerTrust.recordDiscoveryAttempt(target, ...attempt);
  },
  discoveryRecord: target => workerTrust.discoveryRecord(target),
  hasDueNotifications: target => due.has(target),
  async deliver(target) {
    assert.ok(!inFlight.has(target), 'One target cannot run overlapping delivery batches');
    const gate = Promise.withResolvers();
    attempts.push(target);
    inFlight.set(target, gate);
    try {
      await gate.promise;
    } finally {
      due.delete(target);
      inFlight.delete(target);
    }
  },
}, () => targets, target => target === blocked ? { ...config, credentialsUnavailable: true } : config, () => writable,
async () => ({ topology: [], spans: [], cmdb: [], relationships: [] }));

await worker.tick();
await setImmediate();
assert.deepEqual(scans, targets);
assert.deepEqual(discoveries, targets);
assert.deepEqual(attempts, targets.slice(0, 4), 'The first four due targets may deliver concurrently');
await worker.tick();
assert.deepEqual(scans, [...targets, ...targets], 'Queued delivery cannot stall later monitoring ticks');
assert.equal(attempts.length, 4);
assert.equal(inFlight.size, 4);

inFlight.get('east').resolve();
await setImmediate();
await worker.tick();
assert.equal(attempts.at(-1), 'central', 'The next waiting target gets the freed slot');
assert.equal(inFlight.size, 4);
assert.ok(inFlight.has('north'), 'The first target may still be waiting for its receiver');

inFlight.get('south').reject(new Error('unexpected dispatch error'));
await setImmediate();
due.add('sandbox');
await assert.rejects(worker.tick(), /notification dispatch deferred/);
assert.equal(attempts.at(-1), 'sandbox', 'A dispatch error must not starve another target');

blocked = 'south';
due.add(blocked);
const beforeLoss = scans.length;
await worker.tick();
assert.ok(scans.slice(beforeLoss).includes(blocked), 'Monitoring continues for the target with unavailable credentials');
assert.equal(attempts.slice(4).includes(blocked), false, 'Notification delivery remains queued without credentials');
assert.deepEqual(worker.status(blocked).coverage, { status: 'stale', reason: 'credentials-unavailable' });
await assert.rejects(worker.refresh(blocked), /Restore the integration storage key/);

writable = false;
for (const gate of inFlight.values()) gate.resolve();
await setImmediate();
const beforeHold = scans.length;
due.add('north');
await worker.tick();
assert.equal(scans.length, beforeHold);
assert.equal(attempts.length, 6, 'A held coordinator cannot start another batch');
workerDatabase.close();

const directory = mkdtempSync(join(tmpdir(), 'trustspan-discovery-health-'));
const databasePath = join(directory, 'discovery.sqlite');
const workflowTargets = new Map([['north', { selected: { targetSha256: 'north' } }], ['south', { selected: { targetSha256: 'south' } }]]);
let settings = { ...config };
let failRefresh = false;
let partial = false;
let healthDb = new DatabaseSync(databasePath);
const workerFor = database => discoveryWorker(new TrustOperations(database, workflowTargets), () => workflowTargets.keys(),
  () => settings, () => true, async () => {
    if (failRefresh) throw new Error('Provider returned sensitive response text');
    return { topology: [], spans: [], cmdb: [], relationships: [],
      ...(partial && { traceCoverage: { status: 'unknown', reason: 'unavailable' } }) };
  });
try {
  let current = workerFor(healthDb);
  assert.deepEqual(current.status('north').coverage, { status: 'unknown', reason: 'no-snapshot' });
  const baseline = await current.refresh('north');
  assert.equal(current.status('north').success.at, baseline.refreshedAt);
  assert.equal(current.status('north').coverage.status, 'current');
  assert.deepEqual(current.status('north', Date.parse(baseline.refreshedAt) + 120_000).coverage,
    { status: 'stale', reason: 'snapshot-expired' });
  failRefresh = true;
  await assert.rejects(current.refresh('north'), /^Error: Discovery failed/);
  const failed = current.status('north');
  assert.equal(failed.snapshotAt, baseline.refreshedAt);
  assert.deepEqual(failed.coverage, { status: 'stale', reason: 'refresh-failed' });
  assert.deepEqual(failed.failure.issues, [{ stage: 'workflow-refresh', reason: 'unclassified' }]);
  assert.match(discoveryStatusSummary(failed), /Workflow refresh did not complete/);
  assert.doesNotMatch(JSON.stringify(failed), /sensitive response text/);
  healthDb.close();
  healthDb = new DatabaseSync(databasePath);
  current = workerFor(healthDb);
  assert.deepEqual(current.status('north'), failed, 'A fresh coordinator reads the same durable failed refresh');
  assert.equal(current.status('south').failure, null, 'Failure is scoped to the affected target');
  settings = { ...config, revision: 'another enrollment' };
  const changed = current.status('north');
  assert.equal(changed.lastAttempt, null);
  assert.deepEqual(changed.coverage, { status: 'stale', reason: 'configuration-changed' });
  failRefresh = false;
  partial = true;
  await current.refresh('north');
  assert.deepEqual(current.status('north').coverage, { status: 'partial', reason: 'unavailable' });
  partial = false;
  await current.refresh('north');
  assert.equal(current.status('north').coverage.status, 'current');
  assert.equal(current.status('north').failure.at, failed.failure.at, 'Recovery preserves the most recent failure time');
  const collection = Promise.withResolvers();
  const calls = [];
  current = discoveryWorker(new TrustOperations(healthDb, workflowTargets), () => workflowTargets.keys(),
    () => settings, () => true, async enrollment => {
      calls.push(enrollment);
      if (calls.length === 1) await collection.promise;
      return { topology: [], spans: [], cmdb: [], relationships: [] };
    });
  const initial = settings;
  const first = current.refresh('north');
  await setImmediate();
  current.reconfigure('north');
  settings = { ...initial, revision: 'updated credentials' };
  current.reconfigure('north');
  assert.deepEqual(calls, [initial], 'Explicit requests cannot start a second collection while the first is in flight');
  collection.resolve();
  assert.equal(await first, null, 'Superseded discovery results cannot replace the snapshot');
  await setImmediate();
  assert.deepEqual(calls, [initial, settings], 'Overlapping refresh requests coalesce into one collection using the latest settings');
  assert.equal(current.status('north').coverage.status, 'current');
  assert.equal(current.status('north').refreshing, false);
} finally {
  healthDb.close();
  rmSync(directory, { recursive: true, force: true });
}

const queueDirectory = mkdtempSync(join(tmpdir(), 'trustspan-notification-health-'));
const queuePath = join(queueDirectory, 'notifications.sqlite');
const keys = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const queueScopes = new Map(['north', 'south'].map(id => [id, {
  selected: { targetSha256: hash(id) }, coordinator: keys.publicKey, privateKey: keys.privateKey,
}]));
let queueDb = new DatabaseSync(queuePath);
try {
  const trust = new TrustOperations(queueDb, queueScopes);
  const now = Date.now();
  const at = offset => new Date(now + offset).toISOString();
  const scope = queueScopes.get('north');
  const put = queueDb.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
  const notice = (id, offset, next, extra = {}, target = 'north') => put.run(id, queueScopes.get(target).selected.targetSha256, next,
    JSON.stringify({ workflow: id, kind: 'fixture-notice', name: id, recipients: [], findings: [], at: at(offset), ...extra }));
  let allowDispatch = true;
  let routing = { notifications: { url: 'https://receiver.example/notice' } };
  const notificationWorker = operations => discoveryWorker(operations, () => queueScopes.keys(), () => routing, () => allowDispatch);
  const worker = notificationWorker(trust);
  const empty = { pending: 0, queued: 0, retrying: 0, unrouted: 0, held: 0, oldestPendingAt: null };
  assert.deepEqual(worker.notificationHealth('north', now), { at: at(0), routing: 'configured', backlog: empty });
  notice('retry', -3000, now);
  await trust.deliver('north', routing.notifications, async () => new Response(null, { status: 503 }), now);
  notice('unrouted', -2000, now);
  await trust.deliver('north', { routes: [] }, async () => assert.fail('An unrouted notice has no receiver'), now);
  notice('delivered', -5000, now);
  await trust.deliver('north', routing.notifications, async () => new Response(null, { status: 204 }), now);
  notice('queued', -1000, now + 50_000);
  notice('held', -500, Number.MAX_SAFE_INTEGER, { deliveryHold: { reason: 'fresh-match-required', at: at(-500) } });
  notice('superseded', -6000, now, { supersededBy: hash('next notice') });
  notice('south-queued', -9999, now, {}, 'south');

  const expected = { pending: 4, queued: 1, retrying: 1, unrouted: 1, held: 1, oldestPendingAt: at(-3000) };
  const document = worker.notificationReport('north', now);
  const verified = verifyTrustExport(document, notificationHealthKind, scope);
  assert.deepEqual(verified.backlog, expected);
  assert.doesNotMatch(JSON.stringify(verified), /receiver\.example|fixture-notice|fresh-match-required/);
  assert.equal(worker.notificationHealth('south', now).backlog.pending, 1);
  assert.throws(() => verifyTrustExport(document, notificationHealthKind, queueScopes.get('south')), /another target/);
  const { payload } = openSignedEnvelope(document, notificationHealthKind, [scope.coordinator]);
  payload.backlog.retrying++;
  assert.throws(() => verifyTrustExport(seal(payload, scope.privateKey), notificationHealthKind, scope), /counts do not add up/);
  routing = { credentialsUnavailable: true };
  assert.equal(worker.notificationHealth('north', now).routing, 'credentials-unavailable');
  allowDispatch = false;
  assert.deepEqual(worker.notificationHealth('north', now), { at: at(0), routing: 'reconcile-only', backlog: expected });
  queueDb.close();
  queueDb = new DatabaseSync(queuePath);
  const restarted = new TrustOperations(queueDb, queueScopes);
  assert.deepEqual(notificationWorker(restarted).notificationHealth('north', now).backlog, expected);
  queueDb.prepare("UPDATE trust_notifications SET document=json_remove(document,'$.at') WHERE id='queued'").run();
  assert.deepEqual(restarted.notificationBacklog('north', now), { ...expected, oldestPendingAt: null });
  await restarted.deliver('north', { url: 'https://receiver.example/notice' }, async () => new Response(null, { status: 204 }), now + 60_000);
  assert.deepEqual(restarted.notificationBacklog('north', now + 60_000),
    { pending: 1, queued: 0, retrying: 0, unrouted: 0, held: 1, oldestPendingAt: at(-500) });
} finally {
  queueDb.close();
  rmSync(queueDirectory, { recursive: true, force: true });
}

const db = new DatabaseSync(':memory:');
try {
  db.exec('CREATE TABLE trust_notifications (id TEXT PRIMARY KEY,scope TEXT NOT NULL,next_attempt INTEGER NOT NULL,' +
    ' attempts INTEGER NOT NULL DEFAULT 0,sent_at TEXT,document TEXT NOT NULL)');
  db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,sent_at,document) VALUES (?,?,?,?,?)')
    .run('historical', 'north', 0, '2026-01-01T00:00:00.000Z', JSON.stringify({ workflow: 'historical' }));
  const operations = new TrustOperations(db, new Map(targets.map(id => [id, { selected: { targetSha256: id } }])));
  assert.equal(db.prepare('SELECT confirmed_at FROM trust_notifications WHERE id=?').get('historical').confirmed_at, null);
  const record = db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
  record.run('opening', 'north', 1200, JSON.stringify({ workflow: 'checkout' }));
  record.run('recovery', 'north', 1000, JSON.stringify({ workflow: 'checkout' }));
  record.run('independent', 'south', 1000, JSON.stringify({ workflow: 'checkout' }));
  assert.equal(operations.hasDueNotifications('north', 1000), false, 'A due recovery waits behind its opening alert');
  assert.equal(operations.hasDueNotifications('south', 1000), true, 'Notification order is scoped to its own target');
  assert.equal(operations.hasDueNotifications('north', 1200), true);
  db.prepare('UPDATE trust_notifications SET sent_at=? WHERE id=?').run('2026-01-01T00:00:00.000Z', 'opening');
  assert.equal(operations.hasDueNotifications('north', 1200), true, 'A delivered opening releases the recovery');

  db.exec('DELETE FROM trust_notifications');
  const event = (workflow, kind) => JSON.stringify({ workflow, kind, name: workflow, recipients: [], findings: [] });
  record.run('checkout-opened', 'north', 2000, event('checkout', 'opened'));
  record.run('checkout-recovered', 'north', 2000, event('checkout', 'recovered'));
  record.run('returns-opened', 'north', 2000, event('returns', 'opened'));
  const waiting = Promise.withResolvers();
  const events = [];
  const receiver = async (_, request) => {
    const { workflow, kind } = JSON.parse(request.body);
    events.push([workflow, kind]);
    if (workflow === 'checkout' && kind === 'opened') await waiting.promise;
    return new Response(null, { status: 204 });
  };
  const notifications = { url: 'https://receiver.example/notifications' };
  const batch = operations.deliver('north', notifications, receiver, 2000);
  try {
    await setImmediate();
    assert.deepEqual(events, [['checkout', 'opened'], ['returns', 'opened']]);
    assert.ok(db.prepare('SELECT sent_at FROM trust_notifications WHERE id=?').get('returns-opened').sent_at,
      'An unrelated workflow can finish while a receiver still holds the first response');
    assert.equal(db.prepare('SELECT sent_at FROM trust_notifications WHERE id=?').get('checkout-opened').sent_at, null);
  } finally {
    waiting.resolve();
    await batch;
  }
  await operations.deliver('north', notifications, receiver, 2001);
  assert.deepEqual(events, [['checkout', 'opened'], ['returns', 'opened'], ['checkout', 'recovered']]);

  record.run('confirmed-later', 'north', 0, event('delayed-checkout', 'opened'));
  const started = Promise.withResolvers();
  const respond = Promise.withResolvers();
  const batchWithClock = operations.deliver('north', notifications, async () => {
    started.resolve();
    await respond.promise;
    return new Response(null, { status: 204 });
  });
  await started.promise;
  const getConfirmation = db.prepare('SELECT sent_at,confirmed_at FROM trust_notifications WHERE id=?');
  assert.equal(getConfirmation.get('confirmed-later').confirmed_at, null);
  await delay(15);
  const responseTime = Date.now();
  respond.resolve();
  await batchWithClock;
  const saved = getConfirmation.get('confirmed-later');
  assert.ok(Date.parse(saved.confirmed_at) >= responseTime);
  assert.ok(saved.confirmed_at > saved.sent_at);
} finally {
  db.close();
}

const entity = 'SERVICE-0123456789ABCDEF';
const dynatraceOrigin = 'https://example.apps.dynatrace.com';
const preflight = { schemaVersion: 1, origin: dynatraceOrigin, entity, tokenEnv: 'PREFLIGHT_BEARER' };
const preflightEnv = { PREFLIGHT_BEARER: 'fixture-bearer', PREFLIGHT_CLIENT: 'fixture-client', PREFLIGHT_SECRET: 'fixture-secret' };
const windowStart = '2026-11-30T10:15:00.000Z';
const windowEnd = '2026-11-30T10:45:00.000Z';
const preflightOptions = { env: preflightEnv, now: () => Date.parse(windowEnd) };
const preflightCalls = [];
const queryFixture = ({ visible = true, count = 0, sampled = false, traceMetadata, traceStatus } = {}) => async (url, options) => {
  preflightCalls.push(String(url));
  assert.equal(options.redirect, 'error');
  if (String(url) === 'https://sso.dynatrace.com/sso/oauth2/token') {
    assert.equal(options.method, 'POST');
    assert.equal(options.body.get('scope'), 'storage:smartscape:read storage:spans:read storage:buckets:read');
    assert.equal(options.body.get('client_id'), preflightEnv.PREFLIGHT_CLIENT);
    return Response.json({ access_token: preflightEnv.PREFLIGHT_BEARER });
  }
  assert.equal(url, dynatraceOrigin + '/platform/storage/query/v1/query:execute');
  assert.equal(options.method, 'POST');
  assert.equal(options.headers.authorization, 'Bearer ' + preflightEnv.PREFLIGHT_BEARER);
  const { query } = JSON.parse(options.body);
  assert.ok(query.includes('toSmartscapeId("' + entity + '")'));
  const topology = query.startsWith('smartscapeNodes SERVICE');
  if (!topology) assert.ok(query.startsWith('fetch spans, timeframe:"' + windowStart + '/' + windowEnd + '" |'));
  if (!topology && traceStatus) return new Response('private provider response', { status: traceStatus });
  const records = topology ? (visible ? [{ service: entity }] : []) : [{ count }];
  return Response.json({ state: 'SUCCEEDED', result: { records, metadata: { grail: topology ? { sampled } : traceMetadata } } });
};
const preflightResult = await preflightDynatrace(preflight, { ...preflightOptions, fetcher: queryFixture() });
assert.deepEqual(preflightResult, {
  schemaVersion: 1, origin: dynatraceOrigin, entity, serviceVisible: true, traceCoverage: 'unknown', traceCoverageReason: 'empty', windowMinutes: 30,
  windowStart, windowEnd, spanCount: 0, capture: { startedAt: windowEnd, completedAt: windowEnd },
});
assert.equal(preflightCalls.length, 2);
const { tokenEnv, ...connection } = preflight;
const oauthResult = await preflightDynatrace({
  ...connection, oauth: { clientIdEnv: 'PREFLIGHT_CLIENT', clientSecretEnv: 'PREFLIGHT_SECRET' },
}, { ...preflightOptions, fetcher: queryFixture({ count: 5 }) });
assert.equal(oauthResult.traceCoverage, 'observed');
assert.equal(oauthResult.spanCount, 5);
assert.equal(preflightCalls.length, 5);
await assert.rejects(preflightDynatrace(preflight, { env: preflightEnv, fetcher: queryFixture({ visible: false }) }), /not visible/);
await assert.rejects(preflightDynatrace(preflight, { env: preflightEnv, fetcher: queryFixture({ sampled: true }) }), /sampled data/);
for (const [options, reason] of [
  [{ count: 10, traceMetadata: { sampled: true } }, 'sampled'],
  [{ count: 10, traceMetadata: { notifications: [{ notificationType: 'RESULT_TRUNCATED' }] } }, 'partial'],
  [{ traceStatus: 403 }, 'access-denied'],
  [{ traceStatus: 429 }, 'unavailable'],
  [{ traceStatus: 503 }, 'unavailable'],
]) {
  assert.deepEqual(await preflightDynatrace(preflight, { ...preflightOptions, fetcher: queryFixture(options) }),
    { ...preflightResult, spanCount: null, traceCoverageReason: reason });
}
await assert.rejects(preflightDynatrace(preflight, { ...preflightOptions, fetcher: queryFixture({ traceStatus: 401 }) }), /HTTP 401$/);
await assert.rejects(preflightDynatrace(preflight, { ...preflightOptions, fetcher: queryFixture({ count: 'invalid' }) }), /span count/);
await assert.rejects(preflightDynatrace(preflight, { env: preflightEnv,
  fetcher: async () => new Response('never print the provider response', { status: 403 }) }), /HTTP 403$/);
await assert.rejects(preflightDynatrace({ ...preflight, entity: 'invalid' }, { env: preflightEnv,
  fetcher: async () => assert.fail('Invalid service IDs must stop before requesting the tenant') }), /Smartscape service ID/);

const discoveryConfig = {
  dynatrace: { origin: dynatraceOrigin, tokenEnv: 'PREFLIGHT_BEARER', topologyQuery: 'topology', traceQuery: 'traces' },
  serviceNow: { origin: 'https://cmdb.example.com', tokenEnv: 'PREFLIGHT_BEARER', ciIds: ['1'.repeat(32)] },
};
const discoveryFixture = ({ affected = 'traces', shortage, status, empty = false } = {}) => async (url, options) => {
  if (url.startsWith(discoveryConfig.serviceNow.origin)) return Response.json({ result: [] });
  const { query } = JSON.parse(options.body);
  if (query === affected && status) return new Response(null, { status });
  return Response.json({ state: 'SUCCEEDED', result: {
    records: query === affected && empty ? [] : [{ fixture: query }],
    ...(query === affected && shortage && { metadata: { grail: shortage } }),
  } });
};
for (const [reason, shortage] of [
  ['sampled', { sampled: true }],
  ['partial', { notifications: [{ message: 'Result was truncated' }] }],
]) {
  const partial = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: discoveryFixture({ shortage }) });
  assert.deepEqual(partial.topology, [{ fixture: 'topology' }]);
  assert.deepEqual(partial.spans, []);
  assert.deepEqual(partial.traceCoverage, { status: 'unknown', reason });
}
const empty = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: discoveryFixture({ empty: true }) });
assert.deepEqual(empty.traceCoverage, { status: 'unknown', reason: 'empty' });
const complete = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: discoveryFixture() });
assert.equal(complete.traceCoverage, undefined);
assert.deepEqual(complete.spans, [{ fixture: 'traces' }]);
for (const [status, reason] of [[403, 'access-denied'], [408, 'unavailable'], [429, 'unavailable'], [503, 'unavailable']]) {
  const limited = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: discoveryFixture({ status }) });
  assert.deepEqual(limited.topology, [{ fixture: 'topology' }]);
  assert.deepEqual(limited.spans, []);
  assert.deepEqual(limited.traceCoverage, { status: 'unknown', reason });
}
const timedOut = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: async (url, options) => {
  if (url.startsWith(dynatraceOrigin) && JSON.parse(options.body).query === 'traces') {
    throw new DOMException('Simulated connector timeout', 'TimeoutError');
  }
  return discoveryFixture()(url, options);
} });
assert.deepEqual(timedOut.traceCoverage, { status: 'unknown', reason: 'unavailable' });
const droppedTrace = await fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: async (url, options) => {
  if (url.startsWith(dynatraceOrigin) && JSON.parse(options.body).query === 'traces') throw new TypeError('Fixture connection reset');
  return discoveryFixture()(url, options);
} });
assert.deepEqual(droppedTrace.traceCoverage, { status: 'unknown', reason: 'unavailable' });
await assert.rejects(fetchDiscovery(discoveryConfig, { env: preflightEnv, fetcher: async (url, options) => {
  if (url.startsWith(discoveryConfig.serviceNow.origin)) return new Response('Mock provider details', { status: 429 });
  return discoveryFixture({ affected: 'topology', status: 401 })(url, options);
} }), error => {
  assert.deepEqual(discoveryFailureIssues(error), [
    { stage: 'dynatrace-topology', reason: 'access-denied' }, { stage: 'servicenow-cmdb', reason: 'rate-limited' },
  ]);
  return true;
});
for (const status of [400, 401]) {
  await assert.rejects(fetchDiscovery(discoveryConfig, {
    env: preflightEnv, fetcher: discoveryFixture({ status }),
  }), new RegExp('HTTP ' + status + '$'));
}
await assert.rejects(fetchDiscovery(discoveryConfig, {
  env: preflightEnv, fetcher: discoveryFixture({ affected: 'topology', status: 503 }),
}), /HTTP 503$/);
await assert.rejects(fetchDiscovery(discoveryConfig, {
  env: preflightEnv, fetcher: discoveryFixture({ affected: 'topology', shortage: { sampled: true } }),
}), /sampled data/);

const [ingressCi, partnerCi, orderCi, outsideCi, ownerId, groupId, dependencyType, otherType] =
  ['a', 'b', 'c', 'd', 'e', 'f', '1', '2'].map(char => char.repeat(32));
const cmdbOrigin = discoveryConfig.serviceNow.origin;
const cmdbPreflight = {
  schemaVersion: 1, origin: cmdbOrigin, tokenEnv: 'PREFLIGHT_BEARER', entryEntity: entity,
  ciIds: [ingressCi.toUpperCase(), partnerCi, orderCi],
  expectedLinks: [
    { from: ingressCi, to: partnerCi, typeId: dependencyType },
    { from: partnerCi, to: orderCi, typeId: dependencyType },
  ],
};
const reference = id => ({ value: id, display_value: 'Internal record' });
const ci = (id, externalId = '', group = groupId) => ({
  sys_id: reference(id), correlation_id: externalId, owned_by: reference(ownerId),
  support_group: group ? reference(group) : null,
});
const relationship = (from, to, type) => ({ parent: reference(from), child: reference(to), type: reference(type) });
let cmdbCalls = [];
const cmdbFixture = ({ full = false, entryEntity = entity, partnerEntity = '', status } = {}) => async (url, options) => {
  const endpoint = new URL(url);
  cmdbCalls.push(endpoint.pathname);
  assert.equal(endpoint.origin, cmdbOrigin);
  assert.equal(options.redirect, 'error');
  if (endpoint.pathname === '/oauth_token.do') {
    assert.equal(options.method, 'POST');
    assert.equal(options.body.get('scope'), 'cmdb-read');
    return Response.json({ access_token: preflightEnv.PREFLIGHT_BEARER });
  }
  assert.equal(options.method ?? 'GET', 'GET');
  assert.equal(options.headers.authorization, 'Bearer ' + preflightEnv.PREFLIGHT_BEARER);
  const [ingress, partner, order] = cmdbPreflight.ciIds.map(id => id.toLowerCase());
  if (endpoint.pathname.endsWith('/cmdb_rel_ci')) {
    assert.equal(endpoint.searchParams.get('sysparm_query'),
      'parentIN' + [ingress, partner, order].join(',') + '^childIN' + [ingress, partner, order].join(',') + '^ORDERBYsys_id');
    return Response.json({ result: [
      relationship(ingress, partner, dependencyType), relationship(partner, order, full ? dependencyType : otherType),
      relationship(ingress, outsideCi, dependencyType),
    ] });
  }
  assert.equal(endpoint.pathname, '/api/now/table/cmdb_ci_service');
  assert.equal(endpoint.searchParams.get('sysparm_query'), 'sys_idIN' + [ingress, partner, order].join(',') + '^ORDERBYsys_id');
  if (status) return new Response('provider response must not be printed', { status });
  return Response.json({ result: [
    ci(ingress.toUpperCase(), entryEntity), ci(partner, partnerEntity, full ? groupId : null), ci(outsideCi),
    ...(full ? [ci(order)] : []),
  ] });
};
const limitedCmdb = await preflightServiceNow(cmdbPreflight, { ...preflightOptions, fetcher: cmdbFixture() });
assert.deepEqual(limitedCmdb.capture, { startedAt: windowEnd, completedAt: windowEnd });
assert.equal(limitedCmdb.ownershipReady, false);
assert.equal(limitedCmdb.entryEntity, entity);
assert.equal(limitedCmdb.entryCorrelation, 'matched');
assert.deepEqual(limitedCmdb.cis.map(row => [row.id, row.visible, row.supportGroupId]), [
  [ingressCi, true, groupId], [partnerCi, true, null], [orderCi, false, null],
]);
assert.deepEqual(limitedCmdb.links.map(link => link.status), ['observed', 'unknown']);
assert.equal(cmdbCalls.length, 2);
const connectorReview = reviewPilotConnectors(preflightResult, limitedCmdb);
assert.equal(connectorReview.ingressCorrelation, 'matched');
assert.deepEqual(connectorReview.captures, { dynatrace: preflightResult.capture, serviceNow: limitedCmdb.capture });
assert.throws(() => reviewPilotConnectors({ ...preflightResult, windowEnd: '2026-11-30T10:46:00.000Z' }, limitedCmdb),
  /trace query must end within the connector capture/);
assert.throws(() => reviewPilotConnectors(preflightResult, { ...limitedCmdb, capture: { ...limitedCmdb.capture, completedAt: windowStart } }),
  /valid UTC interval for the connector preflight capture/);
assert.equal(connectorReview.traceCoverage, 'unknown');
assert.equal(connectorReview.ownershipReady, false);
assert.deepEqual(connectorReview.ciOwnership, limitedCmdb.cis);
assert.deepEqual(connectorReview.linksNeedingReview, [limitedCmdb.links[1]]);
assert.throws(() => reviewPilotConnectors(preflightResult, { ...limitedCmdb, ownershipReady: true }),
  /ownership status differs from the listed CIs/);
assert.throws(() => reviewPilotConnectors(preflightResult, { ...limitedCmdb, cis: [...limitedCmdb.cis, limitedCmdb.cis[0]] }),
  /Duplicate ServiceNow CI ownership record/);
assert.equal(reviewPilotConnectors(preflightResult, { ...limitedCmdb, entryEntity: undefined }).ingressCorrelation, 'unknown');
const differentEntity = 'SERVICE-0000000000000000';
const differentIngress = await preflightServiceNow({ ...cmdbPreflight, entryEntity: differentEntity },
  { env: preflightEnv, fetcher: cmdbFixture({ full: true, entryEntity: differentEntity }) });
assert.equal(differentIngress.entryCorrelation, 'matched');
assert.equal(reviewPilotConnectors(preflightResult, differentIngress).ingressCorrelation, 'mismatch');
const enrolledIngress = { from: { ci: { id: ingressCi } }, to: { id: entity.toLowerCase() } };
assert.deepEqual(verifyPilotConnectorEntry(connectorReview, enrolledIngress, 'live-customer'),
  { entryCiVerified: true, smartscapeIngressVerified: true });
assert.throws(() => verifyPilotConnectorEntry(reviewPilotConnectors({ ...preflightResult, entity: differentEntity }, differentIngress),
  enrolledIngress, 'live-customer'), /enrolled Smartscape ingress/);
cmdbCalls = [];
const { tokenEnv: serviceNowTokenEnv, ...cmdbConnection } = cmdbPreflight;
const fullCmdb = await preflightServiceNow({
  ...cmdbConnection, expectedLinks: [...cmdbConnection.expectedLinks, { from: ingressCi, to: partnerCi, typeId: otherType }],
  oauth: { clientIdEnv: 'PREFLIGHT_CLIENT', clientSecretEnv: 'PREFLIGHT_SECRET', scope: 'cmdb-read' },
}, { env: preflightEnv, fetcher: cmdbFixture({ full: true, entryEntity: 'SERVICE-0000000000000000' }) });
assert.equal(fullCmdb.ownershipReady, true);
assert.equal(fullCmdb.entryCorrelation, 'mismatch');
assert.deepEqual(fullCmdb.links.map(link => link.status), ['observed', 'observed', 'missing']);
assert.deepEqual(cmdbCalls, ['/oauth_token.do', '/api/now/table/cmdb_rel_ci', '/api/now/table/cmdb_ci_service']);
await assert.rejects(preflightServiceNow(cmdbPreflight, { env: preflightEnv, fetcher: cmdbFixture({ status: 403 }) }), /HTTP 403$/);
await assert.rejects(preflightServiceNow({ ...cmdbPreflight, expectedLinks: [{ from: ingressCi, to: outsideCi, typeId: dependencyType }] },
  { env: preflightEnv, fetcher: async () => assert.fail('Out-of-scope relationships must stop before requesting the tenant') }), /scoped pilot CIs/);

const pilotDiscovery = { ...discoveryConfig, serviceNow: { ...discoveryConfig.serviceNow, ciIds: cmdbPreflight.ciIds },
  entries: [{ id: 'checkout', name: 'Checkout', entity }] };
const pilotFixture = settings => {
  const cmdb = cmdbFixture({ full: true, entryEntity: entity.toLowerCase(), ...settings });
  const dynatrace = discoveryFixture();
  return (url, options) => url.startsWith(cmdbOrigin) ? cmdb(url, options) : dynatrace(url, options);
};
const mixedCase = pilotFixture();
const mixedPreflight = await preflightServiceNow(cmdbPreflight, { env: preflightEnv, fetcher: mixedCase });
assert.equal(mixedPreflight.entryCorrelation, 'matched');
const mixedData = await fetchDiscovery(pilotDiscovery, { env: preflightEnv, fetcher: mixedCase });
const mixedGraph = discoverWorkflows(pilotDiscovery, mixedData);
assert.deepEqual(mixedGraph.connectorOriginSha256, reviewPilotConnectors(preflightResult, mixedPreflight).connectorOriginSha256);
assert.equal(mixedGraph.workflows[0].entry.id, entity, 'The workflow keeps its original Dynatrace service identifier');
assert.equal(mixedGraph.workflows[0].entry.ci.id, mixedPreflight.entryCiId);
assert.equal(mixedGraph.workflows[0].entry.ci.support.id, groupId);
assert.ok(mixedGraph.workflows[0].edges.some(edge => edge.sources.includes('cmdb') && edge.to.ci?.id === partnerCi));

const duplicate = pilotFixture({ partnerEntity: entity });
const duplicatePreflight = await preflightServiceNow(cmdbPreflight, { env: preflightEnv, fetcher: duplicate });
assert.equal(duplicatePreflight.entryCorrelation, 'ambiguous');
assert.equal(reviewPilotConnectors(oauthResult, duplicatePreflight).ingressCorrelation, 'ambiguous');
const duplicateData = await fetchDiscovery(pilotDiscovery, { env: preflightEnv, fetcher: duplicate });
const duplicateGraph = discoverWorkflows(pilotDiscovery, duplicateData);
assert.equal(duplicateGraph.workflows[0].entry.ci, null);
assert.equal(duplicateGraph.unmatched.find(service => service.id === entity).reason, 'ambiguous-ci');
const corrected = discoverWorkflows({ ...pilotDiscovery, bindings: { [entity]: ingressCi } }, duplicateData);
assert.equal(corrected.workflows[0].entry.ci.id, ingressCi, 'An explicitly reviewed binding still takes precedence');

const routedDiscovery = { ...pilotDiscovery, entries: [{ ...pilotDiscovery.entries[0], discoverRoutes: true }] };
const traceOnlyEntity = 'SERVICE-FEDCBA9876543210';
const traceTime = '2026-12-01T12:00:00.000Z';
const spans = [
  { trace: 'order', span: 'start', entity, route: '/orders', at: traceTime },
  { trace: 'order', span: 'verify', parent: 'start', entity: traceOnlyEntity, at: traceTime },
];
const observedRoute = discoverWorkflows(routedDiscovery, { ...mixedData, spans });
const outage = { ...mixedData, spans: [], traceCoverage: { status: 'unknown', reason: 'unavailable' } };
const staleRoute = discoverWorkflows(routedDiscovery, outage, observedRoute);
assert.equal(staleRoute.workflows[0].id, observedRoute.workflows[0].id);
const stalePath = staleRoute.workflows[0].edges.find(edge => edge.to.id === traceOnlyEntity);
assert.deepEqual(stalePath.sources, ['trace-history']);
assert.equal(stalePath.lastSeen, traceTime);
assert.equal(stalePath.to.ci, null);
const repeatedOutage = discoverWorkflows(routedDiscovery, outage, staleRoute);
assert.deepEqual(repeatedOutage.workflows, staleRoute.workflows);
const changedQuery = discoverWorkflows({ ...routedDiscovery, dynatrace: { ...routedDiscovery.dynatrace, traceQuery: 'different scope' } },
  outage, staleRoute);
assert.ok(changedQuery.workflows.every(workflow => workflow.edges.every(edge => edge.to.id !== traceOnlyEntity)));
const refreshedRoute = discoverWorkflows(routedDiscovery, { ...mixedData, spans: [spans[0]] }, staleRoute);
assert.equal(refreshedRoute.workflows[0].id, observedRoute.workflows[0].id);
assert.ok(refreshedRoute.workflows[0].edges.every(edge => edge.to.id !== traceOnlyEntity), 'Complete trace results replace old history');

console.log('Verified independent monitoring and discovery, read-only connector preflights, bounded fair delivery, guarded restore, and per-workflow notification ordering.');
