import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate } from 'node:timers/promises';
import { discoveryWorker } from '../src/trust-integrations.mjs';
import { fetchDiscovery, preflightDynatrace } from '../src/trust-discovery.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';

const targets = ['north', 'south', 'east', 'west', 'central', 'sandbox'];
const config = { refreshSeconds: 60, entries: [], notifications: { routes: [] } };
const due = new Set(targets.slice(0, 5));
const scans = [];
const discoveries = [];
const attempts = [];
const inFlight = new Map();
let writable = true;
const worker = discoveryWorker({
  tick: target => scans.push(target),
  bindings: () => ({}),
  discover: target => discoveries.push(target),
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
}, () => targets, () => config, () => writable,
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

writable = false;
for (const gate of inFlight.values()) gate.resolve();
await setImmediate();
const beforeHold = scans.length;
due.add('north');
await worker.tick();
assert.equal(scans.length, beforeHold);
assert.equal(attempts.length, 6, 'A held coordinator cannot start another batch');

const db = new DatabaseSync(':memory:');
try {
  const operations = new TrustOperations(db, new Map(targets.map(id => [id, { selected: { targetSha256: id } }])));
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
} finally {
  db.close();
}

const entity = 'SERVICE-0123456789ABCDEF';
const dynatraceOrigin = 'https://example.apps.dynatrace.com';
const preflight = { schemaVersion: 1, origin: dynatraceOrigin, entity, tokenEnv: 'PREFLIGHT_BEARER' };
const preflightEnv = { PREFLIGHT_BEARER: 'fixture-bearer', PREFLIGHT_CLIENT: 'fixture-client', PREFLIGHT_SECRET: 'fixture-secret' };
const preflightCalls = [];
const queryFixture = ({ visible = true, count = 0, sampled = false } = {}) => async (url, options) => {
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
  const records = query.startsWith('smartscapeNodes SERVICE') ? (visible ? [{ service: entity }] : []) : [{ count }];
  return Response.json({ state: 'SUCCEEDED', result: { records, metadata: { grail: { sampled } } } });
};
const preflightResult = await preflightDynatrace(preflight, { env: preflightEnv, fetcher: queryFixture() });
assert.deepEqual(preflightResult, {
  schemaVersion: 1, origin: dynatraceOrigin, entity, serviceVisible: true, traceCoverage: 'unknown', windowMinutes: 30,
});
assert.equal(preflightCalls.length, 2);
const { tokenEnv, ...connection } = preflight;
const oauthResult = await preflightDynatrace({
  ...connection, oauth: { clientIdEnv: 'PREFLIGHT_CLIENT', clientSecretEnv: 'PREFLIGHT_SECRET' },
}, { env: preflightEnv, fetcher: queryFixture({ count: 5 }) });
assert.equal(oauthResult.traceCoverage, 'observed');
assert.equal(preflightCalls.length, 5);
await assert.rejects(preflightDynatrace(preflight, { env: preflightEnv, fetcher: queryFixture({ visible: false }) }), /not visible/);
await assert.rejects(preflightDynatrace(preflight, { env: preflightEnv, fetcher: queryFixture({ sampled: true }) }), /sampled data/);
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
await assert.rejects(fetchDiscovery(discoveryConfig, {
  env: preflightEnv, fetcher: discoveryFixture({ status: 403 }),
}), /HTTP 403$/);
await assert.rejects(fetchDiscovery(discoveryConfig, {
  env: preflightEnv, fetcher: discoveryFixture({ affected: 'topology', shortage: { sampled: true } }),
}), /sampled data/);

console.log('Verified independent monitoring and discovery, read-only Dynatrace preflight, bounded fair delivery, guarded restore, and per-workflow notification ordering.');
