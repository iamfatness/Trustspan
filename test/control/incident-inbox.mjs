import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { hash } from '../../src/release-state.mjs';
import { incidentSignals } from '../../src/trust-incident-relationships.mjs';

const db = new DatabaseSync(':memory:');
const targetIds = ['external', 'windows', 'kubernetes', 'restricted'];
const targets = new Map(targetIds.map(target => [target, { selected: { targetSha256: hash(target) } }]));
try {
  const trust = new TrustOperations(db, targets);
  const incident = db.prepare('INSERT INTO trust_incidents VALUES(?,?,?)');
  const workflow = db.prepare('INSERT INTO trust_workflows VALUES(?,?,?)');
  const response = db.prepare('INSERT INTO trust_incident_actions VALUES(?,?,?,?)');
  const support = { id: 'payments', name: 'Payments Support' };
  const putIncident = (target, workflowId, status, at, group = support) => {
    const scope = hash(target);
    const id = hash({ target, workflowId });
    const open = status !== 'recovered';
    workflow.run(scope, workflowId, JSON.stringify({ successCriterion: 'Complete the enrolled operation' }));
    incident.run(scope, workflowId, JSON.stringify({ id, workflow: workflowId, name: workflowId, at, open,
      recipients: [group.id], findings: open ? [{ status, supportGroup: group }] : [] }));
    return { scope, id };
  };

  trust.transaction(() => {
    for (let index = 0; index < 20_000; index++) {
      const target = targetIds[index % 3];
      putIncident(target, 'workflow-' + index, index % 7 ? 'unverified' : 'recovered', '2026-11-30T14:00:00.000Z');
    }
    const { scope, id } = putIncident('external', 'checkout-prod', 'failed', '2026-11-29T14:00:00.000Z');
    response.run(scope, id, 'ack', JSON.stringify({ type: 'acknowledged' }));
    putIncident('restricted', 'checkout-restricted', 'failed', '2026-11-30T15:00:00.000Z');
  });

  const accessible = targetIds.slice(0, 3);
  const read = (filters = {}) => trust.incidentInbox(accessible, { target: '', state: 'open', owner: '', search: '', offset: 0, ...filters });
  const started = performance.now();
  const first = read();
  const next = read({ offset: first.next });
  assert.equal(first.incidents.length, 25);
  assert.equal(first.next, 25);
  assert.equal(first.incidents[0].workflow, 'checkout-prod', 'Confirmed failure sorts ahead of newer coverage gaps');
  assert.equal(first.incidents[0].acknowledged, true);
  assert.equal(first.incidents[0].successCriterion, 'Complete the enrolled operation');
  assert.equal(next.incidents.length, 25);
  assert.ok(!next.incidents.some(row => first.incidents.some(previous => row.id === previous.id)));
  assert.deepEqual(read({ search: 'CHECKOUT', owner: 'payments support' }).incidents.map(row => row.workflow), ['checkout-prod']);
  assert.deepEqual(read({ search: 'checkout', target: 'windows' }).incidents, []);
  assert.ok(read({ state: 'recovered', owner: 'payments' }).incidents.every(row => row.priority === 'recovered'));
  assert.throws(() => read({ target: 'restricted' }), /accessible target/);
  assert.throws(() => read({ offset: -1 }), /Invalid incident inbox filters/);
  const burst = ['checkout-prod', 'invoice-prod', 'returns-prod', 'login-prod'];
  const sharedAsset = hash('signed credential');
  const sharedIssuer = hash('authorization provider');
  const register = (target, workflowId, reason, issuer = sharedIssuer) => {
    const incidentId = hash({ target, workflowId });
    const checked = { status: 'broken', decisions: [{ status: 'denied', decision: {
      purpose: 'operation', issuerSha256: issuer, credentialSha256: sharedAsset, reason, profile: 'delegated-action',
    } }] };
    trust.relationships.replace(hash(target), { id: incidentId, workflow: workflowId }, incidentSignals([checked]));
    return incidentId;
  };
  for (const id of burst.slice(1)) putIncident('external', id, 'failed', '2026-11-30T15:00:00.000Z');
  const original = register('external', burst[0], 'revoked');
  register('external', burst[1], 'revoked');
  register('external', burst[2], 'scope-denied');
  register('external', burst[3], 'revoked', hash('different issuer'));
  register('restricted', 'checkout-restricted', 'revoked');
  const pool = trust.relationships.related(hash('external'), original);
  assert.deepEqual(pool.matches.map(match => [match.workflow, match.confidence]), [
    ['invoice-prod', 'confirmed'], ['login-prod', 'suspected'], ['returns-prod', 'suspected'],
  ]);
  assert.equal(pool.matches[0].reason, 'revoked');
  const grouped = read({ target: 'external', search: '-prod' }).incidents.filter(item => item.sharedCause);
  assert.deepEqual(grouped.map(item => item.workflow).sort(), ['checkout-prod', 'invoice-prod']);
  assert.ok(grouped.every(item => item.sharedCause.cause === pool.matches[0].cause));
  assert.deepEqual(incidentSignals([{ status: 'unverified', identitySha256: sharedAsset }]), []);
  assert.deepEqual(incidentSignals([{ status: 'broken', decisions: [{ status: 'rejected', decision: {
    purpose: 'retirement', issuerSha256: sharedIssuer, credentialSha256: sharedAsset, reason: 'revoked', profile: 'delegated-action',
  } }] }]), []);
  db.prepare("UPDATE trust_incidents SET document=json_set(document,'$.open',json('false')) WHERE scope=? AND workflow=?")
    .run(hash('external'), 'invoice-prod');
  assert.ok(trust.relationships.related(hash('external'), original).matches.every(match => match.confidence === 'suspected'));

  const queuedAt = Date.parse('2026-11-30T14:32:00Z');
  const queuedId = hash('triage-notification');
  db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
    .run(queuedId, hash('external'), queuedAt, JSON.stringify({ workflow: 'checkout-prod', name: 'Checkout',
      kind: 'trust-incident-opened', recipients: [support.id], findings: [] }));
  const failed = () => db.prepare('SELECT reason FROM trust_notification_failures WHERE id=?').get(queuedId)?.reason;
  await trust.deliver('external', {}, fetch, queuedAt);
  assert.equal(failed(), 'unrouted');
  const calls = [];
  const receiver = async (url, options) => {
    calls.push(options.headers['idempotency-key']);
    return new Response(null, { status: calls.length === 1 ? 503 : 204 });
  };
  const routes = { webhook: { url: 'https://notifications.example/fixture' } };
  await trust.deliver('external', routes, receiver, queuedAt + 30_000);
  assert.equal(failed(), 'retrying');
  await trust.deliver('external', routes, receiver, queuedAt + 90_000);
  await trust.deliver('external', routes, receiver, queuedAt + 180_000);
  assert.equal(failed(), undefined);
  assert.equal(calls.length, 2);
  assert.equal(calls[0], calls[1]);
  assert.ok(db.prepare('SELECT sent_at FROM trust_notifications WHERE id=?').get(queuedId).sent_at);

  const newTeam = { id: 'checkout-operations', name: 'Checkout operations' };
  const subject = putIncident('external', 'handoff', 'broken', '2026-11-30T14:30:00.000Z');
  const handoffWorkflow = { id: 'handoff', entry: { ci: { support } }, paths: [{ to: { ci: { support: newTeam } } }] };
  db.prepare('UPDATE trust_workflows SET document=? WHERE scope=? AND id=?').run(JSON.stringify(handoffWorkflow), subject.scope, 'handoff');
  const open = JSON.parse(db.prepare('SELECT document FROM trust_incidents WHERE scope=? AND workflow=?').get(subject.scope, 'handoff').document);
  db.prepare('INSERT INTO trust_incident_events VALUES (?,?,?)').run(subject.scope, 'handoff', JSON.stringify(open));
  const oldNotice = { ...open, target: 'external', kind: 'trust-incident-opened' };
  db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
    .run(hash(oldNotice), subject.scope, queuedAt, JSON.stringify(oldNotice));
  const handoff = { incident: subject.id, request: randomUUID(), type: 'reassigned', note: 'Checkout operations is investigating.',
    group: newTeam.id, previousAssignment: null };
  trust.respond('external', 'handoff', 'operator', handoff, queuedAt + 1);
  const accepted = [];
  await trust.deliver('external', { routes: [{ id: 'new-team', group: newTeam.id, type: 'webhook', url: 'https://notifications.example/new' }] },
    async (url, options) => {
      accepted.push(JSON.parse(options.body));
      return new Response(null, { status: 204 });
    }, queuedAt + 1);
  assert.equal(accepted.length, 1);
  assert.equal(accepted[0].kind, 'trust-incident-reassigned');
  assert.deepEqual(accepted[0].recipients, [newTeam.id]);
  const records = trust.incident('external', 'handoff', subject.id);
  assert.equal(records.deliveries[0].supersededBy, records.deliveries[1].id);
  assert.equal(records.deliveries[0].attempts, 0);
  assert.equal(records.deliveries[0].deliveredAt, null);
  assert.ok(records.deliveries[1].confirmedAt);
  console.log('Incident inbox verified target access, filtering, and bounded pages across 20,000 synthetic workflows in ' +
    Math.round(performance.now() - started) + ' ms (in-process SQLite query checks).');
} finally {
  db.close();
}
