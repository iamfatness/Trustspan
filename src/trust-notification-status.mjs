import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

const routeName = /^[a-z0-9][a-z0-9-]{0,49}$/;
const configuredRouteName = /^[a-z0-9-]{1,50}$/;
const incidentKinds = new Set(['trust-incident-opened', 'trust-incident-updated', 'trust-incident-recovered', 'trust-incident-reassigned']);
const routeKinds = ['slack', 'teams', 'webhook'];
const routeStates = ['confirmation-missing', 'delivered', 'destination-rejected', 'route-removed', 'route-unavailable', 'sending'];
const receiverReceiptKind = 'trust-webhook-acceptance';
const validDestinationTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value;

export const notificationHealthKind = 'trust-notification-health';
const queueCounts = ['pending', 'queued', 'retrying', 'unrouted', 'held'];

export function verifyNotificationHealth(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'at', 'routing', 'backlog',
    ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : [])]);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.kind, notificationHealthKind);
  assert.match(payload.targetSha256, sha256);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Notification health belongs to another target');
  assert.ok(validDestinationTime(payload.at), 'Invalid notification health cutoff');
  assert.ok(['configured', 'not-configured', 'credentials-unavailable', 'reconcile-only'].includes(payload.routing),
    'Invalid notification routing status');
  if (payload.coordinatorBuild !== undefined) validateCoordinatorBuild(payload.coordinatorBuild);
  const { backlog } = payload;
  requireShape(backlog, [...queueCounts, 'oldestPendingAt']);
  for (const key of queueCounts) assert.ok(Number.isSafeInteger(backlog[key]) && backlog[key] >= 0, 'Invalid notification backlog count');
  const { pending, queued, retrying, unrouted, held, oldestPendingAt } = backlog;
  assert.equal(pending, queued + retrying + unrouted + held, 'Notification backlog counts do not add up');
  assert.ok(oldestPendingAt === null || pending > 0 && validDestinationTime(oldestPendingAt) && oldestPendingAt <= payload.at,
    'Invalid oldest pending notification time');
  return payload;
}

export const isIncidentNotice = kind => incidentKinds.has(kind);
export const isIncidentCheckpointNotice = kind => ['trust-incident-opened', 'trust-incident-recovered'].includes(kind);
export const isIncidentReceiptNotice = kind => isIncidentCheckpointNotice(kind) || kind === 'trust-incident-reassigned';
export const incidentBackupRouteId = (type, route) => type + ':incident-backup:' + route;

export function validateReceiverSigner(type, signer, scope) {
  assert.ok(type === 'webhook' && typeof signer === 'string' && sha256.test(signer),
    'Use an enrolled receiver signing key on a webhook destination');
  if (scope) {
    assert.ok(signer !== evidenceKeyId(scope.coordinator) && scope.trust.evidenceKeys.some(key => evidenceKeyId(key) === signer),
      'The receiver signing key must be independently enrolled on this target');
  }
}

export function receiverReceiptContext(scope, notificationSha256, deliveryId, endpointSha256) {
  return { schemaVersion: 1, kind: receiverReceiptKind, targetSha256: scope.selected.targetSha256,
    notificationSha256, deliveryId, endpointSha256 };
}

export function verifyReceiverReceipt(document, receiptSigner, context, from, to, scope) {
  validateReceiverSigner('webhook', receiptSigner, scope);
  const { signer, payload } = openSignedEnvelope(document, receiverReceiptKind, scope.trust.evidenceKeys);
  assert.equal(signer, receiptSigner, 'Webhook receipt was signed by a different receiver');
  const { receivedAt, ...binding } = payload;
  assert.deepEqual(binding, context, 'Webhook receipt belongs to a different target, notification, or destination');
  assert.ok(validDestinationTime(receivedAt) && from <= receivedAt && receivedAt <= to, 'Webhook receipt is outside the notification timeline');
}

export function parseReceiverReceipt(value) {
  assert.ok(typeof value === 'string' && value.length <= 4096 && /^[A-Za-z0-9_-]+$/.test(value),
    'Expected an encoded webhook acceptance receipt');
  return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
}

export function incidentDestinationFingerprint(value) {
  const url = new URL(value);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Expected an HTTPS notification destination');
  return hash({ httpsEndpoint: url.href });
}

export function validateIncidentDestination(destination, scope) {
  const requiresReceipt = Object.hasOwn(destination ?? {}, 'receiptSigner');
  requireShape(destination, ['route', 'type', 'endpointSha256', ...(requiresReceipt ? ['receiptSigner'] : [])]);
  assert.ok(typeof destination.route === 'string' && configuredRouteName.test(destination.route) && routeKinds.includes(destination.type),
    'Choose a named Slack, Teams, or webhook destination');
  assert.match(destination.endpointSha256, sha256, 'Supply the notification destination fingerprint');
  if (requiresReceipt) validateReceiverSigner(destination.type, destination.receiptSigner, scope);
}

export function verifyIncidentDestinations(delivery, event, exportedAt, scope) {
  if (delivery.acceptedDestinations === undefined) return;
  assert.ok(event && Array.isArray(delivery.acceptedDestinations) && delivery.acceptedDestinations.length > 0,
    'Destination receipts require an incident notice');
  const seen = new Set();
  for (const receipt of delivery.acceptedDestinations) {
    const { deliveryId, group, backup, attemptedAt, acceptedAt, receiverReceipt, ...destination } = receipt;
    validateIncidentDestination(destination);
    assert.equal(typeof backup, 'boolean');
    assert.ok(group === null || (typeof group === 'string' && group.length > 0 && event.recipients.includes(group)),
      'Destination support group differs from the incident recipients');
    if (backup) assert.equal(group, null);
    const destinationId = backup ? incidentBackupRouteId(destination.type, destination.route) : destination.type + ':' + destination.route;
    assert.equal(deliveryId, hash({ event: delivery.id, destination: destinationId }), 'Destination receipt belongs to another notification');
    assert.ok(!seen.has(deliveryId), 'Notification repeats a destination receipt');
    seen.add(deliveryId);
    assert.ok(validDestinationTime(attemptedAt) && validDestinationTime(acceptedAt) && event.at <= attemptedAt &&
      attemptedAt <= acceptedAt && acceptedAt <= (delivery.confirmedAt ?? exportedAt), 'Destination acceptance time is outside the incident notice');
    if (destination.receiptSigner) {
      verifyReceiverReceipt(receiverReceipt, destination.receiptSigner,
        receiverReceiptContext(scope, delivery.id, deliveryId, destination.endpointSha256), event.at, acceptedAt, scope);
    } else {
      assert.equal(receiverReceipt, undefined, 'A receiver receipt must identify its enrolled signer');
    }
  }
}

export function verifyIncidentRouteStates(delivery, event, exportedAt) {
  if (delivery.routeStates === undefined) return;
  assert.ok(Array.isArray(delivery.routeStates) && delivery.routeStates.length > 0, 'Incident route state must include an attempted destination');
  assert.ok(Number.isSafeInteger(delivery.attempts) && delivery.attempts > 0);
  const routes = new Map();
  const withinNotice = at => validDestinationTime(at) && event.at <= at && at <= exportedAt;
  for (const route of delivery.routeStates) {
    requireShape(route, ['deliveryId', 'kind', 'name', 'attempts', 'lastAttemptAt', 'deliveredAt', 'status']);
    const { deliveryId, kind, name, attempts, lastAttemptAt, deliveredAt, status } = route;
    assert.match(deliveryId, sha256);
    assert.ok(!routes.has(deliveryId), 'Incident repeats a route state');
    assert.ok(routeKinds.includes(kind) && routeStates.includes(status));
    if (name !== null) {
      assert.match(name, routeName);
      const primary = kind + ':' + name;
      const backup = incidentBackupRouteId(kind, name);
      assert.ok([primary, backup].some(destination => hash({ event: delivery.id, destination }) === deliveryId),
        'Incident route state is bound to another notification or destination');
    }
    assert.ok(Number.isSafeInteger(attempts) && attempts >= 0 && attempts <= delivery.attempts, 'Invalid incident route attempt count');
    assert.ok(status === 'delivered' || attempts > 0, 'An undelivered route must record an attempt');
    assert.ok(attempts > 0 ? withinNotice(lastAttemptAt) : lastAttemptAt === null, 'Invalid last attempt time for the incident route');
    assert.equal(status === 'delivered', deliveredAt !== null, 'Incident route state conflicts with delivery');
    if (deliveredAt !== null) {
      assert.ok(withinNotice(deliveredAt) && (lastAttemptAt === null || lastAttemptAt === deliveredAt), 'Invalid incident route delivery time');
      if (delivery.confirmedAt !== undefined) assert.ok(deliveredAt <= delivery.confirmedAt);
    }
    routes.set(deliveryId, route);
  }
  for (const receipt of delivery.acceptedDestinations ?? []) {
    const route = routes.get(receipt.deliveryId);
    assert.ok(route?.kind === receipt.type && (route.name === null || route.name === receipt.route) &&
      route.deliveredAt === receipt.attemptedAt, 'Incident route state differs from its acceptance receipt');
  }
}

export function validateIncidentBackup(routes = []) {
  const backups = routes.filter(route => {
    assert.ok(!Object.hasOwn(route, 'backup') || typeof route.backup === 'boolean', 'Choose whether the destination is an incident backup');
    return route.backup;
  });
  assert.ok(backups.length <= 1, 'Choose one incident backup destination per target');
  for (const route of backups) {
    assert.ok(typeof route.id === 'string' && routeName.test(route.id) && routeKinds.includes(route.type) && !route.group,
      'An incident backup destination applies to all support groups on its target');
  }
}

export function normalizeIncidentOrigin(value = '') {
  if (value === '') return '';
  const message = 'Enter the HTTPS console origin without credentials, a path, query, or fragment';
  assert.ok(typeof value === 'string' && value.length <= 512 && /^https:\/\/[^/?#\s\\]+\/?$/i.test(value), message);
  let url;
  try {
    url = new URL(value);
  } catch {
    assert.fail(message);
  }
  assert.ok(url.protocol === 'https:' && url.href === url.origin + '/', message);
  return url.origin;
}

export function notificationIncidentLink(origin, target, event) {
  if (!origin || !isIncidentNotice(event.kind) || !identifier.test(target) ||
    !identifier.test(event.workflow ?? '') || !sha256.test(event.id ?? '')) return '';
  const url = new URL('/incidents', origin);
  url.search = new URLSearchParams({ target, workflow: event.workflow, incident: event.id });
  return url.href;
}

export function recoverInterruptedNotificationAttempts(db, now) {
  const tables = db.prepare(`SELECT count(*) AS count FROM sqlite_schema WHERE type='table' AND name IN
    ('trust_notification_routes', 'trust_notifications', 'trust_notification_deliveries')`).get();
  if (tables.count !== 3) return;
  const interrupted = db.prepare(`
    UPDATE trust_notification_routes AS route SET state='confirmation-missing'
    WHERE state='sending'
      AND EXISTS (SELECT 1 FROM trust_notifications event WHERE event.id=route.event_id AND event.sent_at IS NULL)
      AND NOT EXISTS (SELECT 1 FROM trust_notification_deliveries receipt WHERE receipt.id=route.delivery_id)
    RETURNING event_id
  `).all();
  if (!interrupted.length) return;
  const eventIds = [...new Set(interrupted.map(row => row.event_id))];
  db.prepare(`UPDATE trust_notifications SET next_attempt=min(next_attempt, ?)
    WHERE id IN (SELECT value FROM json_each(?))`).run(now, JSON.stringify(eventIds));
}

export class TrustNotificationStatus {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_notification_routes (event_id TEXT NOT NULL, delivery_id TEXT NOT NULL,' +
      ' kind TEXT NOT NULL, name TEXT, attempts INTEGER NOT NULL, last_attempt TEXT, state TEXT NOT NULL,' +
      ' PRIMARY KEY(event_id,delivery_id));');
  }

  deliveries(event, destinations) {
    const routes = destinations.map(route => ({ ...route, deliveryId: hash({ event, destination: route.bindingKey ?? route.id }) }));
    this.db.prepare(`
      UPDATE trust_notification_routes SET state='route-removed'
      WHERE event_id=? AND delivery_id NOT IN (SELECT value FROM json_each(?))
        AND NOT EXISTS (SELECT 1 FROM trust_notification_deliveries receipt WHERE receipt.id=trust_notification_routes.delivery_id)
    `).run(event, JSON.stringify(routes.map(route => route.deliveryId)));
    return routes;
  }

  begin(event, { deliveryId, kind, name }, at) {
    const sent = Boolean(this.db.prepare('SELECT 1 FROM trust_notification_deliveries WHERE id=?').get(deliveryId));
    const publicName = typeof name === 'string' && routeName.test(name) ? name : null;
    this.db.prepare(`
      INSERT INTO trust_notification_routes VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(event_id,delivery_id) DO UPDATE SET
        attempts=trust_notification_routes.attempts+excluded.attempts,
        last_attempt=coalesce(excluded.last_attempt,trust_notification_routes.last_attempt),state=excluded.state
    `).run(event, deliveryId, kind, publicName, sent ? 0 : 1, sent ? null : at, sent ? 'delivered' : 'sending');
    return !sent;
  }

  failed(event, deliveryId, state) {
    this.db.prepare('UPDATE trust_notification_routes SET state=? WHERE event_id=? AND delivery_id=?').run(state, event, deliveryId);
  }

  accepted(destination, attemptedAt, acceptedAt, url, kind, { dispatchSha256, receiverReceipt, runtimeDispatchProof } = {}) {
    const { deliveryId, name, kind: type, group = null, backup = false, receiptSigner } = destination;
    const binding = isIncidentReceiptNotice(kind) && typeof name === 'string' && configuredRouteName.test(name) ? JSON.stringify({
      route: name, type, endpointSha256: incidentDestinationFingerprint(url), group, backup, acceptedAt,
      ...(receiverReceipt && { receiptSigner, receiverReceipt }),
    }) : dispatchSha256 ? JSON.stringify({
      endpointSha256: incidentDestinationFingerprint(url), group, acceptedAt, dispatchSha256,
    }) : runtimeDispatchProof ? JSON.stringify({
      endpointSha256: incidentDestinationFingerprint(url), group, acceptedAt, routeSha256: destination.routeSha256,
      dispatchProof: runtimeDispatchProof,
    }) : null;
    return this.db.prepare('INSERT OR IGNORE INTO trust_notification_deliveries (id,sent_at,binding) VALUES (?,?,?)')
      .run(deliveryId, attemptedAt, binding).changes;
  }

  acceptedForEvent(event) {
    return this.db.prepare(`
      SELECT r.delivery_id AS deliveryId, d.sent_at AS attemptedAt, d.binding
      FROM trust_notification_routes r JOIN trust_notification_deliveries d ON d.id=r.delivery_id
      WHERE r.event_id=? AND d.binding IS NOT NULL ORDER BY r.delivery_id
    `).all(event).map(({ binding, ...receipt }) => ({ ...JSON.parse(binding), ...receipt }));
  }

  forEvent(event, { includeDeliveryId = false } = {}) {
    const routes = this.db.prepare(`
      SELECT route.delivery_id AS deliveryId,route.kind,route.name,route.attempts,route.last_attempt AS lastAttemptAt,receipt.sent_at AS deliveredAt,
        CASE WHEN receipt.sent_at IS NOT NULL THEN 'delivered' ELSE route.state END AS status
      FROM trust_notification_routes route
      LEFT JOIN trust_notification_deliveries receipt ON receipt.id=route.delivery_id
      WHERE route.event_id=? ORDER BY route.rowid
    `).all(event);
    return includeDeliveryId ? routes : routes.map(({ deliveryId, ...route }) => route);
  }
}
