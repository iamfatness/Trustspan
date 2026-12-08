import assert from 'node:assert/strict';
import { hash, identifier, sha256 } from './release-state.mjs';

const routeName = /^[a-z0-9][a-z0-9-]{0,49}$/;
const incidentKinds = new Set(['trust-incident-opened', 'trust-incident-updated', 'trust-incident-recovered', 'trust-incident-reassigned']);
const routeKinds = ['slack', 'teams', 'webhook'];

export const isIncidentNotice = kind => incidentKinds.has(kind);
export const incidentBackupRouteId = (type, route) => type + ':incident-backup:' + route;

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
    const routes = destinations.map(route => ({ ...route, deliveryId: hash({ event, destination: route.id }) }));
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

  forEvent(event) {
    return this.db.prepare(`
      SELECT route.kind,route.name,route.attempts,route.last_attempt AS lastAttemptAt,receipt.sent_at AS deliveredAt,
        CASE WHEN receipt.sent_at IS NOT NULL THEN 'delivered' ELSE route.state END AS status
      FROM trust_notification_routes route
      LEFT JOIN trust_notification_deliveries receipt ON receipt.id=route.delivery_id
      WHERE route.event_id=? ORDER BY route.rowid
    `).all(event);
  }
}
