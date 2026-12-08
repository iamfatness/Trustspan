import assert from 'node:assert/strict';
import { identifier, requireShape, sha256 } from './release-state.mjs';

export const incidentWindowKind = 'workflow-incident-window';
export const incidentWindowLimit = 250;
const isoTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;

export function validateIncidentWindow({ monitoringSince, from, to, at }) {
  assert.ok([monitoringSince, from, to, at].every(isoTime) && monitoringSince <= from && from < to && to <= at,
    'Select a completed UTC incident window within the current monitoring session');
}

export function verifyIncidentWindow(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'policy', 'monitoringSince', 'from', 'to', 'at', 'incidents']);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Incident window belongs to another target');
  assert.match(payload.workflow, identifier);
  assert.match(payload.version, sha256);
  assert.match(payload.policy, sha256);
  validateIncidentWindow(payload);
  const { from, to, incidents } = payload;
  assert.ok(Array.isArray(incidents) && incidents.length <= incidentWindowLimit, 'Invalid signed incident window size');
  const seen = new Set();
  let previous = '';
  for (const incident of incidents) {
    const { id, openedAt, closedAt } = incident;
    requireShape(incident, ['id', 'openedAt', 'closedAt']);
    assert.match(id, sha256);
    assert.ok(!seen.has(id), 'Incident window repeats a recorded incident');
    assert.ok(isoTime(openedAt) && openedAt >= from && openedAt < to && openedAt + id > previous,
      'Recorded incident opens outside the window or its order changed');
    assert.ok(closedAt === null || (isoTime(closedAt) && closedAt >= openedAt && closedAt <= to),
      'Recorded incident closes outside the window');
    seen.add(id);
    previous = openedAt + id;
  }
  return payload;
}
