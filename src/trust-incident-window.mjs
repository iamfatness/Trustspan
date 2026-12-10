import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

export const incidentWindowKind = 'workflow-incident-window';
export const incidentWindowLimit = 250;
const isoTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;

export function validateIncidentWindow({ monitoringSince, from, to, at }) {
  assert.ok([monitoringSince, from, to, at].every(isoTime) && monitoringSince <= from && from < to && to <= at,
    'Select a completed UTC incident window within the current monitoring session');
}

export function incidentCheckpointDigest(event, check) {
  return hash({ event, check });
}

export function verifyIncidentWindowCheckpoints(record, incident) {
  assert.equal(record.openingCheckpointSha256, incidentCheckpointDigest(incident.events[0], incident.checks[0]),
    'Incident window opening checkpoint differs from the signed incident');
  const closed = record.closedAt !== null;
  assert.equal(record.closingCheckpointSha256,
    closed ? incidentCheckpointDigest(incident.events.at(-1), incident.checks.at(-1)) : null,
    'Incident window recovery checkpoint differs from the signed incident');
}

export function verifyIncidentWindow(payload, scope) {
  const hasCarryIn = Object.hasOwn(payload, 'includesCarryIn');
  const hasEarlierSessions = Object.hasOwn(payload, 'includesEarlierSessions');
  const hasCheckpoints = Object.hasOwn(payload, 'includesCheckpoints');
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'policy', 'monitoringSince', 'from', 'to', 'at', 'incidents',
    ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : []),
    ...(hasCarryIn ? ['includesCarryIn'] : []), ...(hasEarlierSessions ? ['includesEarlierSessions'] : []),
    ...(hasCheckpoints ? ['includesCheckpoints'] : [])]);
  assert.equal(payload.schemaVersion, 1, 'Unsupported incident window version');
  if (hasCheckpoints) assert.equal(payload.includesCheckpoints, true, 'Invalid incident window checkpoint claim');
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  if (hasCarryIn) assert.equal(payload.includesCarryIn, true, 'Invalid incident window carry-in claim');
  if (hasEarlierSessions) assert.ok(hasCarryIn && payload.includesEarlierSessions === true, 'Earlier session coverage requires carry-in');
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Incident window belongs to another target');
  assert.match(payload.workflow, identifier);
  assert.match(payload.version, sha256);
  assert.match(payload.policy, sha256);
  validateIncidentWindow(payload);
  const { from, to, incidents } = payload;
  const earliest = hasEarlierSessions ? '' : hasCarryIn ? payload.monitoringSince : from;
  assert.ok(Array.isArray(incidents) && incidents.length <= incidentWindowLimit, 'Invalid signed incident window size');
  const seen = new Set();
  let previous = '';
  for (const incident of incidents) {
    const { id, openedAt, closedAt } = incident;
    requireShape(incident, ['id', 'openedAt', 'closedAt',
      ...(hasCheckpoints ? ['openingCheckpointSha256', 'closingCheckpointSha256'] : [])]);
    assert.match(id, sha256);
    assert.ok(!seen.has(id), 'Incident window repeats a recorded incident');
    assert.ok(isoTime(openedAt) && openedAt >= earliest && openedAt < to && openedAt + id > previous,
      'Recorded incident opens outside the window or its order changed');
    assert.ok(closedAt === null || (isoTime(closedAt) && closedAt >= openedAt && closedAt <= to),
      'Recorded incident closes outside the window');
    if (hasCheckpoints) {
      assert.match(incident.openingCheckpointSha256, sha256);
      if (closedAt === null) assert.equal(incident.closingCheckpointSha256, null, 'Open incidents have no recovery checkpoint');
      else assert.match(incident.closingCheckpointSha256, sha256);
    }
    if (openedAt < from) assert.ok(closedAt === null || closedAt > from, 'Carry-in incident must be open after the window starts');
    seen.add(id);
    previous = openedAt + id;
  }
  return payload;
}
