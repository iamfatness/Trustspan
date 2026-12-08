import assert from 'node:assert/strict';
import { hash, identifier, requireShape } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';

export const incidentResponseRequest = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const incidentSupportGroup = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

export function assignmentNotice(target, event, action) {
  return { kind: 'trust-incident-reassigned', target, id: event.id, workflow: event.workflow, name: event.name, at: action.at,
    recipients: [action.group.id], assignment: { request: action.request, group: action.group },
    findings: [{ from: 'Incident response', to: action.group.name, status: 'reassigned' }] };
}

export function verifyOpeningOwnership(event, checkpoint) {
  if (!checkpoint || !event.findings?.length) return [];
  const paths = new Map(checkpoint.paths.map(item => [item.path.id, item]));
  const owners = [];
  for (const finding of event.findings) {
    const path = paths.get(finding.path);
    const vantage = finding.vantage ?? null;
    assert.ok(path && pathChecks(path).some(check => (check.vantage ?? null) === vantage && check.status === finding.status),
      'Incident finding differs from the signed opening path or observer');
    if (typeof path.owner?.id !== 'string' || !path.owner.id) continue;
    assert.equal(finding.supportGroup?.id, path.owner.id, 'Incident finding support group differs from signed opening health');
    owners.push({ path: finding.path, vantage, group: path.owner, source: path.ownerSource ?? null });
  }
  if (owners.length === event.findings.length) {
    assert.deepEqual(event.recipients, [...new Set(owners.map(item => item.group.id))].sort(),
      'Incident opening recipients differ from the verified support groups');
  }
  return owners;
}

export function verifyIncidentAssignments(payload, target) {
  const assignments = payload.actions.filter(action => action.type === 'reassigned');
  const superseded = (payload.deliveries ?? []).filter(delivery => Object.hasOwn(delivery, 'supersededBy'));
  if (!assignments.length && !superseded.length) return [];
  const events = new Map(payload.events.filter(event => event.open).map(event => [hash(event), event]));
  const deliveries = new Map(payload.deliveries?.map(delivery => [delivery.id, delivery]));
  const latest = payload.events.at(-1);
  const requests = new Set();
  const notices = new Set();
  let prior = null;
  for (const action of assignments) {
    requireShape(action, ['type', 'request', 'actor', 'at', 'note', 'group', 'previousAssignment', 'fromGroups', 'incidentStateSha256']);
    requireShape(action.group, ['id', 'name']);
    assert.match(action.group.id, incidentSupportGroup);
    assert.ok(typeof action.group.name === 'string' && action.group.name.trim() && action.group.name.length <= 160,
      'Invalid incident response team');
    assert.match(action.request, incidentResponseRequest);
    assert.match(action.actor, identifier);
    assert.ok(!requests.has(action.request), 'Repeated incident assignment request');
    requests.add(action.request);
    assert.ok(typeof action.note === 'string' && action.note.trim() && action.note.length <= 1600, 'Missing incident assignment reason');
    assert.equal(action.previousAssignment, prior?.request ?? null, 'Incident assignment history is discontinuous');
    const event = events.get(action.incidentStateSha256);
    assert.ok(event && Number.isFinite(Date.parse(action.at)) && event.at <= action.at && action.at <= payload.at &&
      (!prior || prior.at <= action.at) && (latest.open || action.at <= latest.at),
    'Incident assignment is outside the open incident timeline');
    const originalGroups = prior ? [prior.group.id] : event.recipients;
    assert.deepEqual(action.fromGroups, originalGroups, 'Incident assignment differs from the previous response groups');
    assert.ok(originalGroups.length !== 1 || originalGroups[0] !== action.group.id, 'Incident is already assigned to that team');
    const notification = hash(assignmentNotice(target, event, action));
    assert.equal(deliveries.get(notification)?.kind, 'trust-incident-reassigned', 'Missing matching incident assignment notification');
    notices.add(notification);
    prior = action;
  }
  const order = new Map(payload.deliveries.map((delivery, index) => [delivery.id, index]));
  for (const delivery of superseded) {
    assert.ok(notices.has(delivery.supersededBy) && order.get(delivery.id) < order.get(delivery.supersededBy),
      'Superseded incident delivery does not point to a later assignment');
  }
  if (!latest.open) assert.ok(assignments.every(action => latest.recipients.includes(action.group.id)),
    'Incident recovery omitted a response group from the assignment history');
  return assignments.map(({ actor, at, group, fromGroups }) => ({ actor, at, group, fromGroups }));
}
