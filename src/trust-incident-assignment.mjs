import assert from 'node:assert/strict';
import { hash, identifier, requireShape } from './release-state.mjs';
import { verifyIncidentDestinations, verifyIncidentRouteStates } from './trust-notification-status.mjs';
import { pathChecks } from './trust-vantages.mjs';

export const incidentResponseRequest = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const incidentSupportGroup = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

export function assignedTeamAcceptance(destinations, group) {
  return destinations.filter(receipt => !receipt.backup && receipt.group === group).map(receipt => receipt.acceptedAt).sort()[0] ?? null;
}

export function assignmentNotice(target, event, action) {
  return { kind: 'trust-incident-reassigned', target, id: event.id, workflow: event.workflow, name: event.name, at: action.at,
    recipients: [action.group.id], assignment: { request: action.request, group: action.group },
    ...(Object.hasOwn(action, 'noticeSequence') && { noticeSequence: action.noticeSequence }),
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

export function verifyIncidentActions(payload, scope) {
  const target = scope.selected.targetId;
  assert.ok(Array.isArray(payload.actions), 'Invalid incident response records');
  const openedAt = payload.events[0].at;
  const latest = payload.events.at(-1);
  const requests = new Set();
  let acknowledged = false;
  for (const action of payload.actions) {
    assert.match(action.request, incidentResponseRequest, 'Invalid incident response request identifier');
    assert.ok(!requests.has(action.request), 'Repeated incident response request');
    requests.add(action.request);
    assert.match(action.actor, identifier, 'Invalid incident response actor');
    const at = Date.parse(action.at);
    assert.ok(Number.isFinite(at) && new Date(at).toISOString() === action.at && action.at >= openedAt && action.at <= payload.at,
      'Incident response is outside the signed incident timeline');
    if (action.type === 'reassigned') continue;
    requireShape(action, ['type', 'request', 'actor', 'at', 'note']);
    if (action.type === 'acknowledged') {
      assert.ok(!acknowledged && action.note === '' && (latest.open || action.at <= latest.at), 'Invalid incident acknowledgment');
      acknowledged = true;
    } else {
      assert.equal(action.type, 'mitigation', 'Unknown incident response type');
      assert.ok(typeof action.note === 'string' && action.note.trim() && action.note === action.note.trim() && action.note.length <= 1600,
        'Missing or invalid incident mitigation reason');
    }
  }
  const assignments = payload.actions.filter(action => action.type === 'reassigned');
  const superseded = (payload.deliveries ?? []).filter(delivery => Object.hasOwn(delivery, 'supersededBy'));
  const handoffs = (payload.deliveries ?? []).filter(delivery => delivery.kind === 'trust-incident-reassigned');
  if (!assignments.length && !superseded.length && !handoffs.length) return [];
  const events = new Map(payload.events.filter(event => event.open).map(event => [hash(event), event]));
  const deliveries = new Map(payload.deliveries?.map(delivery => [delivery.id, delivery]));
  const notices = new Set();
  const verified = [];
  let prior = null;
  for (const action of assignments) {
    requireShape(action, ['type', 'request', 'actor', 'at', 'note', 'group', 'previousAssignment', 'fromGroups', 'incidentStateSha256',
      ...(Object.hasOwn(action, 'noticeSequence') ? ['noticeSequence'] : [])]);
    requireShape(action.group, ['id', 'name']);
    assert.match(action.group.id, incidentSupportGroup);
    assert.ok(typeof action.group.name === 'string' && action.group.name.trim() && action.group.name.length <= 160,
      'Invalid incident response team');
    assert.ok(typeof action.note === 'string' && action.note.trim() && action.note.length <= 1600, 'Missing incident assignment reason');
    assert.equal(action.previousAssignment, prior?.request ?? null, 'Incident assignment history is discontinuous');
    const event = events.get(action.incidentStateSha256);
    assert.ok(event && event.at <= action.at &&
      (!prior || prior.at <= action.at) && (latest.open || action.at <= latest.at),
    'Incident assignment is outside the open incident timeline');
    const originalGroups = prior ? [prior.group.id] : event.recipients;
    assert.deepEqual(action.fromGroups, originalGroups, 'Incident assignment differs from the previous response groups');
    assert.ok(originalGroups.length !== 1 || originalGroups[0] !== action.group.id, 'Incident is already assigned to that team');
    const message = assignmentNotice(target, event, action);
    const id = hash(message);
    const delivery = deliveries.get(id);
    assert.equal(delivery?.kind, 'trust-incident-reassigned', 'Missing matching incident assignment notification');
    verifyIncidentDestinations(delivery, message, payload.at, scope);
    verifyIncidentRouteStates(delivery, message, payload.at);
    const acceptedDestinations = delivery.acceptedDestinations ?? [];
    const assignedTeamAcceptedAt = assignedTeamAcceptance(acceptedDestinations, action.group.id);
    verified.push({ actor: action.actor, at: action.at, group: action.group, fromGroups: action.fromGroups, notification: {
      id, attempts: delivery.attempts, confirmedAt: delivery.confirmedAt ?? null, assignedTeamAcceptedAt,
      ...(delivery.supersededBy && { supersededBy: delivery.supersededBy }), acceptedDestinations, routes: delivery.routeStates ?? [],
    } });
    notices.add(id);
    prior = action;
  }
  assert.ok(handoffs.length === notices.size && handoffs.every(delivery => notices.has(delivery.id)),
    'Incident assignment notification has no matching response action');
  const order = new Map(payload.deliveries.map((delivery, index) => [delivery.id, index]));
  for (const delivery of superseded) {
    assert.ok(notices.has(delivery.supersededBy) && order.get(delivery.id) < order.get(delivery.supersededBy),
      'Superseded incident delivery does not point to a later assignment');
  }
  if (!latest.open) assert.ok(assignments.every(action => latest.recipients.includes(action.group.id)),
    'Incident recovery omitted a response group from the assignment history');
  return verified;
}
