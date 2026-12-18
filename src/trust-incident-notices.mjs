import assert from 'node:assert/strict';
import { hash } from './release-state.mjs';
import { assignmentNotice } from './trust-incident-assignment.mjs';
import { isIncidentNotice } from './trust-notification-status.mjs';

export function incidentStateNotice(target, kind, event) {
  const { noticeRecipients, ...snapshot } = event;
  return { kind, target, ...snapshot, ...(noticeRecipients && { recipients: noticeRecipients }) };
}

export function verifyIncidentNoticeSequence(payload, scope) {
  const target = scope.selected.targetId;
  const deliveries = (payload.deliveries ?? []).filter(delivery => isIncidentNotice(delivery.kind));
  const expected = new Map();
  const events = new Map(payload.events.filter(event => event.open).map(event => [hash(event), event]));
  const register = notice => {
    const { noticeSequence } = notice;
    assert.ok(Number.isSafeInteger(noticeSequence) && noticeSequence > 0, 'Invalid incident notice sequence');
    assert.ok(!expected.has(noticeSequence), 'Repeated incident notice sequence');
    expected.set(noticeSequence, notice);
  };
  for (const [index, event] of payload.events.entries()) {
    if (Object.hasOwn(event, 'noticeRecipients')) {
      assert.ok(Object.hasOwn(event, 'noticeSequence') && index > 0 && event.open &&
        Array.isArray(event.noticeRecipients) && event.noticeRecipients.length === 1 &&
        event.recipients.includes(event.noticeRecipients[0]), 'Invalid recipient for a sequenced incident update');
    }
    if (!Object.hasOwn(event, 'noticeSequence')) continue;
    const kind = index === 0 ? 'trust-incident-opened' : event.open ? 'trust-incident-updated' : 'trust-incident-recovered';
    register(incidentStateNotice(target, kind, event));
  }
  for (const action of payload.actions) {
    if (action.type !== 'reassigned' || !Object.hasOwn(action, 'noticeSequence')) continue;
    const event = events.get(action.incidentStateSha256);
    assert.ok(event, 'Sequenced incident assignment is missing its checkpoint');
    register(assignmentNotice(target, event, action));
  }
  if (!expected.size && !deliveries.some(delivery => Object.hasOwn(delivery, 'noticeSequence'))) return undefined;

  assert.equal(new Set(deliveries.map(delivery => delivery.id)).size, deliveries.length, 'Incident has repeated delivery evidence');
  let firstRecorded = null;
  let previousAt = '';
  for (const [index, delivery] of deliveries.entries()) {
    const sequence = index + 1;
    if (!Object.hasOwn(delivery, 'noticeSequence')) {
      assert.ok(firstRecorded === null && !expected.has(sequence), 'Sequenced incident history is incomplete');
      continue;
    }
    assert.equal(delivery.noticeSequence, sequence, 'Incident notices are missing or out of sequence');
    const notice = expected.get(sequence);
    assert.ok(notice && notice.kind === delivery.kind && hash(notice) === delivery.id, 'Incident sequence differs from the signed notice');
    assert.ok(notice.at >= previousAt, 'Sequenced incident notices are out of time order');
    expected.delete(sequence);
    firstRecorded ??= sequence;
    previousAt = notice.at;
  }
  assert.equal(expected.size, 0, 'Signed incident notice is missing its sequenced delivery');
  return { firstRecorded, lastRecorded: deliveries.length, legacyNotices: firstRecorded - 1 };
}
