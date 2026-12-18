import assert from 'node:assert/strict';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

export const integrationChangeKind = 'trust-integration-change';
export const integrationHistoryKind = 'trust-integration-history';
export const integrationHistoryLimit = 50;
const configurationFields = ['dynatrace', 'entry', 'incidentOrigin', 'notifications', 'refreshSeconds', 'serviceNow'];
const credentialSlot = /^(?:(?:dynatrace|serviceNow)(?:Token|ClientId|ClientSecret)|route:[a-z0-9-]{1,50})$/;
const isTimestamp = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value;

export function integrationChangeFields(before, config, originalCredentials, credentials) {
  const changedConfiguration = configurationFields.filter(field => hash({ value: before?.[field] ?? null }) !==
    hash({ value: config[field] ?? null }));
  const slots = new Set([...Object.keys(originalCredentials), ...Object.keys(credentials)]);
  const changedCredentials = [...slots].filter(slot => originalCredentials[slot] !== credentials[slot]).sort();
  return { changedConfiguration, changedCredentials };
}

export function verifyIntegrationHistory(report, scope) {
  requireShape(report, ['schemaVersion', 'kind', 'targetSha256', 'at', 'currentRevision', 'olderHistoryUnknown', 'changes']);
  const { at, currentRevision, olderHistoryUnknown, changes } = report;
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.kind, integrationHistoryKind);
  assert.equal(report.targetSha256, scope.selected.targetSha256, 'Integration history belongs to another target');
  assert.ok(isTimestamp(at) && typeof olderHistoryUnknown === 'boolean');
  if (currentRevision !== null) assert.match(currentRevision, sha256);
  assert.ok(Array.isArray(changes) && changes.length <= integrationHistoryLimit);
  const history = changes.map(document => {
    const { payload } = openSignedEnvelope(document, integrationChangeKind, [scope.coordinator]);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'at', 'actor', 'priorRevision', 'revision',
      'changedConfiguration', 'changedCredentials']);
    assert.equal(payload.schemaVersion, 1);
    assert.equal(payload.targetSha256, report.targetSha256);
    assert.ok(isTimestamp(payload.at) && payload.at <= at, 'Integration change is outside the report timeframe');
    assert.match(payload.actor, identifier);
    if (payload.priorRevision !== null) assert.match(payload.priorRevision, sha256);
    assert.match(payload.revision, sha256);
    assert.notEqual(payload.revision, payload.priorRevision, 'Integration revision must advance');
    for (const [fields, valid] of [[payload.changedConfiguration, field => configurationFields.includes(field)],
      [payload.changedCredentials, field => credentialSlot.test(field)]]) {
      assert.ok(Array.isArray(fields) && fields.every(field => typeof field === 'string' && valid(field)),
        'Unknown integration change field');
      assert.deepEqual(fields, [...new Set(fields)].sort(), 'Integration change fields must be ordered and distinct');
    }
    return { ...payload, evidenceSha256: hash(document) };
  });
  for (let index = 1; index < history.length; index++) {
    assert.equal(history[index].priorRevision, history[index - 1].revision, 'Integration history has a missing or reordered change');
    assert.ok(history[index].at >= history[index - 1].at, 'Integration change timestamps are out of order');
  }
  if (history.length) assert.equal(history.at(-1).revision, currentRevision, 'Integration history does not reach the active revision');
  assert.equal(olderHistoryUnknown, (history[0] ? history[0].priorRevision : currentRevision) !== null);
  return { ...report, changes: history };
}
