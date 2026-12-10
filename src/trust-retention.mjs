import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { fileDigest, verifyBackupCapture, verifySnapshot } from './release-backup.mjs';
import { loadConfig } from './release-config.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { isIncidentNotice } from './trust-notification-status.mjs';

const observationSources = {
  'workflow-checks': ['trust_checks', 'observed_at'],
  'application-outcomes': ['trust_outcomes', 'observed_at'],
  'verifier-decisions': ['trust_verifier_events', 'observed_at'],
  'consumer-observations': ['trust_consumer_observations', 'observed_at'],
  'runtime-events': ['trust_runtime_events', 'received_at'],
  'runtime-batches': ['trust_runtime_batches', 'received_at'],
  'incident-events': ['trust_incident_events', null],
  'incident-checkpoints': ['trust_incident_checks', null],
  'incident-actions': ['trust_incident_actions', null],
};
const waveScope = 'JOIN trust_rollout_members member ON member.release_id=evidence.release_id ' +
  'JOIN trust_rollouts rollout ON rollout.id=member.rollout_id';
const decisionSources = {
  ...observationSources,
  'rollout-promotion-decisions': ['trust_wave_decisions', null, waveScope],
  'rollout-dispatch-decisions': ['trust_wave_dispatches', null, waveScope],
  'rollout-completions': ['trust_rollout_completions', 'at', 'JOIN trust_rollouts rollout ON rollout.id=evidence.id'],
  'advisory-decisions': ['trust_risk_decisions', null],
};
const sources = {
  ...decisionSources,
  'graph-settings': ['trust_graph_settings', null],
  'graph-latest-snapshots': ['trust_graph_source', 'observed_at', null, 'latest'],
  'graph-complete-snapshots': ['trust_graph_source', null, null, 'complete'],
};
const dispatchHoldSources = { ...sources, 'rollout-dispatch-holds': ['trust_wave_dispatch_holds', 'at', waveScope] };
const completionHoldSources = { ...dispatchHoldSources,
  'rollout-completion-holds': ['trust_rollout_completion_holds', 'at', 'JOIN trust_rollouts rollout ON rollout.id=evidence.rollout_id'] };
const incidentDeliverySources = { ...completionHoldSources,
  'incident-notifications': ['trust_notifications', null],
  'incident-delivery-bindings': ['trust_notification_deliveries', 'sent_at', null, 'binding'] };
const promotionHoldSources = { ...incidentDeliverySources,
  'rollout-promotion-holds': ['trust_wave_promotion_holds', 'at', waveScope] };
const profileSources = new Map([[undefined, observationSources], [2, decisionSources], [3, sources], [4, sources],
  [5, dispatchHoldSources], [6, dispatchHoldSources], [7, completionHoldSources], [8, completionHoldSources],
  [9, incidentDeliverySources], [10, incidentDeliverySources], [11, promotionHoldSources], [12, promotionHoldSources]]);
const workflowFilters = {
  'incident-checkpoints': "evidence.event IN (SELECT incident_hash(document) FROM trust_incident_events WHERE scope=:scope AND workflow=:workflow)",
  'incident-actions': "evidence.incident IN (SELECT json_extract(document,'$.id') FROM trust_incident_events WHERE scope=:scope AND workflow=:workflow)",
  'advisory-decisions': "json_extract(evidence.document,'$.recommendation.workflow')=:workflow",
};
const date = value => new Date(value).toISOString();
const validTime = value => Number.isFinite(Date.parse(value)) && value === date(Date.parse(value));
const safeCount = value => Number.isSafeInteger(value) && value >= 0;

function noSidecars(snapshot) {
  for (const suffix of ['-wal', '-journal']) {
    assert.ok(!statSync(snapshot + suffix, { throwIfNoEntry: false })?.size, 'Use the standalone snapshot produced by the backup command');
  }
}

function evidenceScope(name, join, workflow) {
  if (name === 'incident-delivery-bindings') {
    const workflowClause = workflow === undefined ? '' : " AND json_extract(notice.document,'$.workflow')=:workflow";
    return "evidence.id IN (SELECT route.delivery_id FROM trust_notifications notice " +
      "JOIN trust_notification_routes route ON route.event_id=notice.id " +
      "WHERE notice.scope=:scope AND incident_notice(json_extract(notice.document,'$.kind'))" + workflowClause + ')';
  }
  const scope = (join ? 'rollout' : 'evidence') + '.scope=:scope';
  if (name === 'incident-notifications') {
    const workflowClause = workflow === undefined ? '' : " AND json_extract(evidence.document,'$.workflow')=:workflow";
    return scope + " AND incident_notice(json_extract(evidence.document,'$.kind'))" + workflowClause;
  }
  return scope + (workflow === undefined ? '' : ' AND ' + (workflowFilters[name] ??
    (join ? "json_extract(rollout.document,'$.workflowId')=:workflow" : 'evidence.workflow=:workflow')));
}

async function countSnapshotEvidence({ snapshot, sha256: expected, before, workflow }, targetSha256, families) {
  const filename = resolve(snapshot);
  noSidecars(filename);
  const snapshotProof = await verifySnapshot(filename, expected, { immutable: true });
  noSidecars(filename);
  const uri = pathToFileURL(filename);
  uri.searchParams.set('immutable', '1');
  const db = new DatabaseSync(uri, { readOnly: true });
  let counts;
  let workflowRevision;
  try {
    const exists = db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?");
    const bindings = { scope: targetSha256 };
    if (Object.hasOwn(families, 'incident-notifications')) db.function('incident_notice', { deterministic: true }, kind => isIncidentNotice(kind) ? 1 : 0);
    if (workflow !== undefined) {
      assert.ok(exists.get('trust_workflows'), 'Snapshot does not contain confirmed workflows');
      const row = db.prepare("SELECT json_extract(document,'$.version') AS version FROM trust_workflows WHERE scope=? AND id=?")
        .get(targetSha256, workflow);
      assert.ok(row, 'Workflow is not confirmed on this target in the snapshot');
      assert.match(row.version, sha256, 'Invalid workflow revision in the snapshot');
      workflowRevision = row.version;
      bindings.workflow = workflow;
      db.function('incident_hash', { deterministic: true }, document => hash(JSON.parse(document)));
    }
    counts = Object.fromEntries(Object.entries(families).map(([name, [table, timestamp, join, column = 'document']]) => {
      if (!exists.get(table)) return [name, null];
      if (workflow !== undefined && ['incident-checkpoints', 'incident-actions'].includes(name) &&
          !exists.get('trust_incident_events')) return [name, null];
      if (name === 'incident-delivery-bindings' && (!exists.get('trust_notification_routes') || !exists.get('trust_notifications') ||
        !db.prepare('PRAGMA table_info(trust_notification_deliveries)').all().some(field => field.name === column))) return [name, null];
      const payload = 'evidence.' + column;
      const total = 'count(' + payload + ') AS records, coalesce(sum(length(CAST(' + payload + ' AS BLOB))),0) AS bytes';
      const query = 'SELECT ' + total + ' FROM ' + table + ' evidence' + (join ? ' ' + join : '') +
        ' WHERE ' + evidenceScope(name, join, workflow);
      const all = { ...db.prepare(query).get(bindings) };
      if (!timestamp) return [name, { all }];
      const older = { ...db.prepare(query + ' AND evidence.' + timestamp + '<:before').get({ ...bindings, before }) };
      return [name, { all, older }];
    }));
  } finally {
    db.close();
  }
  assert.equal(await fileDigest(filename), expected, 'Snapshot changed while measuring retained evidence');
  noSidecars(filename);
  return { counts, snapshotBytes: snapshotProof.bytes, workflowRevision };
}

export async function profileEvidenceRetention(input, scope, now = Date.now()) {
  const scoped = Object.hasOwn(input, 'workflow');
  requireShape(input, ['snapshot', 'sha256', 'before', ...(scoped ? ['workflow'] : [])]);
  if (scoped) assert.match(input.workflow, identifier);
  assert.ok(validTime(input.before) && Date.parse(input.before) <= now, 'Set a UTC cutoff at or before the report time');
  const { targetSha256, environment } = scope.selected;
  const { counts, workflowRevision } = await countSnapshotEvidence(input, targetSha256, promotionHoldSources);
  return seal({ schemaVersion: 1, profileVersion: scoped ? 12 : 11, kind: 'trust-evidence-footprint', at: date(now), targetSha256,
    environment, ...(scoped && { workflow: input.workflow, workflowRevision }),
    snapshotSha256: input.sha256, before: input.before, counts }, scope.privateKey);
}

export function verifyEvidenceRetention(document, scope, now = Date.now()) {
  const { payload } = openSignedEnvelope(document, 'trust-evidence-footprint', [scope.coordinator]);
  const scoped = [4, 6, 8, 10, 12].includes(payload.profileVersion);
  requireShape(payload, ['schemaVersion', 'kind', 'at', 'targetSha256', 'environment', 'snapshotSha256', 'before', 'counts',
    ...(Object.hasOwn(payload, 'profileVersion') ? ['profileVersion'] : []), ...(scoped ? ['workflow', 'workflowRevision'] : [])]);
  if (scoped) {
    assert.match(payload.workflow, identifier);
    assert.match(payload.workflowRevision, sha256);
  }
  const families = profileSources.get(payload.profileVersion);
  assert.ok(families, 'Unsupported evidence footprint profile');
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.environment, scope.selected.environment);
  assert.ok(validTime(payload.before) && validTime(payload.at) && payload.before <= payload.at && Date.parse(payload.at) <= now + 5_000,
    'Invalid cutoff or report time');
  assert.match(payload.snapshotSha256, sha256);
  requireShape(payload.counts, Object.keys(families));
  let storedPayloadBytes = 0;
  for (const [name, row] of Object.entries(payload.counts)) {
    if (row === null) continue;
    requireShape(row, families[name][1] ? ['all', 'older'] : ['all']);
    for (const count of Object.values(row)) {
      requireShape(count, ['records', 'bytes']);
      assert.ok(safeCount(count.records) && safeCount(count.bytes) && (count.records ? count.bytes > 0 : count.bytes === 0),
        'Invalid storage counts');
    }
    if (row.older) assert.ok(row.older.records <= row.all.records && row.older.bytes <= row.all.bytes,
      'Older records cannot exceed all stored records');
    storedPayloadBytes += row.all.bytes;
  }
  assert.ok(safeCount(storedPayloadBytes), 'Invalid total payload size');
  return { ...payload, storedPayloadBytes };
}

export async function verifyEvidenceRetentionSnapshot(document, scope, snapshot, now = Date.now()) {
  const report = verifyEvidenceRetention(document, scope, now);
  const { snapshotSha256, targetSha256, before, profileVersion, workflow } = report;
  const { counts, snapshotBytes, workflowRevision } = await countSnapshotEvidence({ snapshot, sha256: snapshotSha256, before, workflow }, targetSha256,
    profileSources.get(profileVersion));
  assert.equal(report.workflowRevision, workflowRevision, 'Signed workflow revision differs from the verified snapshot');
  assert.deepEqual(report.counts, counts, 'Signed evidence counts differ from the verified snapshot');
  return { ...report, snapshotVerified: true, snapshotBytes };
}

export function compareEvidenceRetention(earlier, later, scope, now = Date.now()) {
  const start = verifyEvidenceRetention(earlier, scope, now);
  const end = verifyEvidenceRetention(later, scope, now);
  assert.equal(start.workflow, end.workflow, 'Compare footprints for the same workflow or two target-wide footprints');
  const sameCutoff = start.before === end.before;
  const difference = (from, to) => ({ records: to.records - from.records, bytes: to.bytes - from.bytes });
  const included = new Set([...Object.keys(start.counts), ...Object.keys(end.counts)]);
  const countsDelta = Object.fromEntries([...included].map(name => {
    const from = start.counts[name];
    const to = end.counts[name];
    if (!from || !to) return [name, null];
    return [name, { all: difference(from.all, to.all),
      ...(from.older && { older: sameCutoff ? difference(from.older, to.older) : null }) }];
  }));
  const sameTables = start.profileVersion === end.profileVersion &&
    [...included].every(name => Boolean(start.counts[name]) === Boolean(end.counts[name]));
  const reference = ({ snapshotSha256, at, before, workflowRevision }, signed) =>
    ({ snapshotSha256, at, before, reportSha256: hash(signed), ...(workflowRevision && { workflowRevision }) });
  return { targetSha256: start.targetSha256, environment: start.environment, ...(start.workflow && { workflow: start.workflow }),
    earlier: reference(start, earlier), later: reference(end, later), countsDelta,
    storedPayloadBytesDelta: sameTables ? end.storedPayloadBytes - start.storedPayloadBytes : null };
}

export function measureFootprintCaptureWindow(earlier, later, scope, now = Date.now()) {
  const check = ({ footprint, capture }) => {
    assert.equal(footprint.snapshotVerified, true, 'A backup capture requires a verified snapshot');
    const verified = verifyBackupCapture(capture, scope, now);
    assert.ok(verified.snapshotSha256 === footprint.snapshotSha256 && verified.snapshotBytes === footprint.snapshotBytes,
      'Backup capture differs from the verified footprint snapshot');
    assert.ok(verified.completedAt <= footprint.at, 'A footprint must be measured after backup capture');
    return { ...verified, receiptSha256: hash(capture) };
  };
  const from = check(earlier);
  const to = check(later);
  assert.ok(from.completedAt <= to.startedAt && from.completedAt < to.completedAt,
    'Backup captures must be in order without overlap');
  const times = ({ startedAt, completedAt, receiptSha256 }) => ({ startedAt, completedAt, receiptSha256 });
  return { earlier: times(from), later: times(to), elapsedMs: Date.parse(to.completedAt) - Date.parse(from.completedAt) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [mode, ...args] = process.argv.slice(2);
    const { values } = parseArgs({ args, options: {
      snapshot: { type: 'string' }, sha256: { type: 'string' }, before: { type: 'string' },
      config: { type: 'string' }, target: { type: 'string' }, workflow: { type: 'string' }, report: { type: 'string' }, verification: { type: 'string' },
      earlier: { type: 'string' }, later: { type: 'string' },
      'earlier-snapshot': { type: 'string' }, 'later-snapshot': { type: 'string' },
      'earlier-capture': { type: 'string' }, 'later-capture': { type: 'string' },
    } });
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    let result;
    if (mode === 'profile') {
      requireShape(values, ['snapshot', 'sha256', 'before', 'config', 'target', ...(values.workflow !== undefined ? ['workflow'] : [])]);
      const { config, target, ...input } = values;
      const scope = loadConfig(config).targets.get(target);
      assert.ok(scope, 'Unknown coordinator target');
      result = await profileEvidenceRetention(input, scope);
    } else if (mode === 'compare') {
      const withSnapshots = values['earlier-snapshot'] !== undefined || values['later-snapshot'] !== undefined;
      const withCaptures = values['earlier-capture'] !== undefined || values['later-capture'] !== undefined;
      assert.ok(!withCaptures || withSnapshots, 'Supply both snapshots with their signed backup captures');
      requireShape(values, ['earlier', 'later', 'verification', ...(withSnapshots ? ['earlier-snapshot', 'later-snapshot'] : []),
        ...(withCaptures ? ['earlier-capture', 'later-capture'] : [])]);
      const earlier = read(values.earlier);
      const later = read(values.later);
      const scope = verificationScope(read(values.verification));
      result = compareEvidenceRetention(earlier, later, scope);
      if (withSnapshots) {
        const [start, end] = await Promise.all([
          verifyEvidenceRetentionSnapshot(earlier, scope, values['earlier-snapshot']),
          verifyEvidenceRetentionSnapshot(later, scope, values['later-snapshot']),
        ]);
        result = { ...result, snapshotsVerified: true, snapshotBytesDelta: end.snapshotBytes - start.snapshotBytes };
        if (withCaptures) result.captureWindow = measureFootprintCaptureWindow(
          { footprint: start, capture: read(values['earlier-capture']) },
          { footprint: end, capture: read(values['later-capture']) }, scope);
      }
    } else {
      assert.equal(mode, 'verify', 'Choose profile, verify, or compare');
      requireShape(values, ['report', 'verification', ...(values.snapshot !== undefined ? ['snapshot'] : [])]);
      const report = read(values.report);
      const scope = verificationScope(read(values.verification));
      result = values.snapshot === undefined ? verifyEvidenceRetention(report, scope) :
        await verifyEvidenceRetentionSnapshot(report, scope, values.snapshot);
    }
    console.log(JSON.stringify(result));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
