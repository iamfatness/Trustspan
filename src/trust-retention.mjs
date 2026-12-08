import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verifySnapshot } from './release-backup.mjs';
import { loadConfig } from './release-config.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';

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
const sources = {
  ...observationSources,
  'rollout-promotion-decisions': ['trust_wave_decisions', null, waveScope],
  'rollout-dispatch-decisions': ['trust_wave_dispatches', null, waveScope],
  'rollout-completions': ['trust_rollout_completions', 'at', 'JOIN trust_rollouts rollout ON rollout.id=evidence.id'],
  'advisory-decisions': ['trust_risk_decisions', null],
};
const date = value => new Date(value).toISOString();
const validTime = value => Number.isFinite(Date.parse(value)) && value === date(Date.parse(value));
const safeCount = value => Number.isSafeInteger(value) && value >= 0;

function noSidecars(snapshot) {
  for (const suffix of ['-wal', '-journal']) {
    assert.ok(!statSync(snapshot + suffix, { throwIfNoEntry: false })?.size, 'Use the standalone snapshot produced by the backup command');
  }
}

export async function profileEvidenceRetention(input, scope, now = Date.now()) {
  requireShape(input, ['snapshot', 'sha256', 'before']);
  assert.ok(validTime(input.before) && Date.parse(input.before) <= now, 'Set a UTC cutoff at or before the report time');
  const filename = resolve(input.snapshot);
  noSidecars(filename);
  await verifySnapshot(filename, input.sha256, { immutable: true });
  noSidecars(filename);
  const uri = pathToFileURL(filename);
  uri.searchParams.set('immutable', '1');
  const db = new DatabaseSync(uri, { readOnly: true });
  try {
    const exists = db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?");
    const total = 'count(*) AS records, coalesce(sum(length(CAST(evidence.document AS BLOB))),0) AS bytes';
    const counts = Object.fromEntries(Object.entries(sources).map(([name, [table, timestamp, join]]) => {
      if (!exists.get(table)) return [name, null];
      const scopeId = scope.selected.targetSha256;
      const query = 'SELECT ' + total + ' FROM ' + table + ' evidence' + (join ? ' ' + join : '') +
        ' WHERE ' + (join ? 'rollout' : 'evidence') + '.scope=?';
      const all = { ...db.prepare(query).get(scopeId) };
      if (!timestamp) return [name, { all }];
      const older = { ...db.prepare(query + ' AND evidence.' + timestamp + '<?').get(scopeId, input.before) };
      return [name, { all, older }];
    }));
    const { targetSha256, environment } = scope.selected;
    return seal({ schemaVersion: 1, profileVersion: 2, kind: 'trust-evidence-footprint', at: date(now), targetSha256,
      environment, snapshotSha256: input.sha256, before: input.before, counts }, scope.privateKey);
  } finally {
    db.close();
  }
}

export function verifyEvidenceRetention(document, scope, now = Date.now()) {
  const { payload } = openSignedEnvelope(document, 'trust-evidence-footprint', [scope.coordinator]);
  requireShape(payload, ['schemaVersion', 'kind', 'at', 'targetSha256', 'environment', 'snapshotSha256', 'before', 'counts',
    ...(Object.hasOwn(payload, 'profileVersion') ? ['profileVersion'] : [])]);
  if (Object.hasOwn(payload, 'profileVersion')) assert.equal(payload.profileVersion, 2, 'Unsupported evidence footprint profile');
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.environment, scope.selected.environment);
  assert.ok(validTime(payload.before) && validTime(payload.at) && payload.before <= payload.at && Date.parse(payload.at) <= now + 5_000,
    'Invalid cutoff or report time');
  assert.match(payload.snapshotSha256, sha256);
  requireShape(payload.counts, Object.keys(payload.profileVersion === 2 ? sources : observationSources));
  let storedPayloadBytes = 0;
  for (const [name, row] of Object.entries(payload.counts)) {
    if (row === null) continue;
    requireShape(row, sources[name][1] ? ['all', 'older'] : ['all']);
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

export function compareEvidenceRetention(earlier, later, scope, now = Date.now()) {
  const start = verifyEvidenceRetention(earlier, scope, now);
  const end = verifyEvidenceRetention(later, scope, now);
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
  const reference = ({ snapshotSha256, at, before }, signed) => ({ snapshotSha256, at, before, reportSha256: hash(signed) });
  return { targetSha256: start.targetSha256, environment: start.environment,
    earlier: reference(start, earlier), later: reference(end, later), countsDelta,
    storedPayloadBytesDelta: sameTables ? end.storedPayloadBytes - start.storedPayloadBytes : null };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [mode, ...args] = process.argv.slice(2);
    const { values } = parseArgs({ args, options: {
      snapshot: { type: 'string' }, sha256: { type: 'string' }, before: { type: 'string' },
      config: { type: 'string' }, target: { type: 'string' }, report: { type: 'string' }, verification: { type: 'string' },
      earlier: { type: 'string' }, later: { type: 'string' },
    } });
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    let result;
    if (mode === 'profile') {
      requireShape(values, ['snapshot', 'sha256', 'before', 'config', 'target']);
      const { config, target, ...input } = values;
      const scope = loadConfig(config).targets.get(target);
      assert.ok(scope, 'Unknown coordinator target');
      result = await profileEvidenceRetention(input, scope);
    } else if (mode === 'compare') {
      requireShape(values, ['earlier', 'later', 'verification']);
      result = compareEvidenceRetention(read(values.earlier), read(values.later), verificationScope(read(values.verification)));
    } else {
      assert.equal(mode, 'verify', 'Choose profile, verify, or compare');
      requireShape(values, ['report', 'verification']);
      result = verifyEvidenceRetention(read(values.report), verificationScope(read(values.verification)));
    }
    console.log(JSON.stringify(result));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
