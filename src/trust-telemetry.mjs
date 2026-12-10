import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { runtimeOperationRef, summarizeRuntimeCorrelation, verifyRuntimeCorrelations } from './trust-runtime-correlation.mjs';
import { checkStream } from './trust-vantages.mjs';
import { verifyRuntimeRouting } from './trust-runtime-routing.mjs';

export const telemetryProfiles = ['tls', 'token', 'artifact', 'federation', 'webhook'];
export const runtimeAlerts = ['degraded', 'stale', 'partial', 'unavailable'];
const failures = {
  tls: ['handshake-rejected', 'trust-rejected'],
  token: ['invalid-signature', 'issuer-denied', 'audience-denied', 'expired', 'revoked', 'policy-denied'],
  artifact: ['invalid-signature', 'signer-denied', 'provenance-rejected', 'digest-mismatch'],
  federation: ['invalid-signature', 'issuer-denied', 'audience-denied', 'expired', 'policy-denied', 'retired-credential'],
  webhook: ['invalid-signature', 'signer-denied', 'expired', 'replay-denied', 'policy-denied'],
};
const compromiseResult = 'compromise-reported';
const compromiseLimit = 20;
const windowBatchLimit = 20;
const windowByteLimit = 1024 * 1024;
const heartbeatBatchLimit = 128;
const heartbeatByteLimit = 512 * 1024;
const algorithm = /^[a-z0-9][a-z0-9_.+-]{0,63}$/;
const date = time => new Date(time).toISOString();
const validTime = value => Number.isFinite(Date.parse(value)) && value === date(Date.parse(value));
const bounded = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const fields = ['source', 'path', 'vantage', 'profile', 'signer', 'heartbeatSeconds', 'windowSeconds', 'minSamples', 'maxFailurePercent',
  'allowedAlgorithms', 'maxLifetimeSeconds'];

export function validateTelemetryRules(value, paths, keys, vantages, reserved) {
  assert.ok(Array.isArray(value) && value.length <= 50, 'Enroll up to fifty runtime sources per workflow');
  const pathsById = new Set(paths.map(item => item.id));
  const enrolled = new Set(keys.map(evidenceKeyId));
  const sources = new Set();
  return value.map(rule => {
    requireShape(rule, [...fields, ...(Object.hasOwn(rule, 'allowCompromiseReports') ? ['allowCompromiseReports'] : [])]);
    if (Object.hasOwn(rule, 'allowCompromiseReports')) assert.equal(typeof rule.allowCompromiseReports, 'boolean');
    assert.match(rule.source, identifier);
    assert.ok(!sources.has(rule.source), 'Runtime source IDs must be unique within a workflow');
    assert.ok(pathsById.has(rule.path), 'Runtime telemetry is outside required paths');
    const locations = vantages[rule.path];
    assert.ok(locations ? locations.some(item => item.id === rule.vantage) : rule.vantage === null, 'Use an enrolled observer location');
    assert.ok(telemetryProfiles.includes(rule.profile), 'Choose a supported runtime telemetry profile');
    assert.match(rule.signer, sha256);
    assert.ok(enrolled.has(rule.signer) && !reserved.has(rule.signer), 'Runtime telemetry needs a distinct enrolled signing key');
    assert.ok(bounded(rule.heartbeatSeconds, 30, 3600) && bounded(rule.windowSeconds, rule.heartbeatSeconds, 3600), 'Invalid telemetry freshness or window');
    assert.ok(bounded(rule.minSamples, 1, 10_000) && bounded(rule.maxFailurePercent, 0, 100), 'Invalid runtime threshold');
    assert.ok(Array.isArray(rule.allowedAlgorithms) && rule.allowedAlgorithms.length <= 20 && rule.allowedAlgorithms.every(item => typeof item === 'string' &&
      algorithm.test(item)) && new Set(rule.allowedAlgorithms).size === rule.allowedAlgorithms.length, 'Enter up to twenty distinct algorithm or protocol identifiers');
    assert.ok(rule.maxLifetimeSeconds === null || (['token', 'federation'].includes(rule.profile) && bounded(rule.maxLifetimeSeconds, 1, 31_536_000)),
      'Only token or federation telemetry can limit lifetime');
    sources.add(rule.source);
    return { ...rule, allowedAlgorithms: [...rule.allowedAlgorithms].sort() };
  }).sort((a, b) => a.source.localeCompare(b.source));
}

const collectionReasons = {
  partial: ['record-limit', 'event-outside-window', 'source-reported-partial'],
  unavailable: ['grail-sampled', 'grail-partial', 'grail-access-denied', 'grail-unavailable', 'grail-authentication-unavailable', 'invalid-input-file',
    'input-file-unavailable', 'source-reported-unavailable', 'invalid-projection'],
};

export function validateTelemetry(event) {
  requireShape(event, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'vantage', 'policy', 'lane',
    'source', 'profile', 'batchSha256', 'observedAt', 'coverage', 'events', ...(Object.hasOwn(event, 'coverageReason') ? ['coverageReason'] : [])]);
  for (const key of ['targetSha256', 'version', 'path', 'policy', 'batchSha256']) assert.match(event[key], sha256);
  for (const key of ['workflow', 'source']) assert.match(event[key], identifier);
  if (event.vantage !== null) assert.match(event.vantage, identifier);
  assert.ok(telemetryProfiles.includes(event.profile) && ['live', 'rehearsal'].includes(event.lane), 'Invalid telemetry profile or lane');
  assert.ok(validTime(event.observedAt) && ['complete', 'partial', 'unavailable'].includes(event.coverage), 'Invalid source heartbeat');
  if (Object.hasOwn(event, 'coverageReason')) {
    assert.ok(collectionReasons[event.coverage]?.includes(event.coverageReason), 'Invalid runtime collection reason for the reported coverage');
  }
  assert.ok(Array.isArray(event.events) && event.events.length <= 250 && (event.coverage !== 'unavailable' || !event.events.length),
    'Submit up to 250 events per available batch');
  const seen = new Set();
  for (const item of event.events) {
    requireShape(item, ['id', 'at', 'outcome', 'reason', 'algorithm', 'lifetimeSeconds', 'operationSha256',
      ...(Object.hasOwn(item, 'tlsPeer') ? ['tlsPeer'] : []), ...(item.outcome === compromiseResult ? ['compromise'] : [])]);
    assert.match(item.id, sha256);
    assert.ok(!seen.has(item.id), 'Telemetry batch repeats an event ID');
    seen.add(item.id);
    assert.ok(validTime(item.at) && item.at <= event.observedAt && Date.parse(item.at) >= Date.parse(event.observedAt) - 86_400_000,
      'Telemetry event is outside the collection window');
    if (item.operationSha256 !== null) assert.match(item.operationSha256, sha256);
    if (item.algorithm !== null) assert.match(item.algorithm, algorithm, 'Use a normalized algorithm or protocol identifier');
    if (item.lifetimeSeconds !== null) assert.ok(['token', 'federation'].includes(event.profile) && bounded(item.lifetimeSeconds, 0, 31_536_000));
    if (Object.hasOwn(item, 'tlsPeer')) {
      requireShape(item.tlsPeer, ['certificateSha256', 'verifiedIssuerSha256']);
      assert.ok(event.profile === 'tls' && item.outcome === 'passed' && /^tlsv1(?:\.[0-3])?$/.test(item.algorithm ?? ''),
        'A verified TLS peer requires an accepted TLS event');
      for (const value of Object.values(item.tlsPeer)) assert.match(value, sha256);
    }
    if (item.outcome === compromiseResult) {
      requireShape(item.compromise, ['subjectKind', 'subjectSha256', 'assessment']);
      assert.ok(['key', 'certificate', 'issuer', 'identity'].includes(item.compromise.subjectKind), 'Use a supported compromise subject');
      assert.match(item.compromise.subjectSha256, sha256);
      assert.ok(['suspected', 'confirmed'].includes(item.compromise.assessment), 'Use the source assessment of the compromise');
      assert.ok(item.reason === 'source-report' && item.algorithm === null && item.lifetimeSeconds === null,
        'Submit a source report as a distinct observation');
      continue;
    }
    assert.ok(item.outcome === 'passed' && item.reason === 'accepted' || item.outcome === 'unknown' && item.reason === 'unobserved' ||
      item.outcome === 'failed' && failures[event.profile].includes(item.reason), 'Use a normalized result for the enrolled telemetry profile');
  }
  return event;
}

export function runtimeBatchTimingAllowed(observed, received) {
  const delay = received - observed;
  return delay >= -5_000 && delay <= 86_400_000;
}

export function signTelemetry(event, key) {
  return seal(validateTelemetry({ ...event, schemaVersion: 1, kind: 'workflow-telemetry' }), key);
}

function classification(rule, item) {
  if (item.outcome !== 'passed') return { result: item.outcome, reason: item.reason };
  if (rule.allowedAlgorithms.length && item.algorithm !== null && !rule.allowedAlgorithms.includes(item.algorithm)) {
    return { result: 'failed', reason: 'unexpected-algorithm' };
  }
  if (rule.maxLifetimeSeconds !== null && item.lifetimeSeconds > rule.maxLifetimeSeconds) return { result: 'failed', reason: 'unexpected-lifetime' };
  if ((rule.allowedAlgorithms.length && item.algorithm === null) || (rule.maxLifetimeSeconds !== null && item.lifetimeSeconds === null)) {
    return { result: 'unknown', reason: 'policy-fields-unobserved' };
  }
  return { result: 'passed', reason: item.reason };
}

function coverageStatus(at, expiresAt, coverage, incomplete, known, rate, rule) {
  if (expiresAt <= at) return 'stale';
  if (coverage === null) return 'awaiting-source';
  if (coverage === 'unavailable') return 'unavailable';
  if (incomplete) return 'partial';
  if (known < rule.minSamples) return 'insufficient';
  return rate > rule.maxFailurePercent ? 'degraded' : 'within-threshold';
}

function collectionIssues(receipts, evidence) {
  return Object.entries(receipts).flatMap(([checkpoint, payload]) => payload?.coverageReason ? [{
    checkpoint, at: payload.observedAt, coverage: payload.coverage, reason: payload.coverageReason,
    receiptSha256: hash(evidence[checkpoint]),
  }] : []);
}

export class TrustTelemetry {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_runtime_batches (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' source TEXT NOT NULL,stream TEXT NOT NULL,observed_at TEXT NOT NULL,received_at TEXT NOT NULL,batch TEXT NOT NULL,coverage TEXT NOT NULL,' +
      ' document TEXT NOT NULL,PRIMARY KEY(scope,workflow,source,batch),UNIQUE(scope,workflow,version,source,stream,observed_at));' +
      'CREATE TABLE IF NOT EXISTS trust_runtime_events (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,source TEXT NOT NULL,' +
      ' stream TEXT NOT NULL,occurred_at TEXT NOT NULL,received_at TEXT NOT NULL,event TEXT NOT NULL,result TEXT NOT NULL,reason TEXT NOT NULL,' +
      ' document TEXT NOT NULL,batch TEXT,PRIMARY KEY(scope,workflow,source,event));' +
      'CREATE INDEX IF NOT EXISTS trust_runtime_queries ON trust_runtime_events(scope,workflow,version,source,stream,occurred_at);' +
      'CREATE INDEX IF NOT EXISTS trust_runtime_expiry ON trust_runtime_events(scope,received_at);' +
      'CREATE INDEX IF NOT EXISTS trust_runtime_batch_expiry ON trust_runtime_batches(scope,received_at);' +
      'CREATE TABLE IF NOT EXISTS trust_runtime_status (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' source TEXT NOT NULL,stream TEXT NOT NULL,status TEXT NOT NULL,PRIMARY KEY(scope,workflow,version,source,stream));' +
      'CREATE TABLE IF NOT EXISTS trust_runtime_signals (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' source TEXT NOT NULL,stream TEXT NOT NULL,signal TEXT NOT NULL,queued_at TEXT NOT NULL,support_group TEXT NOT NULL,' +
      ' batch TEXT,event TEXT,PRIMARY KEY(scope,workflow,version,source,stream));');
    if (!db.prepare('PRAGMA table_info(trust_runtime_events)').all().some(column => column.name === 'batch')) {
      db.exec('ALTER TABLE trust_runtime_events ADD COLUMN batch TEXT');
    }
  }

  record(event, document, rule, now) {
    const { targetSha256: scope, workflow, version, source } = event;
    const stream = checkStream(event.policy, event.lane, event.vantage);
    const base = [scope, workflow, version, source, stream];
    const receivedAt = date(now);
    const availableAt = event.observedAt > receivedAt ? event.observedAt : receivedAt;
    const previous = this.db.prepare('SELECT document FROM trust_runtime_batches WHERE scope=? AND workflow=? AND source=? AND batch=?')
      .get(scope, workflow, source, event.batchSha256);
    if (previous) {
      assert.equal(hash(JSON.parse(previous.document)), hash(document), 'Conflicting reuse of telemetry batch ID');
      return { accepted: 0, compromises: [] };
    }
    const batch = this.db.prepare('INSERT OR IGNORE INTO trust_runtime_batches VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(...base, event.observedAt, receivedAt, event.batchSha256, event.coverage, JSON.stringify(document));
    assert.equal(batch.changes, 1, 'Conflicting telemetry heartbeat at the same time');
    const insert = this.db.prepare('INSERT OR IGNORE INTO trust_runtime_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');
    const lookup = this.db.prepare('SELECT e.document,e.version,e.stream,e.received_at,b.observed_at AS batch_observed_at' +
      ' FROM trust_runtime_events e LEFT JOIN trust_runtime_batches b' +
      ' ON b.scope=e.scope AND b.workflow=e.workflow AND b.source=e.source AND b.batch=e.batch' +
      ' WHERE e.scope=? AND e.workflow=? AND e.source=? AND e.event=?');
    const retainEarlier = this.db.prepare('UPDATE trust_runtime_events SET batch=?, received_at=? WHERE scope=? AND workflow=? AND source=? AND event=?');
    let accepted = 0;
    const compromises = [];
    for (const item of event.events) {
      const { result, reason } = classification(rule, item);
      if (insert.run(...base, item.at, receivedAt, item.id, result, reason, JSON.stringify(item), event.batchSha256).changes) {
        accepted++;
        if (result === compromiseResult) compromises.push(item);
      } else {
        const prior = lookup.get(scope, workflow, source, item.id);
        assert.equal(prior.version, version, 'Telemetry event ID was already used in another workflow revision');
        assert.equal(prior.stream, stream, 'Telemetry event ID was already used in another lane or policy');
        assert.equal(hash(JSON.parse(prior.document)), hash(item), 'Conflicting reuse of telemetry event ID');
        const priorAvailableAt = prior.batch_observed_at > prior.received_at ? prior.batch_observed_at : prior.received_at;
        if (prior.batch_observed_at && availableAt < priorAvailableAt) {
          retainEarlier.run(event.batchSha256, receivedAt, scope, workflow, source, item.id);
        }
      }
    }
    return { accepted, compromises };
  }

  summary(workflow, scope, policy, lane, now, since, { detail = false, source, includeWindowReceipts = false } = {}) {
    if (!policy) return [];
    const at = date(now);
    const budget = { remaining: windowByteLimit };
    const heartbeatBudget = { remaining: heartbeatByteLimit };
    return (workflow.telemetry ?? []).filter(rule => !source || rule.source === source).map(rule => {
      const start = date(Math.max(Date.parse(since), now - rule.windowSeconds * 1000));
      const stream = checkStream(policy, lane, rule.vantage);
      const keys = [scope.selected.targetSha256, workflow.id, workflow.version, rule.source, stream];
      const batchFilter = ' FROM trust_runtime_batches WHERE scope=? AND workflow=? AND version=? AND source=? AND stream=? AND observed_at>=?' +
        ' AND observed_at<=? AND received_at<=?';
      const batchFields = 'SELECT observed_at, coverage' + (detail ? ', document' : '');
      const last = this.db.prepare(batchFields + batchFilter + ' ORDER BY observed_at DESC LIMIT 1').get(...keys, since, at, at);
      const tainted = this.db.prepare(batchFields + batchFilter + " AND coverage<>'complete' ORDER BY observed_at DESC LIMIT 1")
        .get(...keys, start, at, at);
      const anchor = this.db.prepare(batchFields + batchFilter + ' AND observed_at<? ORDER BY observed_at DESC LIMIT 1')
        .get(...keys, since, at, at, start);
      const carryIn = anchor && anchor.coverage !== 'complete' &&
        !this.db.prepare('SELECT 1' + batchFilter + ' AND observed_at=? LIMIT 1').get(...keys, since, at, at, start);
      const oldest = anchor?.observed_at ?? start;
      const gap = this.db.prepare("SELECT prior AS previousAt, observed_at AS nextAt FROM (SELECT observed_at, " +
        "lag(observed_at, 1, ?) OVER (ORDER BY observed_at) AS prior" +
        batchFilter + ") WHERE observed_at>? AND observed_at>strftime('%Y-%m-%dT%H:%M:%fZ',prior,?) ORDER BY observed_at LIMIT 1")
        .get(since, ...keys, oldest, at, at, start, '+' + rule.heartbeatSeconds + ' seconds');
      const eventFilter = ' FROM trust_runtime_events WHERE scope=? AND workflow=? AND version=? AND source=? AND stream=? AND occurred_at>=?' +
        ' AND occurred_at<=? AND received_at<=? AND NOT EXISTS (SELECT 1 FROM trust_runtime_batches b WHERE' +
        ' b.scope=trust_runtime_events.scope AND b.workflow=trust_runtime_events.workflow AND b.source=trust_runtime_events.source' +
        ' AND b.batch=trust_runtime_events.batch AND (b.observed_at>? OR b.received_at>?))';
      const params = [...keys, start, at, at, at, at];
      const outcomesOnly = eventFilter + " AND result<>'" + compromiseResult + "'";
      const compromises = detail && rule.allowCompromiseReports ? this.compromiseReceipts(eventFilter, params) : null;
      const windowReceipts = includeWindowReceipts ? this.windowReceipts(eventFilter, params, at, budget) : null;
      const counts = { passed: 0, failed: 0, unknown: 0 };
      const findings = [];
      let compromiseCount = 0;
      for (const row of this.db.prepare('SELECT result,reason,count(*) AS total' + eventFilter + ' GROUP BY result,reason ORDER BY reason').all(...params)) {
        if (row.result === compromiseResult) {
          compromiseCount += row.total;
          continue;
        }
        counts[row.result] += row.total;
        if (row.result !== 'passed') findings.push({ reason: row.reason, count: row.total });
      }
      const known = counts.passed + counts.failed;
      const rate = known ? counts.failed * 100 / known : null;
      const expiresAt = date(Date.parse(last?.observed_at ?? since) + rule.heartbeatSeconds * 1000);
      const status = coverageStatus(at, expiresAt, last?.coverage ?? null, Boolean(tainted || gap || carryIn), known, rate, rule);
      const recent = detail ? this.db.prepare(`SELECT document,result,reason,batch,
        (SELECT b.received_at FROM trust_runtime_batches b WHERE b.scope=trust_runtime_events.scope
          AND b.workflow=trust_runtime_events.workflow AND b.source=trust_runtime_events.source
          AND b.batch=trust_runtime_events.batch) AS batch_received_at
        ${outcomesOnly} ORDER BY occurred_at DESC,event LIMIT 20`)
        .all(...params).map(row => ({ event: JSON.parse(row.document), result: row.result, reason: row.reason,
          batchReceivedAt: row.batch_received_at, ...(windowReceipts?.status === 'replayable' && { batchSha256: row.batch }) })) : null;
      const coverageEvidence = detail ? {
        latest: last ? JSON.parse(last.document) : null,
        incomplete: tainted && tainted.observed_at !== last.observed_at ? JSON.parse(tainted.document) : null,
        carryIn: carryIn ? JSON.parse(anchor.document) : null,
        gap: gap ? { ...gap } : null,
      } : null;
      if (coverageEvidence && windowReceipts) {
        const included = new Set([last?.document, tainted?.document, carryIn ? anchor.document : null,
          ...windowReceipts.batches.map(batch => JSON.stringify(batch))]);
        const rows = this.db.prepare('SELECT document' + batchFilter + ' ORDER BY observed_at LIMIT ?')
          .all(...keys, oldest, at, at, heartbeatBatchLimit + 1);
        const extra = rows.filter(row => !included.has(row.document));
        const bytes = extra.reduce((sum, row) => sum + Buffer.byteLength(row.document), 0);
        if (rows.length > heartbeatBatchLimit || bytes > heartbeatBudget.remaining) {
          coverageEvidence.heartbeatWindow = { status: 'truncated', batches: [] };
        } else {
          heartbeatBudget.remaining -= bytes;
          coverageEvidence.heartbeatWindow = { status: 'replayable', batches: extra.map(row => JSON.parse(row.document)) };
        }
      }
      const issues = detail ? collectionIssues(Object.fromEntries(['latest', 'incomplete', 'carryIn'].map(checkpoint => {
        const document = coverageEvidence[checkpoint];
        return [checkpoint, document ? openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys).payload : null];
      })), coverageEvidence) : [];
      return { rule, path: workflow.paths.find(item => item.id === rule.path), status, start, counts, findings, failurePercent: rate,
        ...(issues.length && { collectionIssues: issues }),
        lastHeartbeat: last?.observed_at ?? null, expiresAt,
        ...(detail && { recent, coverageEvidence, latestAnomaly: this.latestAnomaly(keys, since, at) }),
        ...(rule.allowCompromiseReports && { compromiseCount }), ...(compromises && { compromises }),
        ...(windowReceipts && { windowReceipts }) };
    });
  }

  windowReceipts(eventFilter, params, at, budget) {
    const rows = this.db.prepare(`SELECT b.observed_at,b.received_at,b.document,b.batch FROM
      (SELECT DISTINCT scope,workflow,source,batch${eventFilter} ORDER BY batch LIMIT ?) e
      LEFT JOIN trust_runtime_batches b ON b.scope=e.scope AND b.workflow=e.workflow AND b.source=e.source AND b.batch=e.batch
      ORDER BY b.observed_at,e.batch`).all(...params, windowBatchLimit + 1);
    if (!rows.length) return { status: 'no-receipts', batches: [], receiptTimes: {} };
    if (rows.length > windowBatchLimit) return { status: 'truncated', batches: [], receiptTimes: {} };
    if (rows.some(row => !row.document || !row.received_at || row.observed_at > at || row.received_at > at)) {
      return { status: 'unavailable', batches: [], receiptTimes: {} };
    }
    const receiptTimes = Object.fromEntries(rows.map(row => [row.batch, row.received_at]));
    const bytes = rows.reduce((sum, row) => sum + Buffer.byteLength(row.document), Buffer.byteLength(JSON.stringify(receiptTimes)));
    if (bytes > budget.remaining) return { status: 'truncated', batches: [], receiptTimes: {} };
    budget.remaining -= bytes;
    return { status: 'replayable', batches: rows.map(row => JSON.parse(row.document)), receiptTimes };
  }

  compromiseReceipts(eventFilter, params) {
    const rows = this.db.prepare(`SELECT e.document, b.document AS receipt FROM
      (SELECT scope,workflow,source,batch,event,document,occurred_at${eventFilter} AND result=?
        ORDER BY occurred_at DESC,event LIMIT ?) e
      JOIN trust_runtime_batches b ON b.scope=e.scope AND b.workflow=e.workflow AND b.source=e.source AND b.batch=e.batch
      ORDER BY e.occurred_at DESC,e.event`).all(...params, compromiseResult, compromiseLimit + 1);
    return { reports: rows.slice(0, compromiseLimit).map(({ document, receipt }) => ({ event: JSON.parse(document), receipt: JSON.parse(receipt) })),
      truncated: rows.length > compromiseLimit };
  }

  peerSources(workflow, scope, now) {
    return (workflow.runtimeStatus ?? []).filter(({ rule, status }) =>
      rule.profile === 'tls' && !['stale', 'unavailable', 'awaiting-source'].includes(status)).map(({ rule, status }) => ({
      rule, status, keys: [scope, workflow.id, workflow.version, rule.source, checkStream(workflow.policy, 'live', rule.vantage),
        date(Math.max(Date.parse(workflow.monitoringSince), now - rule.heartbeatSeconds * 1000 + 1)), date(now), date(now)],
    }));
  }

  verifiedPeers(workflow, scope, now, includeReceipts = false, fingerprint) {
    const exactFilter = fingerprint === undefined ? '' : `
      AND b.received_at<=? AND (json_extract(e.document,'$.tlsPeer.certificateSha256')=?
        OR json_extract(e.document,'$.tlsPeer.verifiedIssuerSha256')=?)`;
    const query = this.db.prepare(`WITH peers AS (
      SELECT json_extract(e.document,'$.tlsPeer.certificateSha256') AS certificateSha256,
        json_extract(e.document,'$.tlsPeer.verifiedIssuerSha256') AS verifiedIssuerSha256, e.occurred_at AS observedAt, e.event, e.batch, b.received_at AS batchReceivedAt
      FROM trust_runtime_events e JOIN trust_runtime_batches b
        ON b.scope=e.scope AND b.workflow=e.workflow AND b.source=e.source AND b.batch=e.batch
      WHERE e.scope=? AND e.workflow=? AND e.version=? AND e.source=? AND e.stream=? AND e.occurred_at>=?
        AND e.occurred_at<=? AND e.received_at<=? AND e.result='passed' AND b.observed_at<=? AND json_type(e.document,'$.tlsPeer')='object'${exactFilter}
    ), ranked AS (
      SELECT *, row_number() OVER (PARTITION BY certificateSha256,verifiedIssuerSha256 ORDER BY observedAt DESC,event) AS rank FROM peers
    ) SELECT * FROM ranked WHERE rank=1 ORDER BY observedAt DESC,certificateSha256,verifiedIssuerSha256 LIMIT 21`);
    const batch = includeReceipts && this.db.prepare('SELECT document FROM trust_runtime_batches WHERE scope=? AND workflow=? AND source=? AND batch=?');
    return this.peerSources(workflow, scope, now).flatMap(({ rule, status, keys }) => {
      const rows = query.all(...keys, date(now), ...(fingerprint === undefined ? [] : [date(now), fingerprint, fingerprint]));
      const selected = rows.slice(0, 20);
      const batches = new Map();
      if (batch) {
        for (const row of selected) if (!batches.has(row.batch)) {
          batches.set(row.batch, { receipt: JSON.parse(batch.get(scope, workflow.id, rule.source, row.batch).document), events: [],
            ...(fingerprint !== undefined && { receivedAt: row.batchReceivedAt }) });
        }
        for (const row of selected) batches.get(row.batch).events.push(row.event);
      }
      return rows.length ? [{ path: rule.path, vantage: rule.vantage, source: rule.source, status,
        truncated: rows.length > 20, peers: selected.map(({ certificateSha256, verifiedIssuerSha256, observedAt }) =>
          ({ certificateSha256, verifiedIssuerSha256, observedAt })), ...(batch && { batches: [...batches.values()] }) }] : [];
    });
  }

  peerReceipts(workflow, scope, now, fingerprint) {
    const query = this.db.prepare(`SELECT e.event, e.occurred_at AS observedAt, b.document AS batch
      FROM trust_runtime_events e JOIN trust_runtime_batches b
      ON b.scope=e.scope AND b.workflow=e.workflow AND b.source=e.source AND b.batch=e.batch
      WHERE e.scope=? AND e.workflow=? AND e.version=? AND e.source=? AND e.stream=? AND e.occurred_at>=?
        AND e.occurred_at<=? AND e.received_at<=? AND e.result='passed' AND b.observed_at<=? AND json_extract(e.document,?)=?
      ORDER BY e.occurred_at DESC,e.event LIMIT 1`);
    return this.peerSources(workflow, scope, now).flatMap(({ rule, status, keys }) =>
      [['client', 'certificateSha256'], ['verified-issuer', 'verifiedIssuerSha256']].flatMap(([role, field]) => {
        const row = query.get(...keys, date(now), '$.tlsPeer.' + field, fingerprint);
        return row ? [{ rule, status, role, event: row.event, observedAt: row.observedAt, receipt: JSON.parse(row.batch) }] : [];
      }));
  }

  correlate(rule, event, workflow, scope, policy, lane, decisions, outcomes, now, since, exported) {
    if (!event.operationSha256) return null;
    const keys = [scope.selected.targetSha256, workflow.id, workflow.version, rule.path, checkStream(policy, lane, rule.vantage), event.operationSha256];
    const at = date(now);
    const row = this.db.prepare('SELECT c.document,c.received_at FROM trust_operation_checks o JOIN trust_checks c ON c.scope=o.scope AND c.workflow=o.workflow' +
      ' AND c.version=o.version AND c.path=o.path AND c.policy=o.stream AND c.observed_at=o.observed_at' +
      ' WHERE o.scope=? AND o.workflow=? AND o.version=? AND o.path=? AND o.stream=? AND o.operation=? AND o.observed_at BETWEEN ? AND ?' +
      ' AND (c.received_at IS NULL OR c.received_at BETWEEN ? AND ?)')
      .get(...keys, since, at, since, at);
    if (!row) return null;
    const probe = JSON.parse(row.document);
    const { payload: check } = openSignedEnvelope(probe, 'workflow-check', scope.trust.evidenceKeys);
    const verifier = workflow.decisions?.[rule.path];
    const application = workflow.outcomes?.[rule.path];
    const probeTimingKnown = row.received_at !== null;
    const receiptWindow = { receiptFrom: since };
    const receipt = probeTimingKnown && verifier ?
      decisions.operationInWindow(check, verifier, scope.trust.evidenceKeys, since, at, receiptWindow) : null;
    const outcome = probeTimingKnown && application ?
      outcomes.assess(check, application, scope.trust.evidenceKeys, now, since, workflow.maxAgeSeconds, receiptWindow) : null;
    const receivedAt = { probe: row.received_at, verifier: receipt?.receivedAt ?? null, outcome: outcome?.receivedAt ?? null };
    if (exported) {
      const reference = runtimeOperationRef(rule, event);
      if (!Object.hasOwn(exported.receipts, reference)) {
        const receipts = { probe, verifier: receipt?.evidence ?? null, outcome: outcome?.evidence ?? null, receivedAt };
        const bytes = Buffer.byteLength(JSON.stringify(reference)) + Buffer.byteLength(JSON.stringify(receipts)) + 2;
        if (bytes <= exported.remaining) {
          exported.receipts[reference] = receipts;
          exported.remaining -= bytes;
        } else exported.truncated = true;
      }
    }
    return summarizeRuntimeCorrelation(check, receipt?.payload, outcome, verifier, now, workflow.maxAgeSeconds, receivedAt);
  }

  remember(scope, workflow, policy, row) {
    const fields = [scope, workflow.id, workflow.version, row.rule.source, checkStream(policy, 'live', row.rule.vantage)];
    const prior = this.db.prepare('SELECT status FROM trust_runtime_status WHERE scope=? AND workflow=? AND version=? AND source=? AND stream=?')
      .get(...fields);
    if (runtimeAlerts.includes(prior?.status) && ['insufficient', 'awaiting-source'].includes(row.status)) return prior.status;
    if (prior?.status !== row.status) this.db.prepare('INSERT INTO trust_runtime_status VALUES (?,?,?,?,?,?)' +
      ' ON CONFLICT DO UPDATE SET status=excluded.status').run(...fields, row.status);
    return prior?.status;
  }

  rememberAnomaly(scope, workflow, row, queuedAt, signalId, supportGroup, batch) {
    const keys = [scope, workflow.id, workflow.version, row.rule.source, checkStream(workflow.policy, 'live', row.rule.vantage)];
    const event = batch ? this.db.prepare("SELECT event FROM trust_runtime_events WHERE scope=? AND workflow=? AND version=? AND source=?" +
      " AND stream=? AND batch=? AND result='failed' AND occurred_at BETWEEN ? AND ? ORDER BY occurred_at DESC,event LIMIT 1")
      .get(...keys, batch, row.start, queuedAt) : null;
    this.db.prepare('INSERT INTO trust_runtime_signals VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET' +
      ' signal=excluded.signal,queued_at=excluded.queued_at,support_group=excluded.support_group,batch=excluded.batch,event=excluded.event')
      .run(...keys, signalId, queuedAt, supportGroup, event ? batch : null, event?.event ?? null);
  }

  latestAnomaly(keys, since, at) {
    const signal = this.db.prepare('SELECT s.signal, s.queued_at, s.support_group, s.event, b.document,' +
      ' e.occurred_at FROM trust_runtime_signals s' +
      ' LEFT JOIN trust_runtime_batches b ON b.scope=s.scope AND b.workflow=s.workflow AND b.version=s.version AND' +
      ' b.source=s.source AND b.stream=s.stream AND b.batch=s.batch' +
      ' LEFT JOIN trust_runtime_events e ON e.scope=s.scope AND e.workflow=s.workflow AND e.version=s.version AND' +
      " e.source=s.source AND e.stream=s.stream AND e.batch=s.batch AND e.event=s.event AND e.result='failed'" +
      ' WHERE s.scope=? AND s.workflow=? AND s.version=? AND s.source=? AND s.stream=? AND s.queued_at BETWEEN ? AND ?')
      .get(...keys, since, at);
    if (!signal) return null;
    return { id: signal.signal, queuedAt: signal.queued_at, supportGroup: signal.support_group,
      measurement: signal.document && signal.occurred_at ? {
        eventSha256: signal.event, sourceEventAt: signal.occurred_at, receipt: JSON.parse(signal.document),
        elapsedMs: Date.parse(signal.queued_at) - Date.parse(signal.occurred_at),
      } : null };
  }

  prune(scope, now) {
    const older = date(now - 172_800_000);
    this.db.prepare('DELETE FROM trust_runtime_events WHERE scope=? AND received_at<?').run(scope, older);
    this.db.prepare('DELETE FROM trust_runtime_batches WHERE scope=? AND received_at<?').run(scope, older);
    this.db.prepare('DELETE FROM trust_runtime_signals WHERE scope=? AND queued_at<?').run(scope, older);
  }
}

export function verifyPeerAssociation(proof, binding, subject, scope, at) {
  const { payload: batch, signer } = openSignedEnvelope(proof.receipt, 'workflow-telemetry', scope.trust.evidenceKeys);
  validateTelemetry(batch);
  const { rule, role, observedAt } = proof;
  assert.equal(rule.profile, 'tls');
  assert.equal(signer, rule.signer);
  for (const [key, value] of Object.entries({ ...binding, lane: 'live', profile: rule.profile, source: rule.source })) {
    assert.equal(batch[key], value, 'mTLS source receipt is outside the impact scope');
  }
  assert.equal(rule.path, binding.path);
  assert.equal(rule.vantage, binding.vantage);
  assert.ok(bounded(rule.heartbeatSeconds, 30, 3600));
  assert.ok(validTime(at) && validTime(observedAt) && batch.observedAt <= at && observedAt <= batch.observedAt &&
    Date.parse(at) - Date.parse(observedAt) < rule.heartbeatSeconds * 1000);
  if (Object.hasOwn(proof, 'receivedAt')) {
    assert.ok(validTime(proof.receivedAt) && proof.receivedAt <= at, 'mTLS receipt is outside the certificate query cutoff');
    assert.ok(runtimeBatchTimingAllowed(Date.parse(batch.observedAt), Date.parse(proof.receivedAt)), 'Invalid mTLS telemetry receipt time');
  }
  const event = batch.events.find(item => item.id === proof.event);
  assert.ok(event?.tlsPeer && event.at === observedAt && classification(rule, event).result === 'passed');
  assert.ok(['client', 'verified-issuer'].includes(role));
  assert.equal(role === 'client' ? event.tlsPeer.certificateSha256 : event.tlsPeer.verifiedIssuerSha256, subject);
  return event.tlsPeer;
}

function verifyCoverageReceipt(document, report, rule, scope) {
  if (document === null) return null;
  const { payload, signer } = openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys);
  validateTelemetry(payload);
  assert.equal(signer, rule.signer, 'Runtime coverage receipt uses a different collector');
  const binding = { targetSha256: report.targetSha256, workflow: report.workflow, version: report.version, policy: report.policy,
    lane: 'live', path: rule.path, vantage: rule.vantage, profile: rule.profile, source: rule.source };
  for (const [field, value] of Object.entries(binding)) {
    assert.equal(payload[field], value, 'Runtime coverage receipt is outside the report scope');
  }
  assert.ok(payload.observedAt >= report.since && payload.observedAt <= report.at, 'Runtime coverage receipt is outside the monitoring interval');
  return payload;
}

export function verifyCbomPeerBatches(batches, health, rule, scope, at) {
  assert.ok(Array.isArray(batches) && batches.length > 0 && batches.length <= 20, 'Invalid CBOM mTLS receipt count');
  const peers = [];
  const seenBatches = new Set();
  const seenPeers = new Set();
  for (const { receipt, events } of batches) {
    const batch = verifyCoverageReceipt(receipt, { ...health, at }, rule, scope);
    assert.ok(batch && !seenBatches.has(batch.batchSha256), 'Missing or duplicate CBOM mTLS receipt');
    seenBatches.add(batch.batchSha256);
    assert.ok(Array.isArray(events) && events.length && peers.length + events.length <= 20, 'Invalid CBOM mTLS event count');
    for (const id of events) {
      const event = batch.events.find(item => item.id === id);
      assert.ok(event?.tlsPeer && classification(rule, event).result === 'passed', 'CBOM mTLS receipt lacks an accepted peer');
      assert.ok(event.at >= health.since && Date.parse(at) - Date.parse(event.at) < rule.heartbeatSeconds * 1000,
        'CBOM mTLS event is outside the current monitoring window');
      const peer = hash(event.tlsPeer);
      assert.ok(!seenPeers.has(peer), 'Duplicate CBOM mTLS peer');
      seenPeers.add(peer);
      peers.push({ ...event.tlsPeer, observedAt: event.at });
    }
  }
  return peers;
}

function verifyAnomaly(signal, report, rule, scope) {
  if (signal === null) return null;
  requireShape(signal, ['id', 'queuedAt', 'supportGroup', 'measurement']);
  assert.match(signal.id, sha256);
  assert.ok(validTime(signal.queuedAt) && signal.queuedAt >= report.since && signal.queuedAt <= report.at);
  assert.ok(typeof signal.supportGroup === 'string' && signal.supportGroup.length > 0);
  if (signal.measurement === null) return null;
  const { receipt, sourceEventAt, eventSha256, elapsedMs } = signal.measurement;
  requireShape(signal.measurement, ['receipt', 'sourceEventAt', 'eventSha256', 'elapsedMs']);
  const batch = verifyCoverageReceipt(receipt, report, rule, scope);
  assert.ok(batch && batch.observedAt <= signal.queuedAt, 'Signal predates its source receipt');
  const event = batch.events.find(item => item.id === eventSha256);
  assert.ok(event?.at === sourceEventAt && classification(rule, event).result === 'failed', 'Signal lacks a matching failed telemetry event');
  const actual = Date.parse(signal.queuedAt) - Date.parse(event.at);
  assert.ok(event.at >= report.since && actual >= 0 && actual <= rule.windowSeconds * 1000, 'Signal event is outside the evaluation window');
  assert.equal(elapsedMs, actual, 'Signal latency differs from its signed timestamps');
  return { source: rule.source, signal: signal.id, supportGroup: signal.supportGroup, sourceEventAt, queuedAt: signal.queuedAt, elapsedMs };
}

function verifyWindowReceipts(row, report, scope, budget, eventReceipts) {
  const { rule, windowReceipts, start, counts, findings, recent } = row;
  const hasTiming = report.windowEvidenceVersion === 2;
  requireShape(windowReceipts, ['status', 'batches', ...(hasTiming ? ['receiptTimes'] : [])]);
  const { status, batches, receiptTimes } = windowReceipts;
  assert.ok(Array.isArray(batches) && batches.length <= windowBatchLimit, 'Invalid runtime window receipt count');
  if (hasTiming) {
    assert.ok(receiptTimes && typeof receiptTimes === 'object' && !Array.isArray(receiptTimes) &&
      Object.keys(receiptTimes).length === batches.length, 'Runtime batch receipt times must cover exactly the supplied batches');
  }
  assert.ok(['replayable', 'truncated', 'unavailable', 'no-receipts'].includes(status), 'Invalid runtime window evidence status');
  assert.equal(status === 'replayable', batches.length > 0, 'Runtime window evidence status differs from the supplied receipts');
  if (status === 'no-receipts') {
    assert.ok(Object.values(counts).every(value => value === 0) && !row.compromiseCount, 'Reported runtime events have no window receipts');
  }
  if (status !== 'replayable') return { source: rule.source, status };

  const bytes = batches.reduce((sum, batch) => sum + Buffer.byteLength(JSON.stringify(batch)),
    hasTiming ? Buffer.byteLength(JSON.stringify(receiptTimes)) : 0);
  assert.ok(bytes <= budget.remaining, 'Runtime window receipts exceed the report limit');
  budget.remaining -= bytes;
  const events = new Map();
  const recentBatches = hasTiming ? new Map(recent.map(item => [item.event.id, item.batchSha256])) : new Map();
  const seen = new Set();
  for (const receipt of batches) {
    const batch = verifyCoverageReceipt(receipt, report, rule, scope);
    assert.ok(batch && !seen.has(batch.batchSha256) && batch.observedAt >= start, 'Missing, repeated or out-of-window runtime receipt');
    seen.add(batch.batchSha256);
    let timing;
    if (hasTiming) {
      const receivedAt = receiptTimes[batch.batchSha256];
      assert.ok(Object.hasOwn(receiptTimes, batch.batchSha256) && validTime(receivedAt) && receivedAt <= report.at &&
        runtimeBatchTimingAllowed(Date.parse(batch.observedAt), Date.parse(receivedAt)),
      'Runtime batch receipt time is missing or outside the verified cutoff');
      timing = { batchSha256: batch.batchSha256, receiptSha256: hash(receipt), observedAt: batch.observedAt, receivedAt,
        availableAt: receivedAt > batch.observedAt ? receivedAt : batch.observedAt };
    }
    for (const event of batch.events) {
      if (event.at < start || event.at > report.at) continue;
      const prior = events.get(event.id);
      assert.ok(!prior || hash(prior.event) === hash(event), 'Conflicting runtime events in signed window receipts');
      const replayed = prior ?? { event };
      if (timing) {
        if (!replayed.earliestAt || timing.availableAt < replayed.earliestAt) replayed.earliestAt = timing.availableAt;
        if (recentBatches.get(event.id) === batch.batchSha256) replayed.receipt = timing;
      }
      events.set(event.id, replayed);
    }
  }
  const rebuilt = { passed: 0, failed: 0, unknown: 0 };
  const classified = [];
  const reasons = new Map();
  const sourceReports = [];
  for (const { event } of events.values()) {
    const outcome = classification(rule, event);
    if (outcome.result === compromiseResult) {
      assert.equal(rule.allowCompromiseReports, true, 'Source compromise evidence outside enrollment');
      sourceReports.push(event);
      continue;
    }
    rebuilt[outcome.result]++;
    if (outcome.result !== 'passed') reasons.set(outcome.reason, (reasons.get(outcome.reason) ?? 0) + 1);
    classified.push({ event, ...outcome });
  }
  assert.deepEqual(rebuilt, counts, 'Runtime counts differ from signed window receipts');
  assert.deepEqual(reasons, new Map(findings.map(item => [item.reason, item.count])), 'Runtime findings differ from signed window receipts');
  const newest = (a, b) => b.at.localeCompare(a.at) || a.id.localeCompare(b.id);
  classified.sort((a, b) => newest(a.event, b.event));
  assert.deepEqual(recent.map(({ event, result, reason }) => ({ event, result, reason })), classified.slice(0, 20),
    'Recent runtime events differ from signed window receipts');
  assert.equal(sourceReports.length, row.compromiseCount ?? 0, 'Runtime compromise count differs from signed window receipts');
  assert.deepEqual(row.compromises?.reports.map(item => item.event) ?? [], sourceReports.sort(newest).slice(0, compromiseLimit),
    'Recent compromise reports differ from signed window receipts');
  if (hasTiming) {
    for (const item of recent) {
      const { event } = item;
      const { receipt, earliestAt } = events.get(event.id);
      assert.ok(receipt && receipt.availableAt === earliestAt, 'Recent runtime event lacks its earliest available batch receipt');
      if (Object.hasOwn(item, 'batchReceivedAt')) assert.equal(item.batchReceivedAt, receipt.receivedAt,
        'Displayed runtime receipt time differs from the verified batch');
      eventReceipts.push({ source: rule.source, path: rule.path, observer: rule.vantage, eventSha256: event.id, ...receipt });
    }
  }
  return { source: rule.source, status: 'receipt-verified', receipts: batches.length };
}

function verifyHeartbeatWindow(row, report, scope, budget) {
  const { rule, start, coverageEvidence, windowReceipts } = row;
  const { latest, incomplete, carryIn = null, gap, heartbeatWindow } = coverageEvidence;
  requireShape(heartbeatWindow, ['status', 'batches']);
  const { status, batches } = heartbeatWindow;
  assert.ok(Array.isArray(batches) && batches.length <= heartbeatBatchLimit && batches.every(Boolean),
    'Invalid runtime heartbeat receipt count');
  if (status === 'truncated') {
    assert.equal(batches.length, 0);
    return { source: rule.source, status };
  }
  assert.equal(status, 'replayable', 'Invalid runtime heartbeat evidence status');
  const bytes = batches.reduce((sum, batch) => sum + Buffer.byteLength(JSON.stringify(batch)), 0);
  assert.ok(bytes <= budget.remaining, 'Runtime heartbeat receipts exceed the report limit');
  budget.remaining -= bytes;

  const receipts = new Map();
  for (const document of [...batches, ...windowReceipts.batches, latest, incomplete, carryIn].filter(item => item !== null)) {
    const heartbeat = verifyCoverageReceipt(document, report, rule, scope);
    const fingerprint = hash(document);
    const prior = receipts.get(heartbeat.observedAt);
    assert.ok(!prior || prior.fingerprint === fingerprint, 'Conflicting signed runtime heartbeats at the same time');
    receipts.set(heartbeat.observedAt, { heartbeat, fingerprint });
  }
  const ordered = [...receipts.values()].map(item => item.heartbeat).sort((a, b) => a.observedAt.localeCompare(b.observedAt));
  assert.ok(ordered.length <= heartbeatBatchLimit && ordered.filter(item => item.observedAt < start).length <= 1,
    'Unexpected signed runtime heartbeat outside the decision window');
  const newest = ordered.at(-1);
  assert.equal(newest?.observedAt ?? null, row.lastHeartbeat, 'Latest runtime heartbeat differs from the signed window');
  const lastIncomplete = ordered.findLast(item => item.observedAt >= start && item.coverage !== 'complete');
  const expectedIncomplete = lastIncomplete?.observedAt === newest?.observedAt ? null : lastIncomplete?.observedAt ?? null;
  const reportedIncomplete = incomplete === null ? null : verifyCoverageReceipt(incomplete, report, rule, scope).observedAt;
  assert.equal(reportedIncomplete, expectedIncomplete, 'Incomplete runtime heartbeat differs from the signed window');
  if (report.sourceEvidenceVersion === 2) {
    const anchor = ordered.find(item => item.observedAt < start);
    const expectedCarryIn = anchor && anchor.coverage !== 'complete' && !receipts.has(start) ? anchor.observedAt : null;
    const reportedCarryIn = carryIn === null ? null : verifyCoverageReceipt(carryIn, report, rule, scope).observedAt;
    assert.equal(reportedCarryIn, expectedCarryIn, 'Carry-in coverage differs from the signed heartbeat window');
  }
  let previousAt = report.since;
  let expectedGap = null;
  for (const { observedAt } of ordered) {
    const gapIntersectsWindow = report.sourceEvidenceVersion === 2 ? observedAt > start : observedAt >= start;
    if (gapIntersectsWindow && Date.parse(observedAt) - Date.parse(previousAt) > rule.heartbeatSeconds * 1000) {
      expectedGap = { previousAt, nextAt: observedAt };
      break;
    }
    previousAt = observedAt;
  }
  assert.deepEqual(gap, expectedGap, 'Runtime heartbeat gap differs from the signed window');
  return { source: rule.source, status: ordered.length ? 'receipt-verified' : 'no-receipts', receipts: ordered.length };
}

export function verifyRuntimeReport(report, scope) {
  assert.equal(report.targetSha256, scope.selected.targetSha256);
  assert.match(report.workflow, identifier);
  assert.match(report.version, sha256);
  assert.ok(validTime(report.at) && Array.isArray(report.sources) && report.sources.length <= 50);
  const coordinatorBuild = Object.hasOwn(report, 'coordinatorBuild') ? validateCoordinatorBuild(report.coordinatorBuild) : null;
  if (report.policy === null) {
    assert.equal(report.since, null);
    assert.equal(report.sources.length, 0);
  } else {
    assert.match(report.policy, sha256);
    assert.ok(validTime(report.since) && report.since <= report.at);
  }
  const includesCoverage = Object.hasOwn(report, 'sourceEvidenceVersion');
  if (includesCoverage) assert.ok([1, 2].includes(report.sourceEvidenceVersion), 'Unsupported runtime source evidence version');
  const includesCarryIn = report.sourceEvidenceVersion === 2;
  const includesSignalLatency = Object.hasOwn(report, 'signalEvidenceVersion');
  if (includesSignalLatency) assert.ok(includesCoverage && report.signalEvidenceVersion === 1, 'Unsupported runtime signal evidence version');
  const includesWindow = Object.hasOwn(report, 'windowEvidenceVersion');
  if (includesWindow) assert.ok([1, 2].includes(report.windowEvidenceVersion), 'Unsupported runtime window evidence version');
  const includesHeartbeatWindow = Object.hasOwn(report, 'heartbeatEvidenceVersion');
  if (includesHeartbeatWindow) assert.ok(includesWindow && includesCoverage && report.heartbeatEvidenceVersion === 1,
    'Unsupported runtime heartbeat evidence version');
  const windowBudget = { remaining: windowByteLimit };
  const heartbeatBudget = { remaining: heartbeatByteLimit };
  const windowCoverage = [];
  const runtimeEventReceipts = [];
  const heartbeatCoverage = [];
  const sourceCoverage = [];
  const signalLatency = [];
  const sourceCompromises = [];
  let unmeasuredAnomalies = 0;
  const sources = new Set();
  let sourcesWithReceipts = 0;
  for (const row of report.sources) {
    const { rule, path, counts, findings } = row;
    assert.equal(path.id, rule.path);
    assert.match(rule.source, identifier);
    assert.ok(!sources.has(rule.source), 'Runtime report repeats a cohort');
    sources.add(rule.source);
    const deadline = date(Date.parse(row.lastHeartbeat ?? report.since) + rule.heartbeatSeconds * 1000);
    assert.equal(row.expiresAt, deadline);
    assert.ok(row.lastHeartbeat === null || validTime(row.lastHeartbeat) && row.lastHeartbeat <= report.at && row.lastHeartbeat >= report.since);
    assert.equal(row.status === 'stale', deadline <= report.at);
    assert.equal(row.start, date(Math.max(Date.parse(report.since), Date.parse(report.at) - rule.windowSeconds * 1000)));
    requireShape(counts, ['passed', 'failed', 'unknown']);
    assert.ok(Object.values(counts).every(value => bounded(value, 0, Number.MAX_SAFE_INTEGER)));
    const known = counts.passed + counts.failed;
    if (!includesCoverage) assert.equal(row.collectionIssues, undefined, 'Runtime collection issues require signed collector receipts');
    assert.equal(row.failurePercent, known ? counts.failed * 100 / known : null);
    if (includesCoverage) {
      const evidence = row.coverageEvidence;
      requireShape(evidence, ['latest', 'incomplete', 'gap', ...(includesCarryIn ? ['carryIn'] : []),
        ...(includesHeartbeatWindow ? ['heartbeatWindow'] : [])]);
      assert.ok(bounded(rule.heartbeatSeconds, 30, 3600) && bounded(rule.windowSeconds, rule.heartbeatSeconds, 3600) &&
        bounded(rule.minSamples, 1, 10_000) && bounded(rule.maxFailurePercent, 0, 100));
      const latest = verifyCoverageReceipt(evidence.latest, report, rule, scope);
      const incomplete = verifyCoverageReceipt(evidence.incomplete, report, rule, scope);
      assert.equal(latest?.observedAt ?? null, row.lastHeartbeat, 'Runtime heartbeat differs from the collector receipt');
      if (latest) sourcesWithReceipts++;
      if (incomplete) assert.ok(latest && incomplete.observedAt < latest.observedAt && incomplete.observedAt >= row.start &&
        incomplete.coverage !== 'complete', 'Invalid incomplete coverage receipt');
      const carryIn = includesCarryIn ? verifyCoverageReceipt(evidence.carryIn, report, rule, scope) : null;
      if (carryIn) assert.ok(latest && carryIn.observedAt < row.start && carryIn.observedAt <= latest.observedAt &&
        carryIn.coverage !== 'complete', 'Invalid carry-in runtime heartbeat');
      const gap = evidence.gap;
      if (gap !== null) {
        requireShape(gap, ['previousAt', 'nextAt']);
        assert.ok(latest && validTime(gap.previousAt) && validTime(gap.nextAt) && gap.previousAt >= report.since &&
          (includesCarryIn ? gap.nextAt > row.start : gap.nextAt >= row.start) && gap.nextAt <= latest.observedAt &&
          Date.parse(gap.nextAt) - Date.parse(gap.previousAt) > rule.heartbeatSeconds * 1000, 'Invalid runtime heartbeat gap');
      }
      const touched = carryIn || incomplete || gap || (latest && latest.observedAt >= row.start && latest.coverage !== 'complete');
      assert.equal(row.status, coverageStatus(report.at, deadline, latest?.coverage ?? null,
        Boolean(touched), known, row.failurePercent, rule), 'Runtime coverage status differs from the receipts');
      const issues = collectionIssues({ latest, incomplete, carryIn }, evidence);
      assert.deepEqual(row.collectionIssues, issues.length ? issues : undefined, 'Runtime collection issues differ from the signed collector receipts');
      if (includesCarryIn) sourceCoverage.push({ source: rule.source, path: rule.path, observer: rule.vantage, status: row.status,
        ...(issues.length && { collectionIssues: issues }),
        carryIn: carryIn ? { at: carryIn.observedAt, coverage: carryIn.coverage, receiptSha256: hash(evidence.carryIn) } : null });
    }
    assert.ok(findings.every(item => bounded(item.count, 1, counts.failed + counts.unknown)));
    assert.equal(findings.reduce((sum, item) => sum + item.count, 0), counts.failed + counts.unknown);
    assert.ok(row.recent.length <= Math.min(20, known + counts.unknown));
    for (const item of row.recent) {
      assert.notEqual(item.event.outcome, compromiseResult, 'A source compromise report is outside anomaly counts');
      assert.ok(validTime(item.event.at) && item.event.at >= row.start && item.event.at <= report.at);
      assert.ok(item.batchReceivedAt == null || validTime(item.batchReceivedAt) && item.batchReceivedAt <= report.at,
        'Runtime receipt time is outside the report cutoff');
      assert.deepEqual({ result: item.result, reason: item.reason }, classification(rule, item.event));
    }
    if (row.status === 'within-threshold' || row.status === 'degraded') {
      assert.ok(known >= rule.minSamples);
      assert.equal(row.status === 'degraded', row.failurePercent > rule.maxFailurePercent);
    }
    if (Object.hasOwn(rule, 'allowCompromiseReports')) assert.equal(typeof rule.allowCompromiseReports, 'boolean');
    if (rule.allowCompromiseReports === true) {
      const { compromises } = row;
      requireShape(compromises, ['reports', 'truncated']);
      assert.ok(Array.isArray(compromises.reports) && compromises.reports.length <= compromiseLimit &&
        typeof compromises.truncated === 'boolean' && bounded(row.compromiseCount, 0, Number.MAX_SAFE_INTEGER) &&
        compromises.reports.length === Math.min(row.compromiseCount, compromiseLimit) && compromises.truncated === (row.compromiseCount > compromiseLimit),
      'Invalid source compromise report limit');
      const events = new Set();
      for (const { event, receipt } of compromises.reports) {
        const batch = verifyCoverageReceipt(receipt, report, rule, scope);
        assert.ok(batch?.events.some(item => item.id === event.id && item.outcome === compromiseResult && hash(item) === hash(event)),
          'Compromise claim differs from the signed source report');
        assert.ok(event.at >= row.start && event.at <= report.at && !events.has(event.id), 'Compromise report is outside the window or repeated');
        events.add(event.id);
        sourceCompromises.push({ source: rule.source, path: rule.path, observer: rule.vantage, eventSha256: event.id, observedAt: event.at,
          ...event.compromise, truncated: compromises.truncated });
      }
    } else {
      assert.ok(!Object.hasOwn(row, 'compromises') && !Object.hasOwn(row, 'compromiseCount'), 'Compromise reports require explicit source enrollment');
    }
    if (includesWindow) windowCoverage.push(verifyWindowReceipts(row, report, scope, windowBudget, runtimeEventReceipts));
    if (includesHeartbeatWindow) heartbeatCoverage.push(verifyHeartbeatWindow(row, report, scope, heartbeatBudget));
    if (includesSignalLatency) {
      const sample = verifyAnomaly(row.latestAnomaly, report, rule, scope);
      if (sample) signalLatency.push(sample);
      else if (row.latestAnomaly) unmeasuredAnomalies++;
    }
  }
  const hasCorrelations = Object.hasOwn(report, 'correlationEvidence');
  assert.ok(!hasCorrelations || includesWindow, 'Operation correlation requires the signed runtime window');
  const correlations = hasCorrelations ? verifyRuntimeCorrelations(report, scope, windowCoverage) : null;
  const notificationRouting = Object.hasOwn(report, 'notificationRouting') ?
    verifyRuntimeRouting(report.notificationRouting, report, scope) : null;
  return { kind: report.kind, workflow: report.workflow, cohorts: sources.size,
    degraded: report.sources.filter(row => row.status === 'degraded').length, at: report.at, sourceCompromises,
    ...(coordinatorBuild && { coordinatorBuild }),
    ...(includesCoverage && { sourcesWithReceipts }), ...(includesSignalLatency && { signalLatency, unmeasuredAnomalies }),
    ...(includesCarryIn && { sourceCoverage }), ...(notificationRouting && { notificationRouting }),
    ...(includesWindow && { windowCoverage }), ...(report.windowEvidenceVersion === 2 && { runtimeEventReceipts }),
    ...(includesHeartbeatWindow && { heartbeatCoverage }), ...correlations };
}
