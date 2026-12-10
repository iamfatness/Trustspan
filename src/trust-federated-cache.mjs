import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { pathChecks } from './trust-vantages.mjs';

const utc = time => new Date(time).toISOString();
const validTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && utc(Date.parse(value)) === value;
const retentionMs = 172_800_000;
export const federatedCacheReportKind = 'trust-federated-cache-report';

function validateCache(payload) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane',
    'source', 'action', 'issuerSha256', 'audienceSha256', 'observedAt', 'credentials',
    ...(Object.hasOwn(payload, 'vantage') ? ['vantage'] : [])]);
  for (const key of ['targetSha256', 'version', 'path', 'policy', 'issuerSha256', 'audienceSha256']) assert.match(payload[key], sha256);
  for (const key of ['workflow', 'source', 'action']) assert.match(payload[key], identifier);
  if (Object.hasOwn(payload, 'vantage')) assert.match(payload.vantage, identifier);
  assert.ok(['live', 'rehearsal'].includes(payload.lane), 'Invalid federated cache observation lane');
  assert.equal(payload.schemaVersion, 1, 'Unsupported federated cache evidence version');
  assert.ok(validTime(payload.observedAt), 'Invalid federated cache observation time');
  assert.ok(Array.isArray(payload.credentials) && payload.credentials.length <= 200);
  for (const credential of payload.credentials) assert.match(credential, sha256);
  assert.deepEqual(payload.credentials, [...new Set(payload.credentials)].sort(), 'Expected sorted, distinct cached credential digests');
  return payload;
}

export const signFederatedCache = (snapshot, key) =>
  seal(validateCache({ ...snapshot, schemaVersion: 1, kind: 'workflow-federated-cache' }), key);

export function matchFederatedCache(payload, signer, snapshot, rule, locations) {
  for (const key of ['targetSha256', 'workflow', 'version', 'policy']) {
    assert.equal(payload[key], snapshot[key], 'Cache observation belongs to another workflow revision or policy');
  }
  assert.equal(payload.lane, 'live', 'Use a live cache observation with workflow health');
  assert.ok(locations.includes(payload.vantage ?? null), 'Cache observation path and location must be enrolled in the signed workflow');
  assert.equal(rule?.profile, 'federated-session', 'The path requires a federated verifier enrollment');
  assert.equal(signer, rule.signer, 'Cache observation was signed by a different verifier');
  for (const key of ['source', 'action']) assert.equal(payload[key], rule[key], 'Cache observation is outside the enrolled verifier');
  for (const key of ['issuerSha256', 'audienceSha256']) {
    if (rule[key] !== null) assert.equal(payload[key], rule[key], 'Cache observation is outside the enrolled issuer or audience');
  }
}

export function openFederatedCache(document, scope) {
  const { payload, signer } = openSignedEnvelope(document, 'workflow-federated-cache', scope.trust.evidenceKeys);
  return { payload: validateCache(payload), signer };
}

export function cacheReceiptTimingAllowed(observedAt, receivedAt) {
  const delay = Date.parse(receivedAt) - Date.parse(observedAt);
  return delay >= -5000 && delay <= 86_400_000;
}

export function verifyFederatedCache(document, health, scope, now = Date.now()) {
  verifyTrustExport(health, 'workflow-health', scope, new Map(), now);
  const { payload: snapshot } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
  const { payload, signer } = openFederatedCache(document, scope);
  const path = snapshot.paths.find(row => row.path.id === payload.path);
  const locations = path ? pathChecks(path).map(row => row.vantage ?? null) : [];
  matchFederatedCache(payload, signer, snapshot, snapshot.requiredDecisions?.[payload.path], locations);
  const elapsed = Date.parse(snapshot.at) - Date.parse(payload.observedAt);
  assert.ok(elapsed >= 0 && elapsed < snapshot.maxAgeSeconds * 1000 && payload.observedAt >= snapshot.since,
    'Cache observation falls outside the signed health checkpoint');
  const { kind, schemaVersion, ...observation } = payload;
  return { ...observation, signer, checkpointAt: snapshot.at, freshnessSeconds: snapshot.maxAgeSeconds,
    evidenceSha256: { cache: hash(document), health: hash(health) } };
}

function expectedCacheSources(health) {
  return health.paths.flatMap(item => {
    const rule = health.requiredDecisions?.[item.path.id];
    if (rule?.profile !== 'federated-session') return [];
    return pathChecks(item).map(check => ({ path: item.path.id, observer: check.vantage ?? null, rule, check,
      supportGroup: item.owner ?? item.path.to.ci?.support ?? null,
    }));
  });
}

export class TrustFederatedCaches {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_federated_caches (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' policy TEXT NOT NULL,path TEXT NOT NULL,observer TEXT NOT NULL,observed_at TEXT NOT NULL,received_at TEXT NOT NULL,document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,workflow,version,policy,path,observer,observed_at));' +
      'CREATE INDEX IF NOT EXISTS trust_federated_cache_expiry ON trust_federated_caches(scope,received_at);');
  }

  record(payload, document, receivedAt) {
    const keys = [payload.targetSha256, payload.workflow, payload.version, payload.policy, payload.path, payload.vantage ?? '', payload.observedAt];
    const result = this.db.prepare('INSERT OR IGNORE INTO trust_federated_caches VALUES (?,?,?,?,?,?,?,?,?)')
      .run(...keys, receivedAt, JSON.stringify(document));
    if (result.changes) return { observedAt: payload.observedAt, receivedAt };
    const previous = this.db.prepare('SELECT received_at,document FROM trust_federated_caches WHERE scope=? AND workflow=?' +
      ' AND version=? AND policy=? AND path=? AND observer=? AND observed_at=?').get(...keys);
    assert.equal(hash(JSON.parse(previous.document)), hash(document), 'Conflicting verifier cache observation at the same time');
    return { observedAt: payload.observedAt, receivedAt: previous.received_at };
  }

  sources(health) {
    const query = this.db.prepare('SELECT received_at,document FROM trust_federated_caches WHERE scope=? AND workflow=?' +
      ' AND version=? AND policy=? AND path=? AND observer=? AND observed_at BETWEEN ? AND ? AND received_at BETWEEN ? AND ?' +
      ' ORDER BY observed_at DESC LIMIT 1');
    return expectedCacheSources(health).map(({ path, observer }) => {
      const previous = query.get(health.targetSha256, health.workflow, health.version, health.policy, path, observer ?? '',
        health.since, health.at, health.since, health.at);
      return { path, observer, receivedAt: previous?.received_at ?? null, receipt: previous ? JSON.parse(previous.document) : null };
    });
  }

  prune(scope, now) {
    this.db.prepare('DELETE FROM trust_federated_caches WHERE scope=? AND received_at<?').run(scope, utc(now - retentionMs));
  }
}

export function verifyFederatedCacheReport(report, scope, now = Date.now()) {
  requireShape(report, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'at', 'health', 'sources']);
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.kind, federatedCacheReportKind);
  const health = verifyTrustExport(report.health, 'workflow-health', scope, new Map(), now);
  const { payload: snapshot } = openSignedEnvelope(report.health, 'workflow-health', [scope.coordinator]);
  assert.deepEqual([report.targetSha256, report.workflow, report.at], [snapshot.targetSha256, snapshot.workflow, snapshot.at],
    'Cache report and signed workflow health describe different checkpoints');
  const expected = expectedCacheSources(snapshot);
  assert.ok(Array.isArray(report.sources) && report.sources.length === expected.length, 'Cache report must cover each enrolled verifier observer');
  const sources = expected.map(({ path, observer, rule, check, supportGroup }, index) => {
    const row = report.sources[index];
    requireShape(row, ['path', 'observer', 'receivedAt', 'receipt']);
    assert.deepEqual([row.path, row.observer], [path, observer], 'Cache report observer differs from the signed enrollment');
    let status = 'unobserved';
    let payload = null;
    if (row.receipt !== null) {
      let signer;
      ({ payload, signer } = openFederatedCache(row.receipt, scope));
      matchFederatedCache(payload, signer, snapshot, rule, [observer]);
      assert.ok(payload.path === path && payload.observedAt >= snapshot.since && payload.observedAt <= snapshot.at,
        'Cache observation falls outside the signed health checkpoint');
      assert.ok(validTime(row.receivedAt) && row.receivedAt >= snapshot.since && row.receivedAt <= snapshot.at &&
        cacheReceiptTimingAllowed(payload.observedAt, row.receivedAt), 'Cache receipt falls outside the signed health checkpoint');
      status = Date.parse(snapshot.at) - Date.parse(payload.observedAt) < snapshot.maxAgeSeconds * 1000 ? 'observed' : 'stale';
    } else assert.equal(row.receivedAt, null, 'A missing cache observation cannot have a receipt time');
    const credentials = status === 'observed' ? payload.credentials : null;
    const retired = rule.retiredCredentialSha256;
    return { path, observer, source: rule.source, supportGroup, status, credentials,
      observedAt: payload?.observedAt ?? null, receivedAt: row.receivedAt,
      evidenceSha256: row.receipt ? hash(row.receipt) : null,
      ...(retired && { retiredCredential: { digest: retired, cache: credentials === null ? 'unknown' :
        credentials.includes(retired) ? 'present' : 'absent' } }),
      workflowCheck: check.status, businessOutcome: check.outcome?.status ?? null,
      verifierDecision: check.decisions?.find(item => item.purpose === 'operation')?.status ?? null,
      retirementDecision: check.decisions?.find(item => item.purpose === 'retirement')?.status ?? null };
  });
  return { kind: report.kind, workflow: report.workflow, targetSha256: report.targetSha256, at: report.at, policy: snapshot.policy,
    version: snapshot.version, monitoringSince: snapshot.since, workflowStatus: health.status, healthSha256: hash(report.health), sources,
    ...(health.coordinatorBuild && { coordinatorBuild: health.coordinatorBuild }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [cache, health, verification, ...extra] = process.argv.slice(2);
    assert.ok(cache && health && verification && !extra.length,
      'Usage: node src/trust-federated-cache.mjs cache.json workflow-health.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyFederatedCache(read(cache), read(health), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
