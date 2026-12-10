import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { checkStream } from './trust-vantages.mjs';

const date = time => new Date(time).toISOString();
const provenance = ['application', 'synthetic'];

export function validateOutcomeRequirements(value, paths, evidenceKeys, vantages) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), 'Set application outcomes by required path');
  const known = new Set(paths.map(path => path.id));
  const enrolled = new Set(evidenceKeys.map(evidenceKeyId));
  const probeKeys = new Set(Object.values(vantages ?? {}).flatMap(locations => locations.map(location => location.signer)));
  const sources = new Map();
  return Object.fromEntries(Object.entries(value).map(([path, rule]) => {
    assert.ok(known.has(path), 'Application outcome is outside required paths');
    requireShape(rule, ['assertion', 'source', 'signer', 'provenance']);
    assert.match(rule.assertion, identifier, 'Use a lowercase outcome assertion identifier');
    assert.match(rule.source, identifier, 'Use a lowercase outcome source identifier');
    assert.match(rule.signer, sha256, 'Pin the application outcome signing key digest');
    assert.ok(enrolled.has(rule.signer), 'Outcome key is outside target enrollment');
    assert.ok(!probeKeys.has(rule.signer), 'An outcome key must be separate from enrolled observer keys');
    assert.ok(!sources.has(rule.source) || sources.get(rule.source) === rule.signer, 'Use the same signing key for a source across this workflow');
    assert.ok(provenance.includes(rule.provenance), 'Choose application or synthetic outcome provenance');
    sources.set(rule.source, rule.signer);
    return [path, rule];
  }));
}

export function validateOutcome(payload) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane',
    'source', 'assertion', 'provenance', 'operationSha256', 'eventSha256', 'observedAt', 'result',
    ...(Object.hasOwn(payload, 'vantage') ? ['vantage'] : [])]);
  for (const field of ['targetSha256', 'version', 'path', 'policy', 'operationSha256', 'eventSha256']) assert.match(payload[field], sha256);
  for (const field of ['workflow', 'source', 'assertion']) assert.match(payload[field], identifier);
  if (Object.hasOwn(payload, 'vantage')) assert.match(payload.vantage, identifier);
  assert.ok(provenance.includes(payload.provenance) && ['live', 'rehearsal'].includes(payload.lane) &&
    ['passed', 'failed', 'unverified'].includes(payload.result), 'Invalid application outcome');
  assert.ok(Number.isFinite(Date.parse(payload.observedAt)) && payload.observedAt === date(Date.parse(payload.observedAt)), 'Invalid application outcome time');
  return payload;
}

export function signWorkflowOutcome(event, key) {
  return seal(validateOutcome({ ...event, schemaVersion: 1, kind: 'workflow-outcome' }), key);
}

export function matchOutcomeRule(payload, signer, rule) {
  assert.ok(rule && payload.source === rule.source && payload.assertion === rule.assertion &&
    payload.provenance === rule.provenance && signer === rule.signer, 'Outcome is outside its enrolled source, signer, or assertion');
}

export function operationBinding(payload) {
  return [payload.targetSha256, payload.workflow, payload.version, payload.path, checkStream(payload.policy, payload.lane, payload.vantage),
    payload.operationSha256];
}

export function previousOperationCoverage(db, binding, since, at, expires, { purpose, includeEvidence }) {
  const verifier = purpose !== undefined;
  const table = verifier ? 'trust_verifier_events' : 'trust_outcomes';
  const receipt = verifier ? 'decision' : 'outcome';
  const columns = includeEvidence ? ',r.document AS receipt,r.received_at AS receiptReceivedAt,' +
    ' p.document AS probe,p.received_at AS probeReceivedAt' : '';
  const row = db.prepare('SELECT r.observed_at' + columns + ' FROM ' + table + ' r JOIN trust_operation_checks c' +
    ' USING(scope,workflow,version,path,stream,operation) JOIN trust_checks p ON p.scope=c.scope AND p.workflow=c.workflow' +
    ' AND p.version=c.version AND p.path=c.path AND p.policy=c.stream AND p.observed_at=c.observed_at' +
    ' WHERE r.scope=? AND r.workflow=? AND r.version=? AND r.path=? AND r.stream=?' +
    (verifier ? ' AND r.purpose=?' : '') + " AND r.result<>'unverified' AND r.observed_at BETWEEN ? AND ? AND r.received_at<=?" +
    ' AND c.observed_at BETWEEN ? AND ? AND (p.received_at IS NULL OR p.received_at<=?)' +
    ' ORDER BY r.observed_at DESC,r.event LIMIT 1')
    .get(...binding.slice(0, -1), ...(verifier ? [purpose] : []), since, at, at, since, at, at);
  return { coverageExpiresAt: expires(row?.observed_at ?? since), ...(includeEvidence && { coverageBasis: row ? {
    probe: JSON.parse(row.probe), probeReceivedAt: row.probeReceivedAt,
    [receipt]: JSON.parse(row.receipt), [receipt + 'ReceivedAt']: row.receiptReceivedAt,
  } : null }) };
}

export class TrustOutcomes {
  constructor(db) {
    this.db = db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_operation_checks (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' path TEXT NOT NULL,stream TEXT NOT NULL,operation TEXT NOT NULL,observed_at TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,workflow,version,path,stream,operation));' +
      'CREATE TABLE IF NOT EXISTS trust_outcomes (scope TEXT NOT NULL,source TEXT NOT NULL,event TEXT NOT NULL,workflow TEXT NOT NULL,' +
      ' version TEXT NOT NULL,path TEXT NOT NULL,stream TEXT NOT NULL,operation TEXT NOT NULL,result TEXT NOT NULL,' +
      ' observed_at TEXT NOT NULL,received_at TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,source,event));' +
      'CREATE INDEX IF NOT EXISTS trust_outcome_lookup ON trust_outcomes(scope,workflow,version,path,stream,operation,observed_at);' +
      'CREATE INDEX IF NOT EXISTS trust_outcome_coverage ON trust_outcomes(scope,workflow,version,path,stream,observed_at);' +
      'CREATE UNIQUE INDEX IF NOT EXISTS trust_outcome_terminal ON trust_outcomes(scope,workflow,version,path,stream,operation)' +
      " WHERE result<>'unverified';");
  }

  bindCheck(payload) {
    const fields = operationBinding(payload);
    const inserted = this.db.prepare('INSERT OR IGNORE INTO trust_operation_checks VALUES (?,?,?,?,?,?,?)').run(...fields, payload.observedAt);
    if (!inserted.changes) {
      const prior = this.db.prepare('SELECT observed_at FROM trust_operation_checks WHERE scope=? AND workflow=? AND version=? AND path=?' +
        ' AND stream=? AND operation=?').get(...fields);
      assert.equal(prior.observed_at, payload.observedAt, 'A new workflow check requires a new operation reference');
    }
  }

  record(payload, document, now) {
    const [scope, ...fields] = operationBinding(payload);
    const saved = this.db.prepare('SELECT document FROM trust_outcomes WHERE scope=? AND source=? AND event=?')
      .get(scope, payload.source, payload.eventSha256);
    if (saved) {
      assert.equal(hash(JSON.parse(saved.document)), hash(document), 'Conflicting reuse of application source event ID');
      return;
    }
    const inserted = this.db.prepare('INSERT OR IGNORE INTO trust_outcomes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(scope, payload.source, payload.eventSha256, ...fields, payload.result, payload.observedAt, date(now), JSON.stringify(document));
    assert.equal(inserted.changes, 1, 'This operation already has a terminal application outcome');
  }

  assess(check, rule, keys, now, since, maxAgeSeconds, { includeCoverageBasis = false, receiptFrom = '' } = {}) {
    const at = date(now);
    const expires = timestamp => Number.isFinite(Date.parse(timestamp)) ? date(Date.parse(timestamp) + maxAgeSeconds * 1000) : null;
    const empty = { source: rule.source, assertion: rule.assertion, provenance: rule.provenance, status: 'missing',
      observedAt: null, receivedAt: null, expiresAt: null, coverageExpiresAt: expires(since), evidence: null };
    if (!check?.operationSha256) return includeCoverageBasis ? { ...empty, coverageBasis: null } : empty;
    const binding = operationBinding(check);
    const saved = this.db.prepare('SELECT document,received_at FROM trust_outcomes WHERE scope=? AND workflow=? AND version=? AND path=?' +
      " AND stream=? AND operation=? AND observed_at BETWEEN ? AND ? AND received_at BETWEEN ? AND ? ORDER BY result='unverified',observed_at DESC,event LIMIT 1")
      .get(...binding, since, at, receiptFrom, at);
    const previousCoverage = () => previousOperationCoverage(this.db, binding, since, at, expires, { includeEvidence: includeCoverageBasis });
    if (!saved) return { ...empty, ...previousCoverage() };
    const evidence = JSON.parse(saved.document);
    const { payload, signer } = openSignedEnvelope(evidence, 'workflow-outcome', keys);
    matchOutcomeRule(payload, signer, rule);
    const expiresAt = expires(payload.observedAt);
    return { ...empty, status: Date.parse(expiresAt) <= now ? 'stale' : payload.result,
      observedAt: payload.observedAt, receivedAt: saved.received_at, expiresAt,
      ...(payload.result === 'unverified' ? previousCoverage() : { coverageExpiresAt: expiresAt }), evidence };
  }
}

async function cli() {
  const [filename, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-outcomes.mjs outcome-config.json');
  const { signingKeyFile, coordinator, event } = JSON.parse(readFileSync(filename, 'utf8'));
  const document = signWorkflowOutcome(event, readFileSync(signingKeyFile));
  if (!coordinator) return process.stdout.write(JSON.stringify(document) + '\n');
  const base = new URL(coordinator.origin);
  assert.ok(base.href === base.origin + '/' && (base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === '127.0.0.1')),
    'Use HTTPS or loopback');
  assert.match(coordinator.target, identifier);
  const token = process.env[coordinator.tokenEnv];
  assert.ok(token, 'Coordinator credential unavailable');
  const route = '/api/v1/trust-workflows/' + coordinator.target + '/' + event.workflow + '/outcome';
  const response = await fetch(new URL(route, base), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(document) });
  assert.ok(response.ok, 'Coordinator rejected application outcome with HTTP ' + response.status);
  process.stdout.write('Submitted signed application outcome\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  cli().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
