import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { operationBinding, previousOperationCoverage } from './trust-outcomes.mjs';

const date = value => new Date(value).toISOString();
const profiles = ['delegated-action', 'signed-webhook', 'federated-session', 'artifact-signature'];
export const unknownArtifactSignerSha256 = hash('unknown-artifact-signer');
const retireReasons = ['revoked', 'expired', 'retired-credential'];
const denyReasons = [...retireReasons, 'invalid-signature', 'audience-mismatch', 'scope-denied', 'issuer-denied', 'policy-denied'];
export const verifierDecisionReasons = {
  accepted: ['authorized'],
  denied: denyReasons,
  unverified: ['no-decision', 'source-unavailable', 'challenge-inconclusive'],
};

export function validateDecisionRequirements(input, paths, keys, vantages, outcomes) {
  assert.ok(input && typeof input === 'object' && !Array.isArray(input), 'Set verifier decisions by required path');
  const enrolled = new Set(keys.map(evidenceKeyId));
  const reserved = new Set([...Object.values(vantages ?? {}).flat().map(item => item.signer),
    ...Object.values(outcomes ?? {}).map(item => item.signer)]);
  const known = new Set(paths.map(path => path.id));
  const sources = new Map();
  return Object.fromEntries(Object.entries(input).map(([path, rule]) => {
    assert.ok(known.has(path), 'Verifier is outside required paths');
    const scopedDelegation = rule?.profile === 'delegated-action' && ('actorSha256' in rule || 'principalSha256' in rule);
    requireShape(rule, ['profile', 'action', 'source', 'signer', 'issuerSha256', 'audienceSha256', 'retiredCredentialSha256',
      ...(scopedDelegation ? ['actorSha256', 'principalSha256'] : [])]);
    assert.ok(profiles.includes(rule.profile), 'Choose a supported verifier profile');
    for (const field of ['action', 'source']) assert.match(rule[field], identifier);
    for (const field of ['issuerSha256', 'audienceSha256', 'retiredCredentialSha256']) {
      if (rule[field] !== null) assert.match(rule[field], sha256);
    }
    if (scopedDelegation) {
      assert.match(rule.actorSha256, sha256, 'Set the expected acting agent digest');
      assert.match(rule.principalSha256, sha256, 'Set the expected represented principal digest');
    }
    assert.match(rule.signer, sha256);
    assert.ok(enrolled.has(rule.signer) && !reserved.has(rule.signer), 'Use a distinct enrolled signing key for verifier decisions');
    assert.ok(!sources.has(rule.source) || sources.get(rule.source) === rule.signer, 'Use the same signing key for a verifier source');
    sources.set(rule.source, rule.signer);
    return [path, rule];
  }));
}

export function validateDecision(event) {
  requireShape(event, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'source',
    'profile', 'action', 'operationSha256', 'eventSha256', 'observedAt', 'purpose', 'result', 'reason', 'credentialSha256',
    'issuerSha256', 'audienceSha256', ...(Object.hasOwn(event, 'vantage') ? ['vantage'] : []),
    ...(event.profile === 'delegated-action' ? ['actorSha256', 'principalSha256'] : []),
    ...(event.profile === 'artifact-signature' ? ['artifactSha256',
      ...(Object.hasOwn(event, 'artifactSignatureAlgorithm') ? ['artifactSignatureAlgorithm'] : [])] : []),
    ...(event.profile === 'federated-session' && Object.hasOwn(event, 'tokenSignatureAlgorithm') ? ['tokenSignatureAlgorithm'] : []),
    ...(event.profile === 'signed-webhook' && Object.hasOwn(event, 'webhookSignatureAlgorithm') ? ['webhookSignatureAlgorithm'] : [])]);
  for (const field of ['targetSha256', 'version', 'path', 'policy', 'operationSha256', 'eventSha256', 'credentialSha256']) {
    assert.match(event[field], sha256);
  }
  for (const field of ['workflow', 'source', 'action']) assert.match(event[field], identifier);
  for (const field of ['issuerSha256', 'audienceSha256']) if (event[field] !== null) assert.match(event[field], sha256);
  if (Object.hasOwn(event, 'vantage')) assert.match(event.vantage, identifier);
  if (event.profile === 'delegated-action') {
    assert.match(event.actorSha256, sha256);
    assert.match(event.principalSha256, sha256);
  }
  if (event.profile === 'artifact-signature') assert.match(event.artifactSha256, sha256);
  if (Object.hasOwn(event, 'artifactSignatureAlgorithm')) {
    assert.equal(event.artifactSignatureAlgorithm, 'Ed25519', 'Unsupported artifact signature algorithm');
    assert.ok(event.credentialSha256 !== unknownArtifactSignerSha256 &&
      (event.result === 'accepted' || event.result === 'denied' && event.reason === 'retired-credential'),
      'An artifact signing algorithm requires a verified manifest for the exact bytes');
  }
  assert.ok(profiles.includes(event.profile) && ['live', 'rehearsal'].includes(event.lane) &&
    ['operation', 'retirement'].includes(event.purpose), 'Invalid verifier decision profile or lane');
  assert.ok(Object.hasOwn(verifierDecisionReasons, event.result) && verifierDecisionReasons[event.result].includes(event.reason),
    'Invalid verifier result or reason');
  if (Object.hasOwn(event, 'tokenSignatureAlgorithm') && event.tokenSignatureAlgorithm !== null) {
    assert.ok(['ES256', 'RS256'].includes(event.tokenSignatureAlgorithm) && event.result !== 'unverified' && event.reason !== 'invalid-signature',
      'A token signing algorithm requires a verified signature');
  }
  if (Object.hasOwn(event, 'webhookSignatureAlgorithm')) {
    assert.ok(event.webhookSignatureAlgorithm === 'Ed25519' && event.purpose === 'operation' && event.result === 'accepted' &&
      event.issuerSha256 !== null && event.audienceSha256 !== null, 'A webhook signing algorithm requires an accepted, verified delivery');
  }
  assert.ok(Number.isFinite(Date.parse(event.observedAt)) && event.observedAt === date(Date.parse(event.observedAt)), 'Invalid verifier decision time');
  return event;
}

export const signDecision = (event, key) => seal(validateDecision({ ...event, schemaVersion: 1, kind: 'workflow-verifier' }), key);

export function matchDecisionRule(event, signer, rule) {
  assert.ok(rule && event.source === rule.source && event.profile === rule.profile && event.action === rule.action && signer === rule.signer,
    'Verifier decision is outside its enrolled source, signer, action, or profile');
  if (event.purpose === 'retirement') assert.equal(event.credentialSha256, rule.retiredCredentialSha256,
    'The negative control must present the enrolled retired credential');
}

export function delegatedIdentityMismatch(rule, event) {
  if (rule.profile !== 'delegated-action' || !rule.actorSha256) return null;
  if (event.actorSha256 !== rule.actorSha256) return 'Acting agent differs from enrollment';
  if (event.principalSha256 !== rule.principalSha256) return 'Represented principal differs from enrollment';
  return null;
}

export function evaluateDecision(rule, event, now, maxAgeSeconds) {
  if (!event) return 'missing';
  if (Date.parse(event.observedAt) + maxAgeSeconds * 1000 <= now) return 'stale';
  const scopeMatches = (rule.audienceSha256 === null || event.audienceSha256 === rule.audienceSha256) &&
    (rule.issuerSha256 === null || event.issuerSha256 === rule.issuerSha256) && !delegatedIdentityMismatch(rule, event);
  if (event.result === 'accepted' && (event.purpose === 'retirement' || event.credentialSha256 === rule.retiredCredentialSha256 ||
    !scopeMatches)) return 'policy-violation';
  if (event.purpose === 'retirement' && event.result === 'denied') return retireReasons.includes(event.reason) &&
    scopeMatches ? 'rejected' : 'unverified';
  return event.result;
}

export function summarizeDecisions(records) {
  if (records.some(item => item.status === 'policy-violation')) return 'policy-violation';
  if (records[0].status === 'denied') return 'broken';
  return records[0].status === 'accepted' && (!records[1] || records[1].status === 'rejected') ? 'healthy' : 'unverified';
}

export class TrustDecisions {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_verifier_events (scope TEXT NOT NULL,source TEXT NOT NULL,event TEXT NOT NULL,' +
      ' workflow TEXT NOT NULL,version TEXT NOT NULL,path TEXT NOT NULL,stream TEXT NOT NULL,operation TEXT NOT NULL,purpose TEXT NOT NULL,' +
      ' result TEXT NOT NULL,observed_at TEXT NOT NULL,received_at TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,source,event));' +
      'CREATE INDEX IF NOT EXISTS trust_verifier_lookup ON trust_verifier_events(scope,workflow,version,path,stream,operation,purpose,observed_at);' +
      'CREATE INDEX IF NOT EXISTS trust_verifier_coverage ON trust_verifier_events(scope,workflow,version,path,stream,purpose,observed_at);' +
      'CREATE UNIQUE INDEX IF NOT EXISTS trust_verifier_terminal ON trust_verifier_events(scope,workflow,version,path,stream,operation,purpose)' +
      " WHERE result<>'unverified';");
  }

  record(event, document, now) {
    const [scope, ...fields] = operationBinding(event);
    const prior = this.db.prepare('SELECT document FROM trust_verifier_events WHERE scope=? AND source=? AND event=?')
      .get(scope, event.source, event.eventSha256);
    if (prior) {
      assert.equal(hash(JSON.parse(prior.document)), hash(document), 'Conflicting reuse of verifier source event ID');
      return;
    }
    const result = this.db.prepare('INSERT OR IGNORE INTO trust_verifier_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(scope, event.source, event.eventSha256, ...fields, event.purpose, event.result, event.observedAt, date(now), JSON.stringify(document));
    assert.equal(result.changes, 1, 'This operation already has a terminal decision for this purpose');
  }

  operationInWindow(check, rule, keys, from, to, { includeUnverified = false, receiptFrom = '' } = {}) {
    if (!check.operationSha256) return null;
    const row = this.db.prepare('SELECT document,received_at FROM trust_verifier_events WHERE scope=? AND workflow=? AND version=? AND path=?' +
      " AND stream=? AND operation=? AND purpose='operation' AND observed_at BETWEEN ? AND ? AND received_at BETWEEN ? AND ?" +
      (includeUnverified ? " ORDER BY result='unverified',observed_at DESC,event LIMIT 1" : " AND result<>'unverified'"))
      .get(...operationBinding(check), from, to, receiptFrom, to);
    if (!row) return null;
    const evidence = JSON.parse(row.document);
    const { payload, signer } = openSignedEnvelope(evidence, 'workflow-verifier', keys);
    matchDecisionRule(payload, signer, rule);
    return { payload, evidence, receivedAt: row.received_at };
  }

  assess(check, rule, keys, now, since, maxAgeSeconds, { includeCoverageBasis = false } = {}) {
    const at = date(now);
    const expires = value => Number.isFinite(Date.parse(value)) ? date(Date.parse(value) + maxAgeSeconds * 1000) : null;
    const binding = check?.operationSha256 ? operationBinding(check) : null;
    const read = purpose => {
      const empty = { purpose, status: 'missing', decision: null, observedAt: null, receivedAt: null, expiresAt: null,
        coverageExpiresAt: expires(since), evidence: null };
      if (!binding) return includeCoverageBasis ? { ...empty, coverageBasis: null } : empty;
      const row = this.db.prepare('SELECT document,received_at FROM trust_verifier_events WHERE scope=? AND workflow=? AND version=? AND path=?' +
        " AND stream=? AND operation=? AND purpose=? AND observed_at BETWEEN ? AND ? AND received_at<=?" +
        " ORDER BY result='unverified',observed_at DESC,event LIMIT 1")
        .get(...binding, purpose, since, at, at);
      const coverage = () => previousOperationCoverage(this.db, binding, since, at, expires, { purpose, includeEvidence: includeCoverageBasis });
      if (!row) return { ...empty, ...coverage() };
      const evidence = JSON.parse(row.document);
      const { payload: decision, signer } = openSignedEnvelope(evidence, 'workflow-verifier', keys);
      matchDecisionRule(decision, signer, rule);
      const expiresAt = expires(decision.observedAt);
      return { ...empty, status: evaluateDecision(rule, decision, now, maxAgeSeconds), decision, observedAt: decision.observedAt,
        receivedAt: row.received_at, expiresAt, ...(decision.result === 'unverified' ? coverage() : { coverageExpiresAt: expiresAt }), evidence };
    };
    return [read('operation'), ...(rule.retiredCredentialSha256 ? [read('retirement')] : [])];
  }
}

async function cli() {
  const [filename, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-decisions.mjs verifier-config.json');
  const { signingKeyFile, coordinator, event } = JSON.parse(readFileSync(filename, 'utf8'));
  const document = signDecision(event, readFileSync(signingKeyFile));
  if (!coordinator) return process.stdout.write(JSON.stringify(document) + '\n');
  const origin = new URL(coordinator.origin);
  assert.ok(origin.href === origin.origin + '/' && (origin.protocol === 'https:' ||
    (origin.protocol === 'http:' && origin.hostname === '127.0.0.1')), 'Use HTTPS or loopback');
  assert.match(coordinator.target, identifier);
  const token = process.env[coordinator.tokenEnv];
  assert.ok(token, 'Coordinator credential unavailable');
  const route = '/api/v1/trust-workflows/' + coordinator.target + '/' + event.workflow + '/verifier';
  const response = await fetch(new URL(route, origin), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(document) });
  assert.ok(response.ok, 'Coordinator rejected verifier decision with HTTP ' + response.status);
  process.stdout.write('Submitted signed verifier decision\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  cli().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
