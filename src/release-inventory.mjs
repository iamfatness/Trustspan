import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

const modes = ['hybrid', 'classical'];
const comparison = ['matched', 'different', 'unknown'];

function valueIn(value, allowed, field) {
  assert.ok(allowed.includes(value), 'Invalid inventory ' + field);
  return value;
}

function certificate(raw, role = null) {
  assert.equal(typeof raw?.sha256, 'string', 'Missing certificate fingerprint');
  const sha = raw.sha256.replaceAll(':', '').toLowerCase();
  assert.match(sha, sha256);
  assert.ok(raw.keyType === null || /^[a-z0-9-]{1,24}$/.test(raw.keyType), 'Invalid certificate key type');
  assert.ok(raw.rsaBits === null || (Number.isSafeInteger(raw.rsaBits) && raw.rsaBits >= 512 && raw.rsaBits <= 65536),
    'Invalid RSA modulus size');
  const expiresAt = raw.expiresAt ?? null;
  assert.ok(expiresAt === null || (Number.isFinite(Date.parse(expiresAt)) && new Date(expiresAt).toISOString() === expiresAt),
    'Invalid certificate expiry');
  return { sha256: sha, keyType: raw.keyType, rsaBits: raw.rsaBits, expiresAt, ...(role && { role }) };
}

function inventoryPath(raw, mode) {
  assert.ok(raw && typeof raw === 'object', 'Missing certificate path observation');
  const transport = raw.transport;
  const authentication = transport?.serverAuthentication;
  const chain = authentication?.chain ?? [];
  assert.ok(Array.isArray(chain) && chain.length <= 12, 'Invalid certificate path');
  const group = valueIn(transport?.group ?? null,
    [null, mode === 'hybrid' ? 'X25519MLKEM768' : 'X25519'], 'TLS group');
  return { group, leafComparison: valueIn(raw.leafComparison, comparison, 'leaf comparison'),
    anchorComparison: valueIn(raw.anchorComparison, comparison, 'anchor comparison'),
    authentication: {
      status: valueIn(authentication?.status ?? 'unknown', ['rsa-observed', 'no-rsa-observed', 'unknown'], 'authentication'),
      chain: chain.map(item => certificate(item, valueIn(item.role, ['leaf', 'issuer', 'anchor'], 'certificate role'))),
    } };
}

function project(row) {
  assert.match(row.owner, identifier);
  const issued = row.issued && {
    status: valueIn(row.issued.status, ['unavailable', 'issuing', 'ready', 'unknown'], 'issuer status'),
    revision: row.issued.revision ?? null,
    certificate: row.issued.certificate ? certificate(row.issued.certificate) : null,
  };
  assert.ok(!issued || issued.revision === null || (Number.isSafeInteger(issued.revision) && issued.revision > 0), 'Invalid issuance revision');
  assert.ok(!row.trust || (Array.isArray(row.trust.anchors) && row.trust.anchors.length <= 100),
    'The inventory trust bundle exceeds the certificate limit');
  const trust = row.trust && {
    status: valueIn(row.trust.status, ['unavailable', 'unverified', 'observed'], 'trust bundle status'),
    anchors: row.trust.anchors.map(item => certificate(item)),
  };
  return { owner: row.owner, issued: issued ?? null, trust: trust ?? null,
    issuanceChange: valueIn(row.issuanceChange, ['unknown', 'changed', 'unchanged'], 'issuance change'),
    active: Object.fromEntries(modes.map(mode => [mode, inventoryPath(row.active[mode], mode)])) };
}

export function inventoryStatement(report, selected) {
  assert.ok(report?.schemaVersion === 1 && Array.isArray(report.targets), 'Expected a certificate inventory report');
  const rows = report.targets.filter(item => item.id === selected.targetId && item.environment === selected.environment);
  assert.equal(rows.length, 1, 'Inventory does not identify exactly one enrolled target');
  freshness(report.observedAt, Date.now(), 30 * 86400);
  return { schemaVersion: 1, kind: 'certificate-inventory', target: selected.targetId,
    targetSha256: selected.targetSha256, observedAt: report.observedAt, report: project(rows[0]) };
}

export function validateInventory(document, scope, now = Date.now(), allowStale = false) {
  const { payload } = openSignedEnvelope(document, 'certificate-inventory', scope.trust.evidenceKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'target', 'targetSha256', 'observedAt', 'report']);
  assert.equal(payload.target, scope.selected.targetId, 'Inventory is for a different target');
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Inventory is for a different enrollment');
  if (!allowStale) freshness(payload.observedAt, now, scope.trust.maxObservationAgeSeconds);
  assert.ok(payload.report?.active?.hybrid && payload.report.active.classical, 'Missing inventory observations');
  const { active, ...rest } = payload.report;
  const raw = { ...rest, active: Object.fromEntries(modes.map(mode => {
    const { authentication, group, leafComparison, anchorComparison } = active[mode];
    return [mode, { transport: { group, serverAuthentication: authentication }, leafComparison, anchorComparison }];
  })) };
  assert.deepEqual(project(raw), payload.report, 'Inventory carries unexpected fields');
  assert.ok(Number.isFinite(Date.parse(payload.observedAt)) && new Date(payload.observedAt).toISOString() === payload.observedAt,
    'Invalid inventory observation time');
  return payload;
}

export const inventorySchema =
  'CREATE TABLE IF NOT EXISTS certificate_inventory (target_hash TEXT PRIMARY KEY, observed_at TEXT NOT NULL, document TEXT NOT NULL);';

export function saveInventory(db, scope, document) {
  const value = validateInventory(document, scope);
  const update = db.prepare('INSERT INTO certificate_inventory (target_hash,observed_at,document) VALUES (?,?,?)' +
    ' ON CONFLICT(target_hash) DO UPDATE SET observed_at=excluded.observed_at, document=excluded.document' +
    ' WHERE excluded.observed_at > certificate_inventory.observed_at');
  const stored = update.run(value.targetSha256, value.observedAt, JSON.stringify(document));
  if (stored.changes === 0) {
    const prior = db.prepare('SELECT document FROM certificate_inventory WHERE target_hash=?').get(value.targetSha256);
    assert.equal(hash(document), hash(JSON.parse(prior.document)), 'Stale or conflicting inventory observation');
  }
  return value;
}

export function getInventory(db, scope, now = Date.now()) {
  const row = db.prepare('SELECT document FROM certificate_inventory WHERE target_hash=?').get(scope.selected.targetSha256);
  const identity = { target: scope.selected.targetId, environment: scope.selected.environment };
  if (!row) return { ...identity, coverage: 'unobserved', observedAt: null, report: null };
  let value;
  try {
    value = validateInventory(JSON.parse(row.document), scope, now, true);
  } catch (error) {
    if (error.code !== 'ERR_ASSERTION') throw error;
    return { ...identity, coverage: 'unverified', observedAt: null, report: null };
  }
  const coverage = now - Date.parse(value.observedAt) > scope.trust.maxObservationAgeSeconds * 1000 ? 'stale' : 'current';
  return { ...identity, coverage, observedAt: value.observedAt, report: value.report };
}
