import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

const maxDuration = 24 * 60 * 60 * 1000;
const referencePattern = /^(?:https:\/\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._~/-]*)?|[A-Za-z][A-Za-z0-9._-]{2,95})$/;

function expiry(value) {
  const seconds = Date.parse(value);
  assert.ok(Number.isFinite(seconds) && new Date(seconds).toISOString() === value, 'Expected an ISO UTC hold expiry');
  return seconds;
}

export function holdStatement(request, scope, now = Date.now()) {
  requireShape(request, ['owner', 'reference', 'expiresAt']);
  assert.ok(scope.policyEpoch > 0, 'Enroll an explicit policy epoch before activating a hold');
  assert.match(request.owner, identifier, 'Expected a scoped operator identity');
  assert.ok(typeof request.reference === 'string' && request.reference.length <= 200 && referencePattern.test(request.reference),
    'Expected a cited advisory or incident reference');
  const until = expiry(request.expiresAt);
  assert.ok(until > now && until - now <= maxDuration, 'Hold expiry must be within the next 24 hours');
  return { schemaVersion: 1, kind: 'rsa-policy-hold', targetSha256: scope.selected.targetSha256, policyEpoch: scope.policyEpoch,
    use: 'tls-authentication', owner: request.owner, reference: request.reference,
    issuedAt: new Date(now).toISOString(), expiresAt: request.expiresAt };
}

export function validateHold(document, scope, now = Date.now()) {
  const { payload, signer } = openSignedEnvelope(document, 'rsa-policy-hold', scope.trust.approvalKeys);
  const issued = freshness(payload.issuedAt, now, scope.trust.maxApprovalAgeSeconds);
  assert.ok(expiry(payload.expiresAt) > now, 'The policy hold expired before activation');
  assert.deepEqual(payload, holdStatement({ owner: payload.owner, reference: payload.reference,
    expiresAt: payload.expiresAt }, scope, issued), 'Hold does not match the current target and policy epoch');
  return { payload, signer };
}

export const holdSchema =
  'CREATE TABLE IF NOT EXISTS policy_holds (target TEXT NOT NULL, idempotency TEXT NOT NULL, hold_hash TEXT NOT NULL,' +
  ' epoch INTEGER NOT NULL, expires_at TEXT NOT NULL, approver TEXT NOT NULL, activated_at TEXT NOT NULL, document TEXT NOT NULL,' +
  ' PRIMARY KEY (target,idempotency), UNIQUE (target,hold_hash));';

function status(row, scope, now) {
  return Date.parse(row.expires_at) > now ? 'active' : row.epoch >= scope.policyEpoch ? 'review-required' : 'cleared';
}

function summary(row, scope, now) {
  return { state: status(row, scope, now), holdSha256: row.hold_hash, approver: row.approver,
    activatedAt: row.activated_at, hold: JSON.parse(row.document) };
}

export function recordHold(db, scope, actor, principals, document, idempotency, now = Date.now()) {
  assert.match(idempotency, sha256, 'Expected a SHA-256 idempotency key');
  const target = scope.selected.targetId;
  const holdHash = hash(document);
  const prior = db.prepare('SELECT * FROM policy_holds WHERE target=? AND idempotency=?').get(target, idempotency);
  if (prior) {
    assert.equal(prior.hold_hash, holdHash, 'Idempotency key was reused for a different hold');
    const held = JSON.parse(prior.document);
    const { payload } = openSignedEnvelope(held, 'rsa-policy-hold', scope.trust.approvalKeys);
    assert.equal(payload.owner, actor, 'Hold owner is another operator');
    return summary(prior, scope, now);
  }
  assert.ok(!db.prepare('SELECT 1 FROM policy_holds WHERE target=? AND hold_hash=?').get(target, holdHash),
    'This signed hold was already recorded');
  const { payload, signer } = validateHold(document, scope, now);
  assert.equal(payload.owner, actor, 'Hold owner differs from the authenticated operator');
  const eligible = principals.filter(entry => entry.id !== actor && entry.role === 'approver' &&
    entry.targets.includes(target) && entry.approvalKeyId === signer);
  assert.equal(eligible.length, 1, 'Hold requires an independently enrolled approver');
  const approver = eligible[0].id;
  const activatedAt = new Date(now).toISOString();
  db.prepare('INSERT INTO policy_holds (target,idempotency,hold_hash,epoch,expires_at,approver,activated_at,document)' +
    ' VALUES (?,?,?,?,?,?,?,?)').run(target, idempotency, holdHash, payload.policyEpoch, payload.expiresAt, approver,
    activatedAt, JSON.stringify(document));
  return summary({ epoch: payload.policyEpoch, expires_at: payload.expiresAt, hold_hash: holdHash, approver,
    activated_at: activatedAt, document: JSON.stringify(document) }, scope, now);
}

export function listHolds(db, scope, now = Date.now()) {
  return db.prepare('SELECT * FROM policy_holds WHERE target=? ORDER BY rowid DESC LIMIT 20').all(scope.selected.targetId)
    .map(row => summary(row, scope, now));
}

export function assertPolicyAllowsDispatch(db, scope, now) {
  const blocked = db.prepare('SELECT epoch, expires_at FROM policy_holds' +
    ' WHERE target=? AND (expires_at>? OR epoch>=?) ORDER BY expires_at DESC LIMIT 1')
    .get(scope.selected.targetId, new Date(now).toISOString(), scope.policyEpoch ?? 0);
  assert.ok(!blocked, blocked && status(blocked, scope, now) === 'active'
    ? 'TLS authentication policy hold is active'
    : 'Policy hold expired and requires fresh evaluation and approval under a new epoch');
}
