import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { pathChecks, verifiedRetirement } from './trust-vantages.mjs';

const time = value => new Date(value).toISOString();
const validTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && time(Date.parse(value)) === value;
const maxMinutes = { order: 1440, exception: 15, 'ca-control': 1440 };

export function orderRequest(plan) {
  return { type: 'order', rollout: plan.id, workflow: plan.workflowId, targetSha256: plan.scope, since: plan.since,
    ...(plan.requireConsumerOutcomes && { requireConsumerOutcomes: true }),
    ...(plan.consumerReceiptTimingRequired && { consumerReceiptTimingRequired: true }),
    order: plan.waves.map(wave => ({ target: wave.target, ...wave.rotation })) };
}

export function caControlRequest(plan, wave) {
  const binding = wave.rotation ?? wave.workflowBinding;
  assert.ok(binding?.retiredCaControls, 'This wave has no retirement controls to approve');
  return { type: 'ca-control', rollout: plan.id, workflow: plan.workflowId, targetSha256: plan.scope,
    release: wave.id, proposalSha256: wave.proposalSha256,
    destination: { target: wave.target, targetSha256: binding.targetSha256, version: binding.version, policy: binding.policy,
      retiredIdentity: binding.retiredIdentity, retiredCaControls: binding.retiredCaControls } };
}

export function rotationExposures(rows) {
  return (rows ?? []).filter(row => row.status !== 'ready').map(row => ({
    consumer: row.rule.id, path: row.rule.path, vantage: row.rule.vantage, expected: row.expected,
    status: row.status, stages: Object.fromEntries(Object.entries(row.stages).filter(([, stage]) => stage.status !== 'observed')
      .map(([name, stage]) => [name, { status: stage.status, digest: stage.event?.digest ?? null }])),
  }));
}

export function exceptionRequest(plan, wave, proof) {
  const exposures = rotationExposures(proof);
  assert.ok(exposures.length && exposures.every(row => row.status !== 'sequence-unverified' &&
    Object.entries(row.stages).every(([stage, { status }]) =>
      ['missing', 'unknown', 'stale', 'source-unenrolled'].includes(status) ||
      (['loaded', 'exercised'].includes(stage) && status === 'different-digest'))),
  'Only missing, stale, unknown, or lagging consumer evidence can have an emergency exception');
  return { type: 'exception', rollout: plan.id, workflow: plan.workflowId, targetSha256: plan.scope,
    release: wave.id, proposalSha256: wave.proposalSha256, wave: wave.rotation,
    ...(plan.requireConsumerOutcomes && { requireConsumerOutcomes: true }),
    ...(plan.consumerReceiptTimingRequired && { consumerReceiptTimingRequired: true }), exposures };
}

function authorization(request, reason, approvedAt, expiresAt) {
  assert.ok(Object.hasOwn(maxMinutes, request.type), 'Choose a rotation order, exception, or CA control approval');
  assert.match(request.rollout, sha256);
  assert.match(request.targetSha256, sha256);
  assert.match(request.workflow, identifier);
  assert.ok(typeof reason === 'string' && reason.trim() === reason && reason.length >= 10 && reason.length <= 1200,
    'Record the reason for approving this emergency action');
  assert.ok(validTime(approvedAt) && validTime(expiresAt) && expiresAt > approvedAt &&
    Date.parse(expiresAt) - Date.parse(approvedAt) <= maxMinutes[request.type] * 60_000, 'Emergency authorization expiry is outside its permitted window');
  return { schemaVersion: 1, kind: 'trust-rotation-authorization', request, reason, approvedAt, expiresAt };
}

export function signRotationAuthorization(request, reason, approvedAt, expiresAt, key) {
  return seal(authorization(request, reason, approvedAt, expiresAt), key);
}

export function verifyRotationAuthorization(record, expected, scope, at) {
  requireShape(record, ['actor', 'receivedAt', 'document']);
  assert.match(record.actor, identifier);
  const { payload, signer } = openSignedEnvelope(record.document, 'trust-rotation-authorization', scope.trust.approvalKeys);
  assert.deepEqual(payload, authorization(expected, payload.reason, payload.approvedAt, payload.expiresAt),
    expected.type === 'ca-control' ? 'Approval is for a different CA control or release' : 'Approval is for different emergency scope or exposure');
  assert.ok(validTime(record.receivedAt) && payload.approvedAt <= record.receivedAt && record.receivedAt <= at &&
    at < payload.expiresAt, 'Emergency approval expired or was not available at the decision time');
  return { signer, expiresAt: payload.expiresAt, reason: payload.reason };
}

export function rolloutProbeReceiptHoldReason(target, evidence) {
  if (evidence?.probeReceiptTimingRequired !== true || evidence.state !== 'healthy') return null;
  for (const { path, ...item } of evidence.paths) {
    const missing = pathChecks(item).find(check => typeof check.probeReceivedAt !== 'string');
    if (missing) return 'Rollout held: ' + target + ' · ' + path.from.name + ' → ' + path.to.name +
      ' · ' + (missing.vantage ?? 'Default observer') + ' · Probe receipt time is Unknown';
  }
  return null;
}

export function compliantRotationLive(proof, { retiredIdentity, retiredCaControls }) {
  return proof.evidence.state === 'healthy' && !rolloutProbeReceiptHoldReason(proof.target, proof.evidence) &&
    (retiredIdentity === null || verifiedRetirement(proof.evidence.paths, retiredIdentity, retiredCaControls)) &&
    (!proof.consumerProof || proof.consumerProof.every(row => row.status === 'ready'));
}

export function waveEvidenceHoldReason(criterion, proof, binding) {
  const { target, evidence, consumerProof } = proof;
  const { retiredIdentity, retiredCaControls } = binding;
  if (['preceding-live', 'shadow-paths', 'baseline-live'].includes(criterion)) {
    const receiptHold = rolloutProbeReceiptHoldReason(target, evidence);
    if (receiptHold) return receiptHold;
  }
  let reason;
  switch (criterion) {
    case 'preceding-live':
      if (!compliantRotationLive(proof, binding)) reason = retiredIdentity === null ?
        ' needs current live replacement evidence' : ' needs current live replacement and retired-identity rejection';
      break;
    case 'shadow-paths':
      if (evidence.state !== 'healthy') reason = ' needs passing shadow checks on every required path';
      break;
    case 'baseline-live':
      if (evidence.state !== 'healthy') reason = ' has unhealthy or unverified live paths';
      break;
    case 'shadow-retirement':
      if (retiredIdentity !== null && !verifiedRetirement(evidence.paths, retiredIdentity, retiredCaControls)) {
        reason = ' must reject the scoped retired identity in rehearsal';
      }
      break;
    case 'shadow-consumers': {
      const blocked = consumerProof?.find(row => row.status !== 'ready');
      if (blocked) reason = ' · ' + blocked.rule.id + ' · ' + blocked.status.replaceAll('-', ' ');
      break;
    }
    default:
      assert.fail('Unsupported rollout evidence hold criterion');
  }
  return reason ? 'Rollout held: ' + target + reason : null;
}

export class RotationApprovals {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_rotation_approvals (id TEXT PRIMARY KEY,rollout TEXT NOT NULL,request TEXT NOT NULL,' +
      ' expires TEXT NOT NULL,received TEXT NOT NULL,document TEXT NOT NULL);' +
      'CREATE INDEX IF NOT EXISTS trust_rotation_request ON trust_rotation_approvals(rollout,request,expires,received)');
  }

  current(request, at) {
    const row = this.db.prepare('SELECT document FROM trust_rotation_approvals WHERE rollout=? AND request=? AND received<=? AND expires>?' +
      ' ORDER BY received DESC,id LIMIT 1').get(request.rollout, hash(request), at, at);
    return row ? JSON.parse(row.document) : null;
  }

  save(record, request, expiresAt) {
    this.db.prepare('INSERT OR IGNORE INTO trust_rotation_approvals VALUES (?,?,?,?,?,?)')
      .run(hash(record.document), request.rollout, hash(request), expiresAt, record.receivedAt, JSON.stringify(record));
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [requestFile, keyFile, expiresAt, reason, ...extra] = process.argv.slice(2);
    assert.ok(requestFile && keyFile && expiresAt && reason && !extra.length,
      'Usage: node src/trust-emergency.mjs request.json approver-key.pem expires-at-utc "reason"');
    const request = JSON.parse(readFileSync(requestFile, 'utf8'));
    process.stdout.write(JSON.stringify(signRotationAuthorization(request, reason, time(Date.now()), expiresAt, readFileSync(keyFile))) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
