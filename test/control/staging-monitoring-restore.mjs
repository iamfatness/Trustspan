import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, requireShape, sha256 } from '../../src/release-state.mjs';
import { verifyMonitoringRestoreRecoverySnapshot, verifyMonitoringRestoreSet } from '../../src/release-restore.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { compareEvidenceRetention, measureFootprintCaptureWindow, verifyEvidenceRetentionSnapshot } from '../../src/trust-retention.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { notificationHealthKind } from '../../src/trust-notification-status.mjs';

const [mode, input, argument, snapshot, ...extra] = process.argv.slice(2);
assert.ok(['prepare', 'held', 'notification-health', 'canary', 'record', 'verify', 'verify-footprint'].includes(mode) &&
  input && argument && (!extra.length || mode === 'verify-footprint'));
const readFile = file => JSON.parse(readFileSync(file, 'utf8'));
const read = name => readFile(join(input, name));
const write = (name, content) => writeFileSync(join(input, name), JSON.stringify(content) + '\n', { mode: 0o600 });
const pem = name => readFileSync(join(input, name), 'utf8');
const writePrivate = (name, value) => writeFileSync(join(input, name), value, { mode: 0o600 });
const signers = () => generateKeyPairSync('ed25519', {
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' }, publicKeyEncoding: { format: 'pem', type: 'spki' },
});
const origin = 'https://localhost:28789';
const storageKind = 'staging-monitoring-restore-storage';
const primaryId = 'fixture';
const peerId = 'fixture-peer';

function prepare() {
  const original = readFile(join(argument, 'config.json'));
  const [primary] = original.targets;
  const predecessorTrust = primary.verification.trust;
  for (const file of ['ca.pem', 'coordinator-signing.key', 'observer-signing.key', 'application-signing.key',
    'fixture-operator.token', 'fixture-reviewer.token']) writePrivate(file, readFileSync(join(argument, file)));
  const approver = signers();
  const peerApprover = signers();
  const peerSigner = signers();
  const peerObserver = signers();
  writePrivate('fixture-approver.key', approver.privateKey);
  writePrivate('fixture-peer-approver.key', peerApprover.privateKey);
  writePrivate('fixture-peer-observer.key', peerObserver.privateKey);
  writePrivate('peer-coordinator-signing.key', peerSigner.privateKey);
  primary.verification.trust.approvalKeys = [approver.publicKey];
  const peerManifest = { ...primary.verification.manifest, targetId: peerId };
  const peer = { ...primary, coordinatorKeyPath: '/etc/trustspan/config/peer-coordinator-signing.key', verification: {
    ...primary.verification, manifest: peerManifest, coordinatorKey: peerSigner.publicKey, trust: {
      ...predecessorTrust, targetSha256: target(peerManifest).targetSha256, approvalKeys: [peerApprover.publicKey],
      evidenceKeys: [peerObserver.publicKey, predecessorTrust.evidenceKeys[1]],
    },
  } };
  original.targets.push(peer);
  for (const principal of original.principals.filter(item => item.role !== 'collector')) principal.targets = [primaryId, peerId];
  write('config.json', original);
}

async function verify(packet, revision, archive, capture) {
  assert.match(revision, gitCommit);
  const hasNotificationHealth = packet.schemaVersion === 2;
  assert.ok(hasNotificationHealth || packet.schemaVersion === 1, 'Unsupported installed restore evidence version');
  requireShape(packet, ['schemaVersion', 'verification', 'reports', 'before', 'held', 'recovered', 'storage',
    ...(hasNotificationHealth ? ['notificationHealth'] : [])]);
  const scopes = new Map(packet.verification.map(config => [config.manifest.targetId, verificationScope(config)]));
  assert.equal(packet.verification.length, 2);
  assert.deepEqual([...scopes.keys()].sort(), [primaryId, peerId]);
  const scope = scopes.get(primaryId);
  const result = verifyMonitoringRestoreSet(packet.reports, scopes);
  const { payload: storage } = openSignedEnvelope(packet.storage, storageKind, scope.trust.evidenceKeys.slice(0, 1));
  const hasRecoveredSnapshot = Object.hasOwn(storage, 'recoveredSnapshotSha256');
  requireShape(storage, ['schemaVersion', 'kind', 'at', 'evidenceClass', 'sourceRevision', 'targetSha256', 'snapshotSha256',
    'sourceClaim', 'standbyClaim', 'sourceStoppedAt', 'heldWriteStatus', 'incompleteApprovalRejected',
    ...(hasRecoveredSnapshot ? ['recoveredSnapshotSha256'] : [])]);
  if (hasRecoveredSnapshot) assert.match(storage.recoveredSnapshotSha256, sha256);
  assert.equal(storage.schemaVersion, 1);
  assert.equal(storage.evidenceClass, 'owned-staging');
  assert.equal(storage.sourceRevision, revision);
  assert.equal(storage.targetSha256, scope.selected.targetSha256);
  assert.equal(storage.snapshotSha256, result.snapshotSha256);
  assert.match(storage.sourceClaim, /^[a-f0-9-]{36}$/);
  assert.match(storage.standbyClaim, /^[a-f0-9-]{36}$/);
  assert.notEqual(storage.sourceClaim, storage.standbyClaim);
  assert.equal(storage.heldWriteStatus, 409);
  assert.equal(storage.incompleteApprovalRejected, true);
  const report = packet.reports.find(item => item.target === primaryId).report;
  const recovery = await verifyMonitoringRestoreRecoverySnapshot(report, packet.before, packet.recovered, scope, archive, undefined, capture);
  const [before, held, recovered] = [packet.before, packet.held, packet.recovered].map(document => {
    verifyTrustExport(document, 'trust-incident', scope);
    return openSignedEnvelope(document, 'trust-incident', [scope.coordinator]).payload;
  });
  assert.equal(held.id, before.id);
  assert.deepEqual(held.events, before.events);
  assert.deepEqual(held.actions, before.actions);
  assert.deepEqual(held.checks, before.checks);
  for (const incident of [before, held, recovered]) assert.equal(incident.coordinatorBuild?.sourceRevision, revision);
  assert.ok([storage.sourceStoppedAt, storage.at].every(value => new Date(value).toISOString() === value));
  assert.ok(before.at < storage.sourceStoppedAt && storage.sourceStoppedAt < result.restoredAt &&
    result.restoredAt <= held.at && held.at < result.reconciledAt && recovered.at <= storage.at);
  assert.ok(recovery.signedApplicationOutcomes > 0);
  let notificationHealth;
  if (hasNotificationHealth) {
    const checkpoints = packet.notificationHealth;
    requireShape(checkpoints, ['source', 'held', 'recovered']);
    const [source, standby, resumed] = ['source', 'held', 'recovered'].map(name => {
      const view = verifyTrustExport(checkpoints[name], notificationHealthKind, scope);
      assert.deepEqual(view.coordinatorBuild, before.coordinatorBuild);
      return view;
    });
    assert.deepEqual([source.routing, standby.routing, resumed.routing], ['not-configured', 'reconcile-only', 'not-configured']);
    assert.ok(before.at <= source.at && source.at < storage.sourceStoppedAt && held.at <= standby.at &&
      standby.at < result.reconciledAt && recovered.at <= resumed.at && resumed.at <= storage.at);
    assert.ok(source.backlog.queued > 0 && source.backlog.queued === source.backlog.pending);
    assert.deepEqual(standby.backlog, source.backlog, 'The held standby changed the archived backlog');
    assert.ok(resumed.backlog.queued > standby.backlog.queued && resumed.backlog.pending === resumed.backlog.queued &&
      resumed.backlog.oldestPendingAt === standby.backlog.oldestPendingAt,
      'Recovery must queue its notice while preserving the opening on a target without routes');
    notificationHealth = { sourceAt: source.at, heldAt: standby.at, recoveredAt: resumed.at, heldPending: standby.backlog.pending,
      recoveredPending: resumed.backlog.pending, oldestPendingAt: source.backlog.oldestPendingAt };
  }
  return { evidenceClass: storage.evidenceClass, sourceRevision: revision, targets: result.targets.map(item => item.target),
    snapshotSha256: result.snapshotSha256, snapshotBytes: recovery.snapshotBytes, independentStandbyClaim: true,
    heldWriteRejected: true, reconciliationMs: result.reconciliationMs, recoveryMs: recovery.recoveryMs,
    incident: recovered.id, recoveredAt: recovery.recoveredAt, recoveryVerified: true,
    ...(recovery.backupCapture && { backupCapture: recovery.backupCapture }), ...(notificationHealth && { notificationHealth }) };
}

async function verifyFootprint() {
  const packet = read('restore.json');
  const archive = join(input, 'snapshot.sqlite');
  const captureNames = ['source-capture.json', 'recovered-capture.json'];
  const requirements = [snapshot, ...extra].filter(Boolean);
  assert.ok(requirements.every(flag => ['--require-captures', '--require-notification-health'].includes(flag)), 'Unknown footprint verification option');
  const captures = requirements.includes('--require-captures') || captureNames.some(name => existsSync(join(input, name))) ? captureNames.map(read) : [];
  const [earlierCapture, laterCapture] = captures;
  const restore = await verify(packet, argument, archive, earlierCapture);
  if (requirements.includes('--require-notification-health')) assert.ok(restore.notificationHealth,
    'Installed restore evidence is missing the signed notification backlog');
  const scope = verificationScope(packet.verification.find(config => config.manifest.targetId === primaryId));
  const { payload: storage } = openSignedEnvelope(packet.storage, storageKind, scope.trust.evidenceKeys.slice(0, 1));
  const before = read('checkout-before.json');
  const after = read('checkout-after.json');
  const [opening, recovered, control] = await Promise.all([
    verifyEvidenceRetentionSnapshot(before, scope, archive),
    verifyEvidenceRetentionSnapshot(after, scope, join(input, 'recovered.sqlite')),
    verifyEvidenceRetentionSnapshot(read('canary-before.json'), scope, archive),
  ]);
  assert.equal(opening.workflow, 'checkout');
  assert.equal(control.workflow, 'restore-canary');
  assert.equal(recovered.snapshotSha256, storage.recoveredSnapshotSha256);
  assert.equal(opening.before, recovered.before);
  assert.equal(opening.before, control.before);
  assert.equal(opening.workflowRevision, recovered.workflowRevision);
  for (const family of ['incident-events', 'incident-actions', 'incident-checkpoints']) {
    assert.ok(opening.counts[family].all.records > 0);
    assert.deepEqual(control.counts[family].all, { records: 0, bytes: 0 });
  }
  if (restore.notificationHealth) {
    assert.equal(restore.notificationHealth.heldPending, opening.counts['incident-notifications'].all.records);
    assert.equal(restore.notificationHealth.recoveredPending, recovered.counts['incident-notifications'].all.records);
  }
  const { countsDelta, storedPayloadBytesDelta } = compareEvidenceRetention(before, after, scope);
  assert.equal(countsDelta['application-outcomes'].all.records, 1);
  assert.ok(countsDelta['incident-events'].all.records > 0);
  assert.equal(countsDelta['incident-actions'].all.records, 0);
  assert.ok(storedPayloadBytesDelta > 0);
  let captureWindow;
  if (captures.length) {
    captureWindow = measureFootprintCaptureWindow({ footprint: opening, capture: earlierCapture },
      { footprint: recovered, capture: laterCapture }, scope);
    assert.ok(captureWindow.earlier.completedAt <= storage.sourceStoppedAt &&
      captureWindow.later.startedAt >= restore.recoveredAt,
    'Footprint captures must bracket standby reconciliation and checkout recovery');
    if (restore.notificationHealth) assert.ok(restore.notificationHealth.sourceAt <= captureWindow.earlier.startedAt,
      'Capture source notification health before starting the backup');
  }
  return { ...restore, workflow: opening.workflow, workflowRevision: opening.workflowRevision,
    recoveredSnapshotSha256: recovered.snapshotSha256, recoveredSnapshotBytes: recovered.snapshotBytes,
    storedPayloadBytesDelta, signedApplicationOutcomesAdded: countsDelta['application-outcomes'].all.records,
    footprintSnapshotsVerified: true, ...(captureWindow && { captureWindow }) };
}

async function captureHeld() {
  const { verification } = read('config.json').targets[0];
  const scope = verificationScope(verification);
  const { payload: incident } = openSignedEnvelope(read('workflow-before.json'), 'trust-incident', [scope.coordinator]);
  const incidentPath = origin + '/api/v1/trust-workflows/' + primaryId + '/' + incident.workflow + '/incident';
  const rejected = await fetch(incidentPath, { method: 'POST', headers: {
    authorization: 'Bearer ' + pem('fixture-operator.token'), 'content-type': 'application/json',
  }, body: JSON.stringify({ incident: incident.id, request: randomUUID(), type: 'mitigation', note: 'Held standby write' }),
  redirect: 'error', signal: AbortSignal.timeout(5000) });
  assert.equal(rejected.status, 409);
  const held = await fetch(incidentPath + '-export?id=' + incident.id, {
    headers: { authorization: 'Bearer ' + pem('fixture-reviewer.token') }, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  assert.equal(held.status, 200);
  write('held-incident.json', await held.json());
  write('held-write-status.json', rejected.status);
  await captureNotificationHealth('held');
}

async function captureNotificationHealth(checkpoint) {
  assert.ok(['source', 'held', 'recovered'].includes(checkpoint));
  const response = await fetch(origin + '/api/v1/trust-workflows/' + primaryId + '/notification-health', {
    headers: { authorization: 'Bearer ' + pem('fixture-reviewer.token') }, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  assert.ok(response.ok, 'Cannot capture standby notification health');
  write('notification-health-' + checkpoint + '.json', await response.json());
}

async function canary() {
  const binding = read('bindings.json').canaries[argument];
  assert.ok(binding, 'Choose an enrolled standby canary');
  const probe = await runTrustProbe({ ...binding, url: origin + '/health', expectedStatus: 200,
    expectedBodySha256: digest('{"status":"reconcile-only"}\n'), disallowedIdentities: [],
    caFile: join(input, 'ca.pem'), signingKeyFile: join(input, argument === primaryId ? 'observer-signing.key' : 'fixture-peer-observer.key') });
  console.log(JSON.stringify(probe));
}

if (mode === 'prepare') prepare();
else if (mode === 'canary') await canary();
else if (mode === 'held') await captureHeld();
else if (mode === 'notification-health') await captureNotificationHealth(argument);
else if (mode === 'verify') console.log(JSON.stringify(await verify(readFile(input === '-' ? 0 : input), argument, snapshot)));
else if (mode === 'verify-footprint') console.log(JSON.stringify(await verifyFootprint()));
else {
  const verification = read('config.json').targets.map(entry => entry.verification);
  const { selected } = verificationScope(verification[0]);
  const storage = seal({ ...read('storage.json'), schemaVersion: 1, kind: storageKind, at: new Date().toISOString(),
    targetSha256: selected.targetSha256, evidenceClass: 'owned-staging', sourceRevision: argument }, pem('observer-signing.key'));
  const packet = { schemaVersion: 2, verification, reports: read('restore-reports.json'), before: read('workflow-before.json'),
    held: read('held-incident.json'), recovered: read('workflow-recovered.json'), storage,
    notificationHealth: Object.fromEntries(['source', 'held', 'recovered'].map(name => [name, read('notification-health-' + name + '.json')])) };
  await verify(packet, argument, snapshot);
  console.log(JSON.stringify(packet));
}
