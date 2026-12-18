import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { constants, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { approvalFor, digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { archiveSnapshot, restoreDatabase, snapshotDatabase, verifySnapshot } from '../src/release-backup.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { approveRestoration, restorationRequest, resumeRestoration, verifyMonitoringRestoreSet } from '../src/release-restore.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { signGraphSnapshot, TrustGraph } from '../src/trust-graph.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { isIncidentReceiptNotice, incidentDestinationFingerprint, receiverReceiptContext } from '../src/trust-notification-status.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { RiskRecommendations } from '../src/trust-risk.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { compareEvidenceRetention, profileEvidenceRetention, verifyEvidenceRetention, verifyEvidenceRetentionSnapshot } from '../src/trust-retention.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { startEstateNotificationReceiver } from './control/estate-restore.mjs';

const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = keys();
const graphSourceSigner = keys();
const incidentReceiver = keys();
const approver = keys();
const coordinator = keys();
const manifest = { schemaVersion: 1, environment: 'staging', targetId: 'stage-east', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('test-policy') };
const selected = target(manifest);
const argo = { context: 'kind-test', namespace: 'argocd', application: 'stage-east', project: 'staging',
  repoURL: 'http://git.fixture.svc/repo.git', path: 'stage-east', destinationNamespace: 'stage-east' };
const verification = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256, maxObservationAgeSeconds: 60,
  maxApprovalAgeSeconds: 60, evidenceKeys: [observer.publicKey, graphSourceSigner.publicKey, incidentReceiver.publicKey], approvalKeys: [approver.publicKey],
} };
const scope = verificationScope(verification);
const root = mkdtempSync(join(tmpdir(), 'trustspan-backup-'));
const kubeconfig = join(root, 'kubeconfig.json');
writeFileSync(kubeconfig, JSON.stringify({ apiVersion: 'v1', kind: 'Config', clusters: [], contexts: [], users: [] }), { mode: 0o600 });
const database = join(root, 'working.sqlite');
const destination = join(root, 'snapshot.sqlite');
const targets = new Map([[manifest.targetId, { ...scope, argo, privateKey: coordinator.privateKey }]]);
const store = new ReleaseStore(database, targets);
let primaryClosed = false;
let primary;
let standbyServer;
let webhookServer;
const retryGate = Promise.withResolvers();
const sourceCommit = 'b'.repeat(40);
const at = new Date().toISOString();
const proof = (phase, revision, time = at) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, time, sourceCommit, phase), observer.privateKey);
};

async function until(description, read, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  do {
    const result = await read();
    if (result) return result;
    await delay(75);
  } while (Date.now() < deadline);
  assert.fail('Timed out waiting for ' + description);
}

async function startCoordinator(config, db, integrations, cert, token) {
  const child = spawn(process.execPath, [fileURLToPath(new URL('../src/release-server.mjs', import.meta.url)), config, db], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: integrations, TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '', NODE_EXTRA_CA_CERTS: cert,
      KUBECONFIG: kubeconfig },
  });
  const closed = once(child, 'close');
  const stop = async signal => {
    if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    await closed;
  };
  let output = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-2000); });
  try {
    const port = await until('the coordinator listener', () => {
      assert.equal(child.exitCode, null, output);
      return /listening on port (\d+)/.exec(output)?.[1];
    });
    const api = async (route, input, status = 200) => {
      const response = await fetch('http://127.0.0.1:' + port + route, {
        headers: { authorization: 'Bearer ' + token, ...(input && { 'content-type': 'application/json' }) },
        ...(input && { method: 'POST', body: JSON.stringify(input) }), signal: AbortSignal.timeout(5000),
      });
      const payload = await response.json();
      assert.equal(response.status, status, payload.error);
      return payload;
    };
    return { api, stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

async function verifyMonitoringRestore() {
  const configPath = join(root, 'monitor-config.json');
  const keyPath = join(root, 'monitor-coordinator.pem');
  const databasePath = join(root, 'monitor-primary.sqlite');
  const snapshotPath = join(root, 'monitor-snapshot.sqlite');
  const standbyPath = join(root, 'monitor-standby.sqlite');
  const application = keys();
  const monitorTargets = new Map(['external', 'internal'].map(id => {
    const reportManifest = { ...manifest, targetId: id, topology: 'operator-runner' };
    const enrolled = { ...verification, manifest: reportManifest, mode: 'report', deploymentBinding: null,
      trust: { ...verification.trust, targetSha256: target(reportManifest).targetSha256,
        evidenceKeys: [observer.publicKey, application.publicKey] } };
    return [id, { ...verificationScope(enrolled), argo: null, privateKey: coordinator.privateKey }];
  }));
  const token = randomBytes(32).toString('hex');
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1,
    targets: [...monitorTargets.values()].map(scope => ({ verification: scope.verification, argo: null, coordinatorKeyPath: keyPath })),
    principals: [{ id: 'operator', role: 'operator', targets: [...monitorTargets.keys()], tokenSha256: digest(token), approvalKeyId: null }],
  }), { mode: 0o600 });
  const reportStore = new ReleaseStore(databasePath, monitorTargets);
  const checks = new Map();
  const outcome = { assertion: 'payment-authorized', source: 'checkout-payments', provenance: 'application',
    signer: evidenceKeyId(application.publicKey) };
  let checkoutPath;
  let incident;
  let incidentBeforeRestore;
  let acknowledgment;
  let mitigation;
  try {
    const trust = new TrustOperations(reportStore.db, monitorTargets);
    for (const [id, scope] of monitorTargets) {
      const workflowId = 'checkout-01';
      const team = { id: 'payments', name: 'Payments support' };
      const entry = { id: 'checkout', name: 'Checkout', ci: { id: 'checkout', owner: team, support: team } };
      const from = { id: 'entry:' + workflowId, name: 'Customer' };
      const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
      const diagnostic = { id: 'checkout-canary', name: 'Checkout canary', ci: { id: 'checkout-canary', owner: team, support: team } };
      const canary = { id: hash({ from: entry.id, to: diagnostic.id }), from: entry, to: diagnostic, sources: ['topology'] };
      const paths = id === 'external' ? [path, canary] : [path];
      trust.discover(id, { workflows: [{ id: workflowId, name: 'Checkout', entry, edges: paths }],
        services: id === 'external' ? [entry, diagnostic] : [entry], unmatched: [] });
      const now = Date.now() - 10;
      const workflow = trust.confirm(id, workflowId, 'operator', { snapshot: hash(trust.snapshot(id)),
        requiredPaths: paths.map(item => item.id), successCriterion: 'Authorize payment', maxAgeSeconds: 300,
        ...(id === 'external' && { outcomes: { [path.id]: outcome } }) }, now);
      const policy = hash('monitoring-only policy');
      trust.monitor(id, workflowId, 'operator', { version: workflow.version, policy }, now);
      const check = (time, passing = true, overrides = {}) => seal({
        schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256, workflow: workflowId,
        path: id === 'external' ? canary.id : path.id, version: workflow.version, policy, lane: 'live', observedAt: new Date(time).toISOString(),
        identitySha256: passing ? hash('monitoring fixture certificate') : null, trust: passing ? 'accepted' : 'rejected',
        operation: passing ? 'passed' : 'unverified', detail: passing ? 'Payment authorized' : 'Fixture certificate rejected',
        ...overrides,
      }, observer.privateKey);
      checks.set(id, check);
      trust.observe(id, workflowId, check(now + 1));
      if (id !== 'external') continue;
      checkoutPath = path.id;
      trust.observe(id, workflowId, check(now + 1, false, { path: checkoutPath, operationSha256: hash('first checkout rejection') }));
      trust.observe(id, workflowId, check(now + 2, false, { path: checkoutPath, operationSha256: hash('second checkout rejection') }));
      incident = trust.incidentInbox([id], { target: id, state: 'open', owner: '', search: '', offset: 0 }).incidents[0];
      acknowledgment = { incident: incident.id, request: randomUUID(), type: 'acknowledged', note: '' };
      mitigation = { ...acknowledgment, request: randomUUID(), type: 'mitigation', note: 'Staged the approved checkout certificate.' };
      trust.respond(id, workflowId, 'operator', acknowledgment);
      trust.respond(id, workflowId, 'operator', mitigation);
      incidentBeforeRestore = trust.exportIncident(id, workflowId, incident.id);
    }
  } finally {
    reportStore.close();
  }
  const snapshot = await snapshotDatabase(databasePath, snapshotPath, monitorTargets.get('external'));
  assert.equal(snapshot.releases, 0);
  const archiveDirectory = mkdtempSync(join(root, 'monitoring-archive-'));
  const archived = JSON.parse(execFileSync(process.execPath, [
    fileURLToPath(new URL('../src/backup.mjs', import.meta.url)), 'archive',
    '--snapshot', snapshotPath, '--sha256', snapshot.sha256, '--directory', archiveDirectory,
  ], { encoding: 'utf8' }));
  const restore = await restoreDatabase(archived.path, archived.sha256, standbyPath);
  const receiver = await startEstateNotificationReceiver(root, hash('leave all responses intact'));
  const hold = new ReleaseStore(standbyPath, monitorTargets);
  let standby;
  try {
    standby = await startCoordinator(configPath, standbyPath, receiver.integrations, receiver.ca, token);
    const { api } = standby;
    const workflowPath = '/api/v1/trust-workflows/external/checkout-01';
    const incidentPath = workflowPath + '/incident';
    const reportPath = incidentPath + '?id=' + incident.id;
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    const original = await api(reportPath);
    const originalNotification = hold.db.prepare('SELECT id FROM trust_notifications WHERE scope=?')
      .get(monitorTargets.get('external').selected.targetSha256).id;
    assert.equal((await api(incidentPath, mitigation, 409)).error, 'Restored coordinator is in reconcile-only mode');
    await delay(1_100);
    assert.equal(receiver.attempts.length, 0);
    const now = Date.now();
    const external = checks.get('external');
    await assert.rejects(restorationRequest(hold, 'external', external(Date.parse(restore.restoredAt) - 1)), /after this restoration/);
    await assert.rejects(restorationRequest(hold, 'external', external(now, false)), /canary must pass/);
    await assert.rejects(restorationRequest(hold, 'external', external(now, true, { lane: 'rehearsal' })), /current live policy/);
    await assert.rejects(restorationRequest(hold, 'external', checks.get('internal')(now)), /different target/);
    const approvalPath = join(root, 'monitor-approver.pem');
    writeFileSync(approvalPath, approver.privateKey, { mode: 0o600 });
    const cli = (operation, args) => JSON.parse(execFileSync(process.execPath,
      [fileURLToPath(new URL('../src/restore.mjs', import.meta.url)), operation, ...args], { encoding: 'utf8' }));
    const storeArgs = ['--database', standbyPath, '--config', configPath];
    const evidence = [];
    for (const [id, check] of checks) {
      const observation = check(Date.now());
      const observationPath = join(root, 'monitor-' + id + '-observation.json');
      const requestPath = join(root, 'monitor-' + id + '-request.json');
      writeFileSync(observationPath, JSON.stringify(observation), { mode: 0o600 });
      const request = cli('request', [...storeArgs, '--target', id, '--observation', observationPath]);
      assert.equal(request.kind, 'restore-monitoring-confirmation');
      assert.equal(request.holdId, restore.holdId);
      assert.equal(request.snapshotSha256, snapshot.sha256);
      assert.equal(request.workflow, 'checkout-01');
      writeFileSync(requestPath, JSON.stringify(request), { mode: 0o600 });
      evidence.push({ target: id, observation, approval: cli('sign', ['--request', requestPath, '--key', approvalPath]) });
    }
    await assert.rejects(resumeRestoration(hold, evidence.slice(0, 1)), /one signed canary confirmation per monitoring target/);
    const incompleteConfig = new ReleaseStore(standbyPath, new Map([['external', monitorTargets.get('external')]]));
    try {
      await assert.rejects(resumeRestoration(incompleteConfig, evidence.slice(0, 1)), /snapshot is missing from the restoration configuration/);
    } finally {
      incompleteConfig.close();
    }
    const request = await restorationRequest(hold, 'internal', evidence[1].observation);
    const invalid = approval => [evidence[0], { ...evidence[1], approval }];
    await assert.rejects(resumeRestoration(hold, invalid(approveRestoration(request, observer.privateKey))), /Untrusted signer/);
    await assert.rejects(resumeRestoration(hold, invalid(approveRestoration({ ...request, holdId: hash('old restore') }, approver.privateKey))),
      /different restoration/);
    const scope = monitorTargets.get('external').selected.targetSha256;
    // A recorded key change cannot be reconciled using monitoring evidence alone.
    hold.db.prepare('INSERT INTO trust_key_actions (scope,source,id,status,document) VALUES (?,?,?,?,?)')
      .run(scope, 'fixture-source', 'fixture-key-change', 'approved', '{}');
    await assert.rejects(resumeRestoration(hold, evidence), /without provider or deployment change records/);
    hold.db.prepare('DELETE FROM trust_key_actions WHERE id=?').run('fixture-key-change');
    assert.equal(hold.restoration().reconciled_at, null);
    assert.equal(hold.db.prepare('SELECT count(*) AS count FROM observations').get().count, 0);
    const evidencePath = join(root, 'monitor-evidence.json');
    writeFileSync(evidencePath, JSON.stringify(evidence), { mode: 0o600 });
    assert.deepEqual(cli('resume', [...storeArgs, '--evidence', evidencePath]).targets, [...monitorTargets.keys()]);
    assert.deepEqual(await api('/health'), { status: 'ready' });
    assert.deepEqual(JSON.parse(hold.restoration().evidence), evidence);
    const reports = cli('monitoring-reports', storeArgs);
    const reportsPath = join(root, 'monitor-restore-reports.json');
    const rosterPath = join(root, 'expected-restore-targets.json');
    writeFileSync(reportsPath, JSON.stringify(reports), { mode: 0o600 });
    writeFileSync(rosterPath, JSON.stringify([...monitorTargets.values()].map(target => target.verification)), { mode: 0o600 });
    const reviewedSet = cli('verify-monitoring-reports', ['--evidence', reportsPath, '--verification', rosterPath]);
    assert.deepEqual(reviewedSet.targets.map(report => report.target), [...monitorTargets.keys()]);
    assert.equal(reviewedSet.holdId, restore.holdId);
    assert.equal(reviewedSet.snapshotSha256, snapshot.sha256);
    assert.throws(() => verifyMonitoringRestoreSet(reports.slice(0, 1), monitorTargets), /one signed restore report per expected target/);
    assert.throws(() => verifyMonitoringRestoreSet([reports[0], reports[0]], monitorTargets), /match the expected targets/);
    const mixedScope = monitorTargets.get(reports[1].target);
    const mixed = openSignedEnvelope(reports[1].report, 'restore-monitoring-report', [mixedScope.coordinator]).payload;
    const { payload: { approvedAt, ...approvalRequest } } =
      openSignedEnvelope(mixed.approval, 'restore-monitoring-confirmation', mixedScope.trust.approvalKeys);
    mixed.holdId = randomBytes(16).toString('hex');
    mixed.approval = approveRestoration({ ...approvalRequest, holdId: mixed.holdId }, approver.privateKey, Date.parse(approvedAt));
    assert.throws(() => verifyMonitoringRestoreSet([reports[0], { ...reports[1], report: seal(mixed, mixedScope.privateKey) }],
      monitorTargets), /different reconciliations/);
    for (const [id, targetScope] of monitorTargets) {
      const restoreReport = cli('monitoring-report', [...storeArgs, '--target', id]);
      const reportPath = join(root, 'monitor-' + id + '-restore-report.json');
      const verificationPath = join(root, 'monitor-' + id + '-restore-verification.json');
      writeFileSync(reportPath, JSON.stringify(restoreReport), { mode: 0o600 });
      writeFileSync(verificationPath, JSON.stringify(targetScope.verification), { mode: 0o600 });
      const reviewed = cli('verify-monitoring-report', ['--evidence', reportPath, '--verification', verificationPath]);
      assert.equal(reviewed.targetSha256, targetScope.selected.targetSha256);
      assert.equal(reviewed.holdId, restore.holdId);
      assert.equal(reviewed.snapshotSha256, snapshot.sha256);
      assert.equal(reviewed.reconciledAt, hold.restoration().reconciled_at);
      assert.ok(reviewed.reconciliationMs > 0);
      const altered = openSignedEnvelope(restoreReport, 'restore-monitoring-report', [targetScope.coordinator]).payload;
      altered.observation = evidence.find(entry => entry.target !== id).observation;
      const alteredPath = join(root, 'monitor-' + id + '-altered-report.json');
      writeFileSync(alteredPath, JSON.stringify(seal(altered, targetScope.privateKey)), { mode: 0o600 });
      assert.throws(() => cli('verify-monitoring-report', ['--evidence', alteredPath, '--verification', verificationPath]),
        /Canary differs from the signed approval/);
    }
    assert.deepEqual((await api(reportPath)).events, original.events, 'The canary must not close the incident');
    await api(incidentPath, acknowledgment);
    await api(incidentPath, mitigation);
    await api(workflowPath + '/check', external(Date.now()));
    const operationSha256 = hash('restored checkout fixture operation');
    const recoveryProbe = external(Date.now(), true, { path: checkoutPath, operationSha256 });
    await api(workflowPath + '/check', recoveryProbe);
    assert.equal((await api(reportPath)).events.at(-1).open, true);
    const { payload: checkout } = openSignedEnvelope(recoveryProbe, 'workflow-check', monitorTargets.get('external').trust.evidenceKeys);
    const { targetSha256, workflow, version, path, policy, lane } = checkout;
    await api(workflowPath + '/outcome', signWorkflowOutcome({ targetSha256, workflow, version, path, policy, lane,
      source: outcome.source, assertion: outcome.assertion, provenance: outcome.provenance, operationSha256,
      eventSha256: hash('restored checkout fixture acknowledgment'), observedAt: new Date().toISOString(), result: 'passed',
    }, application.privateKey));
    const recovered = await until('the monitoring incident and recovery delivery', async () => {
      const report = await api(reportPath);
      return report.events.at(-1).open === false && report.response.notification.status === 'delivered' ? report : null;
    });
    assert.deepEqual(recovered.events.slice(0, original.events.length), original.events);
    assert.deepEqual(recovered.actions, original.actions);
    assert.equal(recovered.response.requirements[0].status, 'verified');
    assert.equal(receiver.errors.length, 0);
    assert.equal(receiver.receipts.size, 2);
    assert.deepEqual(receiver.attempts.map(item => item.kind), ['trust-incident-opened', 'trust-incident-recovered']);
    assert.equal(receiver.attempts[0].id, hash({ event: originalNotification, destination: 'webhook:estate-receiver' }));
    const incidentExport = await api(workflowPath + '/incident-export?id=' + incident.id);
    const beforePath = join(root, 'incident-before-restore.json');
    const afterPath = join(root, 'incident-after-restore.json');
    const externalScope = monitorTargets.get('external');
    writeFileSync(beforePath, JSON.stringify(incidentBeforeRestore), { mode: 0o600 });
    writeFileSync(afterPath, JSON.stringify(incidentExport), { mode: 0o600 });
    const recoveryArgs = ['--evidence', join(root, 'monitor-external-restore-report.json'),
      '--verification', join(root, 'monitor-external-restore-verification.json'),
      '--incident-before', beforePath, '--incident-after', afterPath];
    const verifiedRecovery = cli('verify-monitoring-recovery', recoveryArgs);
    assert.equal(verifiedRecovery.recoveryVerified, true);
    assert.equal(verifiedRecovery.affectedPathsAndObservers, 1);
    assert.equal(verifiedRecovery.signedApplicationOutcomes, 1);
    assert.equal(verifiedRecovery.incident, incident.id);
    assert.equal(verifiedRecovery.snapshotSha256, snapshot.sha256);
    assert.equal(verifiedRecovery.reconciledAt, reviewedSet.reconciledAt);
    assert.ok(verifiedRecovery.recoveryMs > 0);
    const archiveRecovery = cli('verify-monitoring-recovery', [...recoveryArgs, '--snapshot', archived.path]);
    assert.equal(archiveRecovery.snapshotVerified, true);
    assert.equal(archiveRecovery.snapshotBytes, archived.bytes);
    assert.equal(archiveRecovery.archivedIncidentEvents, original.events.length);
    assert.equal(archiveRecovery.archivedIncidentActions, original.actions.length);
    const capturePath = join(root, 'monitor-archive-capture.json');
    writeFileSync(capturePath, JSON.stringify(snapshot.capture));
    const archiveWithCapture = cli('verify-monitoring-recovery', [...recoveryArgs, '--snapshot', archived.path, '--capture', capturePath]);
    assert.equal(archiveWithCapture.backupCapture.captureToRestoreMs,
      Date.parse(archiveRecovery.restoredAt) - Date.parse(archiveWithCapture.backupCapture.completedAt));
    assert.equal(archiveWithCapture.backupCapture.captureToRecoveryMs,
      Date.parse(archiveRecovery.recoveredAt) - Date.parse(archiveWithCapture.backupCapture.completedAt));
    assert.throws(() => cli('verify-monitoring-recovery', [...recoveryArgs, '--capture', capturePath]),
      /Supply the archived snapshot with its signed capture/);
    const originalCapture = openSignedEnvelope(snapshot.capture, 'trust-backup-capture', [externalScope.coordinator]).payload;
    const lateCaptureAt = new Date(Date.parse(archiveRecovery.restoredAt) + 1).toISOString();
    writeFileSync(capturePath, JSON.stringify(seal({ ...originalCapture, startedAt: lateCaptureAt, completedAt: lateCaptureAt },
      externalScope.privateKey)));
    assert.throws(() => cli('verify-monitoring-recovery', [...recoveryArgs, '--snapshot', archived.path, '--capture', capturePath]),
      /Backup capture must complete before the restore hold begins/);
    assert.throws(() => cli('verify-monitoring-recovery', [...recoveryArgs, '--snapshot', standbyPath]),
      /Snapshot digest differs from the recorded backup/);
    const earlier = openSignedEnvelope(incidentExport, 'trust-incident', [externalScope.coordinator]).payload;
    const earlierCheckpoint = earlier.checks.at(-1);
    const earlierCheck = earlierCheckpoint.paths.find(item => item.path.id === checkoutPath);
    earlierCheck.observedAt = reviewedSet.reconciledAt;
    earlierCheck.expiresAt = new Date(Date.parse(earlierCheck.observedAt) + earlierCheckpoint.maxAgeSeconds * 1000).toISOString();
    earlierCheck.evidence = seal({ ...checkout, observedAt: earlierCheck.observedAt }, observer.privateKey);
    const earlyRecovery = seal(earlier, coordinator.privateKey);
    assert.equal(verifyTrustExport(earlyRecovery, 'trust-incident', externalScope).recoveryVerified, true);
    writeFileSync(afterPath, JSON.stringify(earlyRecovery), { mode: 0o600 });
    assert.throws(() => cli('verify-monitoring-recovery', recoveryArgs), /requires fresh evidence after reconciliation/);
    const downgraded = openSignedEnvelope(incidentExport, 'trust-incident', [externalScope.coordinator]).payload;
    const closure = downgraded.checks.at(-1);
    delete closure.requiredOutcomes[checkoutPath];
    delete closure.paths.find(item => item.path.id === checkoutPath).outcome;
    const transportOnly = seal(downgraded, coordinator.privateKey);
    assert.equal(verifyTrustExport(transportOnly, 'trust-incident', externalScope).recoveryVerified, true);
    writeFileSync(afterPath, JSON.stringify(transportOnly), { mode: 0o600 });
    assert.throws(() => cli('verify-monitoring-recovery', recoveryArgs), /Recovery changed the enrolled verification requirements/);
    const fixtureOutput = process.env.TRUSTSPAN_MONITORING_RESTORE_EVIDENCE;
    if (fixtureOutput) {
      const fixtureRevision = process.env.TRUSTSPAN_MONITORING_RESTORE_SOURCE;
      assert.match(fixtureRevision ?? '', /^[a-f0-9]{40}$/);
      const payload = {
        schemaVersion: 1, kind: 'monitoring-archive-fixture', evidenceClass: 'fixture', sourceRevision: fixtureRevision,
        snapshot: { sha256: archived.sha256, bytes: archived.bytes, capture: snapshot.capture }, reports,
        incident: incidentExport, incidentBeforeRestore,
      };
      const roster = [...monitorTargets.values()].map(item => item.verification);
      writeFileSync(fixtureOutput, JSON.stringify({ verification: roster, evidence: seal(payload, coordinator.privateKey) }) + '\n',
        { mode: 0o600, flag: 'wx' });
      const snapshotOutput = process.env.TRUSTSPAN_MONITORING_RESTORE_SNAPSHOT;
      if (snapshotOutput) copyFileSync(archived.path, snapshotOutput, constants.COPYFILE_EXCL);
    }
    console.log('A report-only coordinator resumed with independently signed live canaries for both targets. It preserved actions and opening delivery identity through verified recovery.');
  } finally {
    try {
      await standby?.stop();
    } finally {
      hold.close();
      await receiver.stop();
    }
  }
}

try {
  const revision = 'b'.repeat(64);
  const proposal = { sourceCommit, baselineGit: 'a'.repeat(40), candidateGit: sourceCommit, expectedRevision: revision,
    baseline: proof('baseline', 'a'.repeat(64)), candidate: proof('promotion', revision) };
  const append = (action, data, id = null, actor = 'operator') => store.append({
    target: manifest.targetId, actor, action, data, id, idempotency: hash(nonce()),
  });
  const { releaseId: id } = append('propose', proposal);
  const snapshot = await snapshotDatabase(database, destination);
  assert.equal(snapshot.releases, 1);
  assert.equal(snapshot.activeReleases, 1);
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  await assert.rejects(snapshotDatabase(database, destination), { code: 'EEXIST' });
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  const archive = mkdtempSync(join(root, 'customer-archive-'));
  const archived = { ...snapshot, path: join(archive, 'snapshot-' + snapshot.sha256 + '.sqlite') };
  assert.deepEqual(await Promise.all([archiveSnapshot(destination, snapshot.sha256, archive),
    archiveSnapshot(destination, snapshot.sha256, archive)]), [archived, archived]);
  assert.deepEqual(await verifySnapshot(archived.path, snapshot.sha256, { immutable: true }), snapshot);
  assert.deepEqual(await archiveSnapshot(join(root, 'removed-source.sqlite'), snapshot.sha256, archive), archived);
  await assert.rejects(archiveSnapshot(destination, '0'.repeat(64), archive), /digest differs/);
  assert.deepEqual(readdirSync(archive), ['snapshot-' + snapshot.sha256 + '.sqlite']);
  writeFileSync(archived.path, 'corrupted archive fixture');
  await assert.rejects(archiveSnapshot(destination, snapshot.sha256, archive), /digest differs/);
  assert.equal(readFileSync(archived.path, 'utf8'), 'corrupted archive fixture');
  const heldFile = join(root, 'held.sqlite');
  await restoreDatabase(destination, snapshot.sha256, heldFile);
  const held = new ReleaseStore(heldFile, targets);
  try {
    assert.equal(held.list()[0].status, 'awaiting-approval');
    assert.deepEqual(held.pending(), []);
    assert.throws(() => held.append({ target: manifest.targetId, actor: 'operator', action: 'propose', data: proposal,
      idempotency: hash(nonce()) }), /reconcile-only/);
    await assert.rejects(restorationRequest(held, manifest.targetId, proposal.baseline), /active releases/);
  } finally {
    held.close();
  }

  const accepted = Date.now();
  const baselineApproval = seal(approvalFor(proposal.baseline, scope.selected, scope.trust, accepted), approver.privateKey);
  const approval = seal(approvalRequest(store.read(id).state, new Date(accepted).toISOString()), approver.privateKey);
  append('approve', { baselineApproval, approval }, id, 'reviewer');
  append('promote', {}, id);
  const intent = store.read(id).state.intent;
  append('receipt', { operationId: intent.operationId, requestedGit: sourceCommit,
    observedGit: sourceCommit, outcome: 'applied' }, id, 'deployment-worker');
  append('observe', { observation: proof('deployment', revision, new Date().toISOString()) }, id);
  append('complete', {}, id);
  const targetId = manifest.targetId;
  const trust = new TrustOperations(store.db, targets);
  const paymentTeam = { id: 'payments', name: 'Payments support' };
  const entry = { id: 'SERVICE-checkout', name: 'Checkout gateway', ci: { id: 'checkout', owner: paymentTeam, support: paymentTeam } };
  const from = { id: 'entry:checkout', name: 'Customer', ci: entry.ci };
  const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
  const returnsEntry = { id: 'SERVICE-returns', name: 'Returns gateway', ci: { id: 'returns', owner: paymentTeam, support: paymentTeam } };
  const returnsFrom = { id: 'entry:returns', name: 'Customer', ci: returnsEntry.ci };
  const returnsPath = { id: hash({ from: returnsFrom.id, to: returnsEntry.id }), from: returnsFrom, to: returnsEntry,
    sources: ['configured-entry'] };
  trust.discover(targetId, { workflows: [{ id: 'checkout', name: 'Checkout', entry, edges: [path] },
    { id: 'returns', name: 'Returns', entry: returnsEntry, edges: [returnsPath] }], services: [entry, returnsEntry], unmatched: [] });
  const monitoringAt = Date.now();
  const workflow = trust.confirm(targetId, 'checkout', 'operator', { snapshot: hash(trust.snapshot(targetId)),
    requiredPaths: [path.id], successCriterion: 'Authorize payment', maxAgeSeconds: 300 }, monitoringAt);
  const policy = hash('checkout monitor policy');
  trust.monitor(targetId, workflow.id, 'operator', { version: workflow.version, policy }, monitoringAt);
  const signedCheck = (timestamp, passing) => seal({
    schemaVersion: 1, kind: 'workflow-check', targetSha256: selected.targetSha256, workflow: workflow.id,
    version: workflow.version, path: path.id, policy, lane: 'live', observedAt: new Date(timestamp).toISOString(),
    identitySha256: passing ? hash('checkout certificate') : null, trust: passing ? 'accepted' : 'rejected',
    operation: passing ? 'passed' : 'unverified', detail: passing ? 'Payment authorized' : 'TLS certificate rejected',
  }, observer.privateKey);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 1, true), monitoringAt + 1);
  const returnsWorkflow = trust.confirm(targetId, 'returns', 'operator', { snapshot: hash(trust.snapshot(targetId)),
    requiredPaths: [returnsPath.id], successCriterion: 'Accept return', maxAgeSeconds: 300 }, monitoringAt);
  const returnsPolicy = hash('returns monitor policy');
  trust.monitor(targetId, returnsWorkflow.id, 'operator', { version: returnsWorkflow.version, policy: returnsPolicy }, monitoringAt);
  trust.observe(targetId, returnsWorkflow.id, seal({
    schemaVersion: 1, kind: 'workflow-check', targetSha256: selected.targetSha256, workflow: returnsWorkflow.id,
    version: returnsWorkflow.version, path: returnsPath.id, policy: returnsPolicy, lane: 'live',
    observedAt: new Date(monitoringAt + 1).toISOString(), identitySha256: hash('returns certificate'),
    trust: 'accepted', operation: 'passed', detail: 'Return accepted',
  }, observer.privateKey), monitoringAt + 1);
  new TrustRollouts(store, trust);
  new RiskRecommendations(trust);
  const graph = new TrustGraph(trust);
  const graphSettings = graph.configure(targetId, workflow.id, 'operator', { version: workflow.version, revision: null, declared: [],
    sources: ['checkout-runtime', 'checkout-secondary'].map(id => ({
      id, kind: 'runtime', maxAgeSeconds: 60, signer: evidenceKeyId(graphSourceSigner.publicKey),
    })) }, monitoringAt);
  const [runtime, secondary] = graphSettings.sources;
  const signSnapshot = (source, timestamp, coverage, edges) => signGraphSnapshot({ schemaVersion: 1, kind: 'trust-graph-source',
    targetSha256: selected.targetSha256, workflow: workflow.id, version: workflow.version, source: source.id, enrollment: source.enrollment,
    observedAt: new Date(timestamp).toISOString(), coverage, edges }, graphSourceSigner.privateKey);
  const complete = signSnapshot(runtime, monitoringAt + 1, 'complete', [{
    from: { kind: 'service', ref: entry.id, name: entry.name },
    to: { kind: 'queue', ref: 'checkout-orders', name: 'Checkout orders' }, relation: 'publishes-to',
  }]);
  graph.observe(targetId, workflow.id, complete, monitoringAt + 1);
  const earlierBackup = join(root, 'earlier-evidence.sqlite');
  const { capture: earlierCapture, ...earlierProof } = await snapshotDatabase(database, earlierBackup, targets.get(targetId));
  const partial = signSnapshot(runtime, monitoringAt + 3, 'partial', []);
  const unavailable = signSnapshot(secondary, monitoringAt + 3, 'unavailable', []);
  graph.observe(targetId, workflow.id, partial, monitoringAt + 3);
  graph.observe(targetId, workflow.id, unavailable, monitoringAt + 3);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 2, false), monitoringAt + 2);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 3, false), monitoringAt + 3);
  const opened = trust.incidentInbox([targetId], { target: '', state: 'open', owner: '', search: 'checkout', offset: 0 }).incidents[0];
  assert.ok(opened);
  const ack = { incident: opened.id, request: randomUUID(), type: 'acknowledged', note: '' };
  const mitigation = { incident: opened.id, request: randomUUID(), type: 'mitigation', note: 'Pinned a verified replacement for checkout.' };
  trust.respond(targetId, workflow.id, 'operator', ack, monitoringAt + 4);
  trust.respond(targetId, workflow.id, 'operator', mitigation, monitoringAt + 5);
  const cert = join(root, 'receiver.pem');
  const receiverKey = join(root, 'receiver.key');
  execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-days', '1', '-subj', '/CN=trustspan-restore', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', receiverKey, '-out', cert], { stdio: 'ignore' });
  const destinationNames = ['helpdesk', 'on-call', 'operations-webhook', 'interrupted-webhook'];
  const deliveries = [];
  const receipts = new Map();
  const signedReceipts = new Map();
  let onCallUnavailable = true;
  webhookServer = createServer({ key: readFileSync(receiverKey), cert: readFileSync(cert) }, async (req, res) => {
    const destination = destinationNames.find(name => req.url === '/notifications/' + name);
    if (req.method !== 'POST' || !destination) {
      res.writeHead(404).end();
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    const { incidentUrl, ...notice } = JSON.parse(body);
    const { kind, id: incident, noticeSequence } = notice;
    const id = req.headers['idempotency-key'];
    assert.match(id, /^[a-f0-9]{64}$/);
    assert.equal(req.headers['x-trustspan-incident'], incident);
    assert.equal(req.headers['x-trustspan-incident-sequence'], String(noticeSequence));
    deliveries.push({ destination, kind, id, incidentUrl, noticeSequence });
    if (destination === 'on-call' && onCallUnavailable) {
      res.writeHead(503).end();
      return;
    }
    const prior = receipts.get(id);
    if (prior) {
      assert.deepEqual(prior, { destination, kind, body });
    } else {
      receipts.set(id, { destination, kind, body });
      if (destination === 'operations-webhook' && kind === 'trust-incident-opened') {
        res.destroy();
        return;
      }
    }
    if (destination === 'interrupted-webhook' && kind === 'trust-incident-opened' && onCallUnavailable) return;
    if (kind === 'trust-incident-opened' && !onCallUnavailable) await retryGate.promise;
    if (destination === 'helpdesk' && isIncidentReceiptNotice(kind)) {
      const context = JSON.parse(Buffer.from(req.headers['x-trustspan-receipt-context'], 'base64url').toString());
      assert.deepEqual(context, receiverReceiptContext(scope, hash(notice), id, incidentDestinationFingerprint(new URL(req.url, origin))));
      if (!signedReceipts.has(id)) signedReceipts.set(id, seal({ ...context, receivedAt: new Date().toISOString() }, incidentReceiver.privateKey));
      return res.writeHead(204, { 'x-trustspan-receipt': Buffer.from(JSON.stringify(signedReceipts.get(id))).toString('base64url') }).end();
    }
    res.writeHead(204).end();
  });
  webhookServer.listen(0, '127.0.0.1');
  await once(webhookServer, 'listening');
  const origin = 'https://127.0.0.1:' + webhookServer.address().port;
  const token = randomBytes(32).toString('hex');
  const keyPath = join(root, 'coordinator.pem');
  const configPath = join(root, 'coordinator.json');
  const integrations = join(root, 'integrations.json');
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1, targets: [{ verification, coordinatorKeyPath: keyPath, argo }],
    principals: [{ id: 'operator', role: 'operator', targets: [targetId], tokenSha256: digest(token), approvalKeyId: null }],
  }), { mode: 0o600 });
  const configureReceiver = incidentOrigin => writeFileSync(integrations, JSON.stringify({ schemaVersion: 1, targets: { [targetId]: {
    dynatrace: { origin }, serviceNow: { origin }, entries: [{ id: workflow.id, name: 'Checkout' }],
    notifications: { incidentOrigin, routes: destinationNames.map(id => ({ id, type: 'webhook', group: paymentTeam.id,
      url: origin + '/notifications/' + id, ...(id === 'helpdesk' && { receiptSigner: evidenceKeyId(incidentReceiver.publicKey) }) })) },
  } } }), { mode: 0o600 });
  const configuredConsole = 'https://trustspan-operations.example';
  const recoveredConsole = 'https://next-operations.example';
  const incidentPathname = '/incidents?' + new URLSearchParams({ target: targetId, workflow: workflow.id, incident: opened.id });
  configureReceiver(configuredConsole);
  const workflowPath = '/api/v1/trust-workflows/' + targetId + '/' + workflow.id;
  const incidentPath = workflowPath + '/incident';
  const reportPath = incidentPath + '?id=' + opened.id;
  assert.equal(trust.incidentResponse(targetId, workflow.id, opened.id, monitoringAt + 5).response.notification.events, undefined);
  primary = await startCoordinator(configPath, database, integrations, cert, token);
  const beforeRestore = await until('the primary notification attempt', async () => {
    const notification = (await primary.api(reportPath)).response.notification;
    const routes = notification.events?.[0]?.routes;
    return notification.status === 'retrying' && routes?.length === 4 &&
      routes.slice(0, 3).every(route => route.status !== 'sending') && receipts.size === 3
      ? notification : null;
  });
  assert.equal(beforeRestore.events[0].kind, 'trust-incident-opened');
  assert.deepEqual(beforeRestore.events[0].routes.map(item => [item.name, item.kind, item.status, item.attempts]), [
    ['helpdesk', 'webhook', 'delivered', 1],
    ['on-call', 'webhook', 'destination-rejected', 1],
    ['operations-webhook', 'webhook', 'confirmation-missing', 1],
    ['interrupted-webhook', 'webhook', 'sending', 1],
  ]);
  assert.ok(Date.parse(beforeRestore.events[0].routes[0].deliveredAt) >= monitoringAt);
  assert.doesNotMatch(JSON.stringify(beforeRestore), /https:\/\/|tokenEnv|connection closed/);
  assert.equal(deliveries.length, 4);
  assert.ok(deliveries.every(item => item.incidentUrl === configuredConsole + incidentPathname));
  assert.equal(receipts.size, 3);
  const originalOpening = new Map(deliveries.map(item => [item.destination, item.id]));

  const settled = join(root, 'settled.sqlite');
  const restoredFile = join(root, 'restored.sqlite');
  const primaryLease = store.db.prepare('SELECT next_attempt FROM trust_notifications WHERE sent_at IS NULL').get().next_attempt;
  const { capture: laterCapture, ...settledProof } = JSON.parse(execFileSync(process.execPath, ['src/backup.mjs', 'snapshot',
    '--database', database, '--output', settled, '--config', configPath, '--target', targetId], { encoding: 'utf8' }));
  const before = new Date(monitoringAt + 3).toISOString();
  const cli = ['src/trust-retention.mjs'];
  const result = execFileSync(process.execPath, [...cli, 'profile', '--config', configPath, '--target', targetId,
    '--snapshot', settled, '--sha256', settledProof.sha256, '--before', before], { encoding: 'utf8' });
  const report = JSON.parse(result);
  const profile = verifyEvidenceRetention(report, scope);
  assert.equal(profile.profileVersion, 11);
  assert.deepEqual(profile.counts['rollout-promotion-holds'].all, { records: 0, bytes: 0 });
  assert.deepEqual(profile.counts['rollout-completion-holds'].all, { records: 0, bytes: 0 });
  assert.equal(profile.counts['workflow-checks'].all.records, 4);
  assert.deepEqual(profile.counts['advisory-decisions'].all, { records: 0, bytes: 0 });
  assert.equal(profile.counts['workflow-checks'].older.records, 3);
  assert.equal(profile.counts['incident-actions'].all.records, 2);
  assert.ok(!Object.hasOwn(profile.counts['incident-actions'], 'older'));
  const bytes = document => Buffer.byteLength(JSON.stringify(document));
  const snapshotDb = new DatabaseSync(settled, { readOnly: true });
  try {
    const { document: notice } = snapshotDb.prepare(
      "SELECT document FROM trust_notifications WHERE scope=? AND json_extract(document,'$.kind')='trust-incident-opened'"
    ).get(selected.targetSha256);
    const deliveryId = originalOpening.get('helpdesk');
    const { binding } = snapshotDb.prepare('SELECT binding FROM trust_notification_deliveries WHERE id=?').get(deliveryId);
    assert.deepEqual(JSON.parse(binding).receiverReceipt, signedReceipts.get(deliveryId));
    assert.equal(JSON.parse(binding).receiptSigner, evidenceKeyId(incidentReceiver.publicKey));
    assert.deepEqual(profile.counts['incident-notifications'].all, { records: 1, bytes: Buffer.byteLength(notice) });
    assert.deepEqual(profile.counts['incident-delivery-bindings'], {
      all: { records: 1, bytes: Buffer.byteLength(binding) }, older: { records: 0, bytes: 0 },
    });
  } finally {
    snapshotDb.close();
  }
  assert.deepEqual(profile.counts['graph-settings'], { all: { records: 1, bytes: bytes(graphSettings) } });
  assert.deepEqual(profile.counts['graph-latest-snapshots'], {
    all: { records: 2, bytes: bytes(partial) + bytes(unavailable) }, older: { records: 0, bytes: 0 },
  });
  assert.deepEqual(profile.counts['graph-complete-snapshots'], { all: { records: 1, bytes: bytes(complete) } });
  assert.ok(profile.storedPayloadBytes > profile.counts['workflow-checks'].all.bytes);
  const earlierReport = await profileEvidenceRetention({ snapshot: earlierBackup, sha256: earlierProof.sha256, before }, targets.get(targetId));
  const earlierPath = join(root, 'earlier-footprint.json');
  const laterPath = join(root, 'later-footprint.json');
  const verificationPath = join(root, 'footprint-verification.json');
  writeFileSync(earlierPath, JSON.stringify(earlierReport));
  writeFileSync(laterPath, JSON.stringify(report));
  writeFileSync(verificationPath, JSON.stringify(verification));
  const verifiedProfile = JSON.parse(execFileSync(process.execPath, [...cli, 'verify', '--report', laterPath,
    '--verification', verificationPath, '--snapshot', settled], { encoding: 'utf8' }));
  assert.deepEqual(verifiedProfile, { ...profile, snapshotVerified: true, snapshotBytes: settledProof.bytes });
  await assert.rejects(verifyEvidenceRetentionSnapshot(report, scope, earlierBackup), /Snapshot digest differs/);
  const wrongCounts = openSignedEnvelope(report, 'trust-evidence-footprint', [scope.coordinator]).payload;
  wrongCounts.counts['workflow-checks'].all.bytes++;
  const signedWrongCounts = seal(wrongCounts, coordinator.privateKey);
  assert.equal(verifyEvidenceRetention(signedWrongCounts, scope).storedPayloadBytes, profile.storedPayloadBytes + 1);
  await assert.rejects(verifyEvidenceRetentionSnapshot(signedWrongCounts, scope, settled), /Signed evidence counts differ/);
  const comparison = JSON.parse(execFileSync(process.execPath, [...cli, 'compare', '--earlier', earlierPath,
    '--later', laterPath, '--verification', verificationPath], { encoding: 'utf8' }));
  assert.equal(comparison.earlier.snapshotSha256, earlierProof.sha256);
  assert.equal(comparison.later.snapshotSha256, settledProof.sha256);
  assert.equal(comparison.countsDelta['workflow-checks'].all.records, 2);
  assert.equal(comparison.countsDelta['workflow-checks'].older.records, 1);
  assert.equal(comparison.countsDelta['incident-actions'].all.records, 2);
  assert.equal(comparison.countsDelta['incident-notifications'].all.records, 1);
  assert.equal(comparison.countsDelta['incident-delivery-bindings'].all.records, 1);
  assert.deepEqual(comparison.countsDelta['graph-latest-snapshots'].older, { records: -1, bytes: -bytes(complete) });
  assert.deepEqual(comparison.countsDelta['graph-complete-snapshots'].all, { records: 0, bytes: 0 });
  assert.ok(comparison.storedPayloadBytesDelta > 0);
  const verifiedComparison = JSON.parse(execFileSync(process.execPath, [...cli, 'compare', '--earlier', earlierPath,
    '--later', laterPath, '--verification', verificationPath, '--earlier-snapshot', earlierBackup, '--later-snapshot', settled], { encoding: 'utf8' }));
  assert.deepEqual(verifiedComparison, { ...comparison, snapshotsVerified: true, snapshotBytesDelta: settledProof.bytes - earlierProof.bytes });
  const earlierWorkflowPath = join(root, 'earlier-checkout.json');
  const laterWorkflowPath = join(root, 'later-checkout.json');
  const checkoutEarlier = await profileEvidenceRetention({ snapshot: earlierBackup, sha256: earlierProof.sha256, before, workflow: 'checkout' },
    targets.get(targetId));
  const checkoutLater = JSON.parse(execFileSync(process.execPath, [...cli, 'profile', '--config', configPath, '--target', targetId,
    '--snapshot', settled, '--sha256', settledProof.sha256, '--before', before, '--workflow', 'checkout'], { encoding: 'utf8' }));
  const returnsLater = await profileEvidenceRetention({ snapshot: settled, sha256: settledProof.sha256, before, workflow: 'returns' },
    targets.get(targetId));
  const checkoutProfile = await verifyEvidenceRetentionSnapshot(checkoutLater, scope, settled);
  const returnsProfile = await verifyEvidenceRetentionSnapshot(returnsLater, scope, settled);
  assert.equal(checkoutProfile.profileVersion, 12);
  assert.equal(checkoutProfile.workflowRevision, workflow.version);
  assert.equal(returnsProfile.workflowRevision, returnsWorkflow.version);
  assert.equal(checkoutProfile.counts['workflow-checks'].all.records, 3);
  assert.equal(returnsProfile.counts['workflow-checks'].all.records, 1);
  for (const family of ['incident-events', 'incident-actions', 'incident-checkpoints', 'graph-settings', 'incident-notifications', 'incident-delivery-bindings']) {
    assert.ok(checkoutProfile.counts[family].all.records > 0);
    assert.deepEqual(checkoutProfile.counts[family], profile.counts[family]);
    assert.deepEqual(returnsProfile.counts[family].all, { records: 0, bytes: 0 });
  }
  const routingScopeSnapshot = join(root, 'routing-scope.sqlite');
  copyFileSync(settled, routingScopeSnapshot);
  const routingScopeDb = new DatabaseSync(routingScopeSnapshot);
  try {
    for (const [kind, targetDigest] of [['trust-certificate-renewal', selected.targetSha256], ['trust-incident-opened', hash('other notice target')]]) {
      const eventId = hash({ kind, targetDigest });
      const deliveryId = hash(eventId);
      routingScopeDb.prepare('INSERT INTO trust_notifications(id,scope,next_attempt,document) VALUES (?,?,?,?)')
        .run(eventId, targetDigest, monitoringAt, JSON.stringify({ kind, workflow: 'checkout' }));
      routingScopeDb.prepare('INSERT INTO trust_notification_routes VALUES (?,?,?,?,?,?,?)')
        .run(eventId, deliveryId, 'webhook', 'scope-control', 1, before, 'delivered');
      routingScopeDb.prepare('INSERT INTO trust_notification_deliveries VALUES (?,?,?)')
        .run(deliveryId, before, JSON.stringify({ fixture: 'unrelated receipt' }));
    }
  } finally {
    routingScopeDb.close();
  }
  const routingScopeInput = { snapshot: routingScopeSnapshot, before, workflow: 'checkout' };
  const scopedRouting = verifyEvidenceRetention(await profileEvidenceRetention({
    ...routingScopeInput, sha256: digest(readFileSync(routingScopeSnapshot)),
  }, targets.get(targetId)), scope);
  assert.deepEqual(scopedRouting.counts['incident-notifications'], checkoutProfile.counts['incident-notifications']);
  assert.deepEqual(scopedRouting.counts['incident-delivery-bindings'], checkoutProfile.counts['incident-delivery-bindings']);
  const legacyRoutingDb = new DatabaseSync(routingScopeSnapshot);
  try {
    legacyRoutingDb.exec('ALTER TABLE trust_notification_deliveries DROP COLUMN binding');
  } finally {
    legacyRoutingDb.close();
  }
  const legacyRouting = verifyEvidenceRetention(await profileEvidenceRetention({
    ...routingScopeInput, sha256: digest(readFileSync(routingScopeSnapshot)),
  }, targets.get(targetId)), scope);
  assert.deepEqual(legacyRouting.counts['incident-notifications'], checkoutProfile.counts['incident-notifications']);
  assert.equal(legacyRouting.counts['incident-delivery-bindings'], null);
  assert.throws(() => compareEvidenceRetention(checkoutLater, returnsLater, scope), /same workflow/);
  assert.throws(() => compareEvidenceRetention(report, checkoutLater, scope), /same workflow/);
  const versionEight = openSignedEnvelope(checkoutLater, 'trust-evidence-footprint', [scope.coordinator]).payload;
  versionEight.profileVersion = 8;
  delete versionEight.counts['incident-notifications'];
  delete versionEight.counts['incident-delivery-bindings'];
  delete versionEight.counts['rollout-promotion-holds'];
  const previousWorkflowProfile = seal(versionEight, coordinator.privateKey);
  assert.equal((await verifyEvidenceRetentionSnapshot(previousWorkflowProfile, scope, settled)).snapshotVerified, true);
  const differentWorkflowVersions = compareEvidenceRetention(previousWorkflowProfile, checkoutLater, scope);
  assert.equal(differentWorkflowVersions.countsDelta['incident-notifications'], null);
  assert.equal(differentWorkflowVersions.countsDelta['incident-delivery-bindings'], null);
  const wrongRevision = { ...openSignedEnvelope(checkoutLater, 'trust-evidence-footprint', [scope.coordinator]).payload,
    workflowRevision: returnsWorkflow.version };
  await assert.rejects(verifyEvidenceRetentionSnapshot(seal(wrongRevision, coordinator.privateKey), scope, settled),
    /Signed workflow revision differs/);
  await assert.rejects(profileEvidenceRetention({ snapshot: settled, sha256: settledProof.sha256, before, workflow: 'unenrolled' },
    targets.get(targetId)), /Workflow is not confirmed/);
  writeFileSync(earlierWorkflowPath, JSON.stringify(checkoutEarlier));
  writeFileSync(laterWorkflowPath, JSON.stringify(checkoutLater));
  const checkoutComparison = JSON.parse(execFileSync(process.execPath, [...cli, 'compare', '--earlier', earlierWorkflowPath,
    '--later', laterWorkflowPath, '--verification', verificationPath, '--earlier-snapshot', earlierBackup, '--later-snapshot', settled],
  { encoding: 'utf8' }));
  assert.equal(checkoutComparison.workflow, 'checkout');
  assert.equal(checkoutComparison.later.workflowRevision, workflow.version);
  assert.equal(checkoutComparison.snapshotsVerified, true);
  assert.equal(checkoutComparison.countsDelta['workflow-checks'].all.records, 2);
  const earlierCapturePath = join(root, 'earlier-capture.json');
  const laterCapturePath = join(root, 'later-capture.json');
  writeFileSync(earlierCapturePath, JSON.stringify(earlierCapture));
  writeFileSync(laterCapturePath, JSON.stringify(laterCapture));
  const verifiedCapture = JSON.parse(execFileSync(process.execPath, ['src/backup.mjs', 'verify-capture',
    '--snapshot', settled, '--capture', laterCapturePath, '--verification', verificationPath], { encoding: 'utf8' }));
  assert.equal(verifiedCapture.snapshotSha256, settledProof.sha256);
  assert.equal(verifiedCapture.snapshotBytes, settledProof.bytes);
  assert.equal(verifiedCapture.snapshotVerified, true);
  const compareCaptures = (earlier, later, earlierSnapshot, laterSnapshot, firstCapture, secondCapture) => execFileSync(process.execPath,
    [...cli, 'compare', '--earlier', earlier, '--later', later, '--verification', verificationPath,
      '--earlier-snapshot', earlierSnapshot, '--later-snapshot', laterSnapshot,
      '--earlier-capture', firstCapture, '--later-capture', secondCapture], { encoding: 'utf8' });
  const timedComparison = JSON.parse(compareCaptures(earlierWorkflowPath, laterWorkflowPath,
    earlierBackup, settled, earlierCapturePath, laterCapturePath));
  const { captureWindow, ...untimedComparison } = timedComparison;
  assert.deepEqual(untimedComparison, checkoutComparison);
  assert.ok(captureWindow.elapsedMs > 0 && captureWindow.earlier.completedAt <= captureWindow.later.startedAt);
  assert.equal(captureWindow.later.completedAt, verifiedCapture.completedAt);
  assert.throws(() => compareCaptures(earlierWorkflowPath, laterWorkflowPath, earlierBackup, settled, laterCapturePath, earlierCapturePath),
    /Backup capture differs from the verified footprint snapshot/);
  assert.throws(() => compareCaptures(laterWorkflowPath, earlierWorkflowPath, settled, earlierBackup, laterCapturePath, earlierCapturePath),
    /Backup captures must be in order without overlap/);
  const footprintEvidence = process.env.TRUSTSPAN_FOOTPRINT_EVIDENCE;
  if (footprintEvidence) {
    mkdirSync(footprintEvidence, { recursive: true });
    for (const [name, file] of Object.entries({ 'earlier.sqlite': earlierBackup, 'later.sqlite': settled,
      'earlier-footprint.json': earlierPath, 'later-footprint.json': laterPath, 'verification.json': verificationPath,
      'earlier-checkout.json': earlierWorkflowPath, 'later-checkout.json': laterWorkflowPath,
      'earlier-capture.json': earlierCapturePath, 'later-capture.json': laterCapturePath })) {
      copyFileSync(file, join(footprintEvidence, name));
    }
  }
  assert.equal(compareEvidenceRetention(report, earlierReport, scope).storedPayloadBytesDelta, -comparison.storedPayloadBytesDelta);
  assert.deepEqual(await verifySnapshot(settled, settledProof.sha256), settledProof);
  const other = { ...targets.get(targetId), selected: { ...scope.selected, targetSha256: hash('other target') } };
  const otherReport = await profileEvidenceRetention({ snapshot: settled, sha256: settledProof.sha256, before }, other);
  assert.equal(verifyEvidenceRetention(otherReport, other).storedPayloadBytes, 0);
  assert.throws(() => verifyEvidenceRetention(otherReport, scope), /targetSha256|Expected values/);
  assert.throws(() => compareEvidenceRetention(otherReport, report, scope), /targetSha256|Expected values/);
  const reprofiled = await profileEvidenceRetention({ snapshot: settled, sha256: settledProof.sha256,
    before: new Date(monitoringAt + 2).toISOString() }, targets.get(targetId));
  const differentCutoff = compareEvidenceRetention(earlierReport, reprofiled, scope);
  assert.equal(differentCutoff.countsDelta['workflow-checks'].older, null);
  assert.equal(differentCutoff.countsDelta['workflow-checks'].all.records, 2);
  const olderProfile = openSignedEnvelope(earlierReport, 'trust-evidence-footprint', [scope.coordinator]).payload;
  olderProfile.counts['runtime-batches'] = null;
  const differentTables = compareEvidenceRetention(seal(olderProfile, coordinator.privateKey), report, scope);
  assert.equal(differentTables.countsDelta['runtime-batches'], null);
  assert.equal(differentTables.storedPayloadBytesDelta, null);
  const versionTwo = openSignedEnvelope(earlierReport, 'trust-evidence-footprint', [scope.coordinator]).payload;
  versionTwo.profileVersion = 2;
  for (const family of ['graph-settings', 'graph-latest-snapshots', 'graph-complete-snapshots', 'rollout-dispatch-holds',
    'rollout-completion-holds', 'rollout-promotion-holds', 'incident-notifications', 'incident-delivery-bindings']) {
    delete versionTwo.counts[family];
  }
  const previousProfile = seal(versionTwo, coordinator.privateKey);
  assert.equal((await verifyEvidenceRetentionSnapshot(previousProfile, scope, earlierBackup)).snapshotVerified, true);
  const mixedNew = compareEvidenceRetention(previousProfile, report, scope);
  assert.equal(mixedNew.countsDelta['graph-latest-snapshots'], null);
  assert.equal(mixedNew.countsDelta['rollout-dispatch-holds'], null);
  assert.equal(mixedNew.storedPayloadBytesDelta, null);
  const versionOne = structuredClone(versionTwo);
  delete versionOne.profileVersion;
  for (const family of ['rollout-promotion-decisions', 'rollout-dispatch-decisions', 'rollout-completions', 'advisory-decisions']) {
    delete versionOne.counts[family];
  }
  const archivedProfile = seal(versionOne, coordinator.privateKey);
  assert.equal(verifyEvidenceRetention(archivedProfile, scope).profileVersion, undefined);
  assert.equal((await verifyEvidenceRetentionSnapshot(archivedProfile, scope, earlierBackup)).snapshotVerified, true);
  const mixed = compareEvidenceRetention(archivedProfile, report, scope);
  assert.equal(mixed.countsDelta['workflow-checks'].all.records, 2);
  assert.equal(mixed.countsDelta['rollout-dispatch-decisions'], null);
  assert.equal(mixed.storedPayloadBytesDelta, null);
  const altered = openSignedEnvelope(report, 'trust-evidence-footprint', [scope.coordinator]).payload;
  altered.counts['workflow-checks'].older.records = 5;
  assert.throws(() => verifyEvidenceRetention(seal(altered, coordinator.privateKey), scope), /Older records cannot exceed/);
  await primary.stop('SIGKILL');
  primary = null;
  configureReceiver(recoveredConsole);
  store.close();
  primaryClosed = true;
  const restore = await restoreDatabase(settled, settledProof.sha256, restoredFile);
  const restored = new ReleaseStore(restoredFile, targets);
  try {
    const openingRetryAt = restored.db.prepare('SELECT next_attempt FROM trust_notifications WHERE sent_at IS NULL').get().next_attempt;
    assert.ok(openingRetryAt < primaryLease, 'The stopped primary cannot hold its original send lease');
    assert.equal(openingRetryAt, Date.parse(restore.restoredAt));
    const restoredNotification = structuredClone(beforeRestore);
    restoredNotification.events[0].routes[3].status = 'confirmation-missing';
    standbyServer = await startCoordinator(configPath, restoredFile, integrations, cert, token);
    const { api } = standbyServer;
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    const queueHealthPath = '/api/v1/trust-workflows/' + targetId + '/notification-health';
    const queueHealth = async () => verifyTrustExport(await api(queueHealthPath), 'trust-notification-health', scope);
    const heldQueue = await queueHealth();
    assert.equal(heldQueue.routing, 'reconcile-only');
    assert.deepEqual(heldQueue.backlog, { pending: 1, queued: 1, retrying: 0, unrouted: 0, held: 0, oldestPendingAt: opened.at });
    const heldIncident = await api(reportPath);
    assert.equal(heldIncident.response.reconcileOnly, true);
    assert.equal(heldIncident.response.windowsRollbacks, undefined);
    assert.deepEqual(heldIncident.actions.map(action => [action.type, action.note]),
      [['acknowledged', ''], ['mitigation', mitigation.note]]);
    assert.deepEqual(heldIncident.response.notification, restoredNotification);
    const exportPath = incidentPath + '-export?id=' + opened.id;
    const exported = openSignedEnvelope(await api(exportPath), 'trust-incident', [scope.coordinator]).payload;
    assert.deepEqual(exported.events, heldIncident.events);
    assert.deepEqual(exported.actions, heldIncident.actions);
    assert.match((await api(incidentPath, { ...mitigation, request: randomUUID() }, 409)).error, /reconcile-only/);
    assert.match((await api(incidentPath + '-rollback', {}, 409)).error, /reconcile-only/);
    assert.match((await api(incidentPath + '-rollback-queue', {}, 409)).error, /reconcile-only/);
    const recoveryCheck = signedCheck(Date.now(), true);
    assert.match((await api(workflowPath + '/check', recoveryCheck, 409)).error, /reconcile-only/);
    assert.deepEqual((await api(reportPath)).events, heldIncident.events);
    assert.ok(Date.now() >= openingRetryAt);
    await delay(2_100);
    assert.equal(deliveries.length, 4, 'The held standby must leave due notifications in the queue');
    assert.deepEqual((await api(reportPath)).response.notification, restoredNotification);
    const observation = proof('deployment', revision, new Date().toISOString());
    const app = { metadata: { name: argo.application, namespace: argo.namespace,
      annotations: { 'trustspan.iamfatness.us/operation': intent.operationId } },
      spec: { project: argo.project, destination: { namespace: argo.destinationNamespace, server: 'https://kubernetes.default.svc' },
        source: { repoURL: argo.repoURL, path: argo.path, targetRevision: intent.git } },
      status: { sync: { status: 'Synced', revision: intent.git }, operationState: { phase: 'Succeeded',
        operation: { info: [{ name: 'trustspan-operation', value: intent.operationId }] }, syncResult: { revision: intent.git } } } };
    const read = () => app;
    const target = manifest.targetId;
    const request = await restorationRequest(restored, target, observation, { read });
    const confirmation = approveRestoration(request, approver.privateKey);
    const observerApproval = approveRestoration(request, observer.privateKey);
    await assert.rejects(resumeRestoration(restored, [{ target, observation, approval: observerApproval }], { read }), /Untrusted signer/);
    const evidence = [{ target, observation, approval: confirmation }];
    const old = app.status.sync.revision;
    app.status.sync.revision = 'e'.repeat(40);
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /observed Git revision differs/);
    assert.equal(restored.restoration().reconciled_at, null);
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    app.status.sync.revision = old;
    onCallUnavailable = false;
    const result = await resumeRestoration(restored, evidence, { read });
    assert.equal(result.holdId, restore.holdId);
    assert.equal(result.status, 'ready');
    assert.equal(restored.restoration().reconciled_at, result.reconciledAt);
    assert.deepEqual(await api('/health'), { status: 'ready' });
    await api(incidentPath, ack);
    await api(incidentPath, mitigation);
    assert.deepEqual((await api(reportPath)).actions, heldIncident.actions);
    await api(workflowPath + '/check', recoveryCheck);
    const waiting = (await api(reportPath)).response.notification;
    assert.equal(waiting.status, 'queued');
    assert.equal(waiting.waitingForEarlierAlert, true);
    assert.equal(waiting.events[0].kind, 'trust-incident-opened');
    const resumedQueue = await queueHealth();
    assert.equal(resumedQueue.routing, 'configured');
    assert.equal(resumedQueue.backlog.pending, 2);
    assert.equal(resumedQueue.backlog.oldestPendingAt, heldQueue.backlog.oldestPendingAt);
    await until('all opening retries', () => deliveries.length >= 7);
    const openingRetries = deliveries.slice(4);
    assert.deepEqual(openingRetries.map(item => item.destination).sort(),
      ['interrupted-webhook', 'on-call', 'operations-webhook']);
    for (const retry of openingRetries) {
      assert.equal(retry.id, originalOpening.get(retry.destination));
      assert.equal(retry.noticeSequence, 1);
      assert.equal(retry.incidentUrl, configuredConsole + incidentPathname);
    }
    assert.equal(receipts.size, 4, 'A lost response or interrupted send must not create a duplicate receiver record');
    retryGate.resolve();
    const closed = await until('verified recovery and notification confirmation', async () => {
      const report = await api(reportPath);
      return report.response.notification.status === 'delivered' ? report : null;
    });
    await delay(2_100);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-opened' && item.destination === 'helpdesk').length, 1);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-recovered').length, 4);
    assert.ok(deliveries.filter(item => item.kind === 'trust-incident-recovered')
      .every(item => item.incidentUrl === recoveredConsole + incidentPathname && item.noticeSequence === 2));
    for (const destination of originalOpening.keys()) {
      assert.deepEqual([...receipts.values()].filter(item => item.destination === destination).map(item => item.kind),
        ['trust-incident-opened', 'trust-incident-recovered']);
    }
    const drainedQueue = await queueHealth();
    assert.equal(drainedQueue.routing, 'configured');
    assert.equal(drainedQueue.backlog.pending, 0);
    assert.equal(drainedQueue.backlog.oldestPendingAt, null);
    assert.equal(closed.response.reconcileOnly, false);
    assert.deepEqual(closed.events.slice(0, -1), heldIncident.events);
    assert.equal(closed.events.at(-1).open, false);
    assert.equal(closed.response.requirements[0].status, 'verified');
    assert.equal(closed.response.notification.status, 'delivered');
    const [opening, recovery] = closed.response.notification.events;
    assert.equal(recovery.kind, 'trust-incident-recovered');
    assert.ok([...opening.routes, ...recovery.routes].every(item => item.status === 'delivered'));
    assert.deepEqual(opening.routes.map(item => item.attempts), [1, 2, 2, 2]);
    assert.deepEqual(recovery.routes.map(item => item.attempts), [1, 1, 1, 1]);
    const recoveredSnapshot = join(root, 'recovered-delivery.sqlite');
    const recoveredBackup = await snapshotDatabase(restoredFile, recoveredSnapshot, targets.get(targetId));
    const recoveredFootprint = await profileEvidenceRetention({ snapshot: recoveredSnapshot, sha256: recoveredBackup.sha256,
      before, workflow: 'checkout' }, targets.get(targetId));
    const recoveredReview = await verifyEvidenceRetentionSnapshot(recoveredFootprint, scope, recoveredSnapshot);
    assert.equal(recoveredReview.counts['incident-notifications'].all.records, 2);
    assert.equal(recoveredReview.counts['incident-delivery-bindings'].all.records, 8);
    const restoredGrowth = compareEvidenceRetention(checkoutLater, recoveredFootprint, scope);
    assert.equal(restoredGrowth.countsDelta['incident-notifications'].all.records, 1);
    assert.equal(restoredGrowth.countsDelta['incident-delivery-bindings'].all.records, 7);
    if (footprintEvidence) {
      copyFileSync(recoveredSnapshot, join(footprintEvidence, 'recovered-delivery.sqlite'));
      writeFileSync(join(footprintEvidence, 'recovered-delivery-capture.json'), JSON.stringify(recoveredBackup.capture) + '\n');
      writeFileSync(join(footprintEvidence, 'recovered-delivery-checkout.json'), JSON.stringify(recoveredFootprint) + '\n');
    }
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /No restoration/);
  } finally {
    retryGate.resolve();
    await standbyServer?.stop();
    restored.close();
  }

  const damaged = readFileSync(destination);
  damaged[0] ^= 1;
  writeFileSync(destination, damaged);
  await assert.rejects(verifySnapshot(destination, snapshot.sha256), /digest differs/);
  console.log('After the primary was killed during an HTTPS send, the standby showed the delivery as unconfirmed and held retries until signed reconciliation. Stable delivery IDs preserved one opening and one recovery per idempotent destination. The incident retained its original actions and verified recovery evidence.');
  await verifyMonitoringRestore();
} finally {
  retryGate.resolve();
  await primary?.stop();
  if (webhookServer?.listening) {
    const closed = new Promise(resolve => webhookServer.close(resolve));
    webhookServer.closeAllConnections();
    await closed;
  }
  if (!primaryClosed) store.close();
  rmSync(root, { recursive: true, force: true });
}
