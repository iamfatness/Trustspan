import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { argoStep, readArgoApplication } from './release-argo.mjs';
import { fileDigest, verifyBackupCapture, verifySnapshot } from './release-backup.mjs';
import { loadConfig } from './release-config.mjs';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { ReleaseStore } from './release-store.mjs';
import { freshness, openSignedEnvelope, readJson, rsaRetirementProfile, seal, validateObservation } from './operator-evidence.mjs';
import { requireRestoreHold, restoreGuard } from './restore-guard.mjs';
import { TrustGraph } from './trust-graph.mjs';
import { readIncidentCheckpoints, readIncidentHistory, TrustOperations } from './trust-operations.mjs';
import { TrustTopology } from './trust-topology.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const monitoringConfirmation = 'restore-monitoring-confirmation';
const confirmationFields = ['schemaVersion', 'kind', 'holdId', 'snapshotSha256', 'targetSha256', 'enrollmentSha256',
  'observationSha256', 'observedAt'];

function monitoringOnly(store) {
  return [...store.targets.values()].every(scope => scope.mode === 'report');
}

function checkMonitoringSnapshot(store, targets) {
  const { db } = store;
  assert.ok(!db.prepare('SELECT 1 FROM releases LIMIT 1').get(), 'Use deployment reconciliation when release history is present');
  const tableExists = db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?");
  // These ledgers can represent external writes that a monitoring probe cannot account for.
  for (const table of ['trust_rollouts', 'trust_rotation_approvals', 'trust_issuer_actions', 'trust_dns_actions',
    'trust_key_actions', 'trust_adcs_actions', 'trust_iis_deployments']) {
    assert.ok(!tableExists.get(table) || !db.prepare('SELECT 1 FROM ' + table + ' LIMIT 1').get(),
      'Monitoring reconciliation requires a snapshot without provider or deployment change records');
  }
  const scopes = new Set(targets.map(target => store.targets.get(target).selected.targetSha256));
  assert.ok(db.prepare('SELECT target FROM policy_epochs').all().every(row => store.targets.has(row.target)),
    'An enrolled target in the snapshot is missing from the restoration configuration');
  for (const table of ['trust_workflows', 'trust_incident_events', 'trust_notifications']) {
    if (!tableExists.get(table)) continue;
    assert.ok(db.prepare('SELECT DISTINCT scope FROM ' + table).all().every(row => scopes.has(row.scope)),
      'A monitored target in the snapshot is missing from the restoration configuration');
  }
}

function monitoringTrust(store) {
  const trust = new TrustOperations(store.db, store.targets);
  trust.topology = new TrustTopology(trust, () => null);
  trust.graph = new TrustGraph(trust, trust.topology, store);
  return trust;
}

function monitoringRequest(trust, hold, target, observation, now) {
  const scope = trust.scope(target);
  const { payload, workflowSha256, maxAgeSeconds } = trust.restoreCanary(target, observation, now);
  const observed = freshness(payload.observedAt, now, Math.min(maxAgeSeconds, scope.trust.maxObservationAgeSeconds));
  assert.ok(payload.observedAt > hold.restored_at && observed <= now, 'Collect a fresh observation after this restoration');
  return {
    schemaVersion: 1, kind: monitoringConfirmation, holdId: hold.hold_id, snapshotSha256: hold.snapshot_sha,
    targetSha256: scope.selected.targetSha256, enrollmentSha256: hash(scope.verification),
    workflow: payload.workflow, workflowSha256, path: payload.path, vantage: payload.vantage ?? null,
    observationSha256: hash(observation), observedAt: payload.observedAt,
  };
}

function reviewedHistory(store, target) {
  const row = store.db.prepare("SELECT id FROM releases WHERE target=? AND status IN ('verified','rolled-back') ORDER BY rowid DESC LIMIT 1").get(target);
  assert.ok(row, 'No verified deployment in the snapshot for ' + target);
  return store.read(row.id);
}

export async function restorationRequest(store, target, observation, { read = readArgoApplication, now = Date.now() } = {}) {
  const hold = requireRestoreHold(store.db);
  if (monitoringOnly(store)) {
    assert.ok(store.targets.has(target), 'Unknown monitoring target');
    checkMonitoringSnapshot(store, [...store.targets.keys()]);
    return monitoringRequest(monitoringTrust(store), hold, target, observation, now);
  }
  assert.equal(store.db.prepare('SELECT count(*) AS count FROM releases WHERE active=1').get().count, 0,
    'The snapshot contains active releases; preserve the hold while accounting for their external operations');
  const scope = store.targets.get(target);
  assert.ok(scope?.argo && scope.mode === 'deploy', 'Expected an enrolled Argo CD deployment target');
  const history = reviewedHistory(store, target);
  const { state } = history;
  assert.equal(hash(scope.verification), hash(history.scope.verification), 'Current enrollment has changed for ' + target);
  verifyReleaseExport(store.export(state.releaseId), scope, now);

  const rollback = state.status === 'rolled-back';
  const phase = rollback ? 'rollback' : 'deployment';
  const revision = rollback
    ? (state.profile === rsaRetirementProfile ? state.proposal.recoveryRevision : state.baselineRevision)
    : state.proposal.expectedRevision;
  const live = validateObservation(observation, scope.selected, scope.trust, now);
  assert.equal(live.phase, phase, 'Observation has the wrong phase for this restoration');
  assert.equal(live.sourceCommit, state.proposal.sourceCommit, 'Observation uses a different source checkout');
  assert.equal(live.expectedRevision, revision, 'Observed configuration differs from the signed deployment');
  assert.equal(live.verdict, 'pass', 'Live restoration evidence must pass the current policy');
  assert.ok(live.recordedAt >= hold.restored_at, 'Observation predates this restoration');
  assert.ok(!state.observations.includes(live.requestId), 'Restoration requires an unused observation');
  if (state.profile === rsaRetirementProfile) assert.equal(live.workloadGit, state.intent.git, 'Live Git revision differs from the signed deployment');

  const app = await read(scope.argo);
  assert.ok(!app.operation && app.status?.sync?.status === 'Synced', 'Argo CD has unsettled state for ' + target);
  assert.equal(app.spec?.source?.targetRevision, state.intent.git, 'Argo CD desired Git revision differs for ' + target);
  assert.equal(app.status?.sync?.revision, state.intent.git, 'Argo CD observed Git revision differs for ' + target);
  const { receipt } = argoStep(app, scope.argo, state.intent);
  assert.equal(receipt?.outcome, 'applied', 'Argo CD operation history differs for ' + target);

  return {
    schemaVersion: 1, kind: 'restore-confirmation', holdId: hold.hold_id, snapshotSha256: hold.snapshot_sha,
    targetSha256: scope.selected.targetSha256, enrollmentSha256: hash(scope.verification),
    releaseId: state.releaseId, journalHead: history.head, git: state.intent.git, operationId: state.intent.operationId,
    observationSha256: hash(observation), observedAt: live.recordedAt,
  };
}

export function approveRestoration(request, key, now = Date.now()) {
  assert.ok(['restore-confirmation', monitoringConfirmation].includes(request?.kind), 'Unknown restoration confirmation');
  const fields = request.kind === monitoringConfirmation ? ['workflow', 'workflowSha256', 'path', 'vantage'] :
    ['releaseId', 'journalHead', 'git', 'operationId'];
  requireShape(request, [...confirmationFields, ...fields]);
  assert.equal(request.schemaVersion, 1);
  return seal({ ...request, approvedAt: new Date(now).toISOString() }, key);
}

export async function resumeRestoration(store, evidence, { read = readArgoApplication, clock = Date.now } = {}) {
  const hold = requireRestoreHold(store.db);
  if (monitoringOnly(store)) return resumeMonitoringRestoration(store, hold, evidence, clock());
  const targets = [...store.targets.values()].filter(scope => scope.mode === 'deploy').map(scope => scope.selected.targetId);
  const deployed = store.db.prepare("SELECT DISTINCT target FROM releases WHERE status IN ('verified','rolled-back')").all();
  assert.ok(deployed.every(row => targets.includes(row.target)), 'A deployed target is missing from the restoration configuration');
  assert.ok(targets.length && Array.isArray(evidence) && evidence.length === targets.length, 'Supply one confirmation per deployed target');
  const unique = new Map(evidence.map(entry => {
    requireShape(entry, ['target', 'observation', 'approval']);
    return [entry.target, entry];
  }));
  assert.ok(targets.every(target => unique.has(target)), 'Restoration confirmations do not match deployment enrollment');
  for (const target of targets) {
    const { observation, approval } = unique.get(target);
    const scope = store.targets.get(target);
    const request = await restorationRequest(store, target, observation, { read, now: clock() });
    const { payload } = openSignedEnvelope(approval, 'restore-confirmation', scope.trust.approvalKeys);
    assert.deepEqual(payload, { ...request, approvedAt: payload.approvedAt }, 'Approval is for a different restoration');
    assert.ok(payload.approvedAt >= request.observedAt && Date.parse(payload.approvedAt) <= clock(), 'Invalid restoration approval time');
  }

  const now = clock();
  return finishRestoration(store, hold, targets, evidence, now, target => {
    const scope = store.targets.get(target);
    const entry = unique.get(target);
    const live = validateObservation(entry.observation, scope.selected, scope.trust, now);
    const { payload } = openSignedEnvelope(entry.approval, 'restore-confirmation', scope.trust.approvalKeys);
    freshness(payload.approvedAt, now, scope.trust.maxApprovalAgeSeconds);
    return live.requestId;
  });
}

function resumeMonitoringRestoration(store, hold, evidence, now) {
  const targets = [...store.targets.keys()];
  assert.ok(targets.length && Array.isArray(evidence) && evidence.length === targets.length,
    'Supply one signed canary confirmation per monitoring target');
  const approvals = new Map(evidence.map(entry => {
    requireShape(entry, ['target', 'observation', 'approval']);
    return [entry.target, entry];
  }));
  assert.ok(targets.every(target => approvals.has(target)), 'Restoration confirmations do not match monitoring enrollment');
  const trust = monitoringTrust(store);
  return finishRestoration(store, hold, targets, evidence, now, target => {
    const { approval, observation } = approvals.get(target);
    const scope = store.targets.get(target);
    const request = monitoringRequest(trust, hold, target, observation, now);
    const { payload } = openSignedEnvelope(approval, monitoringConfirmation, scope.trust.approvalKeys);
    assert.deepEqual(payload, { ...request, approvedAt: payload.approvedAt }, 'Approval is for a different restoration');
    freshness(payload.approvedAt, now, scope.trust.maxApprovalAgeSeconds);
    assert.ok(payload.approvedAt >= request.observedAt && Date.parse(payload.approvedAt) <= now, 'Invalid restoration approval time');
    return request.observationSha256;
  }, () => checkMonitoringSnapshot(store, targets));
}

function finishRestoration(store, hold, targets, evidence, now, evidenceId, validateSnapshot) {
  const reconciledAt = new Date(now).toISOString();
  store.db.exec('BEGIN IMMEDIATE');
  try {
    validateSnapshot?.();
    const remember = store.db.prepare('INSERT OR IGNORE INTO observations (target, challenge) VALUES (?, ?)');
    for (const target of targets) {
      const row = remember.run(target, evidenceId(target));
      assert.equal(row.changes, 1, 'Restoration observation was already used');
    }
    const result = store.db.prepare(`UPDATE restore_guard SET reconciled_at=?, evidence=?
      WHERE singleton=1 AND hold_id=? AND reconciled_at IS NULL`).run(reconciledAt, JSON.stringify(evidence), hold.hold_id);
    assert.equal(result.changes, 1, 'The restoration hold changed during reconciliation');
    store.db.exec('COMMIT');
  } catch (error) {
    store.db.exec('ROLLBACK');
    throw error;
  }
  return { status: 'ready', holdId: hold.hold_id, reconciledAt, targets };
}

export function verifyMonitoringRestoreReport(document, scope, now = Date.now()) {
  const { payload } = openSignedEnvelope(document, 'restore-monitoring-report', [scope.coordinator]);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'holdId', 'snapshotSha256', 'restoredAt', 'reconciledAt',
    'observation', 'approval']);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(scope.mode, 'report');
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.match(payload.holdId, /^[a-f0-9]{32}$/);
  assert.match(payload.snapshotSha256, sha256);
  const { payload: approval, signer: approver } = openSignedEnvelope(payload.approval, monitoringConfirmation, scope.trust.approvalKeys);
  requireShape(approval, [...confirmationFields, 'workflow', 'workflowSha256', 'path', 'vantage', 'approvedAt']);
  assert.equal(approval.schemaVersion, 1);
  assert.equal(approval.enrollmentSha256, hash(scope.verification));
  assert.match(approval.workflowSha256, sha256);
  for (const field of ['targetSha256', 'holdId', 'snapshotSha256']) {
    assert.equal(approval[field], payload[field], 'Approval does not match the recorded restoration');
  }
  const { payload: canary, signer: observer } = openSignedEnvelope(payload.observation, 'workflow-check', scope.trust.evidenceKeys);
  assert.equal(approval.observationSha256, hash(payload.observation), 'Canary differs from the signed approval');
  for (const field of ['targetSha256', 'workflow', 'path', 'observedAt']) assert.equal(canary[field], approval[field]);
  assert.match(canary.workflow, identifier);
  for (const field of ['version', 'policy', 'path']) assert.match(canary[field], sha256);
  assert.equal(canary.vantage ?? null, approval.vantage);
  assert.ok(canary.schemaVersion === 1 && canary.lane === 'live' && canary.trust === 'accepted' && canary.operation === 'passed' &&
    !canary.operationSha256 && canary.retirement?.outcome !== 'accepted', 'The restoration canary must be a passing standalone check');
  const times = [payload.restoredAt, canary.observedAt, approval.approvedAt, payload.reconciledAt];
  assert.ok(times.every(time => Number.isFinite(Date.parse(time)) && new Date(time).toISOString() === time) &&
    times[0] < times[1] && times[1] <= times[2] && times[2] <= times[3] && Date.parse(times[3]) <= now + 5_000,
  'Restoration timestamps are out of order');
  const resumed = Date.parse(payload.reconciledAt);
  freshness(canary.observedAt, resumed, scope.trust.maxObservationAgeSeconds);
  freshness(approval.approvedAt, resumed, scope.trust.maxApprovalAgeSeconds);
  return { targetSha256: payload.targetSha256, environment: scope.selected.environment, holdId: payload.holdId,
    snapshotSha256: payload.snapshotSha256, workflow: approval.workflow, workflowRevision: canary.version, policy: canary.policy,
    path: approval.path, vantage: approval.vantage, observer, approver, restoredAt: payload.restoredAt,
    observedAt: canary.observedAt, approvedAt: approval.approvedAt, reconciledAt: payload.reconciledAt,
    reconciliationMs: resumed - Date.parse(payload.restoredAt) };
}

export function verifyMonitoringRestoreRecovery(report, before, after, scope, now = Date.now()) {
  const restore = verifyMonitoringRestoreReport(report, scope, now);
  const open = verifyTrustExport(before, 'trust-incident', scope, new Map(), now);
  const closed = verifyTrustExport(after, 'trust-incident', scope, new Map(), now);
  assert.equal(open.status, 'open', 'The original incident export must show an open incident');
  assert.ok(closed.recoveryVerified, 'The subsequent incident export must verify recovery');
  assert.equal(closed.incident, open.incident, 'The recovery belongs to a different incident');
  assert.equal(closed.workflow, open.workflow, 'The recovery belongs to a different workflow from the original incident');
  const original = openSignedEnvelope(before, 'trust-incident', [scope.coordinator]).payload;
  const recovered = openSignedEnvelope(after, 'trust-incident', [scope.coordinator]).payload;
  const closure = recovered.events.at(-1);
  assert.ok(original.at <= restore.restoredAt && closure.at > restore.reconciledAt,
    'The incident must be open before restore and recover after reconciliation');
  for (const field of ['events', 'checks', 'actions']) {
    assert.deepEqual(recovered[field].slice(0, original[field].length), original[field],
      'The restored incident did not preserve the original ' + field);
  }
  const checkpoint = recovered.checks.at(-1);
  assert.ok(open.openingCutoffVerified && recovered.events.every(event => Array.isArray(event.affected)),
    'Incident continuity requires signed tracking of the affected paths and observers');
  const { version, policy } = original.checks[0];
  assert.ok(recovered.checks.every(check => check && check.version === version && check.policy === policy),
    'The incident evidence changed workflow revision or policy');
  if (open.workflow === restore.workflow) {
    assert.ok(version === restore.workflowRevision && policy === restore.policy,
      'The incident evidence belongs to a different workflow revision or policy from the restored canary');
  }
  const openingCheck = original.checks[0];
  for (const field of ['requiredLocations', 'requiredOutcomes', 'requiredDecisions']) {
    assert.deepEqual(checkpoint[field] ?? {}, openingCheck[field] ?? {}, 'Recovery changed the enrolled verification requirements');
  }
  const fresh = ({ observedAt }) => observedAt > restore.reconciledAt && observedAt <= closure.at;
  let signedApplicationOutcomes = 0;
  assert.ok(closure.affected?.length, 'The recovery does not identify the originally affected paths or observers');
  for (const { path, vantage } of closure.affected) {
    const row = checkpoint.paths.find(item => item.path.id === path);
    const check = row && pathChecks(row).find(item => (item.vantage ?? null) === (vantage ?? null));
    assert.ok(check && fresh(check) && (!check.outcome || fresh(check.outcome)) && (check.decisions ?? []).every(fresh),
      'Verification of the affected path or observer requires fresh evidence after reconciliation');
    if (check.outcome?.evidence) signedApplicationOutcomes++;
  }
  return { ...restore, incident: open.incident, incidentWorkflow: open.workflow, incidentWorkflowRevision: version, incidentPolicy: policy,
    openedAt: original.events[0].at, recoveredAt: closure.at, affectedPathsAndObservers: closure.affected.length, signedApplicationOutcomes,
    recoveryMs: Date.parse(closure.at) - Date.parse(restore.reconciledAt), recoveryVerified: true,
    evidenceSha256: { restore: hash(report), incidentBefore: hash(before), incidentAfter: hash(after) } };
}

export async function verifyMonitoringRestoreRecoverySnapshot(report, before, after, scope, snapshot, now = Date.now(), capture) {
  const recovery = verifyMonitoringRestoreRecovery(report, before, after, scope, now);
  const { snapshotSha256, targetSha256, incidentWorkflow, incident } = recovery;
  const backup = await verifySnapshot(snapshot, snapshotSha256, { immutable: true });
  let backupCapture;
  if (capture !== undefined) {
    const verified = verifyBackupCapture(capture, scope, now);
    assert.ok(verified.snapshotSha256 === snapshotSha256 && verified.snapshotBytes === backup.bytes,
      'Backup capture differs from the archived recovery snapshot');
    assert.ok(verified.completedAt <= recovery.restoredAt, 'Backup capture must complete before the restore hold begins');
    const captured = Date.parse(verified.completedAt);
    backupCapture = { startedAt: verified.startedAt, completedAt: verified.completedAt, receiptSha256: hash(capture),
      captureToRestoreMs: Date.parse(recovery.restoredAt) - captured, captureToRecoveryMs: Date.parse(recovery.recoveredAt) - captured };
  }
  const source = pathToFileURL(snapshot);
  source.searchParams.set('immutable', '1');
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    const { events, actions } = readIncidentHistory(db, targetSha256, incidentWorkflow, incident);
    assert.ok(events.at(-1).open, 'The verified backup must contain the incident while it was still open');
    const archived = { events, actions, checks: readIncidentCheckpoints(db, targetSha256, events) };
    const { payload: restored } = openSignedEnvelope(after, 'trust-incident', [scope.coordinator]);
    for (const [field, records] of Object.entries(archived)) {
      assert.deepEqual(restored[field].slice(0, records.length), records,
        'The recovered incident did not preserve the backup ' + field);
    }
    assert.equal(await fileDigest(snapshot), snapshotSha256, 'The snapshot changed during incident verification');
    return { ...recovery, snapshotVerified: true, snapshotBytes: backup.bytes,
      archivedIncidentEvents: events.length, archivedIncidentActions: actions.length, ...(backupCapture && { backupCapture }) };
  } finally {
    db.close();
  }
}

export function verifyMonitoringRestoreSet(reports, scopes, now = Date.now()) {
  assert.ok(scopes.size > 0 && Array.isArray(reports) && reports.length === scopes.size,
    'Supply one signed restore report per expected target');
  const seen = new Set();
  const targets = reports.map(entry => {
    requireShape(entry, ['target', 'report']);
    const scope = scopes.get(entry.target);
    assert.ok(scope && !seen.has(entry.target), 'Restore reports must match the expected targets');
    seen.add(entry.target);
    return { target: entry.target, ...verifyMonitoringRestoreReport(entry.report, scope, now) };
  });
  const [first] = targets;
  const { holdId, snapshotSha256, restoredAt, reconciledAt, reconciliationMs } = first;
  for (const item of targets.slice(1)) {
    assert.ok(item.holdId === holdId && item.snapshotSha256 === snapshotSha256 && item.restoredAt === restoredAt &&
      item.reconciledAt === reconciledAt, 'Restore reports belong to different reconciliations');
  }
  return { holdId, snapshotSha256, restoredAt, reconciledAt, reconciliationMs, targets };
}

function monitoringRestoreReport(guard, scope, entry) {
  assert.ok(entry, 'Missing restoration evidence for the selected target');
  const document = seal({ schemaVersion: 1, kind: 'restore-monitoring-report', targetSha256: scope.selected.targetSha256,
    holdId: guard.hold_id, snapshotSha256: guard.snapshot_sha, restoredAt: guard.restored_at, reconciledAt: guard.reconciled_at,
    observation: entry.observation, approval: entry.approval }, scope.privateKey);
  verifyMonitoringRestoreReport(document, scope);
  return document;
}

export async function restorationCLI(argv) {
  const [command, ...args] = argv;
  const { values } = parseArgs({ args, options: Object.fromEntries(
    ['config', 'database', 'target', 'observation', 'request', 'key', 'evidence', 'out', 'verification', 'incident-before', 'incident-after', 'snapshot', 'capture'].map(name => [name, { type: 'string' }])) });
  let result;
  if (command === 'sign') {
    result = approveRestoration(readJson(values.request), readFileSync(values.key));
  } else if (command === 'verify-monitoring-report') {
    result = verifyMonitoringRestoreReport(readJson(values.evidence), verificationScope(readJson(values.verification)));
  } else if (command === 'verify-monitoring-recovery') {
    const inputs = [readJson(values.evidence), readJson(values['incident-before']), readJson(values['incident-after']),
      verificationScope(readJson(values.verification))];
    assert.ok(values.capture === undefined || values.snapshot, 'Supply the archived snapshot with its signed capture');
    const capture = values.capture === undefined ? undefined : readJson(values.capture);
    result = values.snapshot ? await verifyMonitoringRestoreRecoverySnapshot(...inputs, values.snapshot, undefined, capture) :
      verifyMonitoringRestoreRecovery(...inputs);
  } else if (command === 'verify-monitoring-reports') {
    const configurations = readJson(values.verification);
    assert.ok(Array.isArray(configurations), 'Use a trusted array of monitoring target verification configurations');
    const scopes = new Map(configurations.map(config => {
      const scope = verificationScope(config);
      return [scope.selected.targetId, scope];
    }));
    assert.equal(scopes.size, configurations.length, 'The expected target roster repeats a target');
    result = verifyMonitoringRestoreSet(readJson(values.evidence), scopes);
  } else if (['monitoring-report', 'monitoring-reports'].includes(command)) {
    const { targets } = loadConfig(values.config);
    const db = new DatabaseSync(values.database, { readOnly: true });
    try {
      const guard = restoreGuard(db);
      assert.ok(guard?.reconciled_at, 'Monitoring restoration has not resumed');
      const evidence = new Map(JSON.parse(guard.evidence).map(entry => [entry.target, entry]));
      if (command === 'monitoring-report') {
        const scope = targets.get(values.target);
        assert.ok(scope?.mode === 'report', 'Choose an enrolled monitoring target');
        result = monitoringRestoreReport(guard, scope, evidence.get(values.target));
      } else {
        assert.ok(evidence.size === targets.size && [...targets].every(([target, scope]) => scope.mode === 'report' && evidence.has(target)),
          'Use the monitoring enrollment for every target in the recorded restoration');
        result = [...targets].map(([target, scope]) => ({ target, report: monitoringRestoreReport(guard, scope, evidence.get(target)) }));
      }
    } finally {
      db.close();
    }
  } else {
    assert.ok(['request', 'resume', 'status'].includes(command), 'Choose status, request, sign, resume, or a monitoring report command');
    const { targets } = loadConfig(values.config);
    const store = new ReleaseStore(values.database, targets);
    try {
      if (command === 'request') result = await restorationRequest(store, values.target, readJson(values.observation));
      if (command === 'resume') result = await resumeRestoration(store, readJson(values.evidence));
      if (command === 'status') {
        const guard = store.restoration();
        result = { status: guard && !guard.reconciled_at ? 'reconcile-only' : 'ready',
          holdId: guard?.hold_id ?? null, restoredAt: guard?.restored_at ?? null, reconciledAt: guard?.reconciled_at ?? null,
          active: store.db.prepare('SELECT id, target, status FROM releases WHERE active=1 ORDER BY id').all() };
      }
    } finally {
      store.close();
    }
  }
  const output = JSON.stringify(result, null, 2) + '\n';
  if (values.out) writeFileSync(values.out, output, { mode: 0o600 });
  else process.stdout.write(output);
}
