import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { argoStep, readArgoApplication } from './release-argo.mjs';
import { loadConfig } from './release-config.mjs';
import { verifyReleaseExport } from './release-journal.mjs';
import { hash, requireShape } from './release-state.mjs';
import { ReleaseStore } from './release-store.mjs';
import { freshness, openSignedEnvelope, readJson, rsaRetirementProfile, seal, validateObservation } from './operator-evidence.mjs';
import { requireRestoreHold } from './restore-guard.mjs';

function reviewedHistory(store, target) {
  const row = store.db.prepare("SELECT id FROM releases WHERE target=? AND status IN ('verified','rolled-back') ORDER BY rowid DESC LIMIT 1").get(target);
  assert.ok(row, 'No verified deployment in the snapshot for ' + target);
  return store.read(row.id);
}

export async function restorationRequest(store, target, observation, { read = readArgoApplication, now = Date.now() } = {}) {
  const hold = requireRestoreHold(store.db);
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
  requireShape(request, ['schemaVersion', 'kind', 'holdId', 'snapshotSha256', 'targetSha256', 'enrollmentSha256',
    'releaseId', 'journalHead', 'git', 'operationId', 'observationSha256', 'observedAt']);
  assert.equal(request.kind, 'restore-confirmation');
  assert.equal(request.schemaVersion, 1);
  return seal({ ...request, approvedAt: new Date(now).toISOString() }, key);
}

export async function resumeRestoration(store, evidence, { read = readArgoApplication, clock = Date.now } = {}) {
  const hold = requireRestoreHold(store.db);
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
  const reconciledAt = new Date(now).toISOString();
  store.db.exec('BEGIN IMMEDIATE');
  try {
    for (const target of targets) {
      const scope = store.targets.get(target);
      const entry = unique.get(target);
      const live = validateObservation(entry.observation, scope.selected, scope.trust, now);
      const { payload } = openSignedEnvelope(entry.approval, 'restore-confirmation', scope.trust.approvalKeys);
      freshness(payload.approvedAt, now, scope.trust.maxApprovalAgeSeconds);
      const row = store.db.prepare('INSERT OR IGNORE INTO observations (target, challenge) VALUES (?, ?)').run(target, live.requestId);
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

export async function restorationCLI(argv) {
  const [command, ...args] = argv;
  const { values } = parseArgs({ args, options: Object.fromEntries(
    ['config', 'database', 'target', 'observation', 'request', 'key', 'evidence', 'out'].map(name => [name, { type: 'string' }])) });
  let result;
  if (command === 'sign') {
    result = approveRestoration(readJson(values.request), readFileSync(values.key));
  } else {
    assert.ok(['request', 'resume', 'status'].includes(command), 'Choose status, request, sign, or resume');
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
