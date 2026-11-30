import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { approvalFor, measurement, nonce, seal, target } from '../src/operator-evidence.mjs';
import { restoreDatabase, snapshotDatabase, verifySnapshot } from '../src/release-backup.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { approveRestoration, restorationRequest, resumeRestoration } from '../src/release-restore.mjs';
import { ReleaseStore } from '../src/release-store.mjs';

const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = keys();
const approver = keys();
const coordinator = keys();
const manifest = { schemaVersion: 1, environment: 'staging', targetId: 'stage-east', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('test-policy') };
const selected = target(manifest);
const argo = { context: 'kind-test', namespace: 'argocd', application: 'stage-east', project: 'staging',
  repoURL: 'http://git.fixture.svc/repo.git', path: 'stage-east', destinationNamespace: 'stage-east' };
const verification = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256, maxObservationAgeSeconds: 60,
  maxApprovalAgeSeconds: 60, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey],
} };
const scope = verificationScope(verification);
const root = mkdtempSync(join(tmpdir(), 'trustspan-backup-'));
const database = join(root, 'working.sqlite');
const destination = join(root, 'snapshot.sqlite');
const targets = new Map([[manifest.targetId, { ...scope, argo, privateKey: coordinator.privateKey }]]);
const store = new ReleaseStore(database, targets);
const sourceCommit = 'b'.repeat(40);
const at = new Date().toISOString();
const proof = (phase, revision, time = at) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, time, sourceCommit, phase), observer.privateKey);
};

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
  const settled = join(root, 'settled.sqlite');
  const restoredFile = join(root, 'restored.sqlite');
  const settledProof = await snapshotDatabase(database, settled);
  const restore = await restoreDatabase(settled, settledProof.sha256, restoredFile);
  const restored = new ReleaseStore(restoredFile, targets);
  try {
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
    app.status.sync.revision = old;
    const result = await resumeRestoration(restored, evidence, { read });
    assert.equal(result.holdId, restore.holdId);
    assert.equal(result.status, 'ready');
    assert.equal(restored.restoration().reconciled_at, result.reconciledAt);
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /No restoration/);
  } finally {
    restored.close();
  }

  const damaged = readFileSync(destination);
  damaged[0] ^= 1;
  writeFileSync(destination, damaged);
  await assert.rejects(verifySnapshot(destination, snapshot.sha256), /digest differs/);
  console.log('Online SQLite snapshot retains committed WAL evidence, refuses overwrite, detects corruption, and holds dispatch until a settled restore is signed and reconciled.');
} finally {
  store.close();
  rmSync(root, { recursive: true, force: true });
}
