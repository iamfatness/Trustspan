import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { argoStep } from '../src/release-argo.mjs';
import { verificationScope, verifyReleaseExport } from '../src/release-journal.mjs';
import { approvalRequest, assertIncidentDispatch, hash } from '../src/release-state.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { measurement, nonce, rsaRetirementProfile, seal, target } from '../src/operator-evidence.mjs';

const key = () => generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const observer = key();
const approver = key();
const coordinator = key();
const manifest = { schemaVersion: 1, targetId: 'stage-east', environment: 'staging',
  topology: 'kubernetes-envoy', profile: rsaRetirementProfile, policySha256: hash('incident policy') };
const argo = { context: 'kind-test', namespace: 'argocd', application: 'stage-east', project: 'staging',
  repoURL: 'http://git.fixture.svc/repo.git', path: 'stage-east', destinationNamespace: 'stage-east' };
const config = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
  evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey], maxObservationAgeSeconds: 30, maxApprovalAgeSeconds: 120,
} };
const scope = verificationScope(config);
const store = new ReleaseStore(':memory:', new Map([[manifest.targetId, { ...scope, privateKey: coordinator.privateKey }]]));
const git = id => id.repeat(40);
const rev = id => id.repeat(64);
const source = git('a');
let now = Date.now();
const at = () => new Date(now).toISOString();
const path = (type = 'ec') => ({ complete: true, chain: [
  { role: 'leaf', sha256: rev('e'), keyType: 'ec', rsaBits: null },
  { role: 'anchor', sha256: rev('f'), keyType: type, rsaBits: type === 'rsa' ? 2048 : null },
] });
function observe(id, phase, type = 'ec', status = 'pass', selected = scope.selected) {
  const challenge = nonce();
  const raw = { schemaVersion: 1, challenge, targetSha256: selected.targetSha256, revision: rev(id),
    authentication: { client: path(), upstream: type === 'missing' ? null : path(type) },
    checks: ['client-tls', 'upstream-tls', 'workload'].map(name => ({ id: name, verdict: name === 'workload' ? status : 'pass' })) };
  return seal(measurement(raw, selected, challenge, rev(id), at(), source, phase, git(id)), observer.privateKey);
}
function proposal({ suspect = 'ec', candidate = 'b', recovery = 'c', recoveryType = 'ec' } = {}) {
  return { baseline: observe('a', 'baseline', 'rsa'), candidate: observe(candidate, 'promotion', suspect),
    sourceCommit: source, baselineGit: git('a'), candidateGit: git(candidate), expectedRevision: rev(candidate),
    recoveryGit: git(recovery), recoveryRevision: rev(recovery), recovery: observe(recovery, 'recovery-preview', recoveryType) };
}
const record = (action, data, id = null, actor = 'operator', idempotency = hash(nonce())) =>
  store.append({ id, target: manifest.targetId, actor, action, data, now, idempotency });
const incident = (id, status, intent = store.read(id).state.intent) => record('receipt', {
  operationId: intent.operationId, requestedGit: intent.git, observedGit: intent.git, outcome: 'applied',
}, id, 'deployment-worker').status === status;

try {
  const blocked = record('propose', proposal({ suspect: 'rsa', candidate: 'd' }));
  assert.equal(blocked.finding, 'upstream-rsa-retirement');
  assert.equal(blocked.status, 'blocked');
  const unknown = record('propose', proposal({ suspect: 'missing' }));
  assert.equal(unknown.verdict, 'unknown');
  assert.throws(() => record('propose', proposal({ recoveryType: 'rsa' })), /Recovery must pass/);
  assert.throws(() => record('propose', proposal({ recovery: 'a' })), /separately qualified/);

  const staged = proposal();
  const { releaseId: id } = record('propose', staged);
  assert.equal(store.read(id).state.baselineVerdict, 'fail');
  assert.throws(() => record('propose', staged), /challenge was already used/);
  const approval = { approval: seal(approvalRequest(store.read(id).state, at()), approver.privateKey) };
  assert.throws(() => record('approve', approval, id), /cannot approve/);
  assert.equal(record('approve', approval, id, 'approver').status, 'approved');
  record('promote', {}, id);
  const pending = store.read(id).state;
  assert.throws(() => assertIncidentDispatch(pending, scope, now + 31000), /Stale/);
  assertIncidentDispatch(pending, scope, now);
  assert.ok(incident(id, 'awaiting-observation'));
  assert.throws(() => record('observe', { observation: observe('c', 'deployment') }, id), /authorized revision/);
  assert.equal(record('observe', { observation: observe('b', 'deployment') }, id).status, 'monitoring');
  now += 5;
  assert.equal(record('observe', { observation: observe('b', 'deployment', 'ec', 'fail') }, id).status, 'rollback-required');
  assert.throws(() => record('rollback', {}, id), /Unexpected or missing fields/);
  assert.throws(() => record('rollback', { recovery: staged.recovery }, id), /predates|Replayed/);
  assert.throws(() => record('rollback', { recovery: observe('c', 'recovery-preview', 'rsa') }, id), /Recovery must pass/);
  assert.throws(() => record('rollback', { recovery: observe('d', 'recovery-preview') }, id), /different Git revision/);

  const recovery = { recovery: observe('c', 'recovery-preview') };
  const replayKey = hash(nonce());
  assert.equal(record('rollback', recovery, id, 'operator', replayKey).status, 'deploying');
  assert.equal(record('rollback', recovery, id, 'operator', replayKey).status, 'deploying');
  const recoveryState = store.pending()[0];
  assertIncidentDispatch(recoveryState, scope, now);
  const app = { metadata: { name: argo.application, namespace: argo.namespace, resourceVersion: '1' }, spec: {
    project: argo.project, destination: { namespace: argo.destinationNamespace, server: 'https://kubernetes.default.svc' },
    source: { repoURL: argo.repoURL, path: argo.path, targetRevision: git('a') },
  }, status: { sync: { status: 'Synced', revision: git('b') } } };
  assert.throws(() => argoStep(app, argo, recoveryState.intent), /changed before recovery/);
  app.spec.source.targetRevision = git('b');
  const { patch } = argoStep(app, argo, recoveryState.intent);
  assert.equal(patch.find(item => item.path === '/spec/source/targetRevision').value, git('c'));
  assert.ok(incident(id, 'awaiting-observation'));
  assert.equal(record('observe', { observation: observe('c', 'rollback') }, id).status, 'rolled-back');
  assert.equal(verifyReleaseExport(store.export(id), scope, now).status, 'rolled-back');
  console.log('Signed RSA gate, independent approval, stale dispatch hold, rollback eligibility, drift and offline replay passed.');
} finally {
  store.close();
}
