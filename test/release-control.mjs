import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { approvalFor, measurement, nonce, seal, target } from '../src/operator-evidence.mjs';
import { argoConfig, argoStep } from '../src/release-argo.mjs';
import { verificationScope, verifyReleaseExport } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = key();
const reviewer = key();
const coordinator = key();
const manifest = { schemaVersion: 1, targetId: 'stage-east', environment: 'east', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: '1'.repeat(64) };
const config = { manifest, mode: 'deploy', deploymentBinding: hash('fixture Argo CD application'), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
  evidenceKeys: [observer.publicKey], approvalKeys: [reviewer.publicKey], maxObservationAgeSeconds: 30, maxApprovalAgeSeconds: 90,
} };
const scope = verificationScope(config);
const targets = new Map([[manifest.targetId, { ...scope, privateKey: coordinator.privateKey }]]);
const directory = mkdtempSync(join(tmpdir(), 'trustspan-control-'));
const db = join(directory, 'release.sqlite');
let store = new ReleaseStore(db, targets);
const trustTarget = manifest.targetId;
let trust = new TrustOperations(store.db, targets);
let rollouts = new TrustRollouts(store, trust);
const requireWorkflow = (state, at, record) => rollouts.assertPromotion(state, at, record);
store.checkWorkflowPromotion = requireWorkflow;
let now = Date.now() - 500;
const at = () => new Date(now).toISOString();
const source = 'b'.repeat(40);
const beforeGit = 'a'.repeat(40);
const beforeRev = 'a'.repeat(64);
const afterGit = 'b'.repeat(40);
const afterRev = 'b'.repeat(64);
const observation = (phase, revision, verdict = 'pass', selected = scope.selected) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, challenge, targetSha256: selected.targetSha256, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: id === 'upstream-tls' ? verdict : 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, at(), source, phase), observer.privateKey);
};
const submit = (action, data, { id = null, actor = 'operator', idempotency = hash(nonce()) } = {}) =>
  store.append({ id, target: manifest.targetId, actor, action, data, idempotency, now });
const idempotency = hash('application-123-promotion');
const demo = argoConfig({ context: 'kind-trustspan', namespace: 'argocd', application: 'east', project: 'trustspan',
  repoURL: 'http://git.fixture.svc/repo.git', path: 'gateway', destinationNamespace: 'east' });
try {
  const baseline = observation('baseline', beforeRev);
  now += 1;
  const proposalFor = candidate => ({ baseline, candidate, sourceCommit: source, baselineGit: beforeGit, candidateGit: afterGit,
    expectedRevision: afterRev });
  const blocked = submit('propose', proposalFor(observation('promotion', afterRev, 'fail')));
  assert.equal(blocked.status, 'blocked');
  assert.equal(blocked.finding, 'upstream-tls');
  assert.throws(() => submit('promote', {}, { id: blocked.releaseId }), /cannot start/i);
  const unknown = submit('propose', proposalFor(observation('promotion', afterRev, 'unknown')));
  assert.equal(unknown.status, 'blocked');
  assert.equal(unknown.verdict, 'unknown');
  const foreignConfig = { ...manifest, environment: 'west' };
  assert.throws(() => submit('propose', proposalFor(observation('promotion', afterRev, 'pass', target(foreignConfig)))), /environment/i);

  const proposal = proposalFor(observation('promotion', afterRev));
  const { releaseId: id } = submit('propose', proposal);
  assert.throws(() => submit('propose', proposal), /challenge was already used/i);
  assert.throws(() => submit('propose', proposalFor(observation('promotion', afterRev))), /active release/i);
  const state = store.read(id).state;
  now += 2;
  const baselineApproval = seal(approvalFor(baseline, scope.selected, scope.trust, now), reviewer.privateKey);
  const signedApproval = seal(approvalRequest(state, at()), reviewer.privateKey);
  assert.throws(() => submit('approve', { baselineApproval, approval: signedApproval }, { id }), /cannot approve/i);
  const wrong = seal(approvalRequest({ ...state, proposalSha256: hash('changed proposal') }, at()), reviewer.privateKey);
  assert.throws(() => submit('approve', { baselineApproval, approval: wrong }, { id, actor: 'reviewer' }), /different proposal/i);
  assert.equal(submit('approve', { baselineApproval, approval: signedApproval }, { id, actor: 'reviewer' }).status, 'approved');
  const approvedAt = now;
  now += 91000;
  assert.throws(() => submit('promote', {}, { id }), /expired/i);
  now = approvedAt + 2;
  const owner = { id: 'checkout-owner', name: 'Checkout owner' };
  const ci = { id: 'checkout-ci', owner, support: { id: 'payment-support', name: 'Payments support' } };
  const root = { id: 'checkout-api', name: 'Checkout API', ci };
  const ingress = { id: 'entry:checkout', name: 'Checkout client', ci };
  const path = hash({ from: ingress.id, to: root.id });
  const snapshot = trust.discover(trustTarget, { workflows: [{ id: 'checkout', name: 'Checkout', entry: root,
    edges: [{ id: path, from: ingress, to: root, sources: ['configured-entry'], lastSeen: null }] }], unmatched: [] }, now);
  const workflow = trust.confirm(trustTarget, 'checkout', 'operator', { snapshot: hash(snapshot), requiredPaths: [path],
    successCriterion: 'Payment was authorized', maxAgeSeconds: 60 }, now);
  const policy = hash('new trust policy');
  const principal = { id: 'operator', targets: [trustTarget] };
  const plan = rollouts.create(trustTarget, 'checkout', principal, { version: workflow.version, policy,
    since: at(), waves: [id], retiredIdentity: null }, now);
  assert.throws(() => submit('promote', {}, { id, idempotency }), /fresh passing/);
  trust.observe(trustTarget, workflow.id, seal({ schemaVersion: 1, kind: 'workflow-check', workflow: workflow.id,
    targetSha256: scope.selected.targetSha256, version: workflow.version, path, policy, lane: 'rehearsal', observedAt: at(),
    identitySha256: hash('candidate certificate'), trust: 'accepted', operation: 'passed', detail: 'Test payment passed' }, observer.privateKey), now);
  assert.equal(submit('promote', {}, { id, idempotency }).status, 'deploying');
  assert.equal(submit('promote', {}, { id, idempotency }).status, 'deploying');
  assert.throws(() => submit('expire', {}, { id, idempotency }), /reused/i);

  const intent = store.pending()[0].intent;
  const app = { metadata: { name: 'east', namespace: 'argocd', resourceVersion: '1' }, spec: {
    project: 'trustspan', destination: { namespace: 'east', server: 'https://kubernetes.default.svc' },
    source: { repoURL: demo.repoURL, path: 'gateway', targetRevision: beforeGit },
  }, status: { sync: { status: 'Synced', revision: beforeGit } } };
  const { patch } = argoStep(app, demo, intent);
  assert.equal(patch[0].op, 'test');
  const operation = patch.find(item => item.path === '/operation').value;
  assert.equal(operation.sync.revision, afterGit);
  app.metadata.annotations = { 'trustspan.iamfatness.us/operation': intent.operationId };
  app.spec.source.targetRevision = afterGit;
  store.close();
  store = new ReleaseStore(db, targets);
  trust = new TrustOperations(store.db, targets);
  rollouts = new TrustRollouts(store, trust);
  store.checkWorkflowPromotion = requireWorkflow;
  store.assertDispatch(store.pending()[0], now);
  assert.deepEqual(store.pending()[0].intent, intent);
  assert.deepEqual(argoStep(app, demo, intent), {});
  app.status.operationState = { operation, phase: 'Succeeded', syncResult: { revision: afterGit } };
  const { receipt } = argoStep(app, demo, intent);
  assert.throws(() => submit('receipt', receipt, { id }), /deployment worker/i);
  submit('receipt', receipt, { id, actor: 'deployment-worker' });
  now += 1;
  const live = observation('deployment', afterRev);
  assert.equal(submit('observe', { observation: live }, { id }).status, 'monitoring');
  assert.throws(() => submit('observe', { observation: live }, { id }), /replayed/i);
  now += 1;
  assert.equal(submit('observe', { observation: observation('deployment', afterRev, 'fail') }, { id }).status, 'rollback-required');
  submit('rollback', {}, { id });
  const recovery = store.pending()[0].intent;
  assert.equal(recovery.git, beforeGit);
  submit('receipt', { operationId: recovery.operationId, requestedGit: beforeGit, observedGit: beforeGit,
    outcome: 'applied' }, { id, actor: 'deployment-worker' });
  now += 1;
  assert.equal(submit('observe', { observation: observation('rollback', beforeRev) }, { id }).status, 'rolled-back');
  const bundle = store.export(id);
  assert.equal(verifyReleaseExport(bundle, scope, now).status, 'rolled-back');
  const rolloutExport = rollouts.export(plan.id, principal, now);
  assert.equal(verifyTrustExport(rolloutExport, 'trust-rollout', scope, new Map([[trustTarget, scope]]), now).status, 'rolled-back');
  assert.throws(() => verifyReleaseExport({ ...bundle, events: bundle.events.slice(0, -1) }, scope, now), /checkpoint/i);
  const tamper = structuredClone(bundle);
  const payload = JSON.parse(Buffer.from(tamper.events[0].payload, 'base64url'));
  payload.actor = 'impostor';
  tamper.events[0].payload = Buffer.from(JSON.stringify(payload)).toString('base64url');
  assert.throws(() => verifyReleaseExport(tamper, scope, now), /signature/i);
  assert.throws(() => verifyReleaseExport(bundle, verificationScope({ ...config, coordinatorKey: key().publicKey }), now), /signer/i);
  const replacement = key();
  const changedConfig = { ...config, coordinatorKey: replacement.publicKey };
  targets.set(manifest.targetId, { ...verificationScope(changedConfig), privateKey: replacement.privateKey });
  assert.equal(verifyReleaseExport(store.export(id), scope, now).status, 'rolled-back');
  assert.throws(() => verifyReleaseExport(store.export(id), verificationScope(changedConfig), now), /signer/i);
  console.log('Passed approval, expiry, environment isolation, Argo operation recovery, duplicate/replayed delivery, key rotation, rollback, and offline export checks.');
} finally {
  store.close();
  rmSync(directory, { recursive: true, force: true });
}
