import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { canonicalJSON, digest, evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';

const sha = /^[a-f0-9]{64}$/;
const git = /^[a-f0-9]{40}$/;
const identifier = /^[a-z][a-z0-9-]{0,62}$/;
const releaseId = /^[a-f0-9]{32}$/;

function shape(value, fields) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), 'Expected artifact evidence object');
  assert.deepEqual(Object.keys(value).sort(), [...fields].sort(), 'Unexpected or missing artifact fields');
}

export function artifactPolicy(config, scope) {
  shape(config, ['allowedKeys', 'retiredKeys', 'verifierKey', 'deploymentKey']);
  const publicKey = value => {
    assert.match(value, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Use an enrolled public PEM key');
    const key = createPublicKey(value);
    assert.equal(key.asymmetricKeyType, 'ed25519', 'Artifact evidence requires Ed25519 keys');
    return key;
  };
  assert.ok(Array.isArray(config.allowedKeys) && config.allowedKeys.length > 0 && config.allowedKeys.length <= 30 &&
    Array.isArray(config.retiredKeys) && config.retiredKeys.length <= 30, 'Choose distinct allowed and retired artifact signers');
  const allowed = config.allowedKeys.map(publicKey);
  const retired = config.retiredKeys.map(publicKey);
  const verifier = publicKey(config.verifierKey);
  const deployer = publicKey(config.deploymentKey);
  const ids = [...allowed, ...retired, verifier, deployer, scope.coordinator, ...scope.trust.approvalKeys, ...scope.trust.evidenceKeys].map(evidenceKeyId);
  assert.equal(new Set(ids).size, ids.length, 'Artifact publishers, verifier, deployment observer, and release roles require separate keys');
  return { allowed, retired, verifier, deployer, digest: digest(canonicalJSON({ allowed: allowed.map(evidenceKeyId).sort(),
    retired: retired.map(evidenceKeyId).sort(), verifier: evidenceKeyId(verifier), deployer: evidenceKeyId(deployer) })) };
}

export async function digestArtifact(filename) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filename)) hash.update(chunk);
  return hash.digest('hex');
}

export async function signArtifactManifest(filename, commit, publisher, key) {
  assert.match(commit, git, 'Use the artifact producer commit');
  assert.match(publisher, identifier, 'Name the artifact publisher');
  return seal({ schemaVersion: 1, kind: 'artifact-manifest', git: commit, publisher, artifactSha256: await digestArtifact(filename) }, key);
}

function assessManifest(manifest, actual, commit, policy) {
  if (!manifest) return { status: 'denied', reason: 'manifest-missing', signer: null, publisher: null };
  let signed;
  try {
    signed = openSignedEnvelope(manifest, 'artifact-manifest', [...policy.allowed, ...policy.retired]);
    shape(signed.payload, ['schemaVersion', 'kind', 'git', 'publisher', 'artifactSha256']);
    assert.match(signed.payload.git, git);
    assert.match(signed.payload.publisher, identifier);
    assert.match(signed.payload.artifactSha256, sha);
  } catch {
    return { status: 'denied', reason: 'manifest-unverified', signer: null, publisher: null };
  }
  const { signer, payload } = signed;
  const reason = payload.artifactSha256 !== actual ? 'digest-mismatch' : payload.git !== commit ? 'source-mismatch' :
    policy.retired.some(key => evidenceKeyId(key) === signer) ? 'retired-signer' : 'accepted';
  return { status: reason === 'accepted' ? 'accepted' : 'denied', reason, signer, publisher: payload.publisher };
}

export async function inspectArtifact(filename, manifest, commit, policy) {
  assert.ok(policy, 'Target has no artifact policy');
  assert.match(commit, git, 'Use the expected artifact Git revision');
  const artifactSha256 = await digestArtifact(filename);
  return { artifactSha256, ...assessManifest(manifest, artifactSha256, commit, policy) };
}

export async function observeAdmission(filename, manifest, commit, scope, key, now = Date.now()) {
  const policy = scope.artifactPolicy;
  const verdict = await inspectArtifact(filename, manifest, commit, policy);
  return seal({ schemaVersion: 1, kind: 'artifact-admission', targetSha256: scope.selected.targetSha256,
    artifactPolicySha256: policy.digest, git: commit, observedAt: new Date(now).toISOString(), manifest, ...verdict }, key);
}

export function verifyAdmission(document, scope, commit, now) {
  const policy = scope.artifactPolicy;
  const { payload } = openSignedEnvelope(document, 'artifact-admission', [policy.verifier]);
  shape(payload, ['schemaVersion', 'kind', 'targetSha256', 'artifactPolicySha256', 'git', 'artifactSha256', 'observedAt',
    'manifest', 'status', 'reason', 'signer', 'publisher']);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Artifact admission belongs to another target');
  assert.equal(payload.artifactPolicySha256, policy.digest, 'Artifact admission used another policy');
  assert.equal(payload.git, commit, 'Artifact admission belongs to another Git revision');
  assert.match(payload.artifactSha256, sha);
  freshness(payload.observedAt, now, scope.trust.maxObservationAgeSeconds);
  const verdict = assessManifest(payload.manifest, payload.artifactSha256, commit, policy);
  assert.deepEqual({ status: payload.status, reason: payload.reason, signer: payload.signer, publisher: payload.publisher }, verdict,
    'Artifact admission contradicts the nested publisher manifest and enrolled policy');
  return { git: commit, sha256: payload.artifactSha256, observedAt: payload.observedAt, ...verdict };
}

export function verifyArtifactProposal(proposal, scope, now) {
  const binding = proposal.artifacts;
  shape(binding, ['workflow', 'candidate', 'recovery']);
  shape(binding.workflow, ['id', 'version', 'path']);
  assert.match(binding.workflow.id, identifier);
  assert.match(binding.workflow.version, sha);
  assert.match(binding.workflow.path, sha);
  const candidate = verifyAdmission(binding.candidate, scope, proposal.candidateGit, now);
  const recovery = verifyAdmission(binding.recovery, scope, proposal.recoveryGit ?? proposal.baselineGit, now);
  return { workflow: binding.workflow, policySha256: scope.artifactPolicy.digest, candidate, recovery };
}

export async function observeDeployedArtifact(filename, operation, scope, key, now = Date.now()) {
  assert.ok(scope.artifactPolicy && scope.deploymentBinding, 'Target has no artifact deployment enrollment');
  shape(operation, ['releaseId', 'operationId', 'git', 'requestId']);
  assert.match(operation.releaseId, releaseId);
  assert.match(operation.requestId, releaseId, 'Use the workflow observation request ID');
  assert.match(operation.git, git);
  assert.ok(typeof operation.operationId === 'string' && operation.operationId.startsWith(operation.releaseId + '-'),
    'Use the release deployment operation ID');
  return seal({ schemaVersion: 1, kind: 'artifact-deployment', targetSha256: scope.selected.targetSha256,
    artifactPolicySha256: scope.artifactPolicy.digest, deploymentBinding: scope.deploymentBinding,
    ...operation, observedAt: new Date(now).toISOString(), artifactSha256: await digestArtifact(filename) }, key);
}

export function verifyDeployedArtifact(document, state, scope, now, requestId) {
  const { payload } = openSignedEnvelope(document, 'artifact-deployment', [scope.artifactPolicy.deployer]);
  shape(payload, ['schemaVersion', 'kind', 'targetSha256', 'artifactPolicySha256', 'deploymentBinding', 'releaseId', 'operationId',
    'git', 'requestId', 'artifactSha256', 'observedAt']);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Artifact deployment evidence belongs to another target');
  assert.equal(payload.artifactPolicySha256, scope.artifactPolicy.digest, 'Artifact deployment used another enrollment policy');
  assert.equal(payload.deploymentBinding, scope.deploymentBinding, 'Artifact evidence is for another deployment');
  assert.equal(payload.releaseId, state.releaseId, 'Artifact evidence belongs to another release');
  assert.equal(payload.operationId, state.intent.operationId, 'Artifact evidence belongs to another deployment operation');
  assert.equal(payload.requestId, requestId, 'Artifact evidence belongs to another workflow observation');
  assert.equal(payload.git, state.intent.git, 'Artifact was observed at another Git revision');
  const observed = freshness(payload.observedAt, now, scope.trust.maxObservationAgeSeconds);
  assert.ok(observed >= state.receiptAt, 'Artifact evidence predates the deployment receipt');
  assert.match(payload.artifactSha256, sha);
  const expected = state.intent.direction === 'rollback' ? state.artifact.recovery.sha256 : state.artifact.candidate.sha256;
  return { status: expected === payload.artifactSha256 ? 'verified' : 'mismatch',
    sha256: payload.artifactSha256, observedAt: payload.observedAt, operationId: payload.operationId };
}
