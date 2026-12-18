import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { openSignedEnvelope, rsaRetirementProfile } from './operator-evidence.mjs';
import { hash, releaseScope, requireShape, reduceRelease, sha256 } from './release-state.mjs';
import { artifactPolicy } from './release-artifacts.mjs';

export function verificationScope(config) {
  const versioned = Object.hasOwn(config, 'policyEpoch');
  requireShape(config, ['manifest', 'trust', 'mode', 'coordinatorKey', 'deploymentBinding', ...(versioned ? ['policyEpoch'] : []),
    ...(Object.hasOwn(config, 'artifactPolicy') ? ['artifactPolicy'] : [])]);
  const scope = releaseScope(config.manifest, config.trust, config.mode);
  const policyEpoch = versioned ? config.policyEpoch : 0;
  if (versioned) {
    assert.equal(scope.selected.profile, rsaRetirementProfile, 'Policy epochs require a strict RSA retirement target');
    assert.ok(Number.isSafeInteger(policyEpoch) && policyEpoch > 0, 'Expected a positive integer policy epoch');
  }
  if (scope.mode === 'deploy') assert.match(config.deploymentBinding, sha256, 'Expected the pinned deployment identity');
  else assert.equal(config.deploymentBinding, null);
  assert.match(config.coordinatorKey, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Expected the trusted coordinator public key');
  const coordinator = createPublicKey(config.coordinatorKey);
  assert.equal(coordinator.asymmetricKeyType, 'ed25519', 'Expected an Ed25519 coordinator key');
  for (const key of [...scope.trust.approvalKeys, ...scope.trust.evidenceKeys]) {
    assert.ok(!key.equals(coordinator), 'The coordinator requires a separate signing key');
  }
  const artifacts = Object.hasOwn(config, 'artifactPolicy') ? artifactPolicy(config.artifactPolicy, { ...scope, coordinator }) : null;
  return { ...scope, coordinator, policyEpoch, deploymentBinding: config.deploymentBinding, verification: config,
    ...(artifacts && { artifactPolicy: artifacts }) };
}

export function replay(events, scope, { includeArtifactDeployments = false } = {}) {
  assert.ok(Array.isArray(events), 'Expected a signed release history');
  let state = null;
  let previous = null;
  let lastTime = '';
  const timeline = [];
  const artifactDeployments = [];
  for (const [index, document] of events.entries()) {
    const event = openSignedEnvelope(document, 'release-event', [scope.coordinator]).payload;
    assert.equal(event.sequence, index + 1, 'Missing or reordered release event');
    assert.equal(event.previous, previous, 'Broken release history chain');
    assert.ok(event.at >= lastTime, 'Out-of-order event time');
    state = reduceRelease(state, event, scope);
    timeline.push({ sequence: event.sequence, action: event.action, actor: event.actor, at: event.at,
      status: state.status, finding: state.finding });
    if (includeArtifactDeployments && state.artifact) {
      if (event.action === 'receipt' && state.status === 'awaiting-observation') {
        const direction = state.intent.direction;
        const artifact = direction === 'rollback' ? state.artifact.recovery : state.artifact.candidate;
        const publisherSha256 = direction === 'rollback'
          ? openSignedEnvelope(state.artifactRecoveryAdmission, 'artifact-admission', [scope.artifactPolicy.verifier]).payload.signer
          : artifact.signer;
        artifactDeployments.push({ direction, artifactSha256: artifact.sha256, publisherSha256, at: event.at, observations: [] });
      }
      if (event.action === 'observe') {
        artifactDeployments.at(-1).observations.push({ ...state.deployedArtifact, receivedAt: event.at });
      }
    }
    previous = hash(document);
    lastTime = event.at;
  }
  return { state, timeline, head: previous, ...(includeArtifactDeployments && { artifactDeployments }) };
}

export function checkpoint(state, count, head, at) {
  return { schemaVersion: 1, kind: 'release-checkpoint', releaseId: state.releaseId,
    targetSha256: state.targetSha256, count, head, status: state.status, exportedAt: at };
}

export function verifyReleaseExport(bundle, scope, now = Date.now(), options) {
  requireShape(bundle, ['schemaVersion', 'events', 'checkpoint']);
  assert.equal(bundle.schemaVersion, 1);
  const history = replay(bundle.events, scope, options);
  assert.ok(history.state, 'Missing release history');
  const signed = openSignedEnvelope(bundle.checkpoint, 'release-checkpoint', [scope.coordinator]).payload;
  assert.deepEqual(signed, checkpoint(history.state, bundle.events.length, history.head, signed.exportedAt), 'Export differs from the signed checkpoint');
  const exportedAt = Date.parse(signed.exportedAt);
  assert.ok(Number.isFinite(exportedAt) && new Date(exportedAt).toISOString() === signed.exportedAt &&
    signed.exportedAt >= history.timeline.at(-1).at && exportedAt <= now + 5000, 'Invalid export time');
  return { ...summary(history.state), timeline: history.timeline, exportedAt: signed.exportedAt,
    ...(history.artifactDeployments && { artifactDeployments: history.artifactDeployments }) };
}

export function summary(state) {
  const { releaseId, target, profile, environment, status, finding, verdict, proposalSha256 } = state;
  return { releaseId, target, profile, environment, status, finding, verdict, proposalSha256,
    ...(state.artifact && { artifact: state.artifact, deployedArtifact: state.deployedArtifact ?? null }) };
}
