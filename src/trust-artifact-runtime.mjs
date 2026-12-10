import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { evidenceKeyId } from './operator-evidence.mjs';
import { inspectArtifact } from './release-artifacts.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { signDecision, unknownArtifactSignerSha256 } from './trust-decisions.mjs';
import { signTelemetry } from './trust-telemetry.mjs';

const reasons = {
  accepted: { verifier: 'authorized', runtime: 'accepted' },
  'manifest-missing': { verifier: 'policy-denied', runtime: 'provenance-rejected' },
  'manifest-unverified': { verifier: 'invalid-signature', runtime: 'invalid-signature' },
  'digest-mismatch': { verifier: 'policy-denied', runtime: 'digest-mismatch' },
  'source-mismatch': { verifier: 'policy-denied', runtime: 'provenance-rejected' },
  'retired-signer': { verifier: 'retired-credential', runtime: 'signer-denied' },
};

export function createArtifactWorkflowVerifier(scope, binding, { decisionKey, telemetrySource, telemetryKey, now = Date.now }) {
  requireShape(binding, ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'source', 'action',
    ...(Object.hasOwn(binding, 'vantage') ? ['vantage'] : [])]);
  assert.equal(binding.targetSha256, scope.selected.targetSha256, 'Bind artifact verification to its target');
  assert.ok(scope.artifactPolicy, 'Target has no artifact policy');
  assert.match(telemetrySource, identifier, 'Use the enrolled artifact telemetry source ID');
  const decision = createPublicKey(decisionKey);
  const runtime = createPublicKey(telemetryKey);
  const enrolled = new Set(scope.trust.evidenceKeys.map(evidenceKeyId));
  const decisionId = evidenceKeyId(decision);
  const runtimeId = evidenceKeyId(runtime);
  assert.ok(decision.asymmetricKeyType === 'ed25519' && runtime.asymmetricKeyType === 'ed25519' &&
    decisionId !== runtimeId && enrolled.has(decisionId) && enrolled.has(runtimeId),
    'Artifact verifier and runtime telemetry require separate enrolled Ed25519 keys');
  const { targetSha256, workflow, version, path, policy, lane, vantage = null } = binding;
  const signBatch = (observedAt, events) => {
    const batch = { targetSha256, workflow, version, path, policy, lane, vantage,
      source: telemetrySource, profile: 'artifact', observedAt, coverage: 'complete', events };
    return signTelemetry({ ...batch, batchSha256: hash(batch) }, telemetryKey);
  };
  const verify = async ({ filename, manifest, commit, operationSha256, purpose = 'operation' }) => {
    assert.match(operationSha256, sha256, 'Use the workflow operation reference');
    assert.ok(['operation', 'retirement'].includes(purpose), 'Choose an operation or retirement observation');
    const result = await inspectArtifact(filename, manifest, commit, scope.artifactPolicy);
    const observedAt = new Date(now()).toISOString();
    const eventSha256 = hash({ binding, operationSha256, observedAt, commit, result, ...(purpose === 'retirement' && { purpose }) });
    const reason = reasons[result.reason];
    const inconclusive = purpose === 'retirement' && result.status !== 'accepted' && result.reason !== 'retired-signer';
    const authorized = purpose === 'operation' && result.status === 'accepted';
    const evidence = signDecision({ ...binding, profile: 'artifact-signature', operationSha256, eventSha256, observedAt, purpose,
      result: inconclusive ? 'unverified' : result.status, reason: inconclusive ? 'challenge-inconclusive' : reason.verifier,
      artifactSha256: result.artifactSha256, credentialSha256: result.signer ?? unknownArtifactSignerSha256,
      ...(['accepted', 'retired-signer'].includes(result.reason) && { artifactSignatureAlgorithm: 'Ed25519' }),
      issuerSha256: null, audienceSha256: null }, decisionKey);
    if (purpose === 'retirement') return { authorized, evidence };
    const telemetry = signBatch(observedAt, [{ id: eventSha256, at: observedAt, operationSha256,
      outcome: authorized ? 'passed' : 'failed', reason: reason.runtime, algorithm: result.signer ? 'ed25519' : null,
      lifetimeSeconds: null }]);
    return { authorized, evidence, telemetry };
  };
  verify.telemetryHeartbeat = () => signBatch(new Date(now()).toISOString(), []);
  return verify;
}
