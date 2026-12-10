import assert from 'node:assert/strict';
import {
  approvalFor, canonicalJSON, digest, freshness, openSignedEnvelope, rsaRetirementProfile, target, trustPolicy, validateObservation,
} from './operator-evidence.mjs';
import { verifyAdmission, verifyArtifactProposal, verifyDeployedArtifact } from './release-artifacts.mjs';

export const identifier = /^[a-z][a-z0-9-]{0,62}$/;
export const gitCommit = /^[a-f0-9]{40}$/;
export const sha256 = /^[a-f0-9]{64}$/;
export const releaseId = /^[a-f0-9]{32}$/;
export const finished = new Set(['blocked', 'verified', 'rolled-back', 'report-verified', 'expired']);
export const hash = value => digest(canonicalJSON(value));

export function requireShape(value, fields) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), 'Expected an object');
  assert.deepEqual(Object.keys(value).sort(), [...fields].sort(), 'Unexpected or missing fields');
}

function parseTime(value) {
  const time = Date.parse(value);
  assert.ok(Number.isFinite(time) && new Date(time).toISOString() === value, 'Invalid event time');
  return time;
}

export function approvalRequest(state, at) {
  return { schemaVersion: 1, kind: 'release-approval', releaseId: state.releaseId,
    targetSha256: state.targetSha256, proposalSha256: state.proposalSha256, approvedAt: at };
}

const isIncident = scope => scope.selected.profile === rsaRetirementProfile;

export function proposalDigest(data, scope) {
  if (scope.policyEpoch) assert.equal(data.policyEpoch, scope.policyEpoch, 'Proposal policy epoch differs from current policy');
  return hash({ contents: data, deploymentBinding: scope.deploymentBinding, mode: scope.mode });
}

function approvalSigner(state, data, scope, now) {
  requireShape(data, isIncident(scope) ? ['approval'] : ['baselineApproval', 'approval']);
  const { payload, signer } = openSignedEnvelope(data.approval, 'release-approval', scope.trust.approvalKeys);
  assert.deepEqual(payload, approvalRequest(state, payload.approvedAt), 'Approval is for a different proposal');
  const approvedAt = parseTime(payload.approvedAt);
  assert.ok(approvedAt >= state.proposedAt && approvedAt <= now, 'Approval time is outside the proposal window');
  assert.ok(now - approvedAt <= scope.trust.maxApprovalAgeSeconds * 1000, 'The proposal approval has expired');
  return { signer, approvedAt };
}

export function validateApproval(state, data, scope, now) {
  const { signer, approvedAt } = approvalSigner(state, data, scope, now);
  if (scope.artifactPolicy) {
    const artifact = verifyArtifactProposal(state.proposal, scope, now);
    assert.ok(artifact.candidate.status === 'accepted' && artifact.recovery.status === 'accepted', 'Artifact admission must pass before approval');
  }
  if (isIncident(scope)) {
    recoveryPreview(state.proposal.recovery, state.proposal, scope, now);
    assert.equal(validateObservation(state.proposal.candidate, scope.selected, scope.trust, now).verdict, 'pass', 'A passing proposal is required');
    return signer;
  }
  const baseline = openSignedEnvelope(data.baselineApproval, 'approval', scope.trust.approvalKeys);
  assert.equal(signer, baseline.signer, 'Approval signatures must use the same reviewer key');
  const { baseline: before, candidate } = state.proposal;
  const baselineTime = parseTime(baseline.payload.approvedAt);
  assert.ok(baselineTime >= state.proposedAt && baselineTime <= approvedAt &&
    now - baselineTime <= scope.trust.maxApprovalAgeSeconds * 1000, 'The baseline approval has expired');
  assert.deepEqual(baseline.payload, approvalFor(before, scope.selected, scope.trust, baselineTime), 'Approval is for a different baseline');
  validateObservation(before, scope.selected, scope.trust, now, scope.trust.maxApprovalAgeSeconds);
  const result = validateObservation(candidate, scope.selected, scope.trust, now);
  assert.equal(result.verdict, 'pass', 'A passing proposal is required');
  return signer;
}

function recoveryPreview(document, proposal, scope, now) {
  const observation = validateObservation(document, scope.selected, scope.trust, now);
  assert.equal(observation.phase, 'recovery-preview', 'Expected a recovery preview');
  assert.equal(observation.workloadGit, proposal.recoveryGit, 'Recovery preview is for a different Git revision');
  assert.equal(observation.sourceCommit, proposal.sourceCommit, 'Recovery preview is for a different source');
  assert.equal(observation.expectedRevision, proposal.recoveryRevision, 'Recovery preview is for a different configuration revision');
  assert.equal(observation.verdict, 'pass', 'Recovery must pass the active incident policy');
  return observation;
}

function proposal(event, scope, now) {
  const data = event.data;
  const incident = isIncident(scope);
  requireShape(data, ['baseline', 'candidate', 'baselineGit', 'candidateGit', 'sourceCommit', 'expectedRevision',
    ...(incident ? ['recovery', 'recoveryGit', 'recoveryRevision'] : []),
    ...(scope.policyEpoch ? ['policyEpoch'] : []), ...(scope.artifactPolicy ? ['artifacts'] : [])]);
  const signedProposal = proposalDigest(data, scope);
  for (const commit of [data.baselineGit, data.candidateGit, data.sourceCommit]) assert.match(commit, gitCommit, 'Invalid Git revision');
  assert.match(data.expectedRevision, sha256, 'Invalid expected revision');
  if (!incident) approvalFor(data.baseline, scope.selected, scope.trust, now);
  const baseline = validateObservation(data.baseline, scope.selected, scope.trust, now);
  const candidate = validateObservation(data.candidate, scope.selected, scope.trust, now);
  assert.equal(candidate.phase, 'promotion', 'Expected promotion evidence');
  assert.equal(candidate.sourceCommit, data.sourceCommit, 'Candidate source differs from the proposal');
  assert.equal(candidate.expectedRevision, data.expectedRevision, 'Observation revision differs from the proposal');
  assert.notEqual(candidate.requestId, baseline.requestId, 'Candidate must be a separate observation');
  assert.ok(parseTime(candidate.recordedAt) >= parseTime(baseline.recordedAt), 'Candidate predates the baseline');
  const observations = [baseline.requestId, candidate.requestId];
  if (scope.mode === 'deploy') assert.notEqual(data.candidateGit, data.baselineGit, 'Use a separate candidate Git revision');
  if (incident) {
    assert.equal(baseline.phase, 'baseline', 'Expected a live baseline');
    assert.equal(baseline.sourceCommit, data.sourceCommit, 'Baseline source differs from the proposal');
    assert.equal(baseline.workloadGit, data.baselineGit, 'Baseline evidence has a different Git revision');
    assert.equal(baseline.checks[0].verdict, 'pass', 'The current configuration revision must be observed');
    assert.equal(candidate.workloadGit, data.candidateGit, 'Candidate evidence has a different Git revision');
    assert.match(data.recoveryGit, gitCommit, 'Invalid recovery Git revision');
    assert.match(data.recoveryRevision, sha256, 'Invalid recovery configuration revision');
    assert.ok(![data.baselineGit, data.candidateGit].includes(data.recoveryGit), 'Use a separately qualified recovery Git revision');
    assert.ok(![baseline.observedRevision, data.expectedRevision].includes(data.recoveryRevision),
      'Use a separately qualified recovery configuration revision');
    const recovery = recoveryPreview(data.recovery, data, scope, now);
    assert.ok(parseTime(recovery.recordedAt) >= parseTime(baseline.recordedAt), 'Recovery preview predates the baseline');
    assert.ok(!observations.includes(recovery.requestId), 'Replayed recovery preview');
    observations.push(recovery.requestId);
  }
  const artifact = scope.artifactPolicy ? verifyArtifactProposal(data, scope, now) : null;
  const artifactFinding = artifact?.candidate.status === 'denied' ? 'artifact-admission' :
    artifact?.recovery.status === 'denied' ? 'artifact-recovery-admission' : null;
  const finding = candidate.checks.find(item => item.verdict === 'fail') ?? candidate.checks.find(item => item.verdict === 'unknown');
  const verdict = artifactFinding ? 'fail' : candidate.verdict;
  return { releaseId: event.releaseId, target: scope.selected.targetId, targetSha256: scope.selected.targetSha256,
    profile: scope.selected.profile, environment: scope.selected.environment, mode: scope.mode, proposal: data,
    proposalSha256: signedProposal, proposedAt: now, operator: event.actor, baselineRevision: baseline.observedRevision,
    ...(incident && { baselineVerdict: baseline.verdict }),
    observations, status: verdict === 'pass' ? 'awaiting-approval' : 'blocked',
    finding: artifactFinding ?? finding?.id ?? null, verdict, ...(artifact && { artifact }) };
}

function applyReceipt(state, event) {
  const data = event.data;
  requireShape(data, ['operationId', 'requestedGit', 'observedGit', 'outcome']);
  assert.equal(state.status, 'deploying', 'No deployment is awaiting an Argo CD receipt');
  assert.equal(data.operationId, state.intent.operationId, 'Receipt belongs to a different deployment');
  assert.equal(data.requestedGit, state.intent.git, 'Receipt requested revision differs from the approved revision');
  assert.ok(data.observedGit === null || gitCommit.test(data.observedGit), 'Invalid observed Git revision');
  assert.ok(['applied', 'failed'].includes(data.outcome), 'Unknown receipt status');
  if (data.outcome === 'applied') assert.equal(data.observedGit, data.requestedGit, 'Argo CD observed a different revision');
  return { ...state, status: data.outcome === 'applied' ? 'awaiting-observation' : 'rollback-required',
    finding: data.outcome === 'applied' ? null : 'argo-deployment', receiptAt: parseTime(event.at),
    ...(state.profile === rsaRetirementProfile && data.outcome === 'applied' && { appliedGit: data.observedGit }) };
}

function liveObservation(state, event, scope, now) {
  assert.ok(['awaiting-observation', 'monitoring'].includes(state.status), 'No deployment is awaiting live evidence');
  requireShape(event.data, ['observation', ...(scope.artifactPolicy ? ['artifactDeployment'] : [])]);
  const observation = validateObservation(event.data.observation, scope.selected, scope.trust, now);
  const rollback = state.intent.direction === 'rollback';
  assert.equal(observation.phase, rollback ? 'rollback' : 'deployment', 'Wrong observation phase');
  assert.equal(observation.sourceCommit, state.proposal.sourceCommit, 'Observation source differs from the proposal');
  const rollbackRevision = isIncident(scope) ? state.proposal.recoveryRevision : state.baselineRevision;
  assert.equal(observation.expectedRevision, rollback ? rollbackRevision : state.proposal.expectedRevision,
    'Observation expected revision differs from the authorized revision');
  if (isIncident(scope)) assert.equal(observation.workloadGit, state.intent.git, 'Observed Git revision differs from the authorized revision');
  assert.ok(parseTime(observation.recordedAt) >= state.receiptAt, 'Observation predates the deployment receipt');
  assert.ok(!state.observations.includes(observation.requestId), 'Replayed live evidence');
  const deployedArtifact = scope.artifactPolicy ? verifyDeployedArtifact(event.data.artifactDeployment, state, scope, now, observation.requestId) : null;
  const finding = observation.checks.find(item => item.verdict === 'fail') ?? observation.checks.find(item => item.verdict === 'unknown');
  const verdict = deployedArtifact?.status === 'mismatch' ? 'fail' : observation.verdict;
  return { ...state, observations: [...state.observations, observation.requestId], verdict,
    status: verdict === 'pass' ? rollback ? 'rolled-back' : 'monitoring' : 'rollback-required',
    lastLiveAt: observation.recordedAt,
    finding: deployedArtifact?.status === 'mismatch' ? 'deployed-artifact-mismatch' : finding?.id ?? null,
    ...(deployedArtifact && { deployedArtifact }) };
}

function checkRecoveryArtifact(signed, state, scope, now) {
  const result = verifyAdmission(signed, scope, state.proposal.recoveryGit ?? state.proposal.baselineGit, now);
  assert.ok(result.status === 'accepted' && result.sha256 === state.artifact.recovery.sha256,
    'Recovery requires fresh admission for the approved recovery artifact');
}

export function reduceRelease(state, event, scope) {
  requireShape(event, ['schemaVersion', 'kind', 'releaseId', 'targetSha256', 'sequence', 'previous', 'action', 'actor', 'at', 'data']);
  assert.equal(event.schemaVersion, 1);
  assert.equal(event.kind, 'release-event');
  assert.match(event.releaseId, releaseId);
  assert.match(event.actor, identifier);
  assert.equal(event.targetSha256, scope.selected.targetSha256, 'Wrong event target or environment');
  const now = parseTime(event.at);
  if (!state) {
    assert.equal(event.action, 'propose', 'Release history must start with a proposal');
    return proposal(event, scope, now);
  }
  assert.equal(event.releaseId, state.releaseId, 'Event belongs to a different release');
  if (event.action === 'approve') {
    assert.equal(state.status, 'awaiting-approval', 'Release is not awaiting approval');
    assert.notEqual(event.actor, state.operator, 'The proposing operator cannot approve the release');
    const signer = validateApproval(state, event.data, scope, now);
    return { ...state, approval: event.data, approver: event.actor, approvalSigner: signer,
      status: scope.mode === 'report' ? 'report-verified' : 'approved' };
  }
  if (event.action === 'promote' || event.action === 'rollback') {
    const rollback = event.action === 'rollback';
    const strictRecovery = rollback && isIncident(scope);
    requireShape(event.data, [...(strictRecovery ? ['recovery'] : []), ...(rollback && scope.artifactPolicy ? ['artifactAdmission'] : [])]);
    assert.equal(state.status, rollback ? 'rollback-required' : 'approved', 'Release cannot start this operation');
    if (!rollback) validateApproval(state, state.approval, scope, now);
    if (rollback && scope.artifactPolicy) checkRecoveryArtifact(event.data.artifactAdmission, state, scope, now);
    let observations = state.observations;
    if (strictRecovery) {
      if (scope.policyEpoch) assert.equal(state.proposal.policyEpoch, scope.policyEpoch, 'Approved proposal policy epoch is no longer active');
  approvalSigner(state, state.approval, scope, now);
      assert.equal(state.appliedGit, state.proposal.candidateGit, 'The current Git revision must be verified before recovery');
      const recovery = recoveryPreview(event.data.recovery, state.proposal, scope, now);
      assert.ok(parseTime(recovery.recordedAt) >= (state.lastLiveAt ? parseTime(state.lastLiveAt) : state.receiptAt), 'Recovery preview predates the live regression');
      assert.ok(!observations.includes(recovery.requestId), 'Replayed recovery preview');
      observations = [...observations, recovery.requestId];
    }
    const direction = rollback ? 'rollback' : 'promotion';
    return { ...state, status: 'deploying', observations,
      intent: { direction, operationId: state.releaseId + '-' + event.sequence,
        git: rollback ? (strictRecovery ? state.proposal.recoveryGit : state.proposal.baselineGit) : state.proposal.candidateGit,
        baselineGit: state.proposal.baselineGit,
        ...(strictRecovery && { expectedCurrentGit: state.appliedGit }) },
      ...(strictRecovery && { recoveryObservation: event.data.recovery }),
      ...(state.artifact && { deployedArtifact: null, ...(rollback && { artifactRecoveryAdmission: event.data.artifactAdmission }) }),
      receiptAt: null };
  }
  if (event.action === 'receipt') {
    assert.equal(event.actor, 'deployment-worker', 'Receipt requires the deployment worker');
    return applyReceipt(state, event);
  }
  if (event.action === 'observe') return liveObservation(state, event, scope, now);
  if (event.action === 'complete') {
    requireShape(event.data, []);
    assert.equal(state.status, 'monitoring', 'A verified live observation is required');
    freshness(state.lastLiveAt, now, scope.trust.maxObservationAgeSeconds);
    if (scope.artifactPolicy) {
      assert.equal(state.deployedArtifact?.status, 'verified', 'The approved artifact must be verified on the deployment');
      freshness(state.deployedArtifact.observedAt, now, scope.trust.maxObservationAgeSeconds);
    }
    return { ...state, status: 'verified' };
  }
  if (event.action === 'withdraw') {
    requireShape(event.data, ['operationId']);
    assert.ok(state.status === 'deploying' && state.intent?.direction === 'promotion', 'No queued promotion can be withdrawn');
    assert.equal(event.data.operationId, state.intent.operationId, 'Withdrawal belongs to a different operation');
    return { ...state, status: 'expired', intent: null };
  }
  if (event.action === 'expire') {
    requireShape(event.data, []);
    assert.ok(['awaiting-approval', 'approved'].includes(state.status), 'Only an undeployed release can be closed');
    return { ...state, status: 'expired' };
  }
  throw new Error('Unknown release action');
}

export function assertIncidentDispatch(state, scope, now) {
  assert.equal(Boolean(state.artifact), Boolean(scope.artifactPolicy), 'Artifact enrollment changed before dispatch');
  if (scope.artifactPolicy) {
    if (state.intent.direction === 'rollback') checkRecoveryArtifact(state.artifactRecoveryAdmission, state, scope, now);
    else validateApproval(state, state.approval, scope, now);
  }
  if (!isIncident(scope)) return;
  approvalSigner(state, state.approval, scope, now);
  if (state.intent.direction === 'rollback') recoveryPreview(state.recoveryObservation, state.proposal, scope, now);
  else if (!scope.artifactPolicy) validateApproval(state, state.approval, scope, now);
}

export function releaseScope(manifest, config, mode) {
  assert.ok(['deploy', 'report'].includes(mode), 'Unsupported target mode');
  const selected = target(manifest);
  if (selected.profile === rsaRetirementProfile) assert.equal(mode, 'deploy', 'Enroll RSA retirement as a controlled deployment');
  return { selected, trust: trustPolicy(config, selected), mode };
}
