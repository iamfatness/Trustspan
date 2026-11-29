import assert from 'node:assert/strict';
import {
  approvalFor, canonicalJSON, digest, freshness, openSignedEnvelope, target, trustPolicy, validateObservation,
} from './operator-evidence.mjs';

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

export function validateApproval(state, data, scope, now) {
  requireShape(data, ['baselineApproval', 'approval']);
  const { payload, signer } = openSignedEnvelope(data.approval, 'release-approval', scope.trust.approvalKeys);
  assert.deepEqual(payload, approvalRequest(state, payload.approvedAt), 'Approval is for a different proposal');
  const approvedAt = parseTime(payload.approvedAt);
  assert.ok(approvedAt >= state.proposedAt && approvedAt <= now, 'Approval time is outside the proposal window');
  const baseline = openSignedEnvelope(data.baselineApproval, 'approval', scope.trust.approvalKeys);
  assert.equal(signer, baseline.signer, 'Approval signatures must use the same reviewer key');
  assert.ok(now - approvedAt <= scope.trust.maxApprovalAgeSeconds * 1000, 'The proposal approval has expired');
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

function proposal(event, scope, now) {
  const data = event.data;
  requireShape(data, ['baseline', 'candidate', 'baselineGit', 'candidateGit', 'sourceCommit', 'expectedRevision']);
  for (const commit of [data.baselineGit, data.candidateGit, data.sourceCommit]) assert.match(commit, gitCommit, 'Invalid Git revision');
  assert.match(data.expectedRevision, sha256, 'Invalid expected revision');
  approvalFor(data.baseline, scope.selected, scope.trust, now);
  const baseline = validateObservation(data.baseline, scope.selected, scope.trust, now);
  const candidate = validateObservation(data.candidate, scope.selected, scope.trust, now);
  assert.equal(candidate.phase, 'promotion', 'Expected promotion evidence');
  assert.equal(candidate.sourceCommit, data.sourceCommit, 'Candidate source differs from the proposal');
  assert.equal(candidate.expectedRevision, data.expectedRevision, 'Observation revision differs from the proposal');
  assert.notEqual(candidate.requestId, baseline.requestId, 'Candidate must be a separate observation');
  assert.ok(parseTime(candidate.recordedAt) >= parseTime(baseline.recordedAt), 'Candidate predates the baseline');
  if (scope.mode === 'deploy') assert.notEqual(data.candidateGit, data.baselineGit, 'Use a separate candidate Git revision');
  const finding = candidate.checks.find(item => item.verdict === 'fail') ?? candidate.checks.find(item => item.verdict === 'unknown');
  return { releaseId: event.releaseId, target: scope.selected.targetId, targetSha256: scope.selected.targetSha256,
    profile: scope.selected.profile, environment: scope.selected.environment, mode: scope.mode, proposal: data,
    proposalSha256: hash({ contents: data, deploymentBinding: scope.deploymentBinding, mode: scope.mode }), proposedAt: now, operator: event.actor, baselineRevision: baseline.observedRevision,
    observations: [baseline.requestId, candidate.requestId], status: candidate.verdict === 'pass' ? 'awaiting-approval' : 'blocked',
    finding: finding?.id ?? null, verdict: candidate.verdict };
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
    finding: data.outcome === 'applied' ? null : 'argo-deployment', receiptAt: parseTime(event.at) };
}

function liveObservation(state, event, scope, now) {
  assert.ok(['awaiting-observation', 'monitoring'].includes(state.status), 'No deployment is awaiting live evidence');
  requireShape(event.data, ['observation']);
  const observation = validateObservation(event.data.observation, scope.selected, scope.trust, now);
  const rollback = state.intent.direction === 'rollback';
  assert.equal(observation.phase, rollback ? 'rollback' : 'deployment', 'Wrong observation phase');
  assert.equal(observation.sourceCommit, state.proposal.sourceCommit, 'Observation source differs from the proposal');
  assert.equal(observation.expectedRevision, rollback ? state.baselineRevision : state.proposal.expectedRevision,
    'Observation expected revision differs from the authorized revision');
  assert.ok(parseTime(observation.recordedAt) >= state.receiptAt, 'Observation predates the deployment receipt');
  assert.ok(!state.observations.includes(observation.requestId), 'Replayed live evidence');
  const finding = observation.checks.find(item => item.verdict === 'fail') ?? observation.checks.find(item => item.verdict === 'unknown');
  return { ...state, observations: [...state.observations, observation.requestId], verdict: observation.verdict,
    status: observation.verdict === 'pass' ? rollback ? 'rolled-back' : 'monitoring' : 'rollback-required',
    lastLiveAt: observation.recordedAt,
    finding: finding?.id ?? null };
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
    requireShape(event.data, []);
    const rollback = event.action === 'rollback';
    assert.equal(state.status, rollback ? 'rollback-required' : 'approved', 'Release cannot start this operation');
    if (!rollback) validateApproval(state, state.approval, scope, now);
    const direction = rollback ? 'rollback' : 'promotion';
    return { ...state, status: 'deploying',
      intent: { direction, operationId: state.releaseId + '-' + event.sequence,
        git: rollback ? state.proposal.baselineGit : state.proposal.candidateGit,
        baselineGit: state.proposal.baselineGit },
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
    return { ...state, status: 'verified' };
  }
  if (event.action === 'expire') {
    requireShape(event.data, []);
    assert.ok(['awaiting-approval', 'approved'].includes(state.status), 'Only an undeployed release can be closed');
    return { ...state, status: 'expired' };
  }
  throw new Error('Unknown release action');
}

export function releaseScope(manifest, config, mode) {
  assert.ok(['deploy', 'report'].includes(mode), 'Unsupported target mode');
  const selected = target(manifest);
  return { selected, trust: trustPolicy(config, selected), mode };
}
