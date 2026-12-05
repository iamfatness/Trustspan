import assert from 'node:assert/strict';
import { createPublicKey, randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

export const deploymentReport = 'certificate-deployment-report';
const proposalKind = 'certificate-deployment-proposal';
const approvalKind = 'certificate-deployment-approval';
const receiptKind = 'certificate-deployment-receipt';
const checkKind = 'certificate-deployment-check';
const duration = 900;
const nowIso = now => new Date(now).toISOString();
const externalChangeId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const external = enrollment => enrollment.adapter === 'external';
const operationFields = enrollment => ['action', 'before', 'after', 'predecessor',
  ...(external(enrollment) ? ['changeId'] : [])];

export function deploymentScope(enrollment) {
  requireShape(enrollment, ['schemaVersion', 'target', 'revision', 'adapter', 'hostname', 'port', 'path', 'responseSha256',
    'bindingSha256', 'caSha256', 'deniedLeaves', 'operator', 'approver', 'runner', 'observers']);
  assert.equal(enrollment.schemaVersion, 1);
  assert.ok(['nginx', 'apache', 'bigip', 'azure-app-gateway', 'azure-apim', 'cloudflare-edge', 'external'].includes(enrollment.adapter),
    'Select an enrolled certificate deployment profile');
  assert.match(enrollment.target, identifier);
  assert.ok(Number.isSafeInteger(enrollment.revision) && enrollment.revision > 0);
  assert.match(enrollment.hostname, /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/);
  assert.ok(!isIP(enrollment.hostname));
  assert.ok(Number.isInteger(enrollment.port) && enrollment.port > 0 && enrollment.port <= 65535);
  assert.match(enrollment.path, /^\/[a-zA-Z0-9/_-]{1,255}$/);
  for (const digest of [enrollment.responseSha256, enrollment.bindingSha256, enrollment.caSha256]) assert.match(digest, sha256);
  assert.ok(Array.isArray(enrollment.deniedLeaves));
  for (const leaf of enrollment.deniedLeaves) assert.match(leaf, sha256);
  assert.equal(enrollment.observers.length, 2, 'Enroll two independently signed client locations');
  const actors = [enrollment.operator, enrollment.approver, enrollment.runner, ...enrollment.observers];
  const keys = actors.map(actor => {
    const observer = enrollment.observers.includes(actor);
    requireShape(actor, observer ? ['id', 'publicKey', 'address'] : ['id', 'publicKey']);
    if (observer) assert.ok(isIP(actor.address), 'Enroll an exact client probe destination');
    assert.match(actor.id, identifier);
    assert.match(actor.publicKey, /^-----BEGIN PUBLIC KEY-----\r?\n/);
    const key = createPublicKey(actor.publicKey);
    assert.equal(key.asymmetricKeyType, 'ed25519');
    return evidenceKeyId(key);
  });
  assert.equal(new Set(actors.map(actor => actor.id)).size, actors.length);
  assert.equal(new Set(keys).size, actors.length, 'Use separate signing keys for each role');
  return hash(enrollment);
}

function bundle(ref) {
  requireShape(ref, ['leafSha256', 'bundleSha256']);
  assert.match(ref.leafSha256, sha256);
  assert.match(ref.bundleSha256, sha256);
}

function open(document, kind, actor) {
  return openSignedEnvelope(document, kind, [createPublicKey(actor.publicKey)]).payload;
}

function readProposal(document, enrollment) {
  const proposal = open(document, proposalKind, enrollment.operator);
  requireShape(proposal, ['schemaVersion', 'kind', 'enrollment', 'nonce', ...operationFields(enrollment), 'at']);
  assert.equal(proposal.enrollment, deploymentScope(enrollment), 'The deployment enrollment changed');
  if (external(enrollment)) assert.match(proposal.changeId, externalChangeId);
  assert.match(proposal.nonce, sha256);
  assert.ok(['deploy', 'rollback'].includes(proposal.action));
  bundle(proposal.before);
  bundle(proposal.after);
  assert.notEqual(proposal.before.leafSha256, proposal.after.leafSha256);
  assert.ok(!enrollment.deniedLeaves.includes(proposal.after.leafSha256), 'The destination leaf is prohibited');
  if (proposal.action === 'rollback') assert.match(proposal.predecessor, sha256);
  else assert.equal(proposal.predecessor, null);
  return proposal;
}

export function proposeDeployment(enrollment, operation, key, now = Date.now()) {
  requireShape(operation, operationFields(enrollment));
  const proposal = seal({ schemaVersion: 1, kind: proposalKind, enrollment: deploymentScope(enrollment),
    nonce: randomBytes(32).toString('hex'), ...operation, at: nowIso(now) }, key);
  readProposal(proposal, enrollment);
  return proposal;
}

export function approveDeployment(enrollment, document, key, now = Date.now()) {
  const proposal = readProposal(document, enrollment);
  freshness(proposal.at, now, duration);
  assert.ok(Date.parse(proposal.at) <= now);
  const approval = seal({ schemaVersion: 1, kind: approvalKind, proposal: hash(document), at: nowIso(now) }, key);
  open(approval, approvalKind, enrollment.approver);
  return approval;
}

export function authorizedDeployment(enrollment, document, approvalDoc, predecessor, now, fresh = true) {
  const proposal = readProposal(document, enrollment);
  const approval = open(approvalDoc, approvalKind, enrollment.approver);
  requireShape(approval, ['schemaVersion', 'kind', 'proposal', 'at']);
  assert.equal(approval.proposal, hash(document));
  freshness(proposal.at, Date.parse(approval.at), duration);
  assert.ok(proposal.at <= approval.at, 'Approval predates the proposal');
  if (fresh) {
    freshness(approval.at, now, duration);
    assert.ok(Date.parse(approval.at) <= now, 'Approval is in the future');
  }

  if (proposal.action === 'rollback') {
    assert.equal(hash(predecessor), proposal.predecessor, 'A rollback needs the original deployment report');
    assert.equal(predecessor?.predecessor, null, 'Rollback must refer to a deployment');
    const prior = verifyDeployment(enrollment, predecessor);
    assert.ok(prior.action === 'deploy' && prior.status === 'held' && prior.configured === true,
      'Rollback requires a held deployment with the candidate configured');
    const original = readProposal(predecessor.proposal, enrollment);
    if (external(enrollment)) assert.notEqual(proposal.changeId, original.changeId, 'Use a separate rollback run ID');
    assert.deepEqual(proposal.before, original.after);
    assert.deepEqual(proposal.after, original.before);
    assert.ok(predecessor.at <= proposal.at, 'Rollback predates the held deployment');
  } else assert.equal(predecessor, null);
  return proposal;
}

export function sealDeploymentReceipt(document, approval, readback, key) {
  return seal({ schemaVersion: 1, kind: receiptKind, proposal: hash(document), approval: hash(approval), ...readback }, key);
}

export function openDeploymentReceipt(enrollment, receipt) {
  return open(receipt, receiptKind, enrollment.runner);
}

export function authorizeExternalDeployment(enrollment, input, now = Date.now()) {
  assert.ok(external(enrollment), 'Select the external certificate deployment profile');
  requireShape(input, ['proposal', 'approval', 'predecessor']);
  const intent = authorizedDeployment(enrollment, input.proposal, input.approval, input.predecessor, now);
  return { action: intent.action, changeId: intent.changeId, bindingSha256: enrollment.bindingSha256,
    before: intent.before, after: intent.after };
}

export function recordExternalDeployment(enrollment, input, readback, key, now = Date.now()) {
  const intent = authorizeExternalDeployment(enrollment, input, now);
  requireShape(readback, ['changeId', 'bindingSha256', 'appliedAt', 'configured']);
  assert.equal(readback.changeId, intent.changeId, 'External run ID differs from the approved proposal');
  assert.equal(readback.bindingSha256, intent.bindingSha256, 'External binding differs from enrollment');
  const approved = open(input.approval, approvalKind, enrollment.approver).at;
  const appliedAt = freshness(readback.appliedAt, now, duration);
  assert.ok(Date.parse(approved) <= appliedAt && appliedAt <= now, 'External activation is outside the approved interval');
  freshness(approved, appliedAt, duration);
  if (readback.configured !== null) bundle(readback.configured);
  const document = sealDeploymentReceipt(input.proposal, input.approval, {
    dispatchAt: readback.appliedAt, at: nowIso(now), execution: 'external-read-back', reason: 'external-read-back',
    changeId: readback.changeId, bindingSha256: readback.bindingSha256, configured: readback.configured, served: null,
  }, key);
  openDeploymentReceipt(enrollment, document);
  return document;
}

export function prepareDeploymentReport(enrollment, input, receipt, checks, now = Date.now()) {
  const report = { schemaVersion: 1, kind: deploymentReport, proposal: input.proposal, approval: input.approval,
    predecessor: input.predecessor, receipt, checks, at: nowIso(now) };
  verifyDeployment(enrollment, report);
  return report;
}

export function sealDeploymentCheck(enrollment, receipt, observer, result, key, now = Date.now()) {
  const actor = enrollment.observers.find(item => item.id === observer);
  assert.ok(actor, 'Observer is outside the enrollment');
  openDeploymentReceipt(enrollment, receipt);
  const document = seal({ schemaVersion: 1, kind: checkKind, enrollment: deploymentScope(enrollment),
    receipt: hash(receipt), observer, leafSha256: result.leafSha256, responseSha256: result.responseSha256,
    status: result.status, at: nowIso(now) }, key);
  open(document, checkKind, actor);
  return document;
}

export function verifyDeployment(enrollment, report) {
  requireShape(report, ['schemaVersion', 'kind', 'proposal', 'approval', 'predecessor', 'receipt', 'checks', 'at']);
  assert.ok(report.schemaVersion === 1 && report.kind === deploymentReport);
  const { receipt, approval, predecessor } = report;
  const proposal = authorizedDeployment(enrollment, report.proposal, approval, predecessor, Date.parse(report.at), false);
  const result = openDeploymentReceipt(enrollment, receipt);
  requireShape(result, ['schemaVersion', 'kind', 'proposal', 'approval', 'dispatchAt', 'at', 'execution', 'reason',
    'configured', 'served', ...(external(enrollment) ? ['changeId', 'bindingSha256'] : [])]);
  assert.equal(result.proposal, hash(report.proposal));
  assert.equal(result.approval, hash(approval));
  const approved = open(approval, approvalKind, enrollment.approver).at;
  freshness(approved, Date.parse(result.dispatchAt), duration);
  assert.ok(approved <= result.dispatchAt && result.dispatchAt <= result.at && result.at <= report.at);
  freshness(result.at, Date.parse(report.at), duration);
  if (external(enrollment)) {
    assert.equal(result.execution, 'external-read-back');
    assert.equal(result.changeId, proposal.changeId, 'External run ID differs from the approved proposal');
    assert.equal(result.bindingSha256, enrollment.bindingSha256, 'External binding differs from enrollment');
    assert.equal(result.served, null, 'An external read-back cannot attest client TLS');
  } else assert.ok(['read-back', 'held', 'uncertain'].includes(result.execution));
  assert.match(result.reason, identifier);
  if (result.configured !== null) bundle(result.configured);
  if (result.served !== null) assert.match(result.served, sha256);

  assert.ok(Array.isArray(report.checks) && report.checks.length <= enrollment.observers.length);
  const observed = new Map();
  for (const document of report.checks) {
    const keys = enrollment.observers.map(item => createPublicKey(item.publicKey));
    const { payload: check, signer } = openSignedEnvelope(document, checkKind, keys);
    const actor = enrollment.observers.find((item, index) => evidenceKeyId(keys[index]) === signer);
    assert.ok(actor.id === check.observer && !observed.has(actor.id), 'Check must be from a distinct enrolled observer');
    requireShape(check, ['schemaVersion', 'kind', 'enrollment', 'receipt', 'observer', 'leafSha256', 'responseSha256', 'status', 'at']);
    assert.equal(check.enrollment, proposal.enrollment);
    assert.equal(check.receipt, hash(receipt));
    freshness(check.at, Date.parse(report.at), duration);
    assert.ok(result.at < check.at && check.at <= report.at, 'Client check is outside the verification interval');
    if (check.leafSha256 !== null) assert.match(check.leafSha256, sha256);
    if (check.responseSha256 !== null) assert.match(check.responseSha256, sha256);
    observed.set(actor.id, check);
  }
  const configured = result.configured !== null && hash(result.configured) === hash(proposal.after);
  const checks = enrollment.observers.map(actor => {
    const check = observed.get(actor.id);
    const served = check?.leafSha256 === proposal.after.leafSha256;
    const passed = served && check.status === 200 && check.responseSha256 === enrollment.responseSha256;
    return { id: actor.id, outcome: check ? (passed ? 'passed' : 'failed') : 'missing',
      ...(external(enrollment) ? { served, httpStatus: check?.status ?? null } : {}) };
  });
  const served = external(enrollment) ? checks.every(check => check.served) : result.served === proposal.after.leafSha256;
  const verified = ['read-back', 'external-read-back'].includes(result.execution) && configured && served &&
    checks.every(check => check.outcome === 'passed');
  const status = verified ? (proposal.action === 'rollback' ? 'rollback-verified' : 'verified') : 'held';
  return { action: proposal.action, status, configured, served, reason: result.reason,
    checks, ...(external(enrollment) ? { changeId: proposal.changeId } : {}) };
}

export function gateExternalDeployment(enrollment, proposal, report, now = Date.now()) {
  assert.ok(external(enrollment), 'Select the external certificate deployment profile');
  assert.equal(hash(report.proposal), hash(proposal), 'Evidence belongs to a different change proposal');
  const disposition = verifyDeployment(enrollment, report);
  const receipt = openDeploymentReceipt(enrollment, report.receipt);
  assert.ok(freshness(report.at, now, duration) <= now && freshness(receipt.dispatchAt, now, duration) <= now,
    'Evidence is in the future');
  return disposition;
}
