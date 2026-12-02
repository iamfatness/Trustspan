import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
  renameSync, rmdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, requireShape } from './release-state.mjs';
import { authorizedDeployment, deploymentScope, sealDeploymentReceipt, verifyDeployment } from './trust-certificate-deployment.mjs';

export function restrictedDirectory(path) {
  assert.equal(realpathSync(path), path, 'Use a canonical host directory');
  const info = lstatSync(path);
  assert.ok(info.isDirectory() && info.uid === process.geteuid() && (info.mode & 0o022) === 0,
    'Runner directories must be runner-owned and protected against other writers');
}

export function regularFile(path, secret = false) {
  const info = lstatSync(path);
  assert.ok(info.isFile() && (info.mode & 0o022) === 0, 'Use protected regular files');
  if (secret) assert.ok(info.uid === process.geteuid() && (info.mode & 0o077) === 0, 'Use an owner-only private key');
  return readFileSync(path);
}

export function durableDirectory(path) {
  const fd = openSync(path, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

export function record(path, document) {
  const fd = openSync(path, 'wx', 0o600);
  try {
    writeFileSync(fd, JSON.stringify(document) + '\n');
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

export function assertPredecessorReport(state, enrollment, input, intent) {
  let previous = null;
  try { previous = JSON.parse(regularFile(join(state, 'latest.json'))); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const prior = intent.action === 'rollback' ? input.predecessor : input.previousReport;
  if (!previous && !prior) return;
  assert.ok(previous && prior && previous.proposal === hash(prior.proposal),
    'Resolve the most recent deployment before dispatching another change');
  const disposition = verifyDeployment(enrollment, prior);
  if (intent.action === 'deploy') assert.ok(['verified', 'rollback-verified'].includes(disposition.status),
    'Verify or roll back the previous change before deploying again');
}

export function pinLatestDispatch(state, id, dispatchAt) {
  record(join(state, id + '.activate'), { dispatchAt });
  const latestCandidate = join(state, id + '.latest');
  record(latestCandidate, { proposal: id });
  renameSync(latestCandidate, join(state, 'latest.json'));
  durableDirectory(state);
}

// Remote writers perform exactly one provider mutation after an exclusive dispatch claim.
export async function runRemoteDeployment(operation, enrollment, state, input, key, adapter) {
  assert.equal(process.platform, 'linux', 'Run the adapter on the enrolled Linux runner');
  deploymentScope(enrollment);
  restrictedDirectory(state);
  requireShape(input, ['proposal', 'approval', 'predecessor', 'previousReport']);
  assert.ok(['apply', 'inspect'].includes(operation));
  assert.equal(evidenceKeyId(createPrivateKey(key)), evidenceKeyId(createPublicKey(enrollment.runner.publicKey)));
  const { proposal, approval, predecessor } = input;
  const intent = authorizedDeployment(enrollment, proposal, approval, predecessor, Date.now(), operation === 'apply');
  const id = hash(proposal);
  const journal = join(state, id + '.json');
  const approvalDigest = hash(approval);
  const now = () => new Date().toISOString();

  async function receipt(dispatchAt, execution, reason) {
    const observed = await adapter.observe(intent);
    return sealDeploymentReceipt(proposal, approval, { dispatchAt, execution, reason, ...observed, at: now() }, key);
  }
  if (operation === 'inspect') {
    const dispatch = JSON.parse(regularFile(journal));
    assert.equal(dispatch.approval, approvalDigest);
    try { assert.equal(JSON.parse(regularFile(join(state, id + '.activate'))).dispatchAt, dispatch.at); }
    catch { return receipt(dispatch.at, 'held', 'activation-not-dispatched'); }
    return receipt(dispatch.at, 'read-back', 'reconciled');
  }

  const lock = join(state, 'active');
  mkdirSync(lock, { mode: 0o700 });
  try {
    assertPredecessorReport(state, enrollment, input, intent);
    const dispatchAt = now();
    record(journal, { at: dispatchAt, approval: approvalDigest });
    durableDirectory(state);
    let prepared;
    try {
      prepared = await adapter.preflight(intent);
      await adapter.guard(prepared);
      authorizedDeployment(enrollment, proposal, approval, predecessor, Date.now());
    } catch {
      return await receipt(dispatchAt, 'held', 'preflight-rejected');
    }
    pinLatestDispatch(state, id, dispatchAt);
    try {
      await adapter.activate(prepared, intent);
    } catch {
      return await receipt(dispatchAt, 'uncertain', 'provider-write-unconfirmed');
    }
    return await receipt(dispatchAt, 'read-back', 'provider-write-returned');
  } finally {
    rmdirSync(lock);
  }
}
