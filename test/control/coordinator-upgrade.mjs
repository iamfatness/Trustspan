import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { measurement, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const read = file => JSON.parse(readFileSync(file, 'utf8'));
const nonce = () => randomBytes(32).toString('hex');
const [command, ...args] = process.argv.slice(2);

async function seed(directory, sourceCommit) {
  assert.match(sourceCommit, gitCommit);
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const { selected } = verificationScope(verification);
  const operator = readFileSync(join(directory, 'fixture-operator.token'), 'utf8');
  const reviewer = readFileSync(join(directory, 'fixture-reviewer.token'), 'utf8');
  const privateKey = readFileSync(join(directory, 'observer-signing.key'), 'utf8');
  const proof = (phase, revision) => {
    const challenge = randomBytes(16).toString('hex');
    const checks = ['hybrid-transport', 'interrupted-cleanly', 'committed-once', 'retired-denied', 'digest-verified']
      .map(id => ({ id, verdict: phase === 'promotion' && id === 'interrupted-cleanly' ? 'fail' : 'pass' }));
    const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision, checks };
    return seal(measurement(raw, selected, challenge, revision, new Date().toISOString(), sourceCommit, phase), privateKey);
  };
  const expectedRevision = nonce();
  const body = JSON.stringify({ target: selected.targetId, proposal: { sourceCommit, expectedRevision,
    baselineGit: sourceCommit, candidateGit: sourceCommit,
    baseline: proof('baseline', nonce()), candidate: proof('promotion', expectedRevision) } });
  const request = async (route, access, options = {}) => {
    const res = await fetch('https://localhost:28789/api/v1/releases' + route, { ...options, signal: AbortSignal.timeout(10_000),
      headers: { authorization: 'Bearer ' + access, ...options.headers } });
    const json = await res.json();
    assert.ok(res.ok, json.error ?? 'Upgrade fixture request failed');
    return json;
  };
  const { releaseId } = await request('', operator, { method: 'POST', body,
    headers: { 'content-type': 'application/json', 'idempotency-key': nonce() } });
  return request('/' + releaseId + '/export', reviewer);
}

const workflowRecords = ['before', 'after', 'pending', 'recovered'];
const rollbackObservationKind = 'staging-coordinator-rollback-observation';

function verifyWorkflow(records, scope) {
  const open = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  const [before, after, recovered] = [records.before, records.after, records.recovered].map(document => {
    verifyTrustExport(document, 'trust-incident', scope);
    return open(document, 'trust-incident');
  });
  assert.ok(before.events.at(-1).open && after.events.at(-1).open);
  assert.equal(before.id, after.id);
  assert.equal(before.id, recovered.id);
  assert.deepEqual(after.events, before.events, 'The upgrade changed the open incident history');
  assert.deepEqual(after.checks, before.checks, 'The upgrade changed the original incident check receipts');
  assert.deepEqual(after.actions, before.actions, 'The upgrade changed the operator response history');
  assert.deepEqual(recovered.events.slice(0, after.events.length), after.events);
  assert.deepEqual(recovered.checks.slice(0, after.checks.length), after.checks);
  assert.deepEqual(recovered.actions, before.actions);
  assert.deepEqual(before.actions.map(action => action.type), ['acknowledged', 'mitigation']);
  assert.equal(verifyTrustExport(records.recovered, 'trust-incident', scope).recoveryVerified, true);
  assert.ok(before.events[0].findings.some(finding => finding.supportGroup?.id === 'checkout-support'));

  verifyTrustExport(records.pending, 'workflow-health', scope);
  const pending = open(records.pending, 'workflow-health');
  assert.deepEqual(pending.incident, { id: before.id, open: true });
  assert.ok(before.at < after.at && after.at <= pending.at && pending.at <= recovered.events.at(-1).at);
  const final = recovered.checks.at(-1);
  const [check] = final.paths;
  const [waiting] = pending.paths;
  assert.equal(waiting.trust, 'accepted');
  assert.equal(waiting.outcome?.status, 'missing');
  assert.equal(check.path.id, waiting.path.id);
  assert.equal(check.operationSha256, waiting.operationSha256);
  assert.equal(check.outcome?.status, 'passed');
  assert.equal(final.requiredOutcomes[check.path.id].provenance, 'application');
  assert.equal(check.outcome.assertion, 'order-recorded');
  assert.equal(before.workflow, pending.workflow);
  assert.equal(recovered.workflow, pending.workflow);
  assert.equal(before.checks[0].version, pending.version);
  assert.equal(before.checks[0].policy, pending.policy);
  assert.equal(final.version, pending.version);
  assert.equal(final.policy, pending.policy);
  return { workflow: pending.workflow, workflowRevision: pending.version, incident: before.id, recoveryVerified: true };
}

function verify(verification, evidence, sourceCommit, requireWorkflow = false) {
  assert.match(sourceCommit, gitCommit);
  const scope = verificationScope(verification);
  const { payload } = openSignedEnvelope(evidence, 'coordinator-upgrade', [scope.coordinator]);
  assert.equal(payload.evidenceClass, 'owned-staging');
  assert.equal(payload.sourceRevision, sourceCommit);
  assert.match(payload.previousRevision, gitCommit);
  assert.notEqual(payload.sourceRevision, payload.previousRevision);
  assert.ok(payload.claim && payload.previousPod && payload.nextPod);
  assert.notEqual(payload.previousPod, payload.nextPod);
  assert.deepEqual(payload.before, payload.after, 'Upgrade changed the original signed release history or checkpoint');
  const journals = [payload.before, payload.newHistory].map(bundle => verifyReleaseExport(bundle, scope));
  const [before, created] = journals;
  assert.ok(journals.every(row => row.status === 'blocked' && row.finding === 'interrupted-cleanly'));
  assert.ok(before.exportedAt < created.exportedAt);
  assert.notEqual(before.releaseId, created.releaseId);
  for (const [history, revision] of [[payload.before, payload.previousRevision], [payload.newHistory, sourceCommit]]) {
    const { payload: event } = openSignedEnvelope(history.events[0], 'release-event', [scope.coordinator]);
    assert.equal(event.data.sourceCommit, revision);
  }
  if (requireWorkflow) assert.ok(payload.workflow, 'Missing signed workflow upgrade evidence');
  const workflow = payload.workflow ? verifyWorkflow(payload.workflow, scope) : null;
  return { evidenceClass: payload.evidenceClass, previousRevision: payload.previousRevision, sourceRevision: payload.sourceRevision,
    ...workflow,
    claim: payload.claim, historySha256: hash(payload.before.events), verifiedPostUpgradeWrite: true };
}

function verifyRollback(packet, sourceCommit) {
  assert.match(sourceCommit, gitCommit);
  requireShape(packet, ['schemaVersion', 'verification', 'before', 'after', 'workflow', 'observation']);
  assert.equal(packet.schemaVersion, 1);
  const scope = verificationScope(packet.verification);
  const { payload: observed } = openSignedEnvelope(packet.observation, rollbackObservationKind, scope.trust.evidenceKeys);
  requireShape(observed, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'targetSha256', 'at', 'failure',
    'beforeClaim', 'afterClaim', 'originalPod', 'failedPod', 'restoredPod', 'originalRelease', 'failedRelease', 'restoredRelease']);
  assert.equal(observed.schemaVersion, 1);
  assert.equal(observed.evidenceClass, 'owned-staging');
  assert.equal(observed.sourceRevision, sourceCommit);
  assert.equal(observed.targetSha256, scope.selected.targetSha256);
  assert.ok(Number.isFinite(Date.parse(observed.at)) && new Date(observed.at).toISOString() === observed.at &&
    Date.parse(observed.at) <= Date.now() + 5000, 'The rollback observation time is invalid');
  assert.equal(observed.failure, 'invalid-oidc-cache');
  for (const field of ['beforeClaim', 'afterClaim', 'originalPod', 'failedPod', 'restoredPod']) assert.match(observed[field], /^[a-f0-9-]{36}$/);
  assert.equal(observed.beforeClaim, observed.afterClaim, 'Rollback changed the coordinator storage claim');
  assert.equal(new Set([observed.originalPod, observed.failedPod, observed.restoredPod]).size, 3);
  assert.deepEqual([observed.originalRelease, observed.failedRelease, observed.restoredRelease], [
    { revision: 1, status: 'superseded' }, { revision: 2, status: 'failed' }, { revision: 3, status: 'deployed' },
  ]);
  assert.deepEqual(packet.after, packet.before, 'Rollback changed the signed release journal');
  const release = verifyReleaseExport(packet.before, scope);
  assert.equal(release.status, 'blocked');
  const { payload: originalEvent } = openSignedEnvelope(packet.before.events[0], 'release-event', [scope.coordinator]);
  assert.equal(originalEvent.data.sourceCommit, sourceCommit);
  const workflow = verifyWorkflow(packet.workflow, scope);
  for (const name of workflowRecords) {
    const document = packet.workflow[name];
    const kind = name === 'pending' ? 'workflow-health' : 'trust-incident';
    const { payload } = openSignedEnvelope(document, kind, [scope.coordinator]);
    assert.equal(payload.coordinatorBuild?.sourceRevision, sourceCommit);
    assert.ok(payload.at <= observed.at, 'The fixture observation must follow the signed checkpoints');
  }
  return { evidenceClass: observed.evidenceClass, sourceRevision: sourceCommit, failure: observed.failure,
    sameClaim: true, preservedReleaseHistory: true, ...workflow, evidenceSha256: hash(packet) };
}

if (command === 'seed') {
  assert.equal(args.length, 2);
  console.log(JSON.stringify(await seed(...args)));
} else if (command === 'record') {
  const [directory, previousRevision, sourceRevision, claim, previousPod, nextPod] = args;
  assert.equal(args.length, 6);
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const histories = Object.fromEntries(['before', 'after', 'newHistory'].map(name => [name, read(join(directory, name + '.json'))]));
  const workflow = Object.fromEntries(workflowRecords.map(name => [name, read(join(directory, 'workflow-' + name + '.json'))]));
  const evidence = seal({ schemaVersion: 1, kind: 'coordinator-upgrade', evidenceClass: 'owned-staging',
    previousRevision, sourceRevision, claim, previousPod, nextPod, ...histories, workflow },
  readFileSync(join(directory, 'coordinator-signing.key'), 'utf8'));
  verify(verification, evidence, sourceRevision, true);
  console.log(JSON.stringify({ verification, evidence }));
} else if (command === 'record-rollback') {
  const [directory, sourceRevision] = args;
  assert.equal(args.length, 2);
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const scope = verificationScope(verification);
  const before = read(join(directory, 'rollback-release-before.json'));
  const after = read(join(directory, 'rollback-release-after.json'));
  const workflow = Object.fromEntries(workflowRecords.map(name => [name, read(join(directory, 'workflow-' + name + '.json'))]));
  const observation = seal({ ...read(join(directory, 'rollback-observation.json')), schemaVersion: 1,
    kind: rollbackObservationKind, evidenceClass: 'owned-staging', at: new Date().toISOString(),
    sourceRevision, targetSha256: scope.selected.targetSha256 }, readFileSync(join(directory, 'observer-signing.key'), 'utf8'));
  const packet = { schemaVersion: 1, verification, before, after, workflow, observation };
  verifyRollback(packet, sourceRevision);
  console.log(JSON.stringify(packet));
} else if (command === 'verify-rollback') {
  assert.equal(args.length, 2);
  console.log(JSON.stringify(verifyRollback(read(args[0] === '-' ? 0 : args[0]), args[1])));
} else {
  assert.equal(command, 'verify', 'Use seed, record, or verify');
  assert.ok(args.length === 2 || (args.length === 3 && args[2] === '--require-workflow'));
  const { verification, evidence } = read(args[0] === '-' ? 0 : args[0]);
  console.log(JSON.stringify(verify(verification, evidence, args[1], args[2] === '--require-workflow')));
}
