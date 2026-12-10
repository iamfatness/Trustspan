import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { verifyGraphSourceLifecycle } from '../../src/trust-graph-source-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyStagingGraphScope } from './staging-graph-path-scope.mjs';

const [state, output] = process.argv.slice(2);
assert.ok(state && output, 'Supply the owned staging state and public evidence directory');
const read = name => readFileSync(join(state, name), 'utf8');
const { verification } = JSON.parse(read('config.json')).targets[0];
const binding = JSON.parse(read('workflow-binding.json'));
const scope = verificationScope(verification);
const origin = 'https://localhost:28788/api/v1';
const target = scope.selected.targetId;
const settings = '/trust-settings/' + target;
const query = '?' + new URLSearchParams({ workflow: binding.workflow });
const graphRoute = settings + '/graph' + query;
const tokens = Object.fromEntries(['operator', 'reviewer', 'collector'].map(role => [role, read('fixture-' + role + '.token')]));

async function request(role, route, body, status = 200) {
  const headers = { authorization: 'Bearer ' + tokens[role] };
  const options = body ? { method: 'POST', body: JSON.stringify(body),
    headers: { ...headers, 'content-type': 'application/json' } } : { headers };
  const response = await fetch(origin + route, { ...options, redirect: 'error', signal: AbortSignal.timeout(10_000) });
  const data = await response.json();
  assert.equal(response.status, status, data.error ?? route);
  return data;
}

const adapterKey = 'graph-adapter-signing.key';
const adapter = 'fixtures/graph-source-adapter.py';
const source = { id: 'installed-adapter', kind: 'runtime', signer: evidenceKeyId(createPublicKey(read(adapterKey))), maxAgeSeconds: 60 };
const initial = await request('reviewer', graphRoute);
const serviceId = initial.edges.find(edge => edge.from === initial.root && edge.relation === 'calls')?.to;
const service = initial.nodes.find(node => node.id === serviceId);
assert.equal(service?.kind, 'service');
const configuration = await request('operator', graphRoute, { version: binding.version, revision: initial.configuration.revision,
  declared: initial.configuration.declared, sources: [source] });
const queue = { kind: 'queue', ref: 'installed-adapter-orders', name: 'Installed adapter order queue' };
const snapshot = { schemaVersion: 1, kind: 'trust-graph-source', targetSha256: binding.targetSha256, workflow: binding.workflow,
  version: binding.version, enrollment: configuration.sources[0].enrollment, source: source.id, coverage: 'complete',
  edges: [{ from: { kind: service.kind, ref: service.ref, name: service.name }, to: queue, relation: 'publishes-to' }] };

function sign(observedAt, evidence = snapshot) {
  const file = join(state, 'graph-adapter-snapshot.json');
  const bytes = Buffer.from(JSON.stringify({ ...evidence, observedAt }, null, 2) + '\n');
  writeFileSync(file, bytes);
  const envelope = execFileSync('python3', [adapter, 'sign', file, join(state, adapterKey)], { encoding: 'utf8' });
  assert.deepEqual(Buffer.from(JSON.parse(envelope).payload, 'base64url'), bytes);
  return envelope;
}

function submit(envelope, role = 'collector') {
  const file = join(state, 'graph-adapter-envelope.json');
  writeFileSync(file, envelope);
  const response = JSON.parse(execFileSync('python3', [adapter, 'submit', file,
    '--origin', new URL(origin).origin, '--target', target, '--token-env', 'TRUSTSPAN_GRAPH_ADAPTER_TOKEN',
    '--ca', join(state, 'ca.pem')], {
    encoding: 'utf8', env: { ...process.env, TRUSTSPAN_GRAPH_ADAPTER_TOKEN: tokens[role] },
  }));
  return response;
}

async function capture() {
  const view = await request('reviewer', graphRoute);
  const subject = view.nodes.find(node => node.kind === queue.kind && node.ref === queue.ref);
  assert.ok(subject, 'The graph must retain the observed queue');
  const { evidence } = await request('reviewer', settings + '/graph-impact' + query,
    { revision: view.revision, subject: subject.id, direction: 'consumers', action: 'rotate' });
  return evidence;
}

const observedAt = new Date().toISOString();
const original = sign(observedAt);
assert.throws(() => submit(original, 'reviewer'), /HTTP 403/);
await request('collector', graphRoute, undefined, 403);
submit(original);
const baseline = await capture();
const drill = mode => execFileSync(process.execPath, ['test/control/workflow-upgrade.mjs', mode, state, '28788'], { stdio: 'inherit' });
drill('open');
const expiry = Date.parse(observedAt) + source.maxAgeSeconds * 1000;
await delay(Math.max(0, expiry + 100 - Date.now()));
const expired = await capture();
const refresh = sign(new Date().toISOString());
const applied = submit(refresh);
const duplicate = submit(refresh);
const older = submit(original);
const impact = await capture();
drill('recover');
const incident = JSON.parse(read('workflow-recovered.json'));
const captures = { baseline, expired, restored: impact, 'applied-submission': JSON.parse(refresh), 'applied-response': applied,
  'duplicate-response': duplicate, 'older-submission': JSON.parse(original), 'older-response': older, incident };
const captureFile = (name, document) => {
  const file = join(state, 'adapter-' + name + '.json');
  writeFileSync(file, JSON.stringify(document) + '\n');
  return file;
};
const lifecycle = JSON.parse(execFileSync(process.execPath, ['src/trust-graph-source-review.mjs', '--assemble-lifecycle',
  captureFile('verification', verification), 'owned-staging', ...Object.entries(captures).map(([name, document]) => captureFile(name, document))],
{ encoding: 'utf8' }));
const review = verifyGraphSourceLifecycle(lifecycle, scope);
assert.equal(review.incident.recoveryReceiptTimingVerified, true);
assert.equal(review.qualification.coordinatorBuild?.sourceRevision, process.env.GITHUB_SHA);
assert.equal(review.qualification.query.subject.ref, queue.ref);
assert.equal(review.recovery.query.matches.length, 1);
assert.deepEqual(review.recovery.query.matches[0].checkpoints.map(checkpoint => checkpoint.confidence), ['confirmed', 'unknown', 'potential']);
const afterRecovery = await capture();
const recoveredGraph = verifyTrustExport(afterRecovery, 'trust-graph-impact', scope);
assert.equal(recoveredGraph.workflowDependency?.confidence, 'confirmed');
assert.ok(recoveredGraph.at >= review.incident.recoveredAt);
assert.ok(review.recovery.query.matches[0].checkpoints[2].owner?.id, 'The restored workflow must have an accountable owner');
assert.deepEqual(review.incident.outcomes.map(outcome => outcome.path), [binding.path]);
const workflowRoute = '/trust-workflows/' + target;
const confirmRoute = workflowRoute + '/' + binding.workflow + '/confirm';
const archive = { kind: 'service', ref: 'installed-receipt-archive', name: 'Installed receipt archive' };
const call = { from: { kind: service.kind, ref: service.ref, name: service.name }, to: archive, relation: 'calls' };
const path = hash({ from: call.from.ref, to: archive.ref });
const submitCall = (version, coverage, present) => submit(sign(new Date().toISOString(), {
  ...snapshot, version, coverage, edges: coverage === 'unavailable' ? [] : [...snapshot.edges, ...(present ? [call] : [])],
}));
async function captureScope() {
  const view = await request('reviewer', graphRoute);
  const { evidence } = await request('reviewer', settings + '/graph-impact' + query,
    { revision: view.revision, subject: view.root, direction: 'dependencies', action: 'rotate' });
  return evidence;
}
async function scopeInput(paths, remove = []) {
  const { snapshotHash, workflows } = await request('operator', workflowRoute);
  const workflow = workflows.find(item => item.id === binding.workflow);
  return { snapshot: snapshotHash, requiredPaths: workflow.paths.map(item => item.id), successCriterion: workflow.successCriterion,
    maxAgeSeconds: workflow.maxAgeSeconds, graphPathReview: { revision: workflow.graphPathReview.revision, paths, ...(remove.length && { remove }) } };
}

submitCall(binding.version, 'complete', true);
const unreviewed = await captureScope();
const include = await scopeInput([path]);
await request('reviewer', confirmRoute, include, 403);
const reviewedWorkflow = await request('operator', confirmRoute, include);
submitCall(reviewedWorkflow.version, 'complete', true);
const reviewed = await captureScope();
submitCall(reviewedWorkflow.version, 'unavailable', false);
const unknown = await captureScope();
const blocked = await request('operator', confirmRoute, await scopeInput([], [path]), 409);
assert.match(blocked.error, /current evidence of absence/);
submitCall(reviewedWorkflow.version, 'complete', false);
const absent = await captureScope();
const removedWorkflow = await request('operator', confirmRoute, await scopeInput([], [path]));
submitCall(removedWorkflow.version, 'complete', false);
const removed = await captureScope();
writeFileSync(join(state, 'workflow-binding.json'), JSON.stringify({ ...binding, version: removedWorkflow.version }) + '\n');
drill('open');
drill('recover');

const pathScope = { schemaVersion: 1, kind: 'staging-graph-path-scope', evidenceClass: 'owned-staging', path,
  graphs: { unreviewed, reviewed, unknown, absent, removed }, pending: JSON.parse(read('workflow-pending.json')),
  incident: JSON.parse(read('workflow-recovered.json')) };
verifyStagingGraphScope(pathScope, scope, process.env.GITHUB_SHA);
mkdirSync(output, { recursive: true });
chmodSync(output, 0o755);
for (const [name, document] of Object.entries({ verification, lifecycle, 'after-recovery': afterRecovery, 'path-scope': pathScope })) {
  const file = join(output, name + '.json');
  writeFileSync(file, JSON.stringify(document) + '\n');
  chmodSync(file, 0o644);
}
const implementationFile = join(output, 'graph-source-adapter.py');
const findingsFile = join(output, 'findings.txt');
const reviewFile = join(output, 'adapter-review.json');
writeFileSync(implementationFile, readFileSync(adapter));
writeFileSync(findingsFile, 'The signed checkout stayed open across graph source expiry and refresh. A signed checkout outcome verified the same operation after refresh.\n');
const endorsement = execFileSync(process.execPath, ['src/trust-graph-source-review.mjs', '--approve-adapter-review',
  join(output, 'verification.json'), join(output, 'lifecycle.json'), 'owned-staging-reviewers',
  implementationFile, findingsFile, join(state, 'graph-adapter-reviewer.key')], { encoding: 'utf8' });
writeFileSync(reviewFile, endorsement);
for (const file of [implementationFile, findingsFile, reviewFile]) chmodSync(file, 0o644);
console.log('Verified the Python adapter, signed source expiry, scope removal, checkout recovery, and separate reviewer signature on the installed coordinator.');
