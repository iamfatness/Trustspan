import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyGraphSourceLifecycle } from '../../src/trust-graph-source-review.mjs';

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
const submitRoute = '/trust-workflows/' + target + '/' + binding.workflow + '/graph-source';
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
const source = { id: 'installed-adapter', kind: 'runtime', signer: evidenceKeyId(createPublicKey(read(adapterKey))), maxAgeSeconds: 60 };
const initial = await request('reviewer', graphRoute);
const root = initial.nodes.find(node => node.id === initial.root);
assert.equal(root.kind, 'service');
const configuration = await request('operator', graphRoute, { version: binding.version, revision: initial.configuration.revision,
  declared: initial.configuration.declared, sources: [source] });
const queue = { kind: 'queue', ref: 'installed-adapter-orders', name: 'Installed adapter order queue' };
const snapshot = { schemaVersion: 1, kind: 'trust-graph-source', targetSha256: binding.targetSha256, workflow: binding.workflow,
  version: binding.version, enrollment: configuration.sources[0].enrollment, source: source.id, coverage: 'complete',
  edges: [{ from: { kind: root.kind, ref: root.ref, name: root.name }, to: queue, relation: 'publishes-to' }] };

function sign(observedAt) {
  const file = join(state, 'graph-adapter-snapshot.json');
  writeFileSync(file, JSON.stringify({ ...snapshot, observedAt }));
  return JSON.parse(execFileSync(process.execPath, ['fixtures/sign-graph-source.mjs', file, join(state, adapterKey)], { encoding: 'utf8' }));
}

async function submit(submission) {
  const { receipt } = await request('collector', submitRoute, submission);
  return { submission, receipt };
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
await request('reviewer', submitRoute, original, 403);
await request('collector', graphRoute, undefined, 403);
await submit(original);
const baseline = await capture();
const expiry = Date.parse(observedAt) + source.maxAgeSeconds * 1000;
await delay(Math.max(0, expiry + 100 - Date.now()));
const expired = await capture();
const refresh = sign(new Date().toISOString());
const applied = await submit(refresh);
const duplicate = await submit(refresh);
const older = await submit(original);
const impact = await capture();
const lifecycle = { schemaVersion: 1, kind: 'graph-source-lifecycle', baseline, expired,
  qualification: { schemaVersion: 1, kind: 'graph-source-qualification', evidenceClass: 'owned-staging', applied, duplicate, older, impact } };
const review = verifyGraphSourceLifecycle(lifecycle, scope);
assert.equal(review.qualification.coordinatorBuild?.sourceRevision, process.env.GITHUB_SHA);
assert.equal(review.qualification.query.subject.ref, queue.ref);
assert.equal(review.recovery.query.matches.length, 1);
assert.deepEqual(review.recovery.query.matches[0].checkpoints.map(checkpoint => checkpoint.confidence), ['confirmed', 'unknown', 'confirmed']);
assert.ok(review.recovery.query.matches[0].checkpoints[2].owner?.id, 'The restored workflow must have an accountable owner');
mkdirSync(output, { recursive: true });
chmodSync(output, 0o755);
for (const [name, document] of Object.entries({ verification, lifecycle })) {
  const file = join(output, name + '.json');
  writeFileSync(file, JSON.stringify(document) + '\n');
  chmodSync(file, 0o644);
}
console.log('Verified signed adapter expiry and recovery on the installed HTTPS coordinator.');
