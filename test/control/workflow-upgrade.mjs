import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { pilotBaselineWindowRange, verifyPilotBaselineIncidentWindow } from '../../src/trust-pilot-review.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import routing from '../../fixtures/staging-incident-routing.v1.json' with { type: 'json' };

const [mode, directory, port = '28789', ...extra] = process.argv.slice(2);
assert.ok(['enroll', 'refresh-owner', 'open', 'reassign', 'recover', 'baseline-incident-window', 'incident-window', 'cbom-evidence'].includes(mode) && directory &&
  ['28788', '28789'].includes(port) && !extra.length,
'Usage: node test/control/workflow-upgrade.mjs enroll|refresh-owner|open|reassign|recover|baseline-incident-window|incident-window|cbom-evidence state-directory [port]');
const path = name => join(directory, name);
const read = name => JSON.parse(readFileSync(path(name), 'utf8'));
const write = (name, value) => writeFileSync(path(name), JSON.stringify(value) + '\n');
const { verification } = read('config.json').targets[0];
const scope = verificationScope(verification);
const binding = mode === 'enroll' ? null : read('workflow-binding.json');
const observer = readFileSync(path('observer-signing.key'), 'utf8');
const application = readFileSync(path('application-signing.key'), 'utf8');
const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role,
  readFileSync(path('fixture-' + role + '.token'), 'utf8')]));
const base = 'https://localhost:' + port + '/api/v1/trust-workflows/' + scope.selected.targetId;
const workflowId = binding?.workflow ?? 'checkout';
const request = (route, body) => requestAt('/' + workflowId + '/' + route, body);
async function requestAt(route, body, endpoint = base) {
  const headers = { authorization: 'Bearer ' + tokens[body ? 'operator' : 'reviewer'] };
  const options = body ? { method: 'POST', body: JSON.stringify(body), headers: { ...headers, 'content-type': 'application/json' } } : { headers };
  const res = await fetch(endpoint + route, { ...options, signal: AbortSignal.timeout(10_000) });
  const data = await res.json();
  assert.ok(res.ok, data.error ?? 'Workflow upgrade request failed');
  return data;
}

async function discover(group) {
  await requestAt('/discover', {});
  const deadline = Date.now() + 10_000;
  do {
    const view = await requestAt('');
    const draft = view.snapshot?.workflows.find(item => item.id === workflowId);
    if (draft?.entry.ci?.support?.id === group && !view.discovery.refreshing) {
      assert.equal(draft.entry.id, routing.entity);
      assert.equal(draft.entry.ci.id, routing.ci);
      assert.equal(draft.entry.ci.owner.id, routing.owner);
      return { draft, snapshot: view.snapshotHash };
    }
    await delay(100);
  } while (Date.now() < deadline);
  assert.fail('ServiceNow discovery did not return the expected support group');
}

const exportIncident = id => request('incident-export?id=' + id);
const observe = (passing, operationSha256 = hash(randomUUID())) => request('check', seal({ ...binding, schemaVersion: 1, kind: 'workflow-check',
  operationSha256,
  observedAt: new Date().toISOString(), identitySha256: passing ? hash('checkout certificate') : null,
  ...(passing && { transport: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519',
    publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null, signatureOid: '1.2.840.113549.1.1.11' } }),
  trust: passing ? 'accepted' : 'rejected', operation: passing ? 'passed' : 'unverified',
  detail: passing ? 'Checkout gateway accepted the request' : 'Checkout gateway trust check failed' }, observer));
const acknowledgeOrder = operationSha256 => request('outcome', signWorkflowOutcome({ ...binding,
  operationSha256, eventSha256: hash({ operationSha256, source: 'checkout-ledger' }), observedAt: new Date().toISOString(),
  assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application', result: 'passed' }, application));

if (mode === 'enroll') {
  const { draft, snapshot } = await discover(routing.primaryGroup);
  assert.equal(draft.edges.length, 1);
  const [edge] = draft.edges;
  const outcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application',
    signer: evidenceKeyId(scope.trust.evidenceKeys[1]) };
  const workflow = await request('confirm', { snapshot, requiredPaths: [edge.id], successCriterion: 'Checkout order recorded',
    maxAgeSeconds: 900, outcomes: { [edge.id]: outcome } });
  const policy = hash('checkout upgrade policy');
  await request('monitor', { version: workflow.version, policy });
  write('workflow-binding.json', { targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version,
    path: edge.id, policy, lane: 'live' });
} else if (mode === 'refresh-owner') {
  await discover(routing.successorGroup);
  const report = await request('health-export');
  verifyTrustExport(report, 'workflow-health', scope);
  const { payload } = openSignedEnvelope(report, 'workflow-health', [scope.coordinator]);
  assert.equal(payload.version, binding.version);
  assert.equal(payload.policy, binding.policy);
  const path = payload.paths.find(item => item.path.id === binding.path);
  assert.equal(path.owner.id, routing.successorGroup);
  assert.equal(path.ownerSource, 'path');
  write('workflow-new-owner.json', report);
} else if (mode === 'open') {
  await observe(false);
  await delay(5);
  await observe(false);
  const health = verifyTrustExport(await request('health-export'), 'workflow-health', scope);
  assert.equal(health.incident?.open, true);
  await request('incident', { incident: health.incident.id, request: randomUUID(), type: 'acknowledged', note: '' });
  await request('incident', { incident: health.incident.id, request: randomUUID(), type: 'mitigation', note: 'Verified the checkout gateway repair.' });
  write('workflow-before.json', await exportIncident(health.incident.id));
} else if (mode === 'reassign') {
  const { payload } = openSignedEnvelope(read('workflow-before.json'), 'trust-incident', [scope.coordinator]);
  await request('incident', { incident: payload.id, request: randomUUID(), type: 'reassigned',
    note: 'Hand off the repair to Checkout support.', group: routing.primaryGroup, previousAssignment: null });
} else if (mode === 'baseline-incident-window') {
  const operationSha256 = hash(randomUUID());
  await observe(true, operationSha256);
  await acknowledgeOrder(operationSha256);
  const health = await request('health-export');
  verifyTrustExport(health, 'workflow-health', scope);
  const { payload: checkpoint } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
  assert.equal(checkpoint.state, 'healthy');
  assert.ok(!checkpoint.incident?.open);
  const window = await request('incident-window?' + new URLSearchParams({
    ...pilotBaselineWindowRange(checkpoint), includeCarryIn: 'true', includeCheckpoints: 'true',
  }));
  verifyPilotBaselineIncidentWindow(window, checkpoint, scope);
  write('workflow-baseline-incident-window.json', { health, window });
} else if (mode === 'incident-window') {
  const health = await request('health-export');
  verifyTrustExport(health, 'workflow-health', scope);
  const { payload: checkpoint } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
  const report = await request('incident-window?' + new URLSearchParams({
    from: checkpoint.since, to: checkpoint.at, includeCarryIn: 'true', includeCheckpoints: 'true',
  }));
  const window = verifyTrustExport(report, 'workflow-incident-window', scope);
  assert.equal(window.to, checkpoint.at);
  assert.equal(window.includesCheckpoints, true);
  assert.equal(window.includesEarlierSessions, true);
  write('workflow-incident-window.json', report);
} else if (mode === 'cbom-evidence') {
  const endpoint = 'https://localhost:' + port + '/api/v1/trust-settings/' + scope.selected.targetId;
  const query = new URLSearchParams({ format: 'evidence', workflow: workflowId });
  const cbom = await requestAt('/cbom?' + query, undefined, endpoint);
  write('workflow-cbom-evidence.json', cbom);
  const coverage = verifyWorkflowCbomEvidence(cbom, scope);
  const certificate = coverage.pairs.find(pair => pair.path === binding.path)?.certificateSha256;
  const graphQuery = new URLSearchParams({ workflow: workflowId });
  const graph = await requestAt('/graph?' + graphQuery, undefined, endpoint);
  const subject = graph.nodes.find(node => node.kind === 'certificate' && node.ref === certificate);
  assert.ok(subject, 'The installed graph must retain the observed certificate');
  const { evidence } = await requestAt('/graph-impact?' + graphQuery,
    { revision: graph.revision, direction: 'consumers', subject: subject.id, action: 'rotate' }, endpoint);
  write('workflow-certificate-impact.json', evidence);
} else {
  const { payload } = openSignedEnvelope(read('workflow-before.json'), 'trust-incident', [scope.coordinator]);
  write('workflow-after.json', await exportIncident(payload.id));
  const operationSha256 = hash({ incident: payload.id, operation: 'checkout order recorded' });
  await observe(true, operationSha256);
  const pending = await request('health-export');
  assert.deepEqual(verifyTrustExport(pending, 'workflow-health', scope).incident, { id: payload.id, open: true });
  write('workflow-pending.json', pending);
  write('workflow-pending-incident.json', await exportIncident(payload.id));
  await acknowledgeOrder(operationSha256);
  write('workflow-recovered.json', await exportIncident(payload.id));
}
