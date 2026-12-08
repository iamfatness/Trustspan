import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [mode, directory, port = '28789', ...extra] = process.argv.slice(2);
assert.ok(['open', 'recover'].includes(mode) && directory && ['28788', '28789'].includes(port) && !extra.length,
  'Usage: node test/control/workflow-upgrade.mjs open|recover state-directory [port]');
const path = name => join(directory, name);
const read = name => JSON.parse(readFileSync(path(name), 'utf8'));
const write = (name, value) => writeFileSync(path(name), JSON.stringify(value) + '\n');
const { verification } = read('config.json').targets[0];
const scope = verificationScope(verification);
const binding = read('workflow-binding.json');
const observer = readFileSync(path('observer-signing.key'), 'utf8');
const application = readFileSync(path('application-signing.key'), 'utf8');
const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role,
  readFileSync(path('fixture-' + role + '.token'), 'utf8')]));
const base = 'https://localhost:' + port + '/api/v1/trust-workflows/' + scope.selected.targetId + '/' + binding.workflow + '/';
async function request(route, body) {
  const headers = { authorization: 'Bearer ' + tokens[body ? 'operator' : 'reviewer'] };
  const options = body ? { method: 'POST', body: JSON.stringify(body), headers: { ...headers, 'content-type': 'application/json' } } : { headers };
  const res = await fetch(base + route, { ...options, signal: AbortSignal.timeout(10_000) });
  const data = await res.json();
  assert.ok(res.ok, data.error ?? 'Workflow upgrade request failed');
  return data;
}

const exportIncident = id => request('incident-export?id=' + id);
const observe = (passing, operationSha256 = hash(randomUUID())) => request('check', seal({ ...binding, schemaVersion: 1, kind: 'workflow-check',
  operationSha256,
  observedAt: new Date().toISOString(), identitySha256: passing ? hash('checkout certificate') : null,
  trust: passing ? 'accepted' : 'rejected', operation: passing ? 'passed' : 'unverified',
  detail: passing ? 'Checkout gateway accepted the request' : 'Checkout gateway trust check failed' }, observer));

if (mode === 'open') {
  await observe(false);
  await delay(5);
  await observe(false);
  const health = verifyTrustExport(await request('health-export'), 'workflow-health', scope);
  assert.equal(health.incident?.open, true);
  await request('incident', { incident: health.incident.id, request: randomUUID(), type: 'acknowledged', note: '' });
  await request('incident', { incident: health.incident.id, request: randomUUID(), type: 'mitigation', note: 'Verified the checkout gateway repair.' });
  write('workflow-before.json', await exportIncident(health.incident.id));
} else {
  const { payload } = openSignedEnvelope(read('workflow-before.json'), 'trust-incident', [scope.coordinator]);
  write('workflow-after.json', await exportIncident(payload.id));
  const operationSha256 = hash({ incident: payload.id, operation: 'checkout order recorded' });
  await observe(true, operationSha256);
  const pending = await request('health-export');
  assert.deepEqual(verifyTrustExport(pending, 'workflow-health', scope).incident, { id: payload.id, open: true });
  write('workflow-pending.json', pending);
  await request('outcome', signWorkflowOutcome({ ...binding, operationSha256, eventSha256: hash({ operationSha256, source: 'checkout-ledger' }),
    observedAt: new Date().toISOString(), assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application',
    result: 'passed' }, application));
  write('workflow-recovered.json', await exportIncident(payload.id));
}
