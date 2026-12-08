import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { seal } from '../../src/operator-evidence.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { incidentBackupRouteId } from '../../src/trust-notification-status.mjs';

const [jwksFile, certificateFile, serverKeyFile, receiptKeyFile, port = '8443', ...extra] = process.argv.slice(2);
assert.ok(jwksFile && certificateFile && serverKeyFile && receiptKeyFile && !extra.length, 'Supply the test receiver files');
const sourceRevision = process.env.TRUSTSPAN_ROUTING_SOURCE;
const receiverPod = process.env.TRUSTSPAN_RECEIVER_POD;
if (sourceRevision) {
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  assert.match(receiverPod, /^[a-f0-9-]{36}$/);
}
const receiptKey = readFileSync(receiptKeyFile);
const jwks = readFileSync(jwksFile);
const accepted = new Set();
const deferred = new Set();
let primaryIncident;

createServer({ cert: readFileSync(certificateFile), key: readFileSync(serverKeyFile) }, async (request, response) => {
  if (request.method === 'GET' && request.url === '/jwks.json') {
    response.writeHead(200, { 'content-type': 'application/json' }).end(jwks);
    return;
  }
  const backup = request.url === '/incident-backup';
  if (!sourceRevision || request.method !== 'POST' || (!backup && request.url !== '/incident-notifications')) {
    response.writeHead(404).end();
    return;
  }
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of request) {
      size += chunk.length;
      assert.ok(size <= 64 * 1024, 'Fixture notification exceeds its size limit');
      chunks.push(chunk);
    }
    const event = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    assert.equal(event.target, 'fixture');
    assert.equal(event.workflow, 'checkout');
    assert.ok(['trust-incident-opened', 'trust-incident-recovered'].includes(event.kind));
    assert.match(event.id, sha256);
    if (!backup) primaryIncident ??= event.id;
    else assert.ok(primaryIncident && event.id !== primaryIncident, 'The first staged incident must use the primary route');
    const notificationSha256 = hash(event);
    const route = backup ? 'stage-backup' : 'stage-support';
    const destination = backup ? incidentBackupRouteId('webhook', route) : 'webhook:' + route;
    const deliveryId = hash({ event: notificationSha256, destination });
    assert.equal(request.headers['idempotency-key'], deliveryId, 'Notification ID differs from the configured route');
    const receipt = { schemaVersion: 1, sourceRevision, receiverPod, target: event.target, workflow: event.workflow,
      incident: event.id, notice: event.kind, notificationSha256, deliveryId, at: new Date().toISOString() };
    if ((!backup && event.id !== primaryIncident) || (backup && event.kind === 'trust-incident-opened' && !deferred.has(deliveryId))) {
      if (backup) deferred.add(deliveryId);
      console.log(JSON.stringify(seal({ ...receipt, kind: 'staging-incident-rejection', route, httpStatus: 503 }, receiptKey)));
      response.writeHead(503).end();
      return;
    }
    if (!accepted.has(deliveryId)) {
      accepted.add(deliveryId);
      console.log(JSON.stringify(seal({ ...receipt, kind: 'staging-incident-acceptance' }, receiptKey)));
    }
    response.writeHead(204).end();
  } catch {
    response.writeHead(400).end();
  }
}).listen(Number(port), '0.0.0.0');
