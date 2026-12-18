import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createServer } from 'node:https';
import { digest, seal } from '../../src/operator-evidence.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { incidentBackupRouteId, incidentDestinationFingerprint } from '../../src/trust-notification-status.mjs';

const [jwksFile, certificateFile, serverKeyFile, receiptKeyFile, port = '8443', ...extra] = process.argv.slice(2);
assert.ok(jwksFile && certificateFile && serverKeyFile && receiptKeyFile && !extra.length, 'Supply the test receiver files');
const sourceRevision = process.env.TRUSTSPAN_ROUTING_SOURCE;
const receiverPod = process.env.TRUSTSPAN_RECEIVER_POD;
if (sourceRevision) {
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  assert.match(receiverPod, /^[a-f0-9-]{36}$/);
}
const receiptKey = readFileSync(receiptKeyFile);
const serverCertificate = readFileSync(certificateFile);
const tlsCertificateSha256 = digest(new X509Certificate(serverCertificate).raw);
const identityStage = process.env.TRUSTSPAN_IDENTITY_STAGE ?? 'initial';
assert.ok(['initial', 'overlap', 'retired'].includes(identityStage));
const jwks = readFileSync(identityStage === 'initial' ? jwksFile : join(dirname(jwksFile), 'jwks-' + identityStage + '.json'));
const routing = JSON.parse(readFileSync(new URL('./staging-incident-routing.v1.json', import.meta.url), 'utf8'));
const accepted = new Set();
const signedAcceptances = new Map();
const deferred = new Set();
const ownershipReports = new Set();
const reassigned = new Set();
let primaryIncident;
let ownershipChanged = false;

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    assert.ok(size <= 64 * 1024, 'Fixture request exceeds its size limit');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function json(response, data) {
  response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(data));
}

createServer({ cert: serverCertificate, key: readFileSync(serverKeyFile) }, async (request, response) => {
  if (request.method === 'GET' && request.url === '/jwks.json') {
    response.writeHead(200, { 'content-type': 'application/json' }).end(jwks);
    return;
  }
  const url = new URL(request.url, 'https://fixture.invalid');
  const backup = url.pathname === '/incident-backup';
  const successor = url.pathname === '/incident-on-call';
  const webhookAdvisory = url.pathname === '/webhook-advisory';
  const connector = url.pathname === '/platform/storage/query/v1/query:execute' || url.pathname.startsWith('/api/now/table/');
  if (!sourceRevision || (!connector && (request.method !== 'POST' || (!backup && !successor && !webhookAdvisory && url.pathname !== '/incident-notifications')))) {
    response.writeHead(404).end();
    return;
  }
  try {
    if (connector) {
      assert.equal(request.headers.authorization, 'Bearer fixture-only');
      if (url.pathname === '/platform/storage/query/v1/query:execute') {
        assert.equal(request.method, 'POST');
        const { query } = await readBody(request);
        assert.ok(['fixture-topology', 'fixture-traces'].includes(query));
        const records = query === 'fixture-traces' ? [{ trace: 'checkout', span: 'entry', entity: routing.entity,
          name: 'Checkout gateway', at: new Date().toISOString() }] : [];
        return json(response, { state: 'SUCCEEDED', result: { records } });
      }
      assert.equal(request.method, 'GET');
      const query = url.searchParams.get('sysparm_query');
      if (url.pathname === '/api/now/table/cmdb_rel_ci') {
        assert.equal(query, `parentIN${routing.ci}^childIN${routing.ci}^ORDERBYsys_id`);
        return json(response, { result: [] });
      }
      assert.equal(url.pathname, '/api/now/table/cmdb_ci_service');
      assert.equal(query, `sys_idIN${routing.ci}^ORDERBYsys_id`);
      const supportGroup = ownershipChanged ? routing.successorGroup : routing.primaryGroup;
      if (!ownershipReports.has(supportGroup)) {
        ownershipReports.add(supportGroup);
        console.log(JSON.stringify(seal({ schemaVersion: 1, kind: 'staging-servicenow-ownership', sourceRevision, receiverPod,
          provider: 'servicenow-fixture', target: 'fixture', ci: routing.ci, entity: routing.entity, supportGroup,
          at: new Date().toISOString() }, receiptKey)));
      }
      return json(response, { result: [{ sys_id: routing.ci, name: 'Checkout gateway', correlation_id: routing.entity,
        owned_by: { value: routing.owner, display_value: 'Checkout owner' },
        support_group: { value: supportGroup, display_value: ownershipChanged ? 'Checkout on-call' : 'Checkout support' } }] });
    }
    const event = await readBody(request);
    assert.equal(event.target, 'fixture');
    if (webhookAdvisory) {
      assert.equal(event.workflow, 'partner-webhook');
      if (event.kind !== 'trust-risk-recommendation') return response.writeHead(204).end();
      assert.equal(event.advisory.id, 'staging-webhook-ed25519');
      const route = 'stage-webhook-owner';
      const group = 'checkout-support';
      assert.deepEqual(event.recipients, [group]);
      assert.match(event.id, sha256);
      const deliveryId = hash({ event: event.id, destination: 'webhook:' + route });
      assert.equal(request.headers['idempotency-key'], deliveryId);
      if (!accepted.has(deliveryId)) {
        const endpointSha256 = incidentDestinationFingerprint('https://' + request.headers.host + request.url);
        console.log(JSON.stringify(seal({ schemaVersion: 1, kind: 'staging-webhook-advisory-acceptance', sourceRevision, receiverPod,
          target: event.target, workflow: event.workflow, notification: event.id, advisorySha256: hash(event.advisory),
          workflowRevision: event.workflowRevision, policy: event.policy, route, group, endpointSha256, deliveryId,
          at: new Date().toISOString() }, receiptKey)));
        accepted.add(deliveryId);
      }
      return response.writeHead(204).end();
    }
    assert.equal(event.workflow, 'checkout');
    if (event.kind === 'trust-risk-recommendation') {
      assert.ok(successor && ownershipChanged);
      assert.deepEqual(event.recipients, [routing.successorGroup]);
      assert.equal(event.advisory.id, 'staging-ec-leaf');
      assert.match(event.id, sha256);
      const deliveryId = hash({ event: event.id, destination: 'webhook:stage-on-call' });
      assert.equal(request.headers['idempotency-key'], deliveryId);
      if (accepted.has(deliveryId)) return response.writeHead(204).end();
      const status = deferred.has(deliveryId) ? 204 : 503;
      if (status === 204) accepted.add(deliveryId);
      else deferred.add(deliveryId);
      const endpointSha256 = incidentDestinationFingerprint('https://' + request.headers.host + request.url);
      console.log(JSON.stringify(seal({ schemaVersion: 1, kind: 'staging-advisory-dispatch-receipt', sourceRevision, receiverPod,
        target: event.target, workflow: event.workflow, notification: event.id, advisorySha256: hash(event.advisory),
        workflowRevision: event.workflowRevision, policy: event.policy, monitoringSince: event.monitoringSince,
        route: 'stage-on-call', group: routing.successorGroup, endpointSha256, tlsCertificateSha256, deliveryId,
        httpStatus: status, at: new Date().toISOString() }, receiptKey)));
      return response.writeHead(status).end();
    }
    assert.ok(['trust-incident-opened', 'trust-incident-updated', 'trust-incident-recovered', 'trust-incident-reassigned'].includes(event.kind));
    assert.match(event.id, sha256);
    assert.ok(Number.isSafeInteger(event.noticeSequence) && event.noticeSequence > 0);
    assert.equal(request.headers['x-trustspan-incident'], event.id);
    assert.equal(request.headers['x-trustspan-incident-sequence'], String(event.noticeSequence));
    if (event.kind === 'trust-incident-updated') {
      assert.match(request.headers['idempotency-key'], sha256);
      return response.writeHead(204).end();
    }
    const handoff = event.kind === 'trust-incident-reassigned';
    const handoffRecovery = event.kind === 'trust-incident-recovered' && reassigned.has(event.id);
    const groups = handoffRecovery ? [routing.primaryGroup, routing.successorGroup] : [successor ? routing.successorGroup : routing.primaryGroup];
    assert.deepEqual(event.recipients, groups);
    if (handoff) {
      assert.ok(ownershipChanged && !backup && !successor && event.assignment?.group.id === routing.primaryGroup);
      reassigned.add(event.id);
    } else if (handoffRecovery) assert.ok(!backup);
    else if (successor) assert.ok(ownershipChanged, 'ServiceNow must change ownership before the successor receives the incident');
    else if (!backup) primaryIncident ??= event.id;
    else assert.ok(primaryIncident && event.id !== primaryIncident, 'The first staged incident must use the primary route');
    const notificationSha256 = hash(event);
    const route = successor ? 'stage-on-call' : backup ? 'stage-backup' : 'stage-support';
    const destination = backup ? incidentBackupRouteId('webhook', route) : 'webhook:' + route;
    const deliveryId = hash({ event: notificationSha256, destination });
    assert.equal(request.headers['idempotency-key'], deliveryId, 'Notification ID differs from the configured route');
    const receipt = { schemaVersion: 1, sourceRevision, receiverPod, target: event.target, workflow: event.workflow,
      incident: event.id, notice: event.kind, noticeSequence: event.noticeSequence, notificationSha256, deliveryId, at: new Date().toISOString() };
    if ((!backup && !successor && event.id !== primaryIncident && !handoff && !handoffRecovery) ||
        (backup && event.kind === 'trust-incident-opened' && !deferred.has(deliveryId))) {
      if (backup) deferred.add(deliveryId);
      console.log(JSON.stringify(seal({ ...receipt, kind: 'staging-incident-rejection', route, httpStatus: 503 }, receiptKey)));
      response.writeHead(503).end();
      return;
    }
    const encodedContext = request.headers['x-trustspan-receipt-context'];
    if (encodedContext && !signedAcceptances.has(deliveryId)) {
      const context = JSON.parse(Buffer.from(encodedContext, 'base64url').toString());
      assert.match(context.targetSha256, sha256);
      assert.deepEqual(context, { schemaVersion: 1, kind: 'trust-webhook-acceptance', targetSha256: context.targetSha256,
        notificationSha256, deliveryId, endpointSha256: incidentDestinationFingerprint('https://' + request.headers.host + request.url) });
      const envelope = seal({ ...context, receivedAt: receipt.at }, receiptKey);
      signedAcceptances.set(deliveryId, Buffer.from(JSON.stringify(envelope)).toString('base64url'));
    }
    if (!accepted.has(deliveryId)) {
      accepted.add(deliveryId);
      console.log(JSON.stringify(seal({ ...receipt, kind: 'staging-incident-acceptance' }, receiptKey)));
    }
    if (backup && event.kind === 'trust-incident-recovered') ownershipChanged = true;
    response.writeHead(204, signedAcceptances.has(deliveryId) ? { 'x-trustspan-receipt': signedAcceptances.get(deliveryId) } : {}).end();
  } catch {
    response.writeHead(400).end();
  }
}).listen(Number(port), '0.0.0.0');
