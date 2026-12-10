import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { accessSessionKind } from '../src/release-identity.mjs';
import { captureWorkflowCbom, inventoryCbom, webhookSignatureProperty } from '../src/trust-cbom.mjs';
import { verifyWorkflowCbomEvidence } from '../src/trust-cbom-coverage.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { TrustGraph } from '../src/trust-graph.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';
import { createSignedWebhookVerifier } from '../src/trust-webhook-verifier.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const pem = key => key.export({ type: 'spki', format: 'pem' });
const [coordinator, operator, observer, gateway, runtime, ledger, predecessor, active] = Array.from({ length: 8 }, key);
const workflow = 'partner-webhook';
const endpointId = 'ep_checkout';
const issuerSha256 = hash('fixture-order-publisher');
const audienceSha256 = hash(endpointId);
const retiredCredentialSha256 = evidenceKeyId(predecessor.publicKey);
const activeCredentialSha256 = evidenceKeyId(active.publicKey);
const policy = hash('Fixture webhook retirement policy');
const telemetrySource = 'webhook-gateway-runtime';
const manifest = { schemaVersion: 1, environment: 'stage', targetId: workflow, topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: policy };
const stage = process.env.TRUSTSPAN_WEBHOOK_STAGING_STATE;
const read = name => readFileSync(join(stage, name), 'utf8');
const verification = stage ? JSON.parse(read('config.json')).targets[0].verification : { manifest, mode: 'report', deploymentBinding: null,
  coordinatorKey: pem(coordinator.publicKey),
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: target(manifest).targetSha256,
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60, approvalKeys: [pem(operator.publicKey)],
    evidenceKeys: [observer, gateway, runtime, ledger].map(item => pem(item.publicKey)) } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const io = mkdtempSync(join(tmpdir(), 'trustspan-webhook-'));
const appPath = join(io, 'inbox.sqlite');
const db = stage ? null : new DatabaseSync(':memory:');
let inbox = new DatabaseSync(appPath);
let server;
// Leave room to replay an expired observation at a past cutoff without waiting during the fixture.
let clock = stage ? Date.now() : Date.now() - 80_000;
let inboxUnavailable = false;
let delayedDecision;
const targetId = scope.selected.targetId;
const observerKey = stage ? read('observer-signing.key') : observer.privateKey;
const decisionKey = stage ? read('webhook-verifier.key') : gateway.privateKey;
const runtimeKey = stage ? read('webhook-telemetry.key') : runtime.privateKey;
const ledgerKey = stage ? read('application-signing.key') : ledger.privateKey;
const tokens = stage && Object.fromEntries(['operator', 'reviewer', 'collector'].map(role => [role, read('fixture-' + role + '.token')]));
const stageBase = '/trust-workflows/' + targetId;
async function requestStage(role, route, input) {
  const response = await fetch('https://localhost:28796/api/v1' + route, {
    headers: { authorization: 'Bearer ' + tokens[role], ...(input && { 'content-type': 'application/json' }) },
    ...(input && { method: 'POST', body: JSON.stringify(input) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
  });
  const result = await response.json();
  assert.ok(response.ok, result.error ?? route);
  return result;
}
function advance(increment = 1) {
  clock = stage ? Date.now() : clock + increment;
  return clock;
}

try {
  inbox.exec('CREATE TABLE delivery (id TEXT PRIMARY KEY, operation TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL, recorded INTEGER NOT NULL DEFAULT 0)');
  const trust = stage ? null : new TrustOperations(db, new Map([[targetId, scope]]));
  const stageAction = (role, action, input) => requestStage(role, stageBase + '/' + workflow + '/' + action, input);
  const from = { id: 'entry:' + workflow, name: 'Partner webhook' };
  const owner = { id: 'order-ops', name: 'Order operations' };
  const orders = { id: 'orders', name: 'Order inbox', ci: { id: 'order-inbox', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: orders.id }), from, to: orders, sources: ['configured-entry'] };
  const stageWorkflow = stage && JSON.parse(read('webhook-workflow.json'));
  if (stageWorkflow) {
    assert.equal(stageWorkflow.workflow, workflow);
    path.id = stageWorkflow.affected;
  }
  const snapshotHash = stage ? (await requestStage('reviewer', stageBase)).snapshotHash :
    hash(trust.discover(targetId, { workflows: [{ id: workflow, name: 'Partner intake', entry: orders, edges: [path] }],
      services: [orders], unmatched: [] }, clock));
  const graph = !stage && new TrustGraph(trust, { map: () => trust.snapshot(targetId) });
  const lookupImpact = async (input, at = clock) => {
    const query = { scope: 'target', direction: 'consumers', ...input };
    return (stage ? await requestStage('reviewer', '/trust-settings/' + targetId + '/graph-impact', query) :
      graph.report(targetId, null, query, at)).evidence;
  };
  const lookup = webhookSignerSha256 => lookupImpact({ action: 'revoke', webhookSignerSha256 });
  const algorithmLookup = (algorithm = 'ED25519', at) =>
    lookupImpact({ action: 'change-policy', algorithmRef: 'webhook-signature:' + algorithm }, at);
  const workflowCbom = (at = clock) => stage ?
    requestStage('reviewer', '/trust-settings/' + targetId + '/cbom?format=evidence&workflow=' + workflow) :
    captureWorkflowCbom(trust, targetId, workflow,
      inventoryCbom(trust, null, targetId, at, undefined, [], true, { workflowId: workflow }), at);
  const decision = { profile: 'signed-webhook', action: 'receive-order', source: 'order-webhook-verifier', signer: evidenceKeyId(decisionKey),
    issuerSha256, audienceSha256, retiredCredentialSha256 };
  const outcome = { assertion: 'order-recorded', source: 'order-inbox', provenance: 'application' };
  const enrollment = { snapshot: snapshotHash, requiredPaths: [path.id],
    successCriterion: 'Record the authorized order', maxAgeSeconds: 60, decisions: { [path.id]: decision },
    outcomes: { [path.id]: { ...outcome, signer: evidenceKeyId(ledgerKey) } },
    telemetry: [{ source: telemetrySource, path: path.id, vantage: null, profile: 'webhook', signer: evidenceKeyId(runtimeKey),
      heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 0, allowedAlgorithms: ['ed25519'], maxLifetimeSeconds: null }],
  };
  const { version } = stage ? await stageAction('operator', 'confirm', enrollment) :
    trust.confirm(targetId, workflow, 'operator', enrollment, clock);
  if (stage) await stageAction('operator', 'monitor', { version, policy });
  else trust.monitor(targetId, workflow, 'operator', { version, policy }, clock);
  const observe = (action, document) => {
    if (stage) return stageAction(action === 'telemetry' ? 'collector' : 'operator', action, document);
    const method = { check: 'observe', verifier: 'observeDecision', outcome: 'observeOutcome', telemetry: 'observeTelemetry' }[action];
    return trust[method](targetId, workflow, document, clock);
  };
  const base = { targetSha256: scope.selected.targetSha256, workflow, version, path: path.id, policy, lane: 'live' };
  const config = { binding: { ...base, source: decision.source, action: decision.action }, endpointId, issuerSha256, maxSkewSeconds: 120,
    activeKeys: [active.publicKey], retiredKeys: [predecessor.publicKey], telemetrySource };
  const options = { decisionKey, telemetryKey: runtimeKey, now: () => clock,
    acceptDelivery({ deliverySha256, operationSha256, body }) {
      if (inboxUnavailable) throw new Error('Fixture inbox unavailable');
      return inbox.prepare('INSERT INTO delivery (id, operation, payload_sha256) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING')
        .run(deliverySha256, operationSha256, digest(body)).changes === 1 ? 'accepted' : 'duplicate';
    } };
  assert.throws(() => createSignedWebhookVerifier(config, { ...options, telemetryKey: decisionKey }), /must be distinct/);
  const check = createSignedWebhookVerifier(config, options);
  advance();
  await observe('telemetry', check.telemetryHeartbeat());

  // Verify an upstream v2a vector with its published key and exact body bytes.
  const vector = createSignedWebhookVerifier({ ...config, endpointId: 'ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb',
    activeKeys: ['whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w='] },
  { ...options, now: () => 1674087231000, acceptDelivery: () => 'accepted' });
  const vectorResult = await vector({ operationSha256: hash('upstream-vector'), headers: {
    'webhook-id': 'msg_2KWPBgLlAfxdpx2AI54pPJ85f4W', 'webhook-timestamp': '1674087231',
    'webhook-signature': 'v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==',
  }, body: Buffer.from('{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}') });
  assert.equal(vectorResult.authorized, true);

  const certPath = join(io, 'fixture.pem');
  const certKeyPath = join(io, 'fixture.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', certKeyPath, '-out', certPath], { stdio: 'ignore' });
  const ca = readFileSync(certPath);
  server = createServer({ cert: ca, key: readFileSync(certKeyPath) }, async (req, res) => {
    try {
      const parts = [];
      for await (const part of req) parts.push(part);
      const operationSha256 = req.headers['x-trustspan-operation'];
      const result = await check({ headers: req.headers, body: Buffer.concat(parts), operationSha256,
        purpose: req.url === '/retirement' ? 'retirement' : 'operation' });
      let decisionEvidence = result.evidence;
      if (!stage && operationSha256 === hash('before') && result.authorized) {
        // Model an older verifier that accepted the same signed webhook before recording algorithms.
        const { payload } = openSignedEnvelope(result.evidence, 'workflow-verifier', scope.trust.evidenceKeys);
        delete payload.webhookSignatureAlgorithm;
        decisionEvidence = seal(payload, decisionKey);
      }
      if (operationSha256 === hash('recovered') && result.authorized) delayedDecision = decisionEvidence;
      else await observe('verifier', decisionEvidence);
      if (result.telemetry) await observe('telemetry', result.telemetry);
      res.writeHead(result.authorized ? 202 : result.duplicate ? 409 : 403).end();
    } catch (error) {
      res.writeHead(500).end(error.message);
    }
  });
  server.listen(0, 'localhost');
  await once(server, 'listening');

  const body = Buffer.from('{"type":"order.created","data":{"fixture":"private-order-payload"}}');
  const headersFor = ({ id, timestamp, endpoint, keys }) => {
    const signed = createHash('sha256').update(endpoint + '.' + id + '.' + timestamp + '.').update(body).digest();
    return { 'webhook-id': id, 'webhook-timestamp': String(timestamp),
      'webhook-signature': keys.map(key => 'v2a,' + sign(null, signed, key.privateKey).toString('base64')).join(' ') };
  };
  const send = ({ headers, operationSha256, route, payload }) => new Promise((resolve, reject) => {
    const req = request({ hostname: 'localhost', port: server.address().port, method: 'POST', path: route, ca,
      headers: { ...headers, 'x-trustspan-operation': operationSha256, 'content-length': payload.length } }, response => {
      assert.equal(response.socket.authorized, true);
      const identity = digest(response.socket.getPeerCertificate().raw);
      const parts = [];
      response.on('data', part => parts.push(part));
      response.on('error', reject);
      response.on('end', () => resolve({ status: response.statusCode, identity, detail: Buffer.concat(parts).toString() }));
    });
    req.on('error', reject);
    req.end(payload);
  });
  const submit = async (operation, expectedStatus, { id = 'msg_' + operation, keys = [active], endpoint = endpointId, skew = 0,
    route = '/orders', payload = body } = {}) => {
    advance(10);
    const operationSha256 = hash(operation);
    const timestamp = Math.floor(clock / 1000) + skew;
    const response = await send({ headers: headersFor({ id, timestamp, endpoint, keys }), operationSha256, route, payload });
    assert.equal(response.status, expectedStatus, response.detail);
    if (route !== '/retirement') {
      await observe('check', seal({ ...base, schemaVersion: 1, kind: 'workflow-check', operationSha256,
        observedAt: new Date(advance()).toISOString(), identitySha256: response.identity, trust: 'accepted',
        operation: expectedStatus === 202 ? 'passed' : 'failed', detail: 'HTTPS order intake status ' + response.status }, observerKey));
    }
    return operationSha256;
  };
  const acknowledge = (operationSha256, expected) => {
    inbox.prepare('UPDATE delivery SET recorded=1 WHERE operation=? AND payload_sha256=?').run(operationSha256, digest(body));
    const recorded = Boolean(inbox.prepare('SELECT recorded FROM delivery WHERE operation=?').get(operationSha256)?.recorded);
    assert.equal(recorded, expected);
    return observe('outcome', signWorkflowOutcome({ ...base, ...outcome, operationSha256,
      eventSha256: hash({ operationSha256, event: 'ledger' }), observedAt: new Date(advance()).toISOString(),
      result: recorded ? 'passed' : 'failed' }, ledgerKey));
  };
  const health = () => stage ? stageAction('reviewer', 'health-export') : trust.healthReport(targetId, workflow, clock);
  const report = async () => (stage ? await stageAction('reviewer', 'runtime-report?includeWindowReceipts=true') :
    trust.runtimeReport(targetId, workflow, clock, { includeWindowReceipts: true })).evidence;
  const unpackHealth = document => openSignedEnvelope(document, 'workflow-health', [scope.coordinator]).payload;
  const signerLookups = { unobserved: await lookup(activeCredentialSha256) };
  const algorithmLookups = { unobserved: await algorithmLookup() };
  const cbomCheckpoints = { unobserved: await workflowCbom() };
  const baselineOperation = await submit('before', 202, { keys: [predecessor, active] });
  await submit('before', 403, { id: 'msg_retire_initial', keys: [predecessor], route: '/retirement' });
  await acknowledge(baselineOperation, true);
  const baseline = await health();
  assert.equal(unpackHealth(baseline).paths[0].status, 'healthy');
  signerLookups.baseline = await lookup(activeCredentialSha256);

  inbox.close();
  inbox = new DatabaseSync(appPath);
  if (stage) await delay(1100);
  else clock += 2000;
  const replayOperation = await submit('repeat', 409, { id: 'msg_before' });
  await acknowledge(replayOperation, false);
  const wrongEndpoint = await submit('other_endpoint', 403, { endpoint: 'ep_other' });
  await acknowledge(wrongEndpoint, false);
  const changed = await submit('changed_body', 403, { payload: Buffer.concat([body, Buffer.from(' ')]) });
  await acknowledge(changed, false);
  algorithmLookups.denied = await algorithmLookup();
  cbomCheckpoints.denied = await workflowCbom();
  const expired = await submit('expired', 403, { skew: -121 });
  await acknowledge(expired, false);
  const future = await submit('future', 403, { skew: 121 });
  await acknowledge(future, false);
  const retired = await submit('retired', 403, { keys: [predecessor] });
  await acknowledge(retired, false);
  signerLookups.denied = await lookup(retiredCredentialSha256);
  inboxUnavailable = true;
  await submit('inbox_unavailable', 403);
  inboxUnavailable = false;
  signerLookups.inboxUnavailable = await lookup(activeCredentialSha256);
  const degraded = await report();
  const result = verifyTrustExport(degraded, 'trust-runtime-report', scope, new Map(), clock);
  assert.deepEqual(result.operationLinks.filter(link => link.verifierResult === null).map(link => link.operationSha256),
    [hash('inbox_unavailable')]);
  const incidentHealth = unpackHealth(await health());
  const { incident } = incidentHealth;
  assert.ok(incident.open);

  const transitionQuery = { workflow, purpose: 'webhook-signature', lane: 'live', policy,
    selections: { legacy: ['ed448'], successor: ['ed25519'], hybrid: [] }, includeReceipts: true };
  async function measureTransition(from, to) {
    const input = { ...transitionQuery, from, to };
    const response = stage ? await requestStage('reviewer', '/trust-settings/' + targetId + '/transitions', input) :
      transitionReport(trust, targetId, input, clock);
    return response.evidence;
  }
  const initialAttempts = await measureTransition(incidentHealth.since, incidentHealth.at);
  const transitionAt = advance();
  const window = { from: new Date(transitionAt).toISOString(), to: new Date(transitionAt + 12_000).toISOString() };
  const transitionApproval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: stage ? 'owned-staging' : 'fixture',
    workflow, version, policy, monitoringSince: incidentHealth.since, ...window, selections: transitionQuery.selections,
    criteria: { schemaVersion: 3, purpose: transitionQuery.purpose, acceptedSelections: ['ed25519'], minimumAdoptionPercent: 100,
      minimumAttemptsPerCohort: 1, requireLatestAcceptedSelection: true, requireApplicationOutcome: true },
  }, scope, stage ? read('webhook-transition-approver.key') : operator.privateKey, transitionAt);
  if (stage) await delay(2);
  const finalOperation = await submit('recovered', 202);
  const beforeReceipt = await measureTransition(window.from, new Date(advance()).toISOString());
  assert.ok(delayedDecision, 'Expected the accepted receipt from the webhook receiver');
  if (stage) await delay(2);
  advance();
  await observe('verifier', delayedDecision);
  await submit('recovered', 403, { id: 'msg_retire_expired', keys: [predecessor], route: '/retirement', skew: -121 });
  const unverifiedRetirement = await health();
  assert.equal(unpackHealth(unverifiedRetirement).paths[0].decisions[1].status, 'unverified');
  signerLookups.inconclusive = await lookup(retiredCredentialSha256);
  await submit('recovered', 403, { id: 'msg_retire_final', keys: [predecessor], route: '/retirement' });
  const pending = await health();
  assert.equal(unpackHealth(pending).incident.open, true);
  assert.equal(unpackHealth(pending).paths[0].outcome.status, 'missing');
  signerLookups.pendingActive = await lookup(activeCredentialSha256);
  algorithmLookups.pending = await algorithmLookup();
  cbomCheckpoints.pending = await workflowCbom();
  signerLookups.pendingRetired = await lookup(retiredCredentialSha256);
  if (stage) await delay(Math.max(0, Date.parse(window.to) - Date.now() + 1));
  else clock = Math.max(clock, Date.parse(window.to) + 1);
  const signatureTransition = { initialAttempts, beforeReceipt, approval: transitionApproval,
    report: await measureTransition(window.from, window.to), pending: await health() };
  await acknowledge(finalOperation, true);
  signatureTransition.recovered = await health();
  const recovery = stage ? await stageAction('reviewer', 'incident-export?id=' + incident.id) :
    trust.exportIncident(targetId, workflow, incident.id, clock);
  assert.equal(verifyTrustExport(recovery, 'trust-incident', scope, new Map(), clock).recoveryVerified, true);
  assert.equal(inbox.prepare('SELECT COUNT(*) AS count FROM delivery').get().count, 2);
  const recovered = await report();
  signerLookups.recovered = await lookup(activeCredentialSha256);
  signerLookups.absent = await lookup(hash('Unseen webhook signing key'));
  algorithmLookups.recovered = await algorithmLookup();
  cbomCheckpoints.recovered = await workflowCbom();
  algorithmLookups.nonmatch = await algorithmLookup('ED448');
  if (!stage) {
    algorithmLookups.expired = await algorithmLookup('ED25519', clock + 60_001);
    cbomCheckpoints.expired = await workflowCbom(clock + 60_001);
    const { payload: changedReceipt } = openSignedEnvelope(signatureTransition.report, 'trust-transition', [scope.coordinator]);
    const [changedSample] = changedReceipt.cohorts[0].samples;
    changedSample.verifierReceivedAt = new Date(Date.parse(changedSample.verifierReceivedAt) + 1).toISOString();
    const changedReport = seal(changedReceipt, coordinator.privateKey);
    verifyTrustExport(changedReport, 'trust-transition', scope, new Map(), clock);
    assert.throws(() => verifyApprovedTransitionCoverage(changedReport, signatureTransition.recovered, transitionApproval, scope, clock),
      /different receipt times for the same verifier decision/);

    const { payload: omittedReceipt } = openSignedEnvelope(beforeReceipt, 'trust-transition', [scope.coordinator]);
    omittedReceipt.to = changedReceipt.to;
    omittedReceipt.at = changedReceipt.at;
    const omittedReport = seal(omittedReceipt, coordinator.privateKey);
    verifyTrustExport(omittedReport, 'trust-transition', scope, new Map(), clock);
    assert.throws(() => verifyApprovedTransitionCoverage(omittedReport, signatureTransition.recovered, transitionApproval, scope, clock),
      /omitted the verifier decision available for the same probe/);

    const { payload: inventory } = openSignedEnvelope(cbomCheckpoints.recovered.inventory, 'trust-cbom', [scope.coordinator]);
    const property = inventory.bom.services[0].properties.find(item => item.name === webhookSignatureProperty);
    property.value = JSON.stringify({ source: decision.source, status: 'unknown' });
    assert.throws(() => verifyWorkflowCbomEvidence({ ...cbomCheckpoints.recovered, inventory: seal(inventory, coordinator.privateKey) }, scope),
      /CBOM webhook signature differs from the signed workflow decision/);
    const archiveId = 'webhook-archive';
    const archiveOwner = { id: 'archive-support', name: 'Archive support' };
    const archive = { id: 'archive-inbox', name: 'Archive inbox', ci: { id: archiveId, owner: archiveOwner, support: archiveOwner } };
    const caller = { id: 'entry:' + archiveId, name: 'Webhook archive publisher' };
    const archivePath = { id: hash({ from: caller.id, to: archive.id }), from: caller, to: archive, sources: ['configured-entry'] };
    const previous = trust.rawDiscovery(targetId);
    const discovered = trust.discover(targetId, { ...previous, workflows: [...previous.workflows, {
      id: archiveId, name: 'Archive order webhooks', entry: archive, edges: [archivePath],
    }], services: [...previous.services, archive] }, clock);
    const enrolled = trust.confirm(targetId, archiveId, 'operator', { snapshot: hash(discovered), requiredPaths: [archivePath.id],
      successCriterion: 'Archive the order', maxAgeSeconds: 60, decisions: { [archivePath.id]: decision } }, clock);
    trust.monitor(targetId, archiveId, 'operator', { version: enrolled.version, policy }, clock);
    algorithmLookups.sharedVerifier = await algorithmLookup();
    const modified = openSignedEnvelope(signerLookups.pendingActive, 'trust-target-graph-impact', [scope.coordinator]).payload;
    const activeGraph = modified.records[0].graph;
    delete activeGraph.documents[activeGraph.webhookSignerLookup.healthSha256];
    assert.throws(() => verifyTrustExport(seal(modified, coordinator.privateKey), 'trust-target-graph-impact', scope, new Map(), clock),
      /Signed webhook workflow health is missing/);
  }
  assert.ok(!JSON.stringify(openSignedEnvelope(recovered, 'trust-runtime-report', [scope.coordinator]).payload).includes('private-order-payload'));

  let advisoryDispatch;
  if (stage) {
    const risk = '/trust-settings/' + targetId + '/risk-advisories';
    const reviewed = await requestStage('operator', risk + '?operation=review', { id: 'staging-webhook-ed25519',
      title: 'Review checkout webhook signature', source: 'https://staging.example.invalid/webhook-ed25519',
      publishedOn: new Date().toISOString().slice(0, 10), disposition: 'actionable', urgency: 'planned',
      rationale: 'Exercise owner routing from the exact signed webhook recovery operation.',
      selectors: [{ purpose: 'webhook-signature', algorithm: 'ED25519', parameters: [] }],
      action: 'Review the signed webhook algorithm with checkout support.',
      verification: ['Verify the receiver decision on the acknowledged order.'] });
    const notice = await requestStage('operator', risk + '?operation=notify', {
      advisory: reviewed.advisory.id, revision: reviewed.revision, workflow });
    const deadline = Date.now() + 20_000;
    let delivery;
    do {
      const document = await requestStage('reviewer', risk + '?notification=' + notice.id);
      delivery = verifyRiskNotification(document, scope);
      if (delivery.status === 'delivered') {
        advisoryDispatch = { document };
        break;
      }
      await delay(250);
    } while (Date.now() < deadline);
    assert.ok(advisoryDispatch, 'Installed webhook advisory delivery status ' + JSON.stringify({
      status: delivery.status, hold: delivery.delivery.hold?.reason, routes: delivery.delivery.routes,
    }));
  }
  if (process.env.TRUSTSPAN_WEBHOOK_EVIDENCE) {
    const sourceRevision = process.env.GITHUB_SHA ?? 'd'.repeat(40);
    const checkpoints = { schemaVersion: 1, workflow, policy, version, path: path.id, telemetrySource,
      baseline, degraded, unverifiedRetirement, pending, recovery, recovered, signerLookups, algorithmLookups, cbomCheckpoints,
      signatureTransition,
      ...(advisoryDispatch && { advisoryDispatch }) };
    let packet;
    if (stage) {
      const session = await requestStage('reviewer', '/session/evidence?target=' + targetId);
      assert.equal(verifyTrustExport(session, accessSessionKind, scope).coordinatorBuild?.sourceRevision, sourceRevision);
      packet = { verification, session, checkpoints };
    } else {
      const evidence = seal({ ...checkpoints, kind: 'webhook-runtime-recovery', evidenceClass: 'fixture', sourceRevision }, coordinator.privateKey);
      packet = { verification, evidence };
    }
    writeFileSync(process.env.TRUSTSPAN_WEBHOOK_EVIDENCE, JSON.stringify(packet, null, 2) + '\n');
  }
  console.log('Verified HTTPS webhook admission, durable duplicate denial, credential retirement, and signed order recovery.');
} finally {
  if (server?.listening) await new Promise(resolve => server.close(resolve));
  inbox.close();
  db?.close();
  rmSync(io, { recursive: true, force: true });
}
