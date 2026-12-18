import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer, request as httpsRequest } from 'node:https';
import { createServer as createPortReservation } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { canonicalJSON, digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { readCoordinatorBuild } from '../../src/coordinator-build.mjs';
import { hash } from '../../src/release-state.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { signAdcsInventory } from '../../src/trust-adcs.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { graphPathReviewGaps, traverseGraph } from '../../src/trust-graph.mjs';
import { verifyGraphSourceIngestion, verifyGraphSourceQualification, verifyGraphSourceSubmission } from '../../src/trust-graph-source-review.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { signWorkflowPortfolioReview, verifySignedPortfolioReview } from '../../src/trust-portfolio.mjs';
import { approveTransitionCriteria, verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyIncidentMetrics, verifyRetainedIncidentResponse } from '../../src/trust-incident-metrics.mjs';
import { capturePilot, verifyPilotBaselineInspection, verifyPilotReapproval } from '../../src/trust-pilot-capture.mjs';
import { approvePilotEnrollment, assertPilotApprovedDestinations, verifyPilotReview, verifyPilotReviewBundle } from '../../src/trust-pilot-review.mjs';
import { signPilotReviewReceipt, verifyPilotReviewReceipt } from '../../src/trust-pilot-review-receipt.mjs';
import { incidentBackupRouteId, incidentDestinationFingerprint, isIncidentReceiptNotice } from '../../src/trust-notification-status.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { cbomReference, cbomWorkflowReference } from '../../src/trust-cbom.mjs';
import { signWindowsStores } from '../../src/trust-windows-store.mjs';
import { createSignedWebhookVerifier } from '../../src/trust-webhook-verifier.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import partnerScenario from '../../fixtures/partner-outage.v3.json' with { type: 'json' };

const partnerIngress = partnerScenario.paths.gateway[1];
const dir = mkdtempSync(join(tmpdir(), 'trustspan-connected-'));
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const coordinator = key();
const observer = key();
const internalObserver = key();
const application = key();
const verifier = key();
const telemetrySigner = key();
const graphSourceSigner = key();
const replacementGraphSourceSigner = key();
const grantIssuer = key();
const approver = key();
const partnerReceiver = key();
const partnerReceiptSigner = evidenceKeyId(partnerReceiver.publicKey);
const handoffReceiver = key();
const handoffReceiptSigner = evidenceKeyId(handoffReceiver.publicKey);
const access = randomBytes(32).toString('hex');
const adminAccess = randomBytes(32).toString('hex');
const reviewerAccess = randomBytes(32).toString('hex');
const collectorAccess = randomBytes(32).toString('hex');
const otherOperatorAccess = randomBytes(32).toString('hex');
const otherReviewerAccess = randomBytes(32).toString('hex');
const manifest = { schemaVersion: 1, targetId: 'checkout-stage', environment: 'staging', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('live-checkout-policy') };
const selected = target(manifest);
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256,
    evidenceKeys: [observer.publicKey, internalObserver.publicKey, application.publicKey, verifier.publicKey, telemetrySigner.publicKey,
      graphSourceSigner.publicKey, replacementGraphSourceSigner.publicKey, partnerReceiver.publicKey, handoffReceiver.publicKey],
    approvalKeys: [approver.publicKey],
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
const otherCoordinator = key();
const otherManifest = { ...manifest, targetId: 'isolated-checkout-stage' };
const otherVerification = { ...verification, manifest: otherManifest, coordinatorKey: otherCoordinator.publicKey,
  trust: { ...verification.trust, targetSha256: target(otherManifest).targetSha256 } };
const files = (name, value) => {
  const path = join(dir, name);
  if (value !== undefined) writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value));
  return path;
};
const fixtureCert = name => {
  const cert = files(name + '.pem');
  const privateKey = files(name + '.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', privateKey, '-out', cert],
  { stdio: 'ignore' });
  return { cert, key: readFileSync(privateKey) };
};
const ciId = name => hash(name).slice(0, 32);
const reference = name => ({ value: ciId(name), display_value: name });
const ci = (name, external, group) => ({ sys_id: ciId(name), name, correlation_id: external,
  owned_by: reference(name + ' owner'), support_group: group ? reference(group) : null });
const body = async request => {
  const parts = [];
  for await (const chunk of request) parts.push(chunk);
  return Buffer.concat(parts).toString();
};
const workflowResponse = 'Checkout authorized and settlement queued';
const expectedBodySha256 = createHash('sha256').update(workflowResponse).digest('hex');
const delegatedResponse = 'Settlement verifier received the request';
const delegatedBodySha256 = createHash('sha256').update(delegatedResponse).digest('hex');
const applicationOperations = new Set();
const partnerWorkflowId = partnerScenario.workflow;
const partnerAttempts = new Map();
const partnerPublishers = new Map(['original-partner', 'replacement-partner', 'control-partner'].map(id => [id, key()]));
const partnerIssuer = hash('partner-order-publisher');
const controlIssuer = hash('control-order-publisher');
const partnerEndpoint = 'ep_trading_partner';
const controlEndpoint = 'ep_control_partner';
const partnerDeliveries = new Set();
let partnerRevoked = false;
let acknowledgeOrders = true;
let sampledPartnerTraces = false;
let unavailablePartnerTraces = false;
let extraPartnerPath = false;
let unavailableCmdb = false;
let deniedTopology = false;
let dynatraceAccess = 'dt-access';
const delegatedAttempts = new Map();
const checkoutGrant = { schemaVersion: 1, kind: 'fixture-grant', action: 'settle-order', actorSha256: hash('checkout-agent'),
  principalSha256: hash('checkout-customer'), issuerSha256: evidenceKeyId(grantIssuer.publicKey), audienceSha256: hash('settlement-audience') };
const retiredGrant = seal({ ...checkoutGrant, credentialSha256: hash('fixture-original-grant') }, grantIssuer.privateKey);
const controlGrant = seal({ ...checkoutGrant, credentialSha256: hash('fixture-control-grant') }, grantIssuer.privateKey);
const retiredGrantDigest = hash('fixture-original-grant');
const revokedGrants = new Set();
let paymentsSupport = 'payments operations';
let ambiguousPaymentsCi = false;
let partnerCiOwnerOverride;
let rejectPaymentsNotice = false;
let pendingPartnerRecoveryResponse;
const receipts = [];
const routedReceipts = [];
const teamsReceipts = [];
let revokedIssuerCertificate = false;
const fixtureErrors = [];
let fixture;
let outsider;
let partnerTls;
let child;
let childExit;
let stderr = '';

async function listen(server, host) {
  server.listen(0, host);
  await once(server, 'listening');
  return server.address().port;
}

async function until(description, fn) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (child && child.exitCode !== null) throw new Error('Coordinator exited: ' + stderr);
    const value = await fn();
    if (value) return value;
    await delay(120);
  }
  throw new Error('Timed out waiting for ' + description + (fixtureErrors.length ? ': ' + fixtureErrors.join(', ') : ''));
}

try {
  const trusted = fixtureCert('trusted');
  const issuerCertificate = readFileSync(trusted.cert, 'utf8');
  const issuerSerial = new X509Certificate(issuerCertificate).serialNumber.match(/../g).join(':').toLowerCase();
  const outsidePolicy = fixtureCert('outside-policy');
  const fixtureRequest = async (req, res) => {
    try {
      const url = new URL(req.url, 'https://localhost');
      const send = value => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(value));
      if (url.pathname === '/checkout') {
        if (req.headers['x-trustspan-operation']) applicationOperations.add(req.headers['x-trustspan-operation']);
        return res.end(workflowResponse);
      }
      if (url.pathname === '/partner-orders/gateway') return res.end(workflowResponse);
      if (url.pathname === '/partner-orders/internal') {
        const attempt = partnerAttempts.get(req.headers['x-trustspan-operation']);
        if (attempt?.authorized && acknowledgeOrders) attempt.acknowledged = true;
        return res.end(workflowResponse);
      }
      if (['/partner-orders', '/partner-orders/control'].includes(url.pathname)) {
        const attempt = partnerAttempts.get(req.headers['x-trustspan-operation']);
        assert.ok(attempt, 'Partner order correlation reference was not carried over HTTPS');
        if (req.method === 'GET') {
          assert.ok(attempt.evidence, 'The HTTPS observation must follow the webhook decision');
          return res.end(workflowResponse);
        }
        assert.equal(req.method, 'POST');
        const control = url.pathname.endsWith('/control');
        const permitted = control ? ['control-partner'] : partnerRevoked ? ['replacement-partner'] : ['original-partner', 'replacement-partner'];
        const webhook = createSignedWebhookVerifier({ binding: attempt.binding, endpointId: control ? controlEndpoint : partnerEndpoint,
          issuerSha256: control ? controlIssuer : partnerIssuer, maxSkewSeconds: 120, telemetrySource: 'partner-events',
          activeKeys: permitted.map(id => partnerPublishers.get(id).publicKey),
          retiredKeys: !control && partnerRevoked ? [partnerPublishers.get('original-partner').publicKey] : [],
        }, { decisionKey: verifier.privateKey, telemetryKey: telemetrySigner.privateKey,
          acceptDelivery({ deliverySha256, operationSha256, body: received }) {
            assert.equal(JSON.parse(received).operationSha256, operationSha256);
            if (partnerDeliveries.has(deliverySha256)) return 'duplicate';
            partnerDeliveries.add(deliverySha256);
            return 'accepted';
          } });
        const payload = Buffer.from(await body(req));
        Object.assign(attempt, await webhook({ headers: req.headers, body: payload, operationSha256: req.headers['x-trustspan-operation'] }));
        attempt.acknowledged = attempt.authorized && (control || acknowledgeOrders);
        return res.writeHead(attempt.authorized ? 202 : 403).end();
      }
      if (url.pathname === '/checkout-delegated') {
        const operation = req.headers['x-trustspan-operation'];
        const attempt = delegatedAttempts.get(operation);
        assert.ok(attempt, 'Delegated operation reference was not carried in the HTTPS request');
        const verifyGrant = (document, purpose) => {
          const { payload } = openSignedEnvelope(document, 'fixture-grant', [createPublicKey(grantIssuer.publicKey)]);
          assert.equal(payload.action, checkoutGrant.action);
          assert.equal(payload.audienceSha256, checkoutGrant.audienceSha256);
          assert.equal(payload.actorSha256, checkoutGrant.actorSha256);
          const revoked = revokedGrants.has(payload.credentialSha256);
          const { schemaVersion, kind, ...attributes } = payload;
          return { ...attributes, purpose, result: revoked ? 'denied' : 'accepted', reason: revoked ? 'revoked' : 'authorized',
            observedAt: new Date().toISOString() };
        };
        attempt.observed = [verifyGrant(attempt.presented, 'operation'), verifyGrant(retiredGrant, 'retirement')];
        attempt.settled = attempt.observed[0].result === 'accepted';
        return res.end(delegatedResponse);
      }
      if (['/sso/oauth2/token', '/oauth_token.do'].includes(url.pathname)) {
        assert.equal(req.method, 'POST');
        const input = new URLSearchParams(await body(req));
        assert.equal(input.get('grant_type'), 'client_credentials');
        assert.equal(input.get('client_secret'), 'fixture-only');
        const dynatrace = url.pathname.startsWith('/sso/');
        assert.equal(input.get('client_id'), dynatrace ? 'fixture-dt' : 'fixture-sn');
        return send({ access_token: dynatrace ? dynatraceAccess : 'sn-access' });
      }
      if (url.pathname.endsWith('/query:execute')) {
        assert.equal(req.headers.authorization, 'Bearer ' + dynatraceAccess);
        const { query } = JSON.parse(await body(req));
        return send({ state: 'SUCCEEDED', requestToken: query });
      }
      if (url.pathname.endsWith('/query:poll')) {
        assert.equal(req.headers.authorization, 'Bearer ' + dynatraceAccess);
        const supplied = url.searchParams.get('request-token');
        const selectIngress = 'toSmartscapeId(' + JSON.stringify(partnerIngress) + ')';
        if (supplied.startsWith('smartscapeNodes SERVICE')) {
          assert.equal(supplied, 'smartscapeNodes SERVICE | filter id == ' + selectIngress + ' | fields service = toString(id) | limit 2');
          return send({ state: 'SUCCEEDED', result: { records: [{ service: partnerIngress }] } });
        }
        if (supplied.startsWith('fetch spans, timeframe:')) {
          assert.ok(supplied.endsWith(' | filter dt.smartscape.service == ' + selectIngress + ' | summarize count = count()'));
          return send({ state: 'SUCCEEDED', result: { records: [{ count: 1 }], metadata: { grail: { sampled: true } } } });
        }
        const query = supplied.startsWith('smartscapeEdges monitors') ? 'synthetics' :
          supplied.startsWith('smartscapeEdges') ? 'topology' : supplied.startsWith('fetch spans') ? 'traces' : supplied;
        if (query === 'synthetics') {
          assert.ok(['SERVICE-checkout', partnerIngress].some(entity => supplied.includes('toString(target_id) == ' + JSON.stringify(entity))));
          assert.match(supplied, /getNodeField\(source_id, "deleted"\) == false/);
        }
        const at = new Date().toISOString();
        const tables = {
          synthetics: [
            { id: 'HTTP_MONITOR-0123456789ABCDEF', entity: 'SERVICE-checkout', name: 'Checkout synthetic journey', enabled: true },
            { id: 'HTTP_MONITOR-FEDCBA9876543210', entity: 'SERVICE-checkout', name: 'Disabled checkout monitor', enabled: false },
            { id: 'HTTP_MONITOR-0123456789FEDCBA', entity: 'SERVICE-payments', name: 'Out-of-scope monitor', enabled: true },
          ],
          topology: [{ from: 'SERVICE-checkout', to: 'SERVICE-payments', fromName: 'Checkout gateway', toName: 'Payments API' }],
          traces: [{ trace: 'request-1', span: 'checkout-span', entity: 'SERVICE-checkout', route: '/checkout', at },
            { trace: 'request-1', span: 'payments-span', parent: 'checkout-span', entity: 'SERVICE-payments', at }],
        };
        tables.topology.push({ from: partnerIngress, to: 'SERVICE-partner', fromName: 'Order intake', toName: 'Trading partner' },
          { from: partnerIngress, to: 'SERVICE-control-partner', fromName: 'Order intake', toName: 'Control partner' },
          { from: 'SERVICE-partner', to: 'SERVICE-order-intake', fromName: 'Trading partner', toName: 'Internal order acknowledgment' });
        if (extraPartnerPath) tables.topology.push({ from: 'SERVICE-partner', to: 'SERVICE-late-partner-receipt',
          fromName: 'Trading partner', toName: 'Late receipt archive' });
        tables.traces.push({ trace: 'partner-order', span: 'order-gateway', entity: partnerIngress, route: '/partner-orders', at },
          { trace: 'partner-order', span: 'control-partner', parent: 'order-gateway', entity: 'SERVICE-control-partner', at },
          { trace: 'partner-order', span: 'receipt-archive', parent: 'control-partner', entity: 'SERVICE-receipt-archive', at });
        assert.ok(Object.hasOwn(tables, query));
        const partnerTrace = query === 'traces' && supplied.includes(partnerIngress);
        if (deniedTopology && query === 'topology') return res.writeHead(403).end('Fixture scoped topology denied');
        if (unavailablePartnerTraces && partnerTrace) return res.writeHead(503).end('Fixture trace endpoint unavailable');
        const sampled = sampledPartnerTraces && partnerTrace;
        return send({ state: 'SUCCEEDED', result: { records: tables[query],
          ...(sampled && { metadata: { grail: { sampled: true } } }) } });
      }
      if (url.pathname.startsWith('/api/now/table/')) {
        assert.equal(req.headers.authorization, 'Bearer sn-access');
        if (unavailableCmdb) return res.writeHead(503).end('Fixture CMDB endpoint unavailable');
        const records = url.pathname.endsWith('/cmdb_rel_ci') ?
          [{ parent: reference('payments'), child: reference('settlement'), type: reference('depends') },
            { parent: reference('order-gateway'), child: reference('control-partner'), type: reference('depends') }] :
          [ci('checkout', 'SERVICE-checkout', 'checkout operations'),
            ci('payments', 'SERVICE-payments', paymentsSupport), ci('settlement', ambiguousPaymentsCi ? 'SERVICE-payments' : '', 'settlement operations'),
            ci('order-gateway', partnerIngress, 'order operations'), { ...ci('trading-partner', 'SERVICE-partner', 'partner on-call'),
              ...(partnerCiOwnerOverride && { owned_by: reference(partnerCiOwnerOverride) }) },
            ci('control-partner', 'SERVICE-control-partner', 'control on-call'), ci('order-intake', 'SERVICE-order-intake', 'order operations')];
        return send({ result: records });
      }
      if (url.pathname === '/incident') {
        assert.equal(req.method, 'POST');
        assert.equal(req.headers.authorization, 'Bearer fixture-webhook');
        assert.match(req.headers['idempotency-key'], /^[a-f0-9]{64}$/);
        receipts.push(JSON.parse(await body(req)));
        return res.writeHead(204).end();
      }
      if (url.pathname.startsWith('/route/')) {
        assert.equal(req.method, 'POST');
        assert.match(req.headers['idempotency-key'], /^[a-f0-9]{64}$/);
        const route = url.pathname.slice('/route/'.length);
        const event = JSON.parse(await body(req));
        routedReceipts.push({ route, event });
        if (['partner-on-call', 'order-operations'].includes(route) && isIncidentReceiptNotice(event.kind)) {
          if (route === 'partner-on-call' && event.kind === 'trust-incident-recovered') await pendingPartnerRecoveryResponse;
          const context = JSON.parse(Buffer.from(req.headers['x-trustspan-receipt-context'], 'base64url').toString());
          const { incidentUrl, ...notice } = event;
          assert.deepEqual(context, { schemaVersion: 1, kind: 'trust-webhook-acceptance', targetSha256: selected.targetSha256,
            notificationSha256: hash(notice), deliveryId: req.headers['idempotency-key'],
            endpointSha256: incidentDestinationFingerprint(new URL(req.url, origin)) });
          const receiver = route === 'order-operations' ? handoffReceiver : partnerReceiver;
          const receipt = seal({ ...context, receivedAt: new Date().toISOString() }, receiver.privateKey);
          return res.writeHead(204, { 'x-trustspan-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64url') }).end();
        }
        return res.writeHead(rejectPaymentsNotice && url.pathname === '/route/payments-on-call' ? 503 : 204).end();
      }
      if (url.pathname === '/teams') {
        teamsReceipts.push(JSON.parse(await body(req)));
        return res.writeHead(202).end();
      }
      if (url.pathname.startsWith('/v1/test-pki/')) {
        assert.equal(req.headers['x-vault-token'], 'fixture-vault');
        assert.equal(req.method, 'GET');
        if (url.pathname.endsWith('/certs')) {
          assert.equal(url.searchParams.get('list'), 'true');
          return send({ data: { keys: [issuerSerial] } });
        }
        assert.ok(url.pathname.endsWith('/cert/' + encodeURIComponent(issuerSerial)));
        return send({ data: { certificate: issuerCertificate, revocation_time: revokedIssuerCertificate ? Math.floor(Date.now() / 1000) : 0,
          revocation_reason: revokedIssuerCertificate ? 1 : 0 } });
      }
      res.writeHead(404).end();
    } catch (error) {
      fixtureErrors.push(error.message);
      res.writeHead(500).end();
    }
  };
  const trustedTls = { cert: readFileSync(trusted.cert), key: trusted.key };
  fixture = createServer(trustedTls, fixtureRequest);
  partnerTls = createServer(trustedTls, fixtureRequest);
  outsider = createServer({ cert: readFileSync(outsidePolicy.cert), key: outsidePolicy.key }, (_, res) => res.end(workflowResponse));
  const origin = 'https://localhost:' + await listen(fixture, 'localhost');
  const badOrigin = 'https://localhost:' + await listen(outsider, 'localhost');
  const partnerOrigin = 'https://localhost:' + await listen(partnerTls, 'localhost');
  const reservation = createPortReservation();
  const port = await listen(reservation, '127.0.0.1');
  await new Promise(resolve => reservation.close(resolve));
  const base = 'http://127.0.0.1:' + port;
  const config = files('coordinator.json', { schemaVersion: 1, targets: [
    { verification, argo: null, coordinatorKeyPath: files('coordinator.pem', coordinator.privateKey) },
    { verification: otherVerification, argo: null, coordinatorKeyPath: files('isolated-coordinator.pem', otherCoordinator.privateKey) },
  ], principals: [
    { id: 'operator', role: 'operator', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(access) },
    { id: 'admin', role: 'admin', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(adminAccess) },
    { id: 'reviewer', role: 'reviewer', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(reviewerAccess) },
    { id: 'collector', role: 'collector', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(collectorAccess) },
    { id: 'isolated-operator', role: 'operator', targets: [otherManifest.targetId], approvalKeyId: null,
      tokenSha256: digest(otherOperatorAccess) },
    { id: 'isolated-reviewer', role: 'reviewer', targets: [otherManifest.targetId], approvalKeyId: null,
      tokenSha256: digest(otherReviewerAccess) },
  ] });
  const checkoutEntry = { id: 'checkout', name: 'Checkout', entity: 'SERVICE-checkout', route: '/checkout' };
  const discoveryConfig = {
    dynatrace: { origin, topologyQuery: 'topology', traceQuery: 'traces',
      oauth: { origin, clientIdEnv: 'FIXTURE_DT_ID', clientSecretEnv: 'FIXTURE_SECRET' } },
    serviceNow: { origin, ciIds: ['checkout', 'payments', 'settlement'].map(ciId),
      oauth: { clientIdEnv: 'FIXTURE_SN_ID', clientSecretEnv: 'FIXTURE_SECRET' } },
  };
  const integrations = files('integrations.json', { schemaVersion: 1, targets: {
    [manifest.targetId]: { ...discoveryConfig, entries: [checkoutEntry], notifications: {
      webhook: { url: origin + '/incident', tokenEnv: 'FIXTURE_WEBHOOK_TOKEN' },
      routes: [['payments-operations', 'payments operations'], ['payments-on-call', 'payments on-call'],
        ['checkout-operations', 'checkout operations']]
        .map(([id, group]) => ({ id, group: ciId(group), type: 'webhook', url: origin + '/route/' + id }))
        .concat({ id: 'incident-backup', backup: true, type: 'webhook', url: origin + '/route/incident-backup' }),
    } },
    [otherManifest.targetId]: {
      ...discoveryConfig, entries: [{ ...checkoutEntry, name: 'Isolated checkout' }],
      notifications: { webhook: { url: origin + '/route/isolated-checkout' } },
    },
  } });
  const coordinatorOptions = {
    windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, TRUSTSPAN_INTEGRATIONS_CONFIG: integrations, TRUSTSPAN_PORT: String(port),
      TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '', NODE_EXTRA_CA_CERTS: trusted.cert,
      TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: randomBytes(32).toString('hex'), TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS: origin,
      FIXTURE_DT_ID: 'fixture-dt', FIXTURE_SN_ID: 'fixture-sn', FIXTURE_SECRET: 'fixture-only', FIXTURE_WEBHOOK_TOKEN: 'fixture-webhook' },
  };
  async function startCoordinator(storageKey = coordinatorOptions.env.TRUSTSPAN_INTEGRATIONS_STORAGE_KEY) {
    stderr = '';
    child = spawn(process.execPath, ['src/release-server.mjs', config, files('state.sqlite')], {
      ...coordinatorOptions, env: { ...coordinatorOptions.env, TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: storageKey },
    });
    childExit = once(child, 'exit');
    child.stderr.on('data', value => { stderr += value; });
    await until('coordinator', async () => (await fetch(base + '/health').catch(() => null))?.ok);
  }
  await startCoordinator();
  const root = '/api/v1/trust-workflows/' + manifest.targetId;
  async function request(token, path, data) {
    const endpoint = path.split('?')[0];
    const readOnly = data === undefined || (endpoint.startsWith('/api/v1/trust-settings/') && endpoint.endsWith('/graph-impact'));
    const options = { headers: { authorization: 'Bearer ' + token, connection: 'close' } };
    if (data !== undefined) {
      options.method = 'POST';
      options.body = JSON.stringify(data);
      options.headers['content-type'] = 'application/json';
    }
    async function send() {
      try {
        return await fetch(base + path, options);
      } catch (error) {
        if (readOnly && child.exitCode === null && ['UND_ERR_SOCKET', 'ECONNRESET'].includes(error.cause?.code)) {
          // A synchronous verifier can outlast an idle connection, including before a graph query.
          return fetch(base + path, options);
        }
        throw error;
      }
    }
    try {
      return await send();
    } catch (error) {
      const exited = child.exitCode === null ? '' : ' (coordinator exited ' + child.exitCode + ')';
      throw new Error((options.method ?? 'GET') + ' ' + endpoint + ' could not reach the coordinator' + exited, { cause: error });
    }
  }
  async function read(token, path, data) {
    const response = await request(token, path, data);
    const result = await response.json();
    assert.ok(response.ok, result.error ?? String(response.status));
    return result;
  }
  const api = (path, data) => read(access, root + path, data);

  const releasePath = '/api/v1/releases';
  const releaseSource = hash('connected source revision').slice(0, 40);
  const candidateRevision = hash('connected candidate');
  const measureRelease = (scope, phase, revision) => {
    const challenge = nonce();
    const raw = { schemaVersion: 1, challenge, targetSha256: scope.targetSha256, revision,
      checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
    return seal(measurement(raw, scope, challenge, revision, new Date().toISOString(), releaseSource, phase), observer.privateKey);
  };
  async function proposeRelease(token, scope) {
    const response = await fetch(base + releasePath, { method: 'POST', headers: { authorization: 'Bearer ' + token,
      'content-type': 'application/json', 'idempotency-key': hash(nonce()) },
    body: JSON.stringify({ target: scope.targetId, proposal: {
      baseline: measureRelease(scope, 'baseline', hash('connected baseline')),
      candidate: measureRelease(scope, 'promotion', candidateRevision), sourceCommit: releaseSource,
      baselineGit: hash('baseline commit').slice(0, 40), candidateGit: hash('candidate commit').slice(0, 40), expectedRevision: candidateRevision,
    } }) });
    const result = await response.json();
    assert.ok(response.ok, result.error);
    return result.releaseId;
  }
  const localRelease = await proposeRelease(access, selected);
  const isolatedRelease = await proposeRelease(otherOperatorAccess, target(otherManifest));
  assert.deepEqual((await read(reviewerAccess, releasePath)).releases.map(item => item.releaseId), [localRelease]);
  assert.equal((await read(reviewerAccess, releasePath + '/' + localRelease)).releaseId, localRelease);
  assert.ok((await read(reviewerAccess, releasePath + '/' + localRelease + '/export')).checkpoint);
  const nonexistentRelease = nonce();
  for (const suffix of ['', '/export', '/verification', '/approval-request']) {
    const unavailable = async id => {
      const response = await request(reviewerAccess, releasePath + '/' + id + suffix);
      return { status: response.status, body: await response.json() };
    };
    const expected = { status: 404, body: { error: 'Unknown release' } };
    assert.deepEqual(await unavailable(isolatedRelease), expected);
    assert.deepEqual(await unavailable(nonexistentRelease), expected);
  }

  const initial = await until('discovery snapshot', async () => {
    const view = await api('');
    return view.snapshot ? view : null;
  });
  const discovered = initial.snapshot.workflows[0];
  const payments = discovered.edges.find(path => path.to.id === 'SERVICE-payments');
  const settlement = discovered.edges.find(path => path.to.ci?.name === 'settlement');
  assert.ok(payments.sources.includes('trace'));
  assert.equal(payments.to.ci.support.id, ciId('payments operations'));
  assert.deepEqual(settlement.sources, ['cmdb']);
  assert.equal(settlement.lastSeen, null);
  const workflow = await api('/checkout/confirm', { snapshot: initial.snapshotHash,
    requiredPaths: discovered.edges.map(path => path.id), successCriterion: workflowResponse, maxAgeSeconds: 90 });
  const oldPolicy = hash('live-checkout-policy');
  await api('/checkout/monitor', { version: workflow.version, policy: oldPolicy });

  paymentsSupport = 'payments on-call';
  await api('/discover', {});
  const updated = await until('new CMDB owner', async () => {
    const view = await api('');
    return view.workflows[0].health.paths.find(path => path.path.id === payments.id)?.owner.name === paymentsSupport ? view : null;
  });
  assert.notEqual(initial.snapshotHash, updated.snapshotHash);

  const signingKeyFile = files('observer.pem', observer.privateKey);
  const postProbe = async (path, { url = origin, lane = 'live', policy = oldPolicy, dns, networkLookup } = {}) => {
    const evidence = await runTrustProbe({ workflow: workflow.id, version: workflow.version, targetSha256: selected.targetSha256,
      path, policy, lane, url: url + '/checkout', expectedStatus: 200, expectedBodySha256, disallowedIdentities: [],
      caFile: trusted.cert, signingKeyFile, dns }, { networkLookup });
    return api('/checkout/check', evidence);
  };
  for (const path of workflow.paths) await postProbe(path.id);
  assert.equal((await api('')).workflows[0].health.state, 'healthy');
  for (let i = 0; i < 2; i++) {
    await delay(5);
    const broken = await postProbe(payments.id, { url: badOrigin });
    assert.equal(broken.trust, 'rejected');
  }
  const opened = await until('incident on the webhook', () => receipts.find(item => item.kind === 'trust-incident-opened'));
  assert.equal(opened.findings[0].path, payments.id);
  assert.deepEqual(opened.recipients, [ciId(paymentsSupport)]);
  assert.equal((await api('')).workflows[0].health.state, 'broken');
  const readResponse = id => api('/checkout/incident?id=' + id);
  const routedResponse = await until('incident delivery visible in triage', async () => {
    const report = await readResponse(opened.id);
    return report.response.notification.status === 'delivered' ? report.response : null;
  });
  assert.deepEqual(routedResponse.requirements.map(item => [item.path, item.status]), [[payments.id, 'broken']]);

  await postProbe(payments.id);
  const recovered = await until('recovery on the webhook', () => receipts.find(item => item.kind === 'trust-incident-recovered'));
  assert.equal(recovered.id, opened.id);
  assert.equal((await api('')).workflows[0].health.state, 'healthy');
  const verifyRoutedRecovery = async (incident, route, group) => {
    await until('group route confirmed recovery for ' + route, async () => {
      const { response } = await readResponse(incident.id);
      return response.notification.status === 'delivered' &&
        response.notification.events.some(event => event.kind === 'trust-incident-recovered' &&
          event.routes.some(destination => destination.name === route && destination.status === 'delivered'));
    });
    assert.deepEqual(routedReceipts.filter(item => item.event.id === incident.id).map(item => [item.route, item.event.kind]),
      [[route, 'trust-incident-opened'], [route, 'trust-incident-recovered']]);
    const evidence = await api('/checkout/incident-export?id=' + incident.id);
    const scope = verificationScope(verification);
    assert.equal(verifyTrustExport(evidence, 'trust-incident', scope).recoveryVerified, true);
    const { payload } = openSignedEnvelope(evidence, 'trust-incident', [scope.coordinator]);
    assert.deepEqual(payload.events[0].recipients, [ciId(group)]);
    assert.equal(payload.deliveries.filter(item => item.kind === 'trust-incident-recovered' && item.deliveredAt).length, 1);
    return evidence;
  };
  const reassignedRouting = await verifyRoutedRecovery(opened, 'payments-on-call', 'payments on-call');
  const evidenceScope = verificationScope(verification);
  const verifiedOwners = verifyIncidentMetrics(reassignedRouting, evidenceScope).openingNoticeOwners;
  assert.deepEqual(verifiedOwners.map(item => [item.path, item.group.id, item.source]), [[payments.id, ciId('payments on-call'), 'path']]);
  const { payload: outdatedRoute } = openSignedEnvelope(reassignedRouting, 'trust-incident', [evidenceScope.coordinator]);
  outdatedRoute.deliveries = [];
  outdatedRoute.events[0].recipients = [ciId('payments operations')];
  assert.throws(() => verifyTrustExport(seal(outdatedRoute, coordinator.privateKey), 'trust-incident', evidenceScope),
    /opening recipients differ from the verified support groups/);
  outdatedRoute.events[0].findings[0].supportGroup = { id: ciId('payments operations'), name: 'Payments operations' };
  assert.throws(() => verifyTrustExport(seal(outdatedRoute, coordinator.privateKey), 'trust-incident', evidenceScope),
    /finding support group differs from signed opening health/);

  paymentsSupport = null;
  await api('/discover', {});
  await until('unresolved CMDB support group and workflow fallback', async () => {
    const view = await api('');
    const path = view.workflows[0].health.paths.find(item => item.path.id === payments.id);
    return view.snapshot.unmatched.some(item => item.id === 'SERVICE-payments' && item.reason === 'missing-owner-or-support') &&
      path?.ownerSource === 'workflow-fallback' && path.owner.id === ciId('checkout operations');
  });
  async function paymentsDependency() {
    return until('signed payments dependency query', async () => {
      const graph = await (await setup('graph?workflow=checkout', 'operator')).json();
      const response = await setup('graph-impact?workflow=checkout', 'operator', {
        revision: graph.revision, subject: graph.root, direction: 'dependencies', action: 'rotate',
      });
      if (response.status === 409) return null;
      assert.equal(response.status, 200);
      const { evidence } = await response.json();
      const reviewed = verifyTrustExport(evidence, 'trust-graph-impact', evidenceScope);
      const { payload } = openSignedEnvelope(evidence, 'trust-graph-impact', [evidenceScope.coordinator]);
      const payment = payload.result.matches.find(match => match.node.kind === 'service' && match.node.ref === payments.to.id);
      assert.ok(payment);
      return { payment, gaps: reviewed.ownershipGaps ?? [] };
    });
  }
  async function verifyPaymentsFallback(reason) {
    const { payment, gaps } = await paymentsDependency();
    assert.equal(payment.node.owner, null);
    assert.equal(payment.node.ownershipIssue, reason);
    assert.equal(payment.ownerSource, 'workflow');
    assert.equal(payment.owner.id, ciId('checkout operations'));
    assert.ok(gaps.some(gap => gap.node === payment.node.id && gap.source === 'ServiceNow ownership'));
  }
  await verifyPaymentsFallback('missing-owner-or-support');
  for (let i = 0; i < 2; i++) {
    await delay(5);
    await postProbe(payments.id, { url: badOrigin });
  }
  const fallbackIncident = await until('incident routed to the workflow support group', () => routedReceipts.find(item =>
    item.route === 'checkout-operations' && item.event.kind === 'trust-incident-opened')?.event);
  assert.notEqual(fallbackIncident.id, opened.id);
  assert.deepEqual(fallbackIncident.recipients, [ciId('checkout operations')]);

  const otherRoot = '/api/v1/trust-workflows/' + otherManifest.targetId;
  const otherApi = (path, data) => read(otherOperatorAccess, otherRoot + path, data);
  const otherDiscovery = await until('independent checkout discovery', async () => {
    const view = await otherApi('');
    return view.snapshot ? view : null;
  });
  const otherDraft = otherDiscovery.snapshot.workflows.find(item => item.id === workflow.id);
  const otherEntry = otherDraft.edges.find(edge => edge.from.id === 'entry:checkout');
  const otherWorkflow = await otherApi('/checkout/confirm', { snapshot: otherDiscovery.snapshotHash,
    requiredPaths: [otherEntry.id], successCriterion: workflowResponse, maxAgeSeconds: 90 });
  await otherApi('/checkout/monitor', { version: otherWorkflow.version, policy: oldPolicy });
  const otherProbe = async url => otherApi('/checkout/check', await runTrustProbe({
    workflow: otherWorkflow.id, version: otherWorkflow.version, targetSha256: otherVerification.trust.targetSha256,
    path: otherEntry.id, policy: oldPolicy, lane: 'live', url: url + '/checkout', expectedStatus: 200,
    expectedBodySha256, disallowedIdentities: [], caFile: trusted.cert, signingKeyFile,
  }));
  assert.equal((await otherProbe(origin)).trust, 'accepted');
  for (let i = 0; i < 2; i++) {
    await delay(5);
    assert.equal((await otherProbe(badOrigin)).trust, 'rejected');
  }
  const otherIncident = await until('isolated checkout notification', () => routedReceipts.find(item =>
    item.route === 'isolated-checkout' && item.event.kind === 'trust-incident-opened')?.event);
  assert.equal(otherIncident.target, otherManifest.targetId);
  assert.notEqual(otherIncident.id, fallbackIncident.id);
  const healthExport = '/checkout/health-export';
  const incidentExport = id => '/checkout/incident-export?id=' + id;
  const mainScope = verificationScope(verification);
  const otherScope = verificationScope(otherVerification);
  const reviewerHealth = await read(reviewerAccess, root + healthExport);
  const reviewerIncident = await read(reviewerAccess, root + incidentExport(fallbackIncident.id));
  const { payload: reviewCheckpoint } = openSignedEnvelope(reviewerHealth, 'workflow-health', [mainScope.coordinator]);
  const windowPath = '/checkout/incident-window?' + new URLSearchParams({ from: reviewCheckpoint.since, to: reviewCheckpoint.at });
  const windowProof = await read(reviewerAccess, root + windowPath);
  const incidentWindow = verifyTrustExport(windowProof, 'workflow-incident-window', mainScope);
  assert.equal(incidentWindow.to, reviewCheckpoint.at);
  assert.ok(incidentWindow.incidents.some(record => record.id === fallbackIncident.id));
  assert.ok(!incidentWindow.incidents.some(record => record.id === otherIncident.id));
  assert.equal((await request(reviewerAccess, otherRoot + windowPath)).status, 403);
  const duringFallback = new Date(Date.parse(fallbackIncident.at) + 1).toISOString();
  const carryInPath = '/checkout/incident-window?' + new URLSearchParams({
    from: duringFallback, to: reviewCheckpoint.at, includeCarryIn: 'true', includeCheckpoints: 'true',
  });
  const carryInProof = await read(reviewerAccess, root + carryInPath);
  const carryIn = verifyTrustExport(carryInProof, 'workflow-incident-window', mainScope);
  assert.equal(carryIn.includesCarryIn, true);
  assert.equal(carryIn.includesEarlierSessions, true);
  assert.equal(carryIn.includesCheckpoints, true);
  assert.equal(carryIn.incidents.length, 1);
  assert.equal(carryIn.incidents[0].id, fallbackIncident.id);
  assert.equal(carryIn.incidents[0].openedAt, fallbackIncident.at);
  assert.equal(carryIn.incidents[0].closedAt, null);
  assert.match(carryIn.incidents[0].openingCheckpointSha256, /^[a-f0-9]{64}$/);
  assert.equal(carryIn.incidents[0].closingCheckpointSha256, null);
  assert.equal((await request(reviewerAccess, otherRoot + carryInPath)).status, 403);
  assert.equal((await request(reviewerAccess, root + windowPath + '&includeCarryIn=invalid')).status, 400);

  assert.equal(verifyTrustExport(reviewerHealth, 'workflow-health', mainScope).workflow, 'checkout');
  assert.equal(verifyTrustExport(reviewerIncident, 'trust-incident', mainScope).incident, fallbackIncident.id);
  const otherHealth = await otherApi(healthExport);
  const otherExport = await otherApi(incidentExport(otherIncident.id));
  assert.equal(verifyTrustExport(otherHealth, 'workflow-health', otherScope).workflow, 'checkout');
  assert.equal(verifyTrustExport(otherExport, 'trust-incident', otherScope).incident, otherIncident.id);

  const { payload: otherCheckpoint } = openSignedEnvelope(otherHealth, 'workflow-health', [otherScope.coordinator]);
  const portfolioReviewer = key();
  const captureSources = [
    { origin: base, tokenEnv: 'PORTFOLIO_EAST_REVIEWER', workflow: 'checkout', verification },
    { origin: base, tokenEnv: 'PORTFOLIO_WEST_REVIEWER', workflow: 'checkout', verification: otherVerification },
  ];
  const portfolioCaptureEnv = { ...process.env, PORTFOLIO_EAST_REVIEWER: reviewerAccess, PORTFOLIO_WEST_REVIEWER: otherReviewerAccess };
  async function reviewPortfolio(health, name) {
    const { payload: checkpoint } = openSignedEnvelope(health, 'workflow-health', [mainScope.coordinator]);
    const from = otherCheckpoint.since;
    const to = checkpoint.at;
    const header = { schemaVersion: 1, evidenceClass: 'fixture', from, to };
    const withTransition = name === 'one-recovered';
    const entries = withTransition ? captureSources.map((source, index) => {
      const scope = index === 0 ? mainScope : otherScope;
      const baseline = index === 0 ? checkpoint : otherCheckpoint;
      const transitionApproval = approveTransitionCriteria({ ...header, workflow: baseline.workflow, version: baseline.version,
        policy: baseline.policy, monitoringSince: baseline.since,
        selections: { legacy: ['x25519'], successor: [], hybrid: ['x25519mlkem768'] },
        criteria: { schemaVersion: 1, purpose: 'tls-key-establishment', acceptedSelections: ['x25519mlkem768'],
          minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 20 } }, scope, approver.privateKey, Date.parse(from) - 1);
      return { ...source, transitionApproval };
    }) : captureSources;
    const roster = { ...header, requireIncidentCheckpoints: true, workflows: entries.map(({ verification: config, transitionApproval }) => ({
      targetSha256: config.trust.targetSha256, workflow: 'checkout', verificationSha256: hash(config),
      ...(transitionApproval !== undefined && { transitionApprovalSha256: hash(transitionApproval) }),
    })) };
    const rosterFile = files('portfolio-roster-' + name + '.json', roster);
    const sourceFile = files('portfolio-sources-' + name + '.json', { schemaVersion: 1, workflows: entries });
    const runCapture = (env, rosterPath = rosterFile, sources = sourceFile) => promisify(execFile)(process.execPath,
      ['src/trust-portfolio.mjs', '--capture', sources, '--roster', rosterPath], { env, maxBuffer: 16 * 1024 * 1024 });
    if (withTransition) {
      const wrongApproval = files('portfolio-mismatched-approval.json', { schemaVersion: 1, workflows: [
        entries[0], { ...entries[1], transitionApproval: entries[0].transitionApproval },
      ] });
      await assert.rejects(runCapture(portfolioCaptureEnv, rosterFile, wrongApproval),
        error => error.code === 2 && error.stdout === '' && /targets another environment/.test(error.stderr));
      const missingApproval = files('portfolio-missing-approval.json', { schemaVersion: 1, workflows: [entries[0], captureSources[1]] });
      await assert.rejects(runCapture(portfolioCaptureEnv, rosterFile, missingApproval),
        error => error.code === 2 && error.stdout === '' && /Transition approval differs from the reviewer roster/.test(error.stderr));
    }
    if (name === 'both-open') {
      const wrongRoster = files('portfolio-mismatched-roster.json', { ...roster,
        workflows: [roster.workflows[0], { ...roster.workflows[1], verificationSha256: hash('different enrollment') }] });
      await assert.rejects(runCapture(portfolioCaptureEnv, wrongRoster),
        error => error.code === 2 && error.stdout === '' && /Verification file differs from the reviewer roster/.test(error.stderr));
      for (const credential of [reviewerAccess, otherOperatorAccess]) {
        await assert.rejects(runCapture({ ...portfolioCaptureEnv, PORTFOLIO_WEST_REVIEWER: credential }),
          error => error.code === 2 && error.stdout === '' && /Use a reviewer credential scoped to/.test(error.stderr));
      }
    }
    const { stdout } = await runCapture(portfolioCaptureEnv);
    const packet = JSON.parse(stdout);
    assert.ok(!stdout.includes(reviewerAccess) && !stdout.includes(otherReviewerAccess));
    const attestation = signWorkflowPortfolioReview(packet, roster, portfolioReviewer.privateKey);
    const { review } = verifySignedPortfolioReview(attestation, packet, roster, portfolioReviewer.publicKey);
    assert.equal(review.scope.requireIncidentCheckpoints, true);
    assert.ok(review.workflows.every(item => item.incidentWindow.checkpointsVerified === true));
    if (withTransition) {
      assert.equal(review.transition.readiness.held, 2);
      assert.ok(review.workflows.every(item => item.transition.readiness.assessedAt === to && item.transition.approval.evidenceClass === 'fixture'));
    }
    const portfolioDir = process.env.TRUSTSPAN_CONNECTED_PORTFOLIO_EVIDENCE;
    if (portfolioDir) {
      const scenario = join(portfolioDir, name);
      mkdirSync(scenario, { recursive: true });
      const write = (file, value) => {
        writeFileSync(join(scenario, file), JSON.stringify(value));
        return file;
      };
      write('portfolio-input.json', packet);
      write('reviewer-roster.json', roster);
      write('signed-review.json', attestation);
      writeFileSync(join(scenario, 'reviewer-public.pem'), portfolioReviewer.publicKey);
    }
    return review;
  }
  const openPortfolio = await reviewPortfolio(reviewerHealth, 'both-open');
  assert.equal(openPortfolio.incidents.unresolvedAtWindowEnd, 2);
  assert.equal(openPortfolio.incidents.carriedIn, 1);
  assert.equal(openPortfolio.incidents.openedWithinWindow, 1);
  assert.equal(openPortfolio.incidents.recoveredWithinWindow, 0);

  const checkoutScope = { target: manifest.targetId, root, incident: fallbackIncident.id };
  const isolatedScope = { target: otherManifest.targetId, root: otherRoot, incident: otherIncident.id };
  for (const [token, enrolled, outside] of [
    [reviewerAccess, checkoutScope, isolatedScope],
    [access, checkoutScope, isolatedScope],
    [otherOperatorAccess, isolatedScope, checkoutScope],
  ]) {
    const session = await read(token, '/api/v1/session');
    assert.deepEqual(session.targets.map(item => item.id), [enrolled.target]);
    const notificationKind = 'trust-notification-health';
    const selectedScope = enrolled.target === checkoutScope.target ? mainScope : otherScope;
    const signedNotificationHealth = await read(token, '/api/v1/trust-workflows/' + enrolled.target + '/notification-health');
    assert.equal(verifyTrustExport(signedNotificationHealth, notificationKind, selectedScope).targetSha256, selectedScope.selected.targetSha256);
    const inbox = await read(token, '/api/v1/trust-incidents');
    assert.deepEqual(inbox.incidents.map(item => [item.target, item.id]), [[enrolled.target, enrolled.incident]]);
    for (const path of [outside.root, outside.root + healthExport, outside.root + incidentExport(outside.incident),
      '/api/v1/trust-incidents?target=' + outside.target, '/api/v1/trust-workflows/' + outside.target + '/notification-health',
      '/api/v1/trust-settings/' + outside.target + '/graph?workflow=checkout']) {
      assert.equal((await request(token, path)).status, 403, path);
    }
    const outsideId = await request(token, enrolled.root + incidentExport(outside.incident));
    const missingId = await request(token, enrolled.root + incidentExport(hash('unknown fixture incident')));
    assert.equal(outsideId.status, 409);
    assert.equal(missingId.status, outsideId.status);
    assert.deepEqual(await outsideId.json(), await missingId.json());
  }
  const settingsRoot = '/api/v1/trust-settings/' + manifest.targetId;
  assert.equal((await request(reviewerAccess, settingsRoot + '/topology')).status, 200);
  assert.equal((await request(reviewerAccess, settingsRoot + '/integrations')).status, 403);
  for (const [path, input] of [
    [settingsRoot + '/topology', {}],
    [settingsRoot + '/integrations', {}],
    [root + '/checkout/incident', { incident: fallbackIncident.id, request: randomUUID(), type: 'acknowledged', note: '' }],
  ]) assert.equal((await request(reviewerAccess, path, input)).status, 403, path);

  await otherProbe(origin);
  await until('isolated checkout recovery', () => routedReceipts.some(item => item.route === 'isolated-checkout' &&
    item.event.id === otherIncident.id && item.event.kind === 'trust-incident-recovered'));
  assert.ok(routedReceipts.filter(item => item.event.id === otherIncident.id).every(item => item.route === 'isolated-checkout'));
  const partiallyRecovered = await reviewPortfolio(await read(reviewerAccess, root + healthExport), 'one-recovered');
  assert.equal(partiallyRecovered.incidents.unresolvedAtWindowEnd, 1);
  assert.equal(partiallyRecovered.incidents.recoveredWithinWindow, 1);
  assert.equal(partiallyRecovered.incidents.recoveryTimingSamples, 1);
  assert.equal(partiallyRecovered.workflows.find(row => row.target === otherManifest.targetId).incidents[0].recovered, true);
  assert.equal(partiallyRecovered.workflows.find(row => row.target === manifest.targetId).incidents[0].recovered, false);
  console.log('Two populated targets verified scoped inboxes, notification routing, signed exports, and read-only reviewer access.');
  await postProbe(payments.id);
  const fallbackRouting = await verifyRoutedRecovery(fallbackIncident, 'checkout-operations', 'checkout operations');
  const fallbackOwners = verifyIncidentMetrics(fallbackRouting, evidenceScope).openingNoticeOwners;
  assert.deepEqual(fallbackOwners.map(item => [item.path, item.group.id, item.source]),
    [[payments.id, ciId('checkout operations'), 'workflow-fallback']]);
  paymentsSupport = 'payments on-call';
  ambiguousPaymentsCi = true;
  await api('/discover', {});
  await until('ambiguous ServiceNow ownership', async () => {
    const view = await api('');
    const payment = view.workflows[0].health.paths.find(item => item.path.id === payments.id);
    return payment?.ownershipIssue === 'ambiguous-ci' && payment.ownerSource === 'workflow-fallback';
  });
  await verifyPaymentsFallback('ambiguous-ci');
  ambiguousPaymentsCi = false;
  await api('/discover', {});
  await until('restored payments support group', async () => {
    const view = await api('');
    return view.workflows[0].health.paths.find(item => item.path.id === payments.id)?.owner?.name === paymentsSupport;
  });
  const restoredPayments = await paymentsDependency();
  assert.equal(restoredPayments.payment.ownerSource, 'node');
  assert.equal(restoredPayments.payment.owner.id, ciId(paymentsSupport));
  assert.equal(restoredPayments.payment.node.ownershipIssue, undefined);
  assert.ok(!restoredPayments.gaps.some(gap => gap.node === restoredPayments.payment.node.id));
  rejectPaymentsNotice = true;
  for (let attempt = 0; attempt < 2; attempt++) {
    await delay(5);
    await postProbe(payments.id, { url: badOrigin });
  }
  const backupIncident = await until('backup opening notification', () => routedReceipts.find(item =>
    item.route === 'incident-backup' && item.event.kind === 'trust-incident-opened')?.event);
  const backupOpening = await until('confirmed backup delivery in incident triage', async () => {
    const { response } = await readResponse(backupIncident.id);
    return response.notification.events?.find(item => item.kind === 'trust-incident-opened' && item.backup);
  });
  assert.equal(backupOpening.backup.reason, 'primary-unavailable');
  assert.deepEqual(backupOpening.routes.map(route => [route.name, route.status]), [
    [null, 'delivered'], ['payments-on-call', 'destination-rejected'], ['incident-backup', 'delivered'],
  ]);
  const reassignment = { incident: backupIncident.id, request: randomUUID(), type: 'reassigned',
    note: 'Checkout operations owns the response while payments verifies the path.',
    group: ciId('checkout operations'), previousAssignment: null };
  const incidentEndpoint = root + '/checkout/incident';
  assert.equal((await request(reviewerAccess, incidentEndpoint, reassignment)).status, 403);
  assert.equal((await request(access, incidentEndpoint, { ...reassignment, group: 'out-of-scope' })).status, 409);
  const changed = await api('/checkout/incident', reassignment);
  assert.equal(changed.group.name, 'checkout operations');
  assert.deepEqual(await api('/checkout/incident', reassignment), changed);
  assert.equal((await request(access, incidentEndpoint, { ...reassignment, request: randomUUID(), group: ciId(paymentsSupport) })).status, 409);
  const assignedReport = await readResponse(backupIncident.id);
  assert.equal(assignedReport.response.assignment.group.id, reassignment.group);
  assert.equal(assignedReport.response.requirements[0].supportGroup, paymentsSupport);
  assert.ok(assignedReport.events.at(-1).open);
  const assignedInbox = await read(access, '/api/v1/trust-incidents?owner=checkout%20operations');
  assert.equal(assignedInbox.incidents[0].assignee.id, reassignment.group);
  const newReceiver = await until('new response group notification', () => routedReceipts.find(item =>
    item.route === 'checkout-operations' && item.event.id === backupIncident.id && item.event.kind === 'trust-incident-reassigned'));
  assert.deepEqual(newReceiver.event.recipients, [reassignment.group]);
  assert.ok(!routedReceipts.some(item => item.route === 'payments-on-call' && item.event.id === backupIncident.id &&
    item.event.kind === 'trust-incident-reassigned'));
  const backupPending = await api('/checkout/incident-export?id=' + backupIncident.id);
  verifyTrustExport(backupPending, 'trust-incident', evidenceScope);
  rejectPaymentsNotice = false;
  await postProbe(payments.id);
  const backupRouting = await until('backup recovery confirmed and exportable', async () => {
    const signed = await api('/checkout/incident-export?id=' + backupIncident.id);
    return verifyIncidentMetrics(signed, verificationScope(verification)).recoveryNoticeBackup ? signed : null;
  });
  const backupMetrics = verifyIncidentMetrics(backupRouting, verificationScope(verification));
  assert.equal(backupMetrics.openingNoticeBackup.reason, 'primary-unavailable');
  assert.equal(backupMetrics.recoveryNoticeBackup.reason, 'incident-follow-up');
  const [verifiedAssignment] = backupMetrics.responseAssignments;
  assert.equal(verifiedAssignment.group.id, reassignment.group);
  const handoffReceipt = verifiedAssignment.notification.acceptedDestinations.find(item => item.route === 'checkout-operations');
  assert.equal(handoffReceipt.group, reassignment.group);
  assert.equal(handoffReceipt.endpointSha256, incidentDestinationFingerprint(origin + '/route/checkout-operations'));
  assert.equal(verifiedAssignment.notification.assignedTeamAcceptedAt, handoffReceipt.acceptedAt);
  assert.deepEqual((await readResponse(backupIncident.id)).response.assignmentDelivery, {
    acceptedAt: handoffReceipt.acceptedAt, sharedOrBackupAccepted: true,
  });
  assert.equal(verifiedAssignment.notification.routes.find(item => item.deliveryId === handoffReceipt.deliveryId).status, 'delivered');
  const failedPrimary = backupMetrics.openingNoticeRoutes.find(item => item.name === 'payments-on-call');
  const acceptedBackup = backupMetrics.openingNoticeRoutes.find(item => item.name === 'incident-backup');
  assert.equal(failedPrimary.status, 'destination-rejected');
  assert.equal(failedPrimary.deliveredAt, null);
  assert.equal(acceptedBackup.deliveryId, backupMetrics.openingNoticeBackup.deliveryId);
  assert.equal(acceptedBackup.status, 'delivered');
  assert.deepEqual(routedReceipts.filter(item => item.event.id === backupIncident.id && item.route === 'incident-backup')
    .map(item => item.event.kind), ['trust-incident-opened', 'trust-incident-reassigned', 'trust-incident-recovered']);
  assert.equal((await request(access, incidentEndpoint, { ...reassignment, request: randomUUID(), group: ciId(paymentsSupport),
    previousAssignment: reassignment.request })).status, 409);
  const { payload: badHandoff } = openSignedEnvelope(backupRouting, 'trust-incident', [verificationScope(verification).coordinator]);
  const pendingBackupResponse = openSignedEnvelope(backupPending, 'trust-incident', [evidenceScope.coordinator]).payload;
  verifyRetainedIncidentResponse(pendingBackupResponse, badHandoff);
  const hiddenPrimaryRetry = structuredClone(badHandoff);
  const backupOpeningNotice = hiddenPrimaryRetry.deliveries.find(item => item.kind === 'trust-incident-opened');
  backupOpeningNotice.routeStates = backupOpeningNotice.routeStates.filter(item => item.deliveryId !== failedPrimary.deliveryId);
  assert.equal(verifyTrustExport(seal(hiddenPrimaryRetry, coordinator.privateKey), 'trust-incident', evidenceScope).recoveryVerified, true);
  assert.throws(() => verifyRetainedIncidentResponse(pendingBackupResponse, hiddenPrimaryRetry), /omitted a signed pending route/);
  const rewrittenRejection = structuredClone(badHandoff);
  rewrittenRejection.deliveries.find(item => item.kind === 'trust-incident-opened').routeStates
    .find(item => item.deliveryId === failedPrimary.deliveryId).status = 'route-unavailable';
  assert.equal(verifyTrustExport(seal(rewrittenRejection, coordinator.privateKey), 'trust-incident', evidenceScope).recoveryVerified, true);
  assert.throws(() => verifyRetainedIncidentResponse(pendingBackupResponse, rewrittenRejection), /changed the signed pending route status/);
  const wrongTeam = structuredClone(badHandoff);
  wrongTeam.deliveries.find(item => item.kind === 'trust-incident-reassigned').acceptedDestinations
    .find(item => item.route === 'checkout-operations').group = ciId(paymentsSupport);
  assert.throws(() => verifyTrustExport(seal(wrongTeam, coordinator.privateKey), 'trust-incident', verificationScope(verification)),
    /Destination support group differs from the incident recipients/);
  const borrowedAcceptance = structuredClone(badHandoff);
  borrowedAcceptance.deliveries.find(item => item.kind === 'trust-incident-reassigned').acceptedDestinations =
    borrowedAcceptance.deliveries.find(item => item.kind === 'trust-incident-recovered').acceptedDestinations.filter(item => item.backup);
  assert.throws(() => verifyTrustExport(seal(borrowedAcceptance, coordinator.privateKey), 'trust-incident', verificationScope(verification)),
    /Destination receipt belongs to another notification/);
  const backupOnly = structuredClone(badHandoff);
  const backupHandoff = backupOnly.deliveries.find(item => item.kind === 'trust-incident-reassigned');
  backupHandoff.acceptedDestinations = backupHandoff.acceptedDestinations.filter(item => item.backup);
  backupHandoff.routeStates = backupHandoff.routeStates.filter(item => item.name !== 'checkout-operations');
  const backupOnlyMetrics = verifyIncidentMetrics(seal(backupOnly, coordinator.privateKey), verificationScope(verification),
    Date.now(), { asOf: backupOnly.at });
  const [unconfirmedTeam] = backupOnlyMetrics.responseAssignments;
  const [unconfirmedHandoff] = backupOnlyMetrics.measurements.handoffs;
  assert.equal(unconfirmedHandoff.status, 'unconfirmed-at-cutoff');
  assert.equal(unconfirmedHandoff.confirmedAt, null);
  assert.equal(unconfirmedHandoff.recipients[0].status, 'unknown');
  assert.ok(unconfirmedHandoff.backupAcceptedAt);
  assert.ok(unconfirmedTeam.notification.confirmedAt);
  assert.equal(unconfirmedTeam.notification.assignedTeamAcceptedAt, null);
  for (const kind of ['trust-incident-opened', 'trust-incident-recovered']) {
    const notice = badHandoff.deliveries.find(delivery => delivery.kind === kind);
    const receipt = notice.acceptedDestinations.find(destination => destination.backup);
    assert.equal(receipt.route, 'incident-backup');
    assert.equal(receipt.group, null);
    assert.equal(receipt.endpointSha256, incidentDestinationFingerprint(origin + '/route/incident-backup'));
    assert.equal(receipt.deliveryId, notice.backup.deliveryId);
  }
  const wrongRoute = structuredClone(badHandoff);
  wrongRoute.deliveries.find(item => item.kind === 'trust-incident-opened').routeStates.find(item => item.name === 'payments-on-call')
    .deliveryId = hash('another notification destination');
  assert.throws(() => verifyTrustExport(seal(wrongRoute, coordinator.privateKey), 'trust-incident', verificationScope(verification)),
    /route state is bound to another notification or destination/);
  badHandoff.actions.find(action => action.type === 'reassigned').fromGroups = [reassignment.group];
  assert.throws(() => verifyTrustExport(seal(badHandoff, coordinator.privateKey), 'trust-incident', verificationScope(verification)),
    /differs from the previous response groups/);
  assert.ok(routedReceipts.some(item => item.event.id === backupIncident.id && item.route === 'payments-on-call' &&
    item.event.kind === 'trust-incident-recovered'));

  const policy = hash('candidate-checkout-policy');
  const since = new Date().toISOString();
  for (const path of workflow.paths) await postProbe(path.id, { policy, lane: 'rehearsal' });
  const evidence = await api('/checkout/rehearse', { policy, since });
  const verified = verifyTrustExport(evidence, 'workflow-rehearsal', verificationScope(verification));
  assert.equal(verified.status, 'healthy');

  function setup(action, role, value) {
    return request(role === 'admin' ? adminAccess : access, '/api/v1/trust-settings/' + manifest.targetId + '/' + action, value);
  }
  assert.equal((await setup('integrations', 'operator')).status, 403);
  const unknownRenewal = await setup('issuer-renewal?operation=evidence&id=' + hash('missing renewal'), 'operator');
  assert.equal(unknownRenewal.status, 409);
  assert.match(await unknownRenewal.text(), /Unknown renewal job for this target/);
  assert.equal((await setup('access', 'admin', { principal: 'operator', integrations: true, topology: true })).status, 200);
  const directConfig = {
    entry: { id: 'checkout', name: 'Directly configured checkout', entity: '', route: '/checkout' },
    dynatrace: { origin, authMode: 'bearer', resource: '', topologyQuery: '', traceQuery: '', syntheticQuery: '',
      discoverSynthetic: true },
    serviceNow: { origin, authMode: 'bearer', ciIds: ['checkout', 'payments', 'settlement'].map(ciId),
      relationshipDepth: 0, relationshipTypeIds: [], fields: { owner: 'owned_by', support: 'support_group',
        change: 'change_control', criticality: 'business_criticality' } },
    refreshSeconds: 300, notifications: [{ id: 'operations', type: 'teams', group: ciId(paymentsSupport) }],
  };
  const activation = await setup('integrations', 'operator', { revision: null, config: directConfig,
    credentials: { dynatraceToken: 'dt-access', serviceNowToken: 'sn-access', 'route:operations': origin + '/teams?sig=fixture' } });
  const response = await activation.text();
  assert.equal(activation.status, 200, response);
  assert.doesNotMatch(response, /dt-access|sn-access|sig=fixture/);
  const configuredDiscovery = await until('console-configured service and synthetic discovery', async () => {
    const state = await api('');
    return state.snapshot?.workflows[0].name === 'Directly configured checkout' ? state : null;
  });
  const [syntheticDraft] = configuredDiscovery.snapshot.workflows.filter(item => item.synthetic);
  assert.equal(configuredDiscovery.snapshot.workflows.filter(item => item.synthetic).length, 1);
  assert.equal(syntheticDraft.synthetic, 'HTTP_MONITOR-0123456789ABCDEF');
  assert.equal(syntheticDraft.entry.ci.support.id, ciId('checkout operations'));
  const syntheticEntry = syntheticDraft.edges.find(edge => edge.from.id === 'entry:' + syntheticDraft.id);
  assert.deepEqual(syntheticEntry.sources, ['synthetic']);
  assert.ok(syntheticDraft.edges.every(edge => !edge.sources.includes('trace')));
  assert.ok(!configuredDiscovery.workflows.some(item => item.id === syntheticDraft.id));
  const confirmedSynthetic = await api('/' + syntheticDraft.id + '/confirm', {
    snapshot: configuredDiscovery.snapshotHash, requiredPaths: [syntheticEntry.id], successCriterion: 'Checkout completes',
    maxAgeSeconds: 60,
  });
  assert.equal(confirmedSynthetic.synthetic, syntheticDraft.synthetic);
  assert.equal((await api('')).workflows.find(item => item.id === syntheticDraft.id).health.state, 'unverified');
  const syntheticView = await (await setup('graph?workflow=' + syntheticDraft.id, 'operator')).json();
  const syntheticQuery = await setup('graph-impact?workflow=' + syntheticDraft.id, 'operator', {
    revision: syntheticView.revision, subject: syntheticView.root, direction: 'dependencies', action: 'rotate',
  });
  assert.equal(syntheticQuery.status, 200);
  const { matches: syntheticMatches, evidence: syntheticImpact } = await syntheticQuery.json();
  assert.ok(syntheticMatches.some(match => match.node.ref === syntheticDraft.entry.id && match.confidence === 'potential'));
  verifyTrustExport(syntheticImpact, 'trust-graph-impact', verificationScope(verification));
  const syntheticReport = openSignedEnvelope(syntheticImpact, 'trust-graph-impact', [createPublicKey(coordinator.publicKey)]).payload;
  const syntheticRelationship = syntheticReport.graph.edges.find(edge => edge.from === syntheticView.root &&
    edge.sources.some(source => source.kind === 'synthetic'));
  assert.equal(syntheticRelationship.sources.find(source => source.kind === 'synthetic').monitor, syntheticDraft.synthetic);
  const firstMap = await (await setup('topology', 'operator')).json();
  assert.ok(firstMap.certificates.some(cert => cert.services.some(item => item.source === 'observed')));
  const edit = await setup('topology', 'operator', { revision: firstMap.revision, kind: 'service', id: 'manual:partner',
    value: { name: 'Manually enrolled partner', ci: ciId('settlement') } });
  assert.equal(edit.status, 200);
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('manual service after discovery', async () => {
    const state = await api('');
    return !state.discovery.refreshing && state.snapshot.services.some(service => service.id === 'manual:partner');
  });
  for (let i = 0; i < 2; i++) {
    await delay(5);
    await postProbe(payments.id, { url: badOrigin });
  }
  const adaptiveCard = await until('Teams fixture delivery', () => teamsReceipts[0]);
  assert.equal(adaptiveCard.attachments[0].contentType, 'application/vnd.microsoft.card.adaptive');
  await postProbe(payments.id);
  const issuerSetup = await setup('issuers', 'admin', { id: 'checkout-vault', revision: null, token: 'fixture-vault', provider: {
    kind: 'vault-pki', label: 'Checkout Vault', origin, scope: 'test-pki', namespace: '', intervalMinutes: 5, renewalDays: 30,
  } });
  const issuerResponse = await issuerSetup.text();
  assert.equal(issuerSetup.status, 200, issuerResponse);
  assert.doesNotMatch(issuerResponse, /fixture-vault/);
  await until('provider inventory matched to checkout', async () => {
    const result = await (await setup('issuers', 'operator')).json();
    return result.issuers[0].inventory?.certificates[0].paths.some(path => path.workflow === 'checkout');
  });
  revokedIssuerCertificate = true;
  assert.equal((await setup('refresh-issuer', 'admin', { id: 'checkout-vault' })).status, 202);
  await until('issuer report included certificate compromise', async () => {
    const result = await (await setup('issuers', 'operator')).json();
    return result.issuers[0].inventory?.certificates[0].findings.includes('compromise-reported');
  });
  await until('Teams receiver got issuer alert', () => teamsReceipts.some(card =>
    card.attachments[0].content.body[0].text.includes('issuer-certificate-compromise-reported')));

  const ca = 'ca.corp.example\\Corp CA';
  const adcsSetup = await setup('issuers', 'admin', { id: 'windows-ca', revision: null, token: '', provider: {
    kind: 'adcs', label: 'Directory CA', origin: '', scope: ca, namespace: '', intervalMinutes: 15, renewalDays: 30,
  } });
  assert.equal(adcsSetup.status, 200, await adcsSetup.text());
  const readDirectoryCa = async () => (await (await setup('issuers', 'operator')).json()).issuers.find(item => item.id === 'windows-ca');
  const enrollment = { targetSha256: selected.targetSha256, provider: 'windows-ca', revision: (await readDirectoryCa()).revision };
  const collect = (disposition, config = enrollment) => signAdcsInventory(config, { ca, directory: 'observed',
    templates: ['WebServer'], complete: true, records: [{ certificate: new X509Certificate(issuerCertificate).raw.toString('base64'),
      template: 'WebServer', requestId: 1, disposition, revokedAt: disposition === 'revoked' ? new Date().toISOString() : null,
      revocationReason: disposition === 'revoked' ? 1 : null }] }, observer.privateKey);
  assert.equal((await setup('adcs-observation', 'operator', collect('issued', { ...enrollment, revision: hash('old') }))).status, 409);
  const issued = await setup('adcs-observation', 'operator', collect('issued'));
  assert.equal(issued.status, 200, await issued.text());
  const directoryCa = await readDirectoryCa();
  assert.deepEqual(directoryCa.inventory.templates, ['WebServer']);
  assert.ok(directoryCa.inventory.certificates[0].paths.some(path => path.workflow === 'checkout'));
  const previousCompromiseAlerts = teamsReceipts.filter(card =>
    card.attachments[0].content.body[0].text.includes('issuer-certificate-compromise-reported')).length;
  await delay(5);
  const revocation = await setup('adcs-observation', 'operator', collect('revoked'));
  assert.equal(revocation.status, 200, await revocation.text());
  assert.ok((await readDirectoryCa()).inventory.certificates[0].findings.includes('compromise-reported'));
  await until('Teams receiver got AD CS compromise alert', () => teamsReceipts.filter(card =>
    card.attachments[0].content.body[0].text.includes('issuer-certificate-compromise-reported')).length > previousCompromiseAlerts);

  const { address, family } = fixture.address();
  const dns = { name: 'localhost', zone: 'localhost', recordType: family === 'IPv6' ? 'AAAA' : 'A',
    resolverUrl: '', requireDnssec: false, expectedAddresses: [address] };
  const currentMap = await (await setup('topology', 'operator')).json();
  const dnsEdit = await setup('topology', 'operator', { revision: currentMap.revision, kind: 'dns', id: '',
    value: { workflow: workflow.id, path: payments.id, config: dns } });
  assert.equal(dnsEdit.status, 200, await dnsEdit.text());
  const health = async () => (await api('')).workflows[0].health;
  assert.equal((await health()).state, 'unverified');
  await assert.rejects(postProbe(payments.id), /DNS/);
  const previousIncidents = teamsReceipts.length;
  const missing = async () => { throw Object.assign(new Error('Fixture lookup failed'), { code: 'ENOTFOUND' }); };
  await assert.rejects(postProbe(payments.id, { dns: { ...dns, expectedAddresses: [] }, networkLookup: missing }), /current DNS policy/);
  for (let attempt = 0; attempt < 2; attempt++) {
    await delay(5);
    assert.equal((await postProbe(payments.id, { dns, networkLookup: missing })).trust, 'unknown');
  }
  const affected = (await health()).paths.find(path => path.path.id === payments.id);
  assert.equal(affected.dns.status, 'missing');
  assert.equal(affected.status, 'broken');
  assert.equal(affected.owner.name, paymentsSupport);
  await until('Teams receiver got DNS incident', () => teamsReceipts.slice(previousIncidents).some(card =>
    card.attachments[0].content.body[0].text.includes('trust-incident-opened') &&
    card.attachments[0].content.body.some(block => block.text?.includes('DNS returned no usable address'))));
  const incidentId = (await api('')).workflows[0].incident.id;
  const acknowledgment = { incident: incidentId, request: '5bb98f44-4d1c-40c3-8c11-c859d1f238e1', type: 'acknowledged', note: '' };
  await api('/checkout/incident', acknowledgment);
  await api('/checkout/incident', acknowledgment);
  await api('/checkout/incident', { incident: incidentId, request: 'b1379a01-03de-42bd-b3b8-531187a1c203',
    type: 'mitigation', note: 'Restored the approved resolver result.' });
  const networkLookup = async () => [{ address }];
  const rejectedTls = await postProbe(payments.id, { dns, networkLookup, url: badOrigin });
  assert.equal(rejectedTls.dns.status, 'resolved');
  assert.equal(rejectedTls.trust, 'rejected');
  await postProbe(payments.id, { dns, networkLookup });
  assert.equal((await health()).state, 'healthy');
  await until('Teams receiver got DNS recovery', () => teamsReceipts.slice(previousIncidents).some(card =>
    card.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  const incidentBundle = await api('/checkout/incident-export?id=' + incidentId);
  const incidentSummary = verifyTrustExport(incidentBundle, 'trust-incident', verificationScope(verification));
  assert.equal(incidentSummary.actions, 2);
  assert.equal(incidentSummary.recoveryVerified, true);
  const dnsRehearsalStart = new Date().toISOString();
  for (const path of workflow.paths) {
    await postProbe(path.id, { lane: 'rehearsal', policy, ...(path.id === payments.id && { dns, networkLookup }) });
  }
  const dnsRehearsal = await api('/checkout/rehearse', { policy, since: dnsRehearsalStart });
  assert.equal(verifyTrustExport(dnsRehearsal, 'workflow-rehearsal', verificationScope(verification)).status, 'healthy');
  const mapForImpact = await (await setup('topology', 'operator')).json();
  const windowsHost = 'settlement.corp.example';
  assert.equal((await setup('topology', 'operator', { revision: mapForImpact.revision, kind: 'windows-store', id: '',
    value: { host: windowsHost, service: settlement.to.id, maxAgeSeconds: 3600 } })).status, 200);
  const { id: storeId, revision: storeRevision } = (await (await setup('topology', 'operator')).json()).windowsStores[0];
  const installed = new X509Certificate(readFileSync(outsidePolicy.cert));
  const potentialCertificate = installed.fingerprint256.replaceAll(':', '').toLowerCase();
  const windowsConfig = { targetSha256: selected.targetSha256, enrollment: storeId, revision: storeRevision };
  const storeObservation = host => signWindowsStores(windowsConfig, { host, stores: [
    { name: 'My', state: 'current', certificates: [installed.raw.toString('base64')] },
    { name: 'Root', state: 'current', certificates: [] },
  ] }, observer.privateKey);
  assert.equal((await setup('windows-observation', 'admin', storeObservation(windowsHost))).status, 403);
  assert.equal((await setup('windows-observation', 'operator', storeObservation('other.corp.example'))).status, 409);
  const storeCheck = storeObservation(windowsHost);
  assert.equal((await setup('windows-observation', 'operator', storeCheck)).status, 200);
  assert.equal((await setup('windows-observation', 'operator', storeCheck)).status, 200);
  const mapWithCertificate = await (await setup('topology', 'operator')).json();
  assert.equal((await setup('topology', 'operator', { revision: mapWithCertificate.revision, kind: 'path', id: '',
    value: { workflow: workflow.id, from: settlement.to.id, to: payments.to.id, hidden: false } })).status, 200);
  const impact = async (kind, id) => {
    const response = await setup('impact', 'operator', { kind, id });
    const report = await response.json();
    assert.ok(response.ok, report.error);
    return report;
  };
  const potential = await impact('certificate', potentialCertificate);
  const [match] = potential.workflows[0].matches;
  assert.equal(match.confidence, 'potential');
  assert.deepEqual(match.basis, ['windows-installed-certificate']);
  assert.ok(match.chain.fromEntry && match.chain.edges.some(edge => edge.id === payments.id));
  assert.ok(potential.gaps.some(gap => gap.path.from.id === settlement.to.id && gap.path.to.id === payments.to.id));
  const observed = await impact('dns', 'localhost');
  const verifiedImpact = verifyTrustExport(observed.evidence, 'trust-impact', verificationScope(verification));
  assert.equal(verifiedImpact.observed, 1);
  const cbom = await (await setup('cbom', 'operator')).json();
  assert.equal(cbom.coverage.covered, workflow.paths.length);
  assert.equal(cbom.bom.specVersion, '1.6');
  assert.ok(cbom.bom.components.some(item => item.cryptoProperties.certificateProperties?.signatureAlgorithmRef));
  assert.ok(cbom.bom.services.every(item => item.name.startsWith('Workflow path ')));
  assert.doesNotMatch(JSON.stringify(cbom.bom), /payments on-call|Checkout gateway|localhost/);
  if (process.env.TRUSTSPAN_CBOM_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_CBOM_EVIDENCE, JSON.stringify(cbom.bom, null, 2) + '\n');
  if (process.env.TRUSTSPAN_DEMO_SCREENSHOTS) {
    const directory = process.env.TRUSTSPAN_DEMO_SCREENSHOTS;
    mkdirSync(directory, { recursive: true });
    const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
    const browser = await chromium.launch({ channel: 'chrome', headless: true });
    try {
      const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
      await page.goto(base);
      await page.getByLabel('Role token').fill(access);
      await page.getByRole('button', { name: 'Connect' }).click();
      await page.getByRole('button', { name: 'Trust health' }).click();
      await page.getByText('Recovered incident', { exact: true }).click();
      await page.getByText('Workflow recovered', { exact: true }).waitFor();
      await page.getByText('Restored the approved resolver result.', { exact: true }).waitFor();
      await page.screenshot({ path: join(directory, 'checkout-incident-recovery.png'), fullPage: true });
      await page.getByRole('button', { name: 'Trust setup' }).click();
      const settings = page.locator('#trust-settings-view');
      await settings.selectOption('impact');
      await page.getByLabel('Dependency', { exact: true }).selectOption(potentialCertificate);
      await page.getByRole('button', { name: 'Assess impact' }).click();
      await page.getByText(/Potential dependency.*settlement operations/).waitFor();
      await page.getByText(/Coverage gaps/).click();
      await page.screenshot({ path: join(directory, 'checkout-workflow-impact.png'), fullPage: true });
      await settings.selectOption('cbom');
      await page.getByText(/required paths have current TLS metadata/).waitFor();
      await page.screenshot({ path: join(directory, 'checkout-cryptographic-inventory.png'), fullPage: true });
    } finally {
      await browser.close();
    }
  }
  const outcomeRule = { assertion: 'settlement-acknowledged', source: 'settlement-service', provenance: 'application',
    signer: evidenceKeyId(application.publicKey) };
  const reviewed = await api('');
  const confirmedOutcomes = await api('/checkout/confirm', { snapshot: reviewed.snapshotHash,
    requiredPaths: workflow.paths.map(path => path.id), successCriterion: workflowResponse, maxAgeSeconds: 90,
    outcomes: { [payments.id]: outcomeRule } });
  assert.notEqual(confirmedOutcomes.version, workflow.version);
  const probeOutcome = (path, lane = 'live') => runTrustProbe({ workflow: workflow.id, version: confirmedOutcomes.version,
    targetSha256: selected.targetSha256, path, policy: oldPolicy, lane, url: origin + '/checkout', expectedStatus: 200,
    expectedBodySha256, disallowedIdentities: [], caFile: trusted.cert, signingKeyFile,
    ...(path === payments.id && { dns, correlateOutcome: true }) }, { networkLookup });
  const signOutcome = (operationSha256, result, overrides = {}, signingKey = application.privateKey) => signWorkflowOutcome({
    targetSha256: selected.targetSha256, workflow: workflow.id, version: confirmedOutcomes.version, path: payments.id,
    policy: oldPolicy, lane: 'live', operationSha256, eventSha256: randomBytes(32).toString('hex'),
    assertion: outcomeRule.assertion, source: outcomeRule.source, provenance: outcomeRule.provenance,
    observedAt: new Date().toISOString(), result, ...overrides,
  }, signingKey);
  for (const path of workflow.paths.filter(path => path.id !== payments.id)) await api('/checkout/check', await probeOutcome(path.id));
  const failedProbe = await api('/checkout/check', await probeOutcome(payments.id));
  assert.ok(applicationOperations.has(failedProbe.operationSha256));
  assert.equal(failedProbe.trust, 'accepted');
  assert.equal(failedProbe.operation, 'passed');
  assert.equal((await api('')).workflows[0].health.state, 'unverified');
  await assert.rejects(api('/checkout/outcome', signOutcome(failedProbe.operationSha256, 'failed', {}, observer.privateKey)), /enrolled source/);
  const failedOutcome = signOutcome(failedProbe.operationSha256, 'failed');
  const beforeApplicationIncident = teamsReceipts.length;
  await api('/checkout/outcome', failedOutcome);
  await api('/checkout/outcome', failedOutcome);
  assert.equal((await api('')).workflows[0].health.state, 'broken');
  const outcomeIncident = (await api('')).workflows[0].incident.id;
  assert.ok(outcomeIncident);
  const [failedRequirement] = (await readResponse(outcomeIncident)).response.requirements;
  assert.equal(failedRequirement.outcome, 'settlement-acknowledged');
  assert.equal(failedRequirement.status, 'broken');
  await until('Teams receiver got application failure', () => teamsReceipts.slice(beforeApplicationIncident).some(card =>
    card.attachments[0].content.body.some(block => block.text?.includes('Application assertion failed: settlement-acknowledged'))));
  await assert.rejects(api('/checkout/outcome', signOutcome(failedProbe.operationSha256, 'passed')), /terminal application outcome/);
  await delay(5);
  const restoredProbe = await probeOutcome(payments.id);
  const restored = await api('/checkout/check', restoredProbe);
  assert.ok(applicationOperations.has(restored.operationSha256));
  assert.notEqual(restored.operationSha256, failedProbe.operationSha256);
  await api('/checkout/outcome', signOutcome(restored.operationSha256, 'passed', { lane: 'rehearsal' }));
  const unrelated = signOutcome(randomBytes(32).toString('hex'), 'passed');
  await api('/checkout/outcome', unrelated);
  assert.ok((await api('')).workflows[0].incident.open);
  assert.equal((await api('')).workflows[0].health.state, 'unverified');
  assert.equal((await readResponse(outcomeIncident)).response.requirements[0].status, 'unverified');
  const verifying = verificationScope(verification);
  const check = openSignedEnvelope(restoredProbe, 'workflow-check', verifying.trust.evidenceKeys).payload;
  await assert.rejects(api('/checkout/check', seal({ ...check, observedAt: new Date(Date.parse(check.observedAt) + 1).toISOString() },
    observer.privateKey)), /new operation reference/);
  const completed = signOutcome(restored.operationSha256, 'passed');
  const completedEvent = openSignedEnvelope(completed, 'workflow-outcome', verifying.trust.evidenceKeys).payload;
  const outcomeConfig = files('outcome-config.json', { event: completedEvent, signingKeyFile: files('outcome.pem', application.privateKey) });
  const cliOutcome = JSON.parse(execFileSync(process.execPath, ['src/trust-outcomes.mjs', outcomeConfig], { encoding: 'utf8' }));
  assert.deepEqual(cliOutcome, completed);
  await api('/checkout/outcome', cliOutcome);
  await until('Teams receiver got application recovery', () => teamsReceipts.slice(beforeApplicationIncident).some(card =>
    card.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  const recoveredResponse = await readResponse(outcomeIncident);
  assert.equal(recoveredResponse.events.at(-1).open, false);
  assert.equal(recoveredResponse.response.requirements[0].status, 'verified');
  const recoveredOutcomeIncident = await api('/checkout/incident-export?id=' + outcomeIncident);
  assert.equal(verifyTrustExport(recoveredOutcomeIncident, 'trust-incident', verifying).recoveryVerified, true);
  const tampered = openSignedEnvelope(recoveredOutcomeIncident, 'trust-incident', [verifying.coordinator]).payload;
  tampered.checks.at(-1).paths.find(path => path.path.id === payments.id).outcome.evidence = unrelated;
  assert.throws(() => verifyTrustExport(seal(tampered, coordinator.privateKey), 'trust-incident', verifying), /another operation/);

  const delegatedSource = process.env.GITHUB_SHA ?? null;
  const delegatedPolicy = hash({ workflow: workflow.id, scenario: 'delegated-agent-action', sourceRevision: delegatedSource });
  const delegation = { profile: 'delegated-action', action: checkoutGrant.action, source: 'downstream-settlement-verifier',
    signer: evidenceKeyId(verifier.publicKey), issuerSha256: checkoutGrant.issuerSha256, audienceSha256: checkoutGrant.audienceSha256,
    retiredCredentialSha256: retiredGrantDigest, actorSha256: checkoutGrant.actorSha256, principalSha256: checkoutGrant.principalSha256 };
  const controlRule = { ...delegation, retiredCredentialSha256: null };
  const confirmDelegation = async rule => api('/checkout/confirm', { snapshot: (await api('')).snapshotHash,
    requiredPaths: workflow.paths.map(path => path.id), successCriterion: 'An authorized agent settles the customer order', maxAgeSeconds: 90,
    decisions: { [payments.id]: rule, [settlement.id]: controlRule }, outcomes: { [payments.id]: outcomeRule, [settlement.id]: outcomeRule } });
  let confirmedDelegation = await confirmDelegation(controlRule);
  await api('/checkout/monitor', { version: confirmedDelegation.version, policy: delegatedPolicy });
  const observeDelegated = async (path, operationSha256) => api('/checkout/check', await runTrustProbe({ workflow: workflow.id,
    version: confirmedDelegation.version, targetSha256: selected.targetSha256, path, policy: delegatedPolicy, lane: 'live',
    url: origin + (operationSha256 ? '/checkout-delegated' : '/checkout'), expectedStatus: 200,
    expectedBodySha256: operationSha256 ? delegatedBodySha256 : expectedBodySha256,
    disallowedIdentities: [], caFile: trusted.cert, signingKeyFile, ...(path === payments.id && { dns }), ...(operationSha256 && { operationSha256 }),
  }, { networkLookup }));
  const observeSupportingPaths = async () => {
    for (const path of workflow.paths.filter(path => path.id !== payments.id && path.id !== settlement.id)) await observeDelegated(path.id);
  };
  const delegate = async (presented, path = payments.id) => {
    const operation = randomBytes(32).toString('hex');
    const attempt = { presented };
    delegatedAttempts.set(operation, attempt);
    const probe = await observeDelegated(path, operation);
    assert.equal(probe.trust, 'accepted');
    assert.equal(probe.operation, 'passed');
    const shared = { targetSha256: selected.targetSha256, workflow: workflow.id, version: confirmedDelegation.version, path,
      policy: delegatedPolicy, lane: 'live', operationSha256: operation };
    const events = attempt.observed.map(event => ({ ...shared, source: delegation.source, profile: delegation.profile,
      eventSha256: randomBytes(32).toString('hex'), ...event }));
    return { shared, events, settled: attempt.settled };
  };
  const publishDelegatedOutcome = async attempt => {
    assert.ok(attempt.settled, 'The fixture order has not settled');
    return api('/checkout/outcome', signWorkflowOutcome({ ...attempt.shared, assertion: outcomeRule.assertion, source: outcomeRule.source,
      provenance: outcomeRule.provenance, eventSha256: randomBytes(32).toString('hex'), observedAt: new Date().toISOString(), result: 'passed',
    }, application.privateKey));
  };
  const acceptDelegated = async (grant, path) => {
    const attempt = await delegate(grant, path);
    await api('/checkout/verifier', signDecision(attempt.events[0], verifier.privateKey));
    await publishDelegatedOutcome(attempt);
  };
  await observeSupportingPaths();
  await acceptDelegated(retiredGrant, payments.id);
  await acceptDelegated(controlGrant, settlement.id);
  const delegationBaseline = await api('/checkout/health-export');
  assert.equal(verifyTrustExport(delegationBaseline, 'workflow-health', verifying).status, 'healthy');
  const baselineVersion = confirmedDelegation.version;
  revokedGrants.add(retiredGrantDigest);
  confirmedDelegation = await confirmDelegation(delegation);
  assert.notEqual(confirmedDelegation.version, baselineVersion);
  await observeSupportingPaths();
  await acceptDelegated(controlGrant, settlement.id);
  const deniedAction = await delegate(retiredGrant);
  assert.equal(deniedAction.settled, false);
  const beforeDelegationIncident = teamsReceipts.length;
  await api('/checkout/verifier', signDecision(deniedAction.events[0], verifier.privateKey));
  await api('/checkout/verifier', signDecision(deniedAction.events[1], verifier.privateKey));
  const deniedWorkflow = (await api('')).workflows[0];
  assert.equal(deniedWorkflow.health.state, 'broken');
  assert.ok(deniedWorkflow.incident.open);
  assert.equal(deniedWorkflow.health.paths.find(path => path.path.id === settlement.id).status, 'healthy');
  const delegationDenied = await api('/checkout/health-export');
  await until('Teams receiver got the delegated denial', () => teamsReceipts.slice(beforeDelegationIncident).some(card =>
    card.attachments[0].content.body.some(block => block.text?.includes('Verifier denied · downstream-settlement-verifier · settle-order · revoked'))));
  await delay(5);
  // The verifier serves both customers. The workflow is approved for only the enrolled principal.
  const otherCustomerGrant = seal({ ...checkoutGrant, principalSha256: hash('fixture-other-customer'),
    credentialSha256: hash('fixture-other-customer-grant') }, grantIssuer.privateKey);
  const otherCustomerAction = await delegate(otherCustomerGrant);
  await api('/checkout/verifier', signDecision(otherCustomerAction.events[0], verifier.privateKey));
  await publishDelegatedOutcome(otherCustomerAction);
  await api('/checkout/verifier', signDecision(otherCustomerAction.events[1], verifier.privateKey));
  const delegationOutOfScope = await api('/checkout/health-export');
  const outOfScope = verifyTrustExport(delegationOutOfScope, 'workflow-health', verifying);
  assert.equal(outOfScope.status, 'policy-violation');
  assert.deepEqual(outOfScope.incident, { id: deniedWorkflow.incident.id, open: true });
  const identityImpact = async (kind, ref) => {
    const view = await (await setup('graph?workflow=checkout', 'operator')).json();
    const subject = view.nodes.find(node => node.kind === kind && node.ref === ref);
    assert.ok(subject, 'The enrolled identity must remain visible when verifier evidence changes');
    const response = await setup('graph-impact?workflow=checkout', 'operator', {
      revision: view.revision, subject: subject.id, direction: 'consumers', action: 'revoke',
    });
    assert.equal(response.status, 200);
    return (await response.json()).evidence;
  };
  const principalWhileUnverified = await identityImpact('service-account', delegation.principalSha256);
  const delegatedCbom = async () => {
    const response = await setup('cbom?format=evidence&workflow=checkout', 'operator');
    assert.equal(response.status, 200);
    return response.json();
  };
  const unverifiedIdentityCbom = await delegatedCbom();
  const unverifiedInventory = verifyWorkflowCbomEvidence(unverifiedIdentityCbom, verifying);
  assert.equal(unverifiedInventory.pairs.find(row => row.path === payments.id).delegatedIdentity.coverage, 'unknown');
  await delay(5);
  const successorGrant = seal({ ...checkoutGrant, credentialSha256: hash('fixture-successor-grant') }, grantIssuer.privateKey);
  const restoredAction = await delegate(successorGrant);
  const accepted = signDecision(restoredAction.events[0], verifier.privateKey);
  const verifierConfig = files('verifier-config.json', { event: restoredAction.events[0], signingKeyFile: files('verifier.pem', verifier.privateKey) });
  const cliDecision = JSON.parse(execFileSync(process.execPath, ['src/trust-decisions.mjs', verifierConfig], { encoding: 'utf8' }));
  assert.deepEqual(cliDecision, accepted);
  await api('/checkout/verifier', cliDecision);
  await publishDelegatedOutcome(restoredAction);
  assert.ok((await api('')).workflows[0].incident.open, 'A passing business outcome cannot waive a required negative control');
  const delegationAwaitingRetiredCheck = await api('/checkout/health-export');
  await api('/checkout/verifier', signDecision(restoredAction.events[1], verifier.privateKey));
  await until('Teams receiver got the delegated recovery', () => teamsReceipts.slice(beforeDelegationIncident).some(card =>
    card.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  const delegationIncident = await api('/checkout/incident-export?id=' + deniedWorkflow.incident.id);
  assert.equal(verifyTrustExport(delegationIncident, 'trust-incident', verifying).recoveryVerified, true);
  const recoveredPrincipal = await identityImpact('service-account', delegation.principalSha256);
  const recoveredAgent = await identityImpact('workload', delegation.actorSha256);
  const recoveredIdentityCbom = await delegatedCbom();
  const recoveredInventory = verifyWorkflowCbomEvidence(recoveredIdentityCbom, verifying);
  assert.equal(recoveredInventory.pairs.find(row => row.path === payments.id).delegatedIdentity.coverage, 'observed');
  const grantImpact = await impact('credential', restoredAction.events[0].credentialSha256);
  assert.equal(verifyTrustExport(grantImpact.evidence, 'trust-impact', verifying).observed, 1);
  const retiredImpact = await impact('credential', retiredGrantDigest);
  assert.deepEqual(retiredImpact.workflows[0].matches[0].basis, ['retirement-control', 'retirement-policy']);
  assert.equal(verifyTrustExport(retiredImpact.evidence, 'trust-impact', verifying).observed, 0);
  const graph = await (await setup('graph?workflow=checkout', 'operator')).json();
  const grant = graph.nodes.find(item => item.kind === 'credential' && item.ref === restoredAction.events[0].credentialSha256);
  const graphResponse = await setup('graph-impact?workflow=checkout', 'operator', {
    revision: graph.revision, subject: grant.id, direction: 'consumers', action: 'revoke',
  });
  assert.equal(graphResponse.status, 200);
  const graphReport = await graphResponse.json();
  assert.equal(verifyTrustExport(graphReport.evidence, 'trust-graph-impact', verifying).rootAffected, true);
  const expandedCbom = await (await setup('cbom', 'operator')).json();
  assert.equal(expandedCbom.coverage.verifierRequired, 3);
  assert.equal(expandedCbom.coverage.verifierObserved, 3);
  const credentials = expandedCbom.bom.components.filter(item => item.cryptoProperties?.relatedCryptoMaterialProperties?.type === 'credential');
  assert.equal(credentials.length, 3);
  const observedCredentials = new Set(expandedCbom.bom.dependencies.flatMap(item => item.dependsOn).filter(ref => ref.includes(':credential:')));
  assert.equal(observedCredentials.size, 2, 'The affected and control paths use separate grants. The retired grant is evidence only.');
  assert.ok(!JSON.stringify(expandedCbom.bom).includes(retiredGrantDigest));
  const credentialCbomHealth = await api('/checkout/health-export');
  const credentialCbomResponse = await setup('cbom?format=signed', 'operator');
  assert.equal(credentialCbomResponse.status, 200);
  const credentialCbom = await credentialCbomResponse.json();
  const inventoryCredentialReview = verifyCbomCoverage(credentialCbom, credentialCbomHealth, verifying);
  const verifierDecisions = inventoryCredentialReview.pairs.find(row => row.path === payments.id).verifiers;
  assert.deepEqual(verifierDecisions.map(({ purpose, status, runtimeUse }) => [purpose, status, runtimeUse]),
    [['operation', 'accepted', true], ['retirement', 'rejected', false]]);
  if (process.env.TRUSTSPAN_VERIFIER_CBOM) writeFileSync(process.env.TRUSTSPAN_VERIFIER_CBOM, JSON.stringify(expandedCbom.bom, null, 2) + '\n');
  const transitionResponse = await setup('transitions', 'operator', { workflow: workflow.id, purpose: 'delegated-credential',
    lane: 'live', policy: null, from: new Date(Date.now() - 60_000).toISOString(), to: null,
    selections: { legacy: [retiredGrantDigest], successor: [restoredAction.events[0].credentialSha256], hybrid: [] }, includeReceipts: true });
  assert.equal(transitionResponse.status, 200);
  const transition = await transitionResponse.json();
  assert.deepEqual(transition.totals, { attempts: 4, legacy: 1, successor: 1, hybrid: 0, other: 2, unknown: 0,
    succeeded: 2, failed: 2, inconclusive: 0 });
  assert.deepEqual(verifyTrustExport(transition.evidence, 'trust-transition', verifying).totals, transition.totals);
  const transitionWorkflowHealth = await api('/checkout/health-export');
  const credentialCoverage = verifyTransitionCoverage(transition.evidence, transitionWorkflowHealth, verifying);
  assert.equal(credentialCoverage.probeReceiptsVerified, 4);
  assert.equal(credentialCoverage.verifierReceiptsVerified, 4);
  assert.deepEqual(new Set(credentialCoverage.observerCoverage.map(row => row.path)), new Set([payments.id, settlement.id]));
  const modifiedTransition = openSignedEnvelope(transition.evidence, 'trust-transition', [verifying.coordinator]).payload;
  modifiedTransition.totals.successor++;
  assert.throws(() => verifyTrustExport(seal(modifiedTransition, coordinator.privateKey), 'trust-transition', verifying), /totals differ/);
  const tlsTransitionResponse = await setup('transitions', 'operator', { workflow: workflow.id, purpose: 'tls-server-public-key',
    lane: 'live', policy: null, from: new Date(Date.now() - 60_000).toISOString(), to: null,
    selections: { legacy: ['rsa:2048'], successor: [], hybrid: [] }, includeReceipts: true });
  assert.equal(tlsTransitionResponse.status, 200);
  const tlsTransition = await tlsTransitionResponse.json();
  assert.ok(tlsTransition.totals.attempts > 0);
  assert.equal(verifyTrustExport(tlsTransition.evidence, 'trust-transition', verifying).probeReceiptsVerified, tlsTransition.totals.attempts);

  if (process.env.TRUSTSPAN_DELEGATED_ACTION_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_DELEGATED_ACTION_EVIDENCE, JSON.stringify({
      schemaVersion: 1, scenario: 'delegated-agent-action', environment: 'Local HTTPS verifier and application outcome fixture',
      sourceRevision: delegatedSource, verification, manifest: { workflow: workflow.id, policy: delegatedPolicy,
        baselineVersion, version: confirmedDelegation.version, affected: payments.id, control: settlement.id,
        action: checkoutGrant.action, actorSha256: checkoutGrant.actorSha256, principalSha256: checkoutGrant.principalSha256,
        issuerSha256: checkoutGrant.issuerSha256, audienceSha256: checkoutGrant.audienceSha256, retired: retiredGrantDigest,
        outcome: outcomeRule.assertion, fault: 'Revoke the tested customer grant while a separate grant remains authorized.',
        expected: 'Keep the incident open until the successor settles the order and the revoked grant is explicitly rejected.',
        verifier: 'node test/control/verify-delegated-action.mjs report.json [source-commit]' },
      baseline: delegationBaseline, denied: delegationDenied, outOfScopeAcceptance: delegationOutOfScope,
      awaitingRetiredCheck: delegationAwaitingRetiredCheck,
      identityImpact: { principalWhileUnverified, recoveredPrincipal, recoveredAgent },
      identityCbom: { outOfScope: unverifiedIdentityCbom, recovered: recoveredIdentityCbom },
      recovered: delegationIncident, credentialImpact: grantImpact.evidence, retiredImpact: retiredImpact.evidence, transition: transition.evidence,
      transitionWorkflowHealth,
      credentialCbom, credentialCbomHealth,
    }, null, 2) + '\n');
  }

  const integrationState = await (await setup('integrations', 'operator')).json();
  const partnerOwner = ciId(partnerScenario.supportGroup);
  const partnerDestination = origin + '/route/partner-on-call?sig=fixture-partner';
  const handoffGroup = ciId('order operations');
  const handoffDestination = origin + '/route/order-operations?sig=fixture-operations';
  const pilotBackupUrl = origin + '/route/pilot-backup?sig=fixture-backup';
  const partnerConfig = await setup('integrations', 'operator', { revision: integrationState.revision, config: {
    ...directConfig, entry: { id: partnerWorkflowId, name: 'Partner order acknowledgment', entity: '', route: '/partner-orders' },
    serviceNow: { ...directConfig.serviceNow, ciIds: ['order-gateway', 'trading-partner', 'control-partner', 'order-intake'].map(ciId) },
    notifications: [{ id: 'partner-on-call', type: 'webhook', group: partnerOwner, receiptSigner: partnerReceiptSigner },
      { id: 'order-operations', type: 'webhook', group: handoffGroup, receiptSigner: handoffReceiptSigner },
      { id: 'pilot-backup', type: 'webhook', group: '', backup: true }],
  }, credentials: { 'route:partner-on-call': partnerDestination, 'route:order-operations': handoffDestination,
    'route:pilot-backup': pilotBackupUrl } });
  assert.equal(partnerConfig.status, 200, await partnerConfig.text());
  const [partnerFrom, partnerTo] = partnerScenario.paths.partner;
  const partnerDraft = (state, source) => {
    const draft = state.snapshot?.workflows.find(item => item.id === partnerWorkflowId);
    const edge = draft?.edges.find(row => row.from.id === partnerFrom && row.to.id === partnerTo);
    return !state.discovery.refreshing && edge?.sources.includes(source) ? { snapshotHash: state.snapshotHash, draft, edge } : null;
  };
  const suggestedPartner = await until('partner topology without spans', async () => partnerDraft(await api(''), 'topology'));
  assert.deepEqual(suggestedPartner.edge.sources, ['topology']);
  const partnerMap = await (await setup('topology', 'operator')).json();
  const confirmedPartner = await setup('topology', 'operator', {
    revision: partnerMap.revision, kind: 'path', id: '',
    value: { workflow: partnerWorkflowId, from: partnerFrom, to: partnerTo, hidden: false },
  });
  assert.equal(confirmedPartner.status, 200, await confirmedPartner.text());
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  const partnerDiscovery = await until('operator-verified partner dependency after refresh', async () => {
    const state = await api('');
    return partnerDraft(state, 'manual');
  });
  const edge = ([from, to]) => partnerDiscovery.draft.edges.find(row => row.from.id === from && row.to.id === to);
  const gatewayPath = edge(partnerScenario.paths.gateway);
  const partnerPath = edge(partnerScenario.paths.partner);
  const controlPath = edge(partnerScenario.paths.control);
  const internalPath = edge(partnerScenario.paths.internal);
  assert.ok(gatewayPath.sources.includes('configured-entry') && controlPath.sources.includes('trace') &&
    internalPath.sources.includes('topology'));
  assert.deepEqual([...partnerPath.sources].sort(), ['manual', 'topology']);
  assert.equal(internalPath.from.id, partnerPath.to.id);
  assert.equal(partnerPath.to.ci.support.id, partnerOwner);
  const partnerDecision = { profile: 'signed-webhook', action: 'submit-order', source: 'partner-request-verifier',
    signer: evidenceKeyId(verifier.publicKey), issuerSha256: partnerIssuer, audienceSha256: hash(partnerEndpoint),
    retiredCredentialSha256: null };
  const controlDecision = { ...partnerDecision, issuerSha256: controlIssuer, audienceSha256: hash(controlEndpoint) };
  const partnerOutcome = { assertion: partnerScenario.outcome.assertion, source: partnerScenario.outcome.source, provenance: 'application',
    signer: evidenceKeyId(application.publicKey) };
  const [internalVantage] = partnerScenario.observerLocations.internal;
  const [partnerVantage] = partnerScenario.observerLocations.partner;
  const pilotRoutePaths = { gateway: gatewayPath, partner: partnerPath, control: controlPath, internal: internalPath };
  const pilotObservers = new Map(Object.entries(pilotRoutePaths).map(([role, path]) => {
    const url = new URL(partnerScenario.requestTargets[role], role === 'partner' ? partnerOrigin : origin);
    const id = partnerScenario.observerLocations[role][0];
    const signer = evidenceKeyId((role === 'internal' ? internalObserver : observer).publicKey);
    return [path.id, { url: url.href, location: { id, signer, endpoint: { hostname: url.hostname,
      port: Number(url.port || 443), requestTargetSha256: digest(url.pathname + url.search) } } }];
  }));
  const pilotVantages = Object.fromEntries([...pilotObservers].map(([path, { location }]) => [path, [location]]));
  const approvedPilotPaths = Object.fromEntries(Object.entries(pilotRoutePaths).map(([role, path]) => {
    const { id, ...httpsObserver } = pilotObservers.get(path.id).location;
    return [role === 'gateway' ? 'ingress' : role, { path: path.id, observer: id, httpsObserver }];
  }));
  const internalCertificate = new X509Certificate(readFileSync(trusted.cert));
  const internalCbomImport = {
    path: internalPath.id, componentRefs: ['order-intake-leaf', 'order-intake-key'],
    bom: {
      bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
      components: [
        { type: 'cryptographic-asset', name: 'Order intake certificate', 'bom-ref': 'order-intake-leaf',
          cryptoProperties: { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } },
          hashes: [{ alg: 'SHA-256', content: digest(internalCertificate.raw) }] },
        { type: 'cryptographic-asset', name: 'Order intake public key', 'bom-ref': 'order-intake-key',
          cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
          hashes: [{ alg: 'SHA-256', content: digest(internalCertificate.publicKey.export({ type: 'spki', format: 'der' })) }] },
      ],
    },
  };
  const partnerWorkflow = await api('/' + partnerWorkflowId + '/confirm', { snapshot: partnerDiscovery.snapshotHash,
    cbomImports: [internalCbomImport],
    requiredPaths: [gatewayPath.id, partnerPath.id, controlPath.id, internalPath.id],
    successCriterion: partnerScenario.outcome.criterion,
    maxAgeSeconds: partnerScenario.maxAgeSeconds, vantages: pilotVantages,
    decisions: { [partnerPath.id]: partnerDecision, [controlPath.id]: controlDecision },
    outcomes: { [partnerPath.id]: partnerOutcome, [controlPath.id]: partnerOutcome },
    telemetry: [{ source: 'partner-events', profile: 'webhook', path: partnerPath.id, vantage: partnerVantage, signer: evidenceKeyId(telemetrySigner.publicKey),
      heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 0, allowedAlgorithms: [], maxLifetimeSeconds: null }] });
  const partnerPolicy = hash(partnerScenario.policyId);
  const { endpointSha256 } = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-review.mjs', 'destination-fingerprint',
    files('pilot-destination.json', { url: partnerDestination })], { encoding: 'utf8' }));
  const destinations = { primary: { route: 'partner-on-call', type: 'webhook', endpointSha256, receiptSigner: partnerReceiptSigner } };
  const approvedOrder = { operationSha256: randomBytes(32).toString('hex'), failureOperationSha256: randomBytes(32).toString('hex'),
    from: new Date().toISOString(),
    to: new Date(Date.now() + 5 * 60_000).toISOString() };
  const coordinatorBuild = readCoordinatorBuild();
  const partnerRelationship = { from: partnerPath.from.ci.id, to: partnerPath.to.ci.id, typeId: ciId('depends') };
  const pilotPlan = {
    evidenceClass: partnerScenario.evidenceClass,
    requireCurrentOwnership: true,
    requireReviewedPaths: true,
    requireDiscoveryCheckpoints: true,
    requireOrderReceiptWindow: true,
    workflowOwner: ciId('order operations'),
    responseOperators: ['operator'],
    authorizationSha256: hash(partnerScenario),
    destinations,
    approvedOrder,
    preflightNotBefore: approvedOrder.from,
    partnerRelationship,
    ...(coordinatorBuild && { coordinatorBuild }),
    enrollment: { schemaVersion: 2, targetSha256: selected.targetSha256, workflow: partnerWorkflowId,
      version: partnerWorkflow.version, policy: partnerPolicy, supportGroup: partnerOwner, outcome: partnerOutcome.assertion,
      controlOutcome: partnerOutcome, manualDependency: true, paths: approvedPilotPaths },
  };
  const authorization = canonicalJSON(partnerScenario);
  const authorizationFile = files('pilot-authorization.json', authorization);
  const pilotVerification = files('pilot-verification.json', verification);
  const scopedPilotCis = [gatewayPath, partnerPath, controlPath, internalPath].map(({ to }) => ({
    id: to.ci.id, visible: true, ownerId: to.ci.owner.id, supportGroupId: to.ci.support.id,
  }));
  const preflightEnv = { ...process.env, NODE_EXTRA_CA_CERTS: trusted.cert, FIXTURE_PILOT_DT: 'dt-access', FIXTURE_PILOT_SN: 'sn-access' };
  const runPreflight = async (provider, config) => JSON.parse((await promisify(execFile)(process.execPath,
    ['src/trust-' + provider + '-preflight.mjs', files(provider + '-preflight.json', config)], { env: preflightEnv, encoding: 'utf8' })).stdout);
  const [dynatrace, serviceNow] = await Promise.all([
    runPreflight('dynatrace', { schemaVersion: 1, origin, entity: partnerIngress, tokenEnv: 'FIXTURE_PILOT_DT' }),
    runPreflight('servicenow', { schemaVersion: 1, origin, entryEntity: partnerIngress, tokenEnv: 'FIXTURE_PILOT_SN',
      ciIds: scopedPilotCis.map(ci => ci.id), expectedLinks: ['control-partner', 'trading-partner'].map(to => ({
        from: ciId('order-gateway'), to: ciId(to), typeId: ciId('depends'),
      })) }),
  ]);
  assert.deepEqual(serviceNow.cis, scopedPilotCis);
  assert.deepEqual(serviceNow.links.map(link => link.status), ['observed', 'missing']);
  assert.equal(dynatrace.traceCoverageReason, 'sampled');
  const pilotPreflights = { dynatrace, serviceNow };
  const dynatraceArgs = ['--dynatrace', files('pilot-dynatrace.json', pilotPreflights.dynatrace)];
  const preflightArgs = [...dynatraceArgs, '--servicenow', files('pilot-servicenow.json', pilotPreflights.serviceNow)];
  const pilotEnrollment = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-review.mjs', 'approve',
    files('pilot-plan.json', pilotPlan), pilotVerification, files('pilot-approver.pem', approver.privateKey),
    '--authorization', authorizationFile, ...preflightArgs], { encoding: 'utf8' }));
  pilotPlan.preflightSha256 = { dynatrace: hash(dynatrace), serviceNow: hash(serviceNow) };
  const enrollmentFile = files('approved-pilot.json', pilotEnrollment);
  const enrollmentCommand = ['src/trust-pilot-review.mjs', 'enrollment'];
  const enrollmentArgs = [...enrollmentCommand, enrollmentFile, pilotVerification];
  const authorizationArgs = ['--authorization', authorizationFile];
  const fullEnrollmentArgs = [...enrollmentArgs, ...authorizationArgs, ...preflightArgs];
  const captureConfig = files('pilot-capture-config.json', { schemaVersion: 1, origin: base, tokenEnv: 'TRUSTSPAN_TEST_CAPTURE_TOKEN',
    verification: pilotVerification, enrollment: enrollmentFile, authorization: authorizationFile,
    dynatrace: dynatraceArgs[1], serviceNow: preflightArgs.at(-1) });
  const captureWith = config => async (mode, ...args) => {
    const { stdout } = await promisify(execFile)(process.execPath, ['src/trust-pilot-capture.mjs', mode, config, ...args], {
      env: { ...process.env, TRUSTSPAN_TEST_CAPTURE_TOKEN: reviewerAccess }, encoding: 'utf8',
    });
    const outputFlag = args.indexOf('--output');
    if (outputFlag === -1) return JSON.parse(stdout);
    assert.equal(stdout, '', 'File capture keeps the evidence out of stdout');
    return JSON.parse(readFileSync(args[outputFlag + 1], 'utf8'));
  };
  const runCapture = captureWith(captureConfig);
  const webhookPlan = { ...pilotPlan, webhookRuntimeSource: 'partner-events', requireOrderReceiptWindow: true };
  const webhookEnrollment = approvePilotEnrollment(webhookPlan, approver.privateKey, verifying);
  const webhookConfig = files('webhook-pilot-capture-config.json', { ...JSON.parse(readFileSync(captureConfig, 'utf8')),
    enrollment: files('webhook-pilot-enrollment.json', webhookEnrollment) });
  const runWebhookCapture = captureWith(webhookConfig);
  const reviewConfig = files('pilot-checkpoint-review.json', { schemaVersion: 1, verification: pilotVerification,
    enrollment: enrollmentFile, authorization: authorizationFile, dynatrace: dynatraceArgs[1], serviceNow: preflightArgs.at(-1) });
  const runPilotCheckpointReview = (stage, capture, ...args) => JSON.parse(execFileSync(process.execPath,
    ['src/trust-pilot-capture.mjs', 'verify-' + stage, reviewConfig, capture, ...args], { encoding: 'utf8', stdio: 'pipe' }));
  const enrollmentReview = JSON.parse(execFileSync(process.execPath, fullEnrollmentArgs, { encoding: 'utf8' }));
  assert.equal(enrollmentReview.enrollmentVerified, true);
  assert.equal(enrollmentReview.evidenceClass, 'fixture');
  assert.equal(enrollmentReview.enrollment.targetSha256, selected.targetSha256);
  assert.equal(enrollmentReview.enrollment.version, partnerWorkflow.version);
  assert.equal(enrollmentReview.enrollmentSha256, hash(pilotEnrollment));
  assert.deepEqual(enrollmentReview.approvedDestinations, destinations);
  assert.deepEqual(enrollmentReview.approvedOrder, approvedOrder);
  assert.deepEqual(enrollmentReview.approvedResponseOperators, pilotPlan.responseOperators);
  assert.equal(enrollmentReview.connectorReview.ingressCorrelation, 'matched');
  assert.equal(enrollmentReview.connectorReview.traceCoverage, 'unknown');
  assert.deepEqual(enrollmentReview.connectorReview.partnerRelationship, { ...partnerRelationship, status: 'missing' });
  assert.equal(enrollmentReview.connectorReview.captureVerified, true);
  assert.equal(enrollmentReview.connectorReview.approvedCaptureNotBefore, approvedOrder.from);
  assert.deepEqual(enrollmentReview.connectorReview.captures, { dynatrace: dynatrace.capture, serviceNow: serviceNow.capture });
  assert.deepEqual(enrollmentReview.connectorReview.connectorOriginSha256, {
    dynatrace: hash({ provider: 'dynatrace', origin }),
    serviceNow: hash({ provider: 'servicenow', origin }),
  });
  const { cis: omittedCiOwnership, ...legacyServiceNow } = pilotPreflights.serviceNow;
  const withoutCiOwnership = approvePilotEnrollment({ ...pilotPlan, evidenceClass: 'live-customer',
    preflightSha256: { dynatrace: hash(pilotPreflights.dynatrace), serviceNow: hash(legacyServiceNow) },
  }, approver.privateKey, verifying);
  const missingCiRecords = spawnSync(process.execPath, [...enrollmentCommand,
    files('pilot-without-ci-ownership.json', withoutCiOwnership), pilotVerification, ...authorizationArgs,
    ...dynatraceArgs, '--servicenow', files('pilot-legacy-servicenow.json', legacyServiceNow), '--require-live-evidence'], { encoding: 'utf8' });
  assert.equal(missingCiRecords.status, 2);
  assert.match(missingCiRecords.stderr, /Live pilot enrollment requires per-CI ServiceNow ownership records/);
  const implicitLiveEnrollment = spawnSync(process.execPath, [...enrollmentCommand,
    files('pilot-without-ci-ownership.json'), pilotVerification, ...authorizationArgs,
    ...dynatraceArgs, '--servicenow', files('pilot-legacy-servicenow.json')], { encoding: 'utf8' });
  assert.equal(implicitLiveEnrollment.status, 2);
  assert.match(implicitLiveEnrollment.stderr, /Live pilot enrollment requires per-CI ServiceNow ownership records/);
  const otherServiceNow = { ...pilotPreflights.serviceNow, entryEntity: 'SERVICE-AAAAAAAAAAAAAAAA' };
  const wrongIngressArgs = ['--servicenow', files('pilot-servicenow-wrong-ingress.json', otherServiceNow)];
  for (const [args, expected] of [
    [enrollmentArgs, /requires --authorization and both connector reports/],
    [[...fullEnrollmentArgs, '--require-live-evidence'], /requires a signed live-customer enrollment/],
    [[...enrollmentArgs, '--authorization', files('changed-pilot-authorization.json', authorization + '\n'), ...preflightArgs],
      /authorization record does not match/],
    [[...enrollmentArgs, ...authorizationArgs, ...dynatraceArgs, ...wrongIngressArgs],
      /Connector reports differ from the signed pilot enrollment/],
  ]) {
    const rejected = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, expected);
    assert.equal(rejected.stdout, '');
  }
  for (const [name, serviceNow, expected] of [
    ['wrong-ingress', otherServiceNow, /Pilot ingress correlation is mismatch/],
    ['missing-ownership', { ...pilotPreflights.serviceNow, ownershipReady: false, cis: scopedPilotCis.map((row, index) =>
      index === 1 ? { ...row, supportGroupId: null } : row) }, /Confirm the owner and support group/],
  ]) {
    const receipt = approvePilotEnrollment({
      ...pilotPlan, preflightSha256: { dynatrace: hash(pilotPreflights.dynatrace), serviceNow: hash(serviceNow) },
    }, approver.privateKey, verifying);
    const args = [...enrollmentCommand, files('pilot-enrollment-' + name + '.json', receipt), pilotVerification,
      ...authorizationArgs, ...dynatraceArgs, '--servicenow', files('pilot-servicenow-' + name + '.json', serviceNow)];
    const rejected = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, expected);
    assert.equal(rejected.stdout, '');
  }
  const partnerApi = (action, input) => api('/' + partnerWorkflowId + '/' + action, input);
  await partnerApi('monitor', { version: partnerWorkflow.version, policy: partnerPolicy });
  const internalKey = files('internal-observer.pem', internalObserver.privateKey);
  let activePartnerVersion = partnerWorkflow.version;
  const partnerProbe = (path, extra = {}) => {
    const { url, location } = pilotObservers.get(path.id);
    return runTrustProbe({ workflow: partnerWorkflowId, version: activePartnerVersion, targetSha256: selected.targetSha256,
      path: path.id, policy: partnerPolicy, lane: 'live', url, vantage: location.id, bindEndpoint: true,
      expectedStatus: 200, expectedBodySha256, disallowedIdentities: [], caFile: trusted.cert,
      signingKeyFile: path === internalPath ? internalKey : signingKeyFile, ...extra });
  };
  const probeInternal = () => partnerProbe(internalPath);
  const probeGateway = () => partnerProbe(gatewayPath);
  const verifyHealth = report => verifyTrustExport(report, 'workflow-health', verifying);
  const openHealth = report => openSignedEnvelope(report, 'workflow-health', [verifying.coordinator]).payload;
  const observation = (snapshot, path) => pathChecks(snapshot.paths.find(item => item.path.id === path.id))[0];
  const currentCheck = (report, path) => observation(openHealth(report), path);
  async function submitOrder(path, credentialId, operationSha256 = randomBytes(32).toString('hex')) {
    const binding = { targetSha256: selected.targetSha256, workflow: partnerWorkflowId, version: activePartnerVersion,
      path: path.id, policy: partnerPolicy, lane: 'live', vantage: pilotObservers.get(path.id).location.id };
    const shared = { ...binding, operationSha256 };
    const attempt = { binding: { ...binding, source: partnerDecision.source, action: partnerDecision.action } };
    partnerAttempts.set(operationSha256, attempt);
    const endpoint = path.id === controlPath.id ? controlEndpoint : partnerEndpoint;
    const id = 'msg_' + operationSha256;
    const timestamp = String(Math.floor(Date.now() / 1000));
    const payload = Buffer.from(JSON.stringify({ type: 'order.created', operationSha256 }));
    const signed = createHash('sha256').update(endpoint + '.' + id + '.' + timestamp + '.').update(payload).digest();
    const signature = sign(null, signed, partnerPublishers.get(credentialId).privateKey).toString('base64');
    const status = await new Promise((resolve, reject) => {
      const delivery = httpsRequest(pilotObservers.get(path.id).url, { method: 'POST', ca: readFileSync(trusted.cert),
        signal: AbortSignal.timeout(10_000), headers: { 'content-type': 'application/json', 'content-length': payload.length,
          'x-trustspan-operation': operationSha256, 'webhook-id': id, 'webhook-timestamp': timestamp, 'webhook-signature': 'v2a,' + signature },
      }, response => {
        response.on('error', reject);
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      });
      delivery.on('error', reject);
      delivery.end(payload);
    });
    assert.equal(status, partnerRevoked && credentialId === 'original-partner' ? 403 : 202);
    const observed = await partnerApi('check', await partnerProbe(path, { operationSha256 }));
    assert.equal(observed.trust, 'accepted');
    assert.equal(observed.operation, 'passed');
    assert.ok(attempt.evidence, 'The HTTPS order never reached the enrolled verifier');
    await partnerApi('verifier', attempt.evidence);
    return async (receiptDelayMs = 0) => {
      if (!attempt.acknowledged) await partnerProbe(internalPath, { operationSha256 });
      assert.ok(attempt.acknowledged, 'The fixture order has no business acknowledgment');
      const receipt = signWorkflowOutcome({ ...shared, assertion: partnerOutcome.assertion, source: partnerOutcome.source,
        provenance: partnerOutcome.provenance, eventSha256: hash({ operationSha256, kind: 'acknowledgment' }),
        observedAt: new Date().toISOString(), result: 'passed' }, application.privateKey);
      if (receiptDelayMs) await delay(receiptDelayMs);
      await partnerApi('outcome', receipt);
    };
  }
  const lastInternalCheck = await partnerApi('check', await probeInternal());
  await partnerApi('check', await probeGateway());
  await (await submitOrder(controlPath, 'control-partner'))();
  await (await submitOrder(partnerPath, 'original-partner'))();
  await assert.rejects(runCapture('baseline', '--require-live-evidence'), /requires a signed live-customer enrollment/);
  const baselineCaptureFile = join(dir, 'pilot-baseline-capture.json');
  const baselineCapture = await runCapture('baseline', '--output', baselineCaptureFile);
  await assert.rejects(runCapture('baseline', '--output', baselineCaptureFile), /Pilot capture output already exists/);
  assert.deepEqual(JSON.parse(readFileSync(baselineCaptureFile, 'utf8')), baselineCapture);
  if (process.platform !== 'win32') assert.equal(statSync(baselineCaptureFile).mode & 0o777, 0o600);
  const { baseline: baselineHealth, baselineGraph } = baselineCapture;
  const webhookBaselineFile = join(dir, 'webhook-pilot-baseline.json');
  const webhookBaseline = await runWebhookCapture('baseline', '--output', webhookBaselineFile);
  const webhookSourceReview = JSON.parse(execFileSync(process.execPath,
    ['src/trust-pilot-capture.mjs', 'verify-baseline', webhookConfig, webhookBaselineFile], { encoding: 'utf8' }));
  assert.equal(webhookSourceReview.baseline.webhookRuntime.source, 'partner-events');
  assert.equal(webhookSourceReview.baseline.webhookRuntime.path, approvedPilotPaths.partner.path);
  assert.equal(webhookSourceReview.baseline.webhookRuntime.observer, approvedPilotPaths.partner.observer);
  const webhookInspection = await runWebhookCapture('inspect-baseline');
  assert.equal(webhookInspection.review.status, 'ready');
  assert.equal(webhookInspection.review.checks.webhookRuntime.source, 'partner-events');
  assert.equal(webhookInspection.review.checks.webhookRuntime.observer, approvedPilotPaths.partner.observer);
  const baselineWithoutRuntime = structuredClone(webhookBaseline);
  delete baselineWithoutRuntime.baselineWebhookRuntime;
  await assert.rejects(runWebhookCapture('pending', files('webhook-baseline-without-source.json', baselineWithoutRuntime)),
    /Capture the signed webhook source baseline before continuing the pilot/);
  const missingSource = approvePilotEnrollment({ ...webhookPlan, webhookRuntimeSource: 'missing-webhook-source' },
    approver.privateKey, verifying);
  const missingSourceConfig = files('webhook-missing-source-config.json', { ...JSON.parse(readFileSync(webhookConfig, 'utf8')),
    enrollment: files('webhook-missing-source-enrollment.json', missingSource) });
  await assert.rejects(captureWith(missingSourceConfig)('baseline'), /missing the approved source, path or observer/);

  const routingDestinations = { ...destinations, backup: {
    route: 'pilot-backup', type: 'webhook', endpointSha256: incidentDestinationFingerprint(pilotBackupUrl),
  }, handoff: { group: handoffGroup, destination: {
    route: 'order-operations', type: 'webhook', endpointSha256: incidentDestinationFingerprint(handoffDestination), receiptSigner: handoffReceiptSigner,
  } } };
  const approvedRoutingPlan = { ...pilotPlan, destinations: routingDestinations, requireRoutingPreflight: true,
    requireIncidentWindowCheckpoints: true };
  const routingEnrollment = approvePilotEnrollment(approvedRoutingPlan, approver.privateKey, verifying);
  const routingInput = { origin: base, token: reviewerAccess, enrollment: routingEnrollment, authorization, preflights: pilotPreflights };
  const routingEndpoint = '/' + partnerWorkflowId + '/pilot-routing-preflight';
  assert.equal((await request(reviewerAccess, otherRoot + routingEndpoint, routingEnrollment)).status, 403);
  assert.equal((await request(collectorAccess, root + routingEndpoint, routingEnrollment)).status, 403);
  const countPilotNotices = () => routedReceipts.filter(item => item.event.workflow === partnerWorkflowId).length;
  const noticesBeforeRouting = countPilotNotices();
  const routingBaseline = await capturePilot('baseline', routingInput, verifying);
  assert.equal(countPilotNotices(), noticesBeforeRouting, 'The routing preflight must not send a notification');
  assert.ok(routingBaseline.baselineRouting);
  assert.ok(routingBaseline.baselineIncidentWindow);
  const { payload: routingPayload } = openSignedEnvelope(routingBaseline.baselineRouting, 'trust-pilot-routing-preflight', [verifying.coordinator]);
  assert.equal(routingPayload.approvalSha256, hash(routingEnrollment));
  assert.ok([partnerDestination, pilotBackupUrl, handoffDestination].every(url => !JSON.stringify(routingPayload).includes(url)));
  const routingReviewConfig = files('routing-checkpoints.json', { ...JSON.parse(readFileSync(reviewConfig, 'utf8')),
    enrollment: files('routing-enrollment.json', routingEnrollment) });
  const reviewedRoutingBaseline = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-capture.mjs', 'verify-baseline',
    routingReviewConfig, files('routing-baseline.json', routingBaseline)], { encoding: 'utf8' }));
  assert.deepEqual(reviewedRoutingBaseline.baseline.routingPreflight.checks.map(check => [check.role, check.status]),
    [['primary', 'matched'], ['backup', 'matched'], ['handoff', 'matched']]);
  assert.equal(reviewedRoutingBaseline.baseline.incidentWindow.signedCheckpoints, true);
  const routingInspection = await capturePilot('inspect-baseline', routingInput, verifying);
  assert.equal(routingInspection.review.status, 'ready');
  assert.deepEqual(Object.values(routingInspection.review.checks).map(check => check.status),
    ['ready', 'ready', 'ready', 'ready', 'not-required', 'ready']);
  const inspectionFile = files('routing-inspection.json', routingInspection);
  const offlineInspection = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-capture.mjs', 'verify-inspection',
    routingReviewConfig, inspectionFile], { encoding: 'utf8' }));
  assert.deepEqual(offlineInspection, routingInspection.review);
  assert.throws(() => verifyPilotBaselineInspection({ ...routingInspection, evidence: { ...routingInspection.evidence, graph: null } },
    routingInput, verifying), /Pilot inspection differs from the signed evidence and approved enrollment/);
  assert.equal(countPilotNotices(), noticesBeforeRouting, 'Inspection must not send a notification');
  const olderCoordinator = (url, options) => {
    if (url.pathname.endsWith('/incident-window')) url.searchParams.delete('includeCheckpoints');
    return fetch(url, options);
  };
  const olderWindowInspection = await capturePilot('inspect-baseline', routingInput, verifying, { fetcher: olderCoordinator });
  assert.equal(olderWindowInspection.review.status, 'hold');
  assert.equal(olderWindowInspection.review.checks.incidentWindow.status, 'hold');
  assert.match(olderWindowInspection.review.checks.incidentWindow.reason, /requires signed checkpoints and carry-in/);
  assert.deepEqual(verifyPilotBaselineInspection(olderWindowInspection, routingInput, verifying), olderWindowInspection.review);
  await assert.rejects(capturePilot('baseline', routingInput, verifying, { fetcher: olderCoordinator }),
    /Baseline incident window requires signed checkpoints/);
  const carriedIncident = async (url, options) => {
    const response = await fetch(url, options);
    if (!url.pathname.endsWith('/incident-window')) return response;
    const { payload } = openSignedEnvelope(await response.json(), 'workflow-incident-window', [verifying.coordinator]);
    payload.incidents = [{ id: hash('incident open from an earlier monitoring session'),
      openedAt: new Date(Date.parse(payload.monitoringSince) - 1000).toISOString(), closedAt: null,
      openingCheckpointSha256: hash('earlier session opening'), closingCheckpointSha256: null }];
    return Response.json(seal(payload, coordinator.privateKey));
  };
  const carryInInspection = await capturePilot('inspect-baseline', routingInput, verifying, { fetcher: carriedIncident });
  assert.equal(carryInInspection.review.checks.health.status, 'ready');
  assert.equal(carryInInspection.review.status, 'hold');
  assert.match(carryInInspection.review.checks.incidentWindow.reason, /incident was still open/);
  await assert.rejects(capturePilot('baseline', routingInput, verifying, { fetcher: carriedIncident }),
    /incident was still open/);
  const unavailableInspection = await capturePilot('inspect-baseline', routingInput, verifying, {
    fetcher: (url, options) => url.pathname.endsWith('/health-export') ?
      Response.json({ error: 'Untrusted provider response' }, { status: 503 }) : fetch(url, options),
  });
  assert.equal(unavailableInspection.review.status, 'hold');
  assert.equal(unavailableInspection.review.checks.health.status, 'unavailable');
  assert.equal(unavailableInspection.review.checks.discovery.status, 'ready');
  assert.ok(unavailableInspection.evidence.routing, 'An unavailable health snapshot must not prevent collecting the signed routing receipt');
  assert.equal(unavailableInspection.review.checks.incidentWindow.status, 'unavailable');
  assert.doesNotMatch(JSON.stringify(unavailableInspection), /Untrusted provider response/);
  // Exercise the live approval rules with ephemeral fixture keys. Published artifacts retain their fixture approval.
  const livePlan = { ...pilotPlan, evidenceClass: 'live-customer' };
  const liveEnrollment = approvePilotEnrollment(livePlan, approver.privateKey, verifying,
    Date.parse(openSignedEnvelope(pilotEnrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys).payload.approvedAt));
  const { payload: liveApproval } = openSignedEnvelope(liveEnrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys);
  assert.equal(liveApproval.requireRoutingPreflight, true);
  assert.equal(liveApproval.requireNoticeSequence, true);
  assert.equal(liveApproval.requireIncidentWindowCheckpoints, true);
  assert.equal(liveApproval.requireCoordinatorBuildContinuity, true);
  assert.equal(liveApproval.requireImpactObserverContinuity, true);
  assert.equal(liveApproval.requireRecoveryCertificateContinuity, true);
  const liveBaseline = await capturePilot('baseline', { ...routingInput, enrollment: liveEnrollment }, verifying, { requireLive: true });
  assert.ok(liveBaseline.baselineRouting, 'A new live approval must collect the signed route check without any routing flag in the draft');
  assert.ok(liveBaseline.baselineIncidentWindow, 'A new live approval must collect the baseline incident window');
  const { payload: liveRouteCheck } = openSignedEnvelope(liveBaseline.baselineRouting, 'trust-pilot-routing-preflight', [verifying.coordinator]);
  assert.equal(liveRouteCheck.approvalSha256, hash(liveEnrollment));
  for (const field of ['requireRoutingPreflight', 'requireNoticeSequence', 'requireIncidentWindowCheckpoints',
    'requireCoordinatorBuildContinuity', 'requireImpactObserverContinuity', 'requireRecoveryCertificateContinuity']) {
    assert.throws(() => approvePilotEnrollment({ ...livePlan, [field]: false }, approver.privateKey, verifying),
      /must be required when specified/);
  }
  const approvalWithWrongRouting = approvePilotEnrollment({ ...approvedRoutingPlan, destinations: {
    ...routingDestinations,
    primary: { ...routingDestinations.primary, endpointSha256: hash('other endpoint'), receiptSigner: handoffReceiptSigner },
    handoff: { ...routingDestinations.handoff, group: ciId('another team'),
      destination: { ...routingDestinations.handoff.destination, receiptSigner: partnerReceiptSigner } },
  } }, approver.privateKey, verifying);
  await assert.rejects(capturePilot('baseline', { ...routingInput, enrollment: approvalWithWrongRouting }, verifying),
    /Pilot routing preflight held: partner-on-call \(endpoint-fingerprint, receiver-signing-key\).*order-operations \(support-group, receiver-signing-key\)/);
  const heldInspectionInput = { ...routingInput, enrollment: approvalWithWrongRouting };
  unavailableCmdb = true;
  try {
    assert.equal((await setup('discover', 'operator', {})).status, 202);
    await until('stale discovery before inspection', async () => {
      const view = await api('');
      return !view.discovery.refreshing && view.discovery.coverage.reason === 'refresh-failed';
    });
    const heldInspection = await capturePilot('inspect-baseline', heldInspectionInput, verifying);
    assert.equal(heldInspection.review.status, 'hold');
    const { discovery, routing, graph } = heldInspection.review.checks;
    assert.equal(discovery.status, 'hold');
    assert.deepEqual(discovery.issues, [{ stage: 'servicenow-cmdb', reason: 'unavailable' }]);
    assert.equal(graph.status, 'hold');
    assert.equal(routing.status, 'hold');
    assert.deepEqual(routing.routes.filter(check => check.status === 'hold').map(check => check.role), ['primary', 'handoff']);
    assert.deepEqual(verifyPilotBaselineInspection(heldInspection, heldInspectionInput, verifying), heldInspection.review);
    assert.equal(countPilotNotices(), noticesBeforeRouting, 'A held inspection must not send a notification');
  } finally {
    unavailableCmdb = false;
  }
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('current discovery after inspection', async () => {
    const view = await api('');
    return !view.discovery.refreshing && view.discovery.coverage.status === 'current';
  });
  const freshApproval = approvePilotEnrollment({ ...approvedRoutingPlan, workflowOwner: ciId('different accountable owner') },
    approver.privateKey, verifying, Date.parse(openSignedEnvelope(routingEnrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys).payload.approvedAt));
  await assert.rejects(capturePilot('pending', { ...routingInput, enrollment: freshApproval }, verifying, {
    prior: { ...routingBaseline, enrollmentSha256: hash(freshApproval) },
    fetcher: () => assert.fail('A routing preflight from another approval must fail before any request'),
  }), /Pilot routing preflight belongs to another signed approval/);
  const baselineReview = runPilotCheckpointReview('baseline', baselineCaptureFile);
  assert.equal(baselineReview.evidenceClass, 'fixture');
  assert.equal(baselineReview.stage, 'baseline');
  assert.equal(baselineReview.checkpointSha256, hash(baselineCapture));
  assert.equal(baselineReview.baseline.dependencies.connectorOriginsMatched, true);
  assert.deepEqual(baselineReview.baseline.dependencies.discovery.coverage, { status: 'current', reason: null });
  assert.equal(baselineReview.currentOwnershipVerified, true);
  assert.equal(baselineReview.baseline.dependencies.pathReview.status, 'reviewed');
  assert.throws(() => runPilotCheckpointReview('pending', baselineCaptureFile));
  assert.throws(() => runPilotCheckpointReview('baseline', baselineCaptureFile, '--require-live-evidence'), /requires a signed live-customer enrollment/);
  assert.equal(baselineCapture.schemaVersion, 3);
  assert.ok(verifyTrustExport(baselineGraph, 'trust-graph-impact', verifying));
  const wrongBaselineOrigin = editGraphImpact(baselineGraph, graph => {
    graph.connectorOriginSha256.dynatrace = hash('a different configured Dynatrace tenant');
  });
  const { payload: { graph: wrongBaselineView } } = openSignedEnvelope(wrongBaselineOrigin, 'trust-graph-impact', [verifying.coordinator]);
  await assert.rejects(capturePilot('baseline', { origin: base, token: reviewerAccess, enrollment: pilotEnrollment, authorization,
    preflights: pilotPreflights }, verifying, { fetcher: async (url, request) => {
    if (url.pathname.endsWith('/health-export')) return Response.json(baselineHealth);
    if (url.pathname.endsWith('/graph')) return Response.json(wrongBaselineView);
    assert.ok(url.pathname.endsWith('/graph-impact') && request.method === 'POST');
    return Response.json({ evidence: wrongBaselineOrigin });
  } }), /Signed pilot graph connector origins differ from the reviewed preflights/);
  partnerCiOwnerOverride = 'temporary trading partner owner';
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  const driftedHealth = await until('ServiceNow owner changed while the routing group stayed fixed', async () => {
    const document = await partnerApi('health-export');
    const path = openHealth(document).paths.find(item => item.path.id === partnerPath.id);
    return path.currentOwnership?.ownerId === ciId(partnerCiOwnerOverride) ? document : null;
  });
  const driftedPath = openHealth(driftedHealth).paths.find(item => item.path.id === partnerPath.id);
  assert.equal(driftedPath.currentOwnership.supportGroupId, partnerOwner);
  assert.equal(driftedPath.path.to.ci.owner.id, partnerPath.to.ci.owner.id);
  assert.equal(driftedPath.ownerSource, 'path');
  const driftReason = /Current ServiceNow ownership differs for the partner path \(ownerId\)/;
  await assert.rejects(runCapture('baseline'), driftReason);
  const driftedCapture = { ...baselineCapture, baseline: driftedHealth };
  const driftedCaptureFile = files('baseline-ownership-drift.json', driftedCapture);
  assert.throws(() => runPilotCheckpointReview('baseline', driftedCaptureFile), driftReason);
  partnerCiOwnerOverride = undefined;
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('restored ServiceNow owner before the pilot run', async () => {
    const document = await partnerApi('health-export');
    const path = openHealth(document).paths.find(item => item.path.id === partnerPath.id);
    return path.currentOwnership?.ownerId === partnerPath.to.ci.owner.id;
  });

  async function refreshExtraPartnerPath(present) {
    extraPartnerPath = present;
    assert.equal((await setup('discover', 'operator', {})).status, 202);
    await until(present ? 'discover the late receipt archive dependency' : 'remove the late receipt archive dependency', async () => {
      const state = await api('');
      if (!state.discovery.refreshing && state.discovery.error) throw new Error(state.discovery.error);
      const row = state.workflows.find(workflow => workflow.id === partnerWorkflowId);
      const draft = state.snapshot?.workflows.find(workflow => workflow.id === partnerWorkflowId);
      const branchPresent = Boolean(draft?.edges.some(edge => edge.to.id === 'SERVICE-late-partner-receipt'));
      return !state.discovery.refreshing && branchPresent === present && Boolean(row?.unreviewedPaths) === present;
    });
  }

  await refreshExtraPartnerPath(true);
  await assert.rejects(runCapture('baseline'), /Review discovered and hidden required paths before qualifying the pilot/);
  await refreshExtraPartnerPath(false);
  const lookalike = await partnerProbe(partnerPath, { url: partnerOrigin + partnerScenario.requestTargets.gateway, correlateOutcome: true });
  const { payload: lookalikeCheck } = openSignedEnvelope(lookalike, 'workflow-check', verifying.trust.evidenceKeys);
  assert.equal(lookalikeCheck.trust, 'accepted');
  assert.equal(lookalikeCheck.operation, 'passed');
  await assert.rejects(partnerApi('check', lookalike), /enrolled HTTPS endpoint and request target/);
  assert.equal(verifyHealth(baselineHealth).status, 'healthy');
  const scopedCbomAction = 'cbom?' + new URLSearchParams({ format: 'signed', workflow: partnerWorkflowId });
  const baselineCbomResponse = await setup(scopedCbomAction, 'operator');
  assert.equal(baselineCbomResponse.status, 200);
  const baselineCbom = await baselineCbomResponse.json();
  const beforePartnerOutage = routedReceipts.length;
  partnerRevoked = true;
  partnerTls.setSecureContext({ cert: readFileSync(outsidePolicy.cert), key: outsidePolicy.key });
  await delay(5);
  const firstRejection = await partnerProbe(partnerPath, { correlateOutcome: true });
  assert.equal((await partnerApi('check', firstRejection)).trust, 'rejected');
  assert.equal(verifyHealth(await partnerApi('health-export')).incident, null);
  await delay(5);
  const failureReceipt = await partnerProbe(partnerPath, { operationSha256: approvedOrder.failureOperationSha256 });
  assert.equal((await partnerApi('check', failureReceipt)).trust, 'rejected');
  const transportFailed = await partnerApi('health-export');
  const incidentIdForPartner = verifyHealth(transportFailed).incident.id;
  assert.equal(verifyHealth(transportFailed).status, 'broken');
  assert.equal(currentCheck(transportFailed, controlPath).status, 'healthy');
  partnerTls.setSecureContext(trustedTls);
  await submitOrder(partnerPath, 'original-partner');
  const deniedPartner = await partnerApi('health-export');
  assert.equal(currentCheck(deniedPartner, partnerPath).decisions[0].status, 'denied');
  assert.equal(currentCheck(deniedPartner, partnerPath).outcome.status, 'missing');
  assert.equal(currentCheck(deniedPartner, controlPath).status, 'healthy');
  const partnerNotice = async kind => until('partner webhook ' + kind, () => routedReceipts.slice(beforePartnerOutage).find(
    entry => entry.route === 'partner-on-call' && entry.event.id === incidentIdForPartner && entry.event.kind === kind));
  await partnerNotice('trust-incident-opened');
  await partnerApi('incident', { incident: incidentIdForPartner, request: randomUUID(), type: 'acknowledged', note: '' });
  await partnerApi('incident', { incident: incidentIdForPartner, request: randomUUID(), type: 'mitigation',
    note: 'Restored TLS and replaced the revoked partner credential. Confirm the order acknowledgment.' });
  const partnerHandoff = await partnerApi('incident', { incident: incidentIdForPartner, request: randomUUID(),
    type: 'reassigned', group: handoffGroup, previousAssignment: null, note: 'Order operations will confirm the partner acknowledgment.' });
  assert.deepEqual(partnerHandoff.fromGroups, [partnerOwner]);
  await until('approved partner handoff receipt', async () => {
    const document = await partnerApi('incident-export?id=' + incidentIdForPartner);
    return verifyIncidentMetrics(document, verifying).responseAssignments?.[0].notification.assignedTeamAcceptedAt;
  });
  await delay(5);
  acknowledgeOrders = false;
  const acknowledge = await submitOrder(partnerPath, 'replacement-partner', approvedOrder.operationSha256);
  sampledPartnerTraces = true;
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  const partial = await until('partner topology refreshed with sampled traces', async () => {
    const state = await api('');
    return state.snapshot?.traceCoverage ? partnerDraft(state, 'manual') : null;
  });
  assert.deepEqual([...partial.edge.sources].sort(), ['manual', 'topology']);
  assert.equal(partial.edge.to.ci.support.id, partnerOwner);
  await assert.rejects(runCapture('pending', baselineCaptureFile, '--output', baselineCaptureFile), /Pilot capture output already exists/);
  assert.deepEqual(JSON.parse(readFileSync(baselineCaptureFile, 'utf8')), baselineCapture);
  await refreshExtraPartnerPath(true);
  const latePathCaptureFile = join(dir, 'pilot-pending-late-path.json');
  const latePathCapture = await runCapture('pending', baselineCaptureFile, '--output', latePathCaptureFile);
  const latePathReview = runPilotCheckpointReview('pending', latePathCaptureFile);
  const { pathReview: extraPathReview } = latePathReview.pending;
  assert.equal(extraPathReview.status, 'hold');
  assert.equal(extraPathReview.gaps.length, 1);
  const [latePath] = extraPathReview.gaps;
  assert.equal(latePath.status, 'unknown');
  assert.equal(latePath.from, 'SERVICE-partner');
  assert.equal(latePath.to, 'SERVICE-late-partner-receipt');
  assert.equal(latePath.ownerSource, 'workflow-fallback');
  assert.ok(latePath.supportGroup?.id);
  const disguisedPendingGraph = editGraphImpact(latePathCapture.pendingGraph, graph => {
    graph.workflowPathReview.reviewed = [...graph.workflowPathReview.reviewed, latePath.path].sort();
    graph.gaps = graph.gaps.filter(gap => gap.source !== 'workflow-path-review' || gap.path !== latePath.path);
  });
  assert.throws(() => runPilotCheckpointReview('pending', files('disguised-new-path.json', {
    ...latePathCapture, pendingGraph: disguisedPendingGraph,
  })), /Graph path review differs from signed workflow enrollment/);
  await refreshExtraPartnerPath(false);
  const captureInput = { origin: base, token: reviewerAccess, enrollment: pilotEnrollment, authorization, preflights: pilotPreflights };
  unavailableCmdb = true;
  try {
    assert.equal((await setup('discover', 'operator', {})).status, 202);
    await until('ServiceNow failure during the pending order', async () => {
      const view = await api('');
      return view.discovery.coverage.status === 'stale' && view.discovery.coverage.reason === 'refresh-failed';
    });
    await assert.rejects(capturePilot('pending', captureInput, verifying, { prior: baselineCapture }),
      /Refresh unverified connector discovery before capturing current pilot ownership/);
  } finally {
    unavailableCmdb = false;
  }
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('current connector snapshot with sampled traces after ServiceNow recovers', async () => {
    const view = await api('');
    return view.discovery.coverage.status === 'partial' && view.discovery.coverage.reason === 'sampled';
  });
  const pendingCaptureFile = join(dir, 'pilot-pending-capture.json');
  const pendingCapture = await runCapture('pending', baselineCaptureFile, '--output', pendingCaptureFile);
  const { pending: waitingForOrder, pendingGraph, pendingIncident } = pendingCapture;
  const routingPending = await capturePilot('pending', routingInput, verifying, { prior: routingBaseline });
  const { baselineRouting: savedRouting, ...missingRouting } = routingPending;
  assert.deepEqual(savedRouting, routingBaseline.baselineRouting);
  await assert.rejects(capturePilot('complete', routingInput, verifying, {
    prior: missingRouting, fetcher: () => assert.fail('Missing routing must fail before any request'),
  }), /Supply the signed pilot routing preflight/);
  assert.deepEqual(verifyHealth(waitingForOrder).incident, { id: incidentIdForPartner, open: true });
  assert.equal(verifyHealth(waitingForOrder).status, 'unverified');
  assert.equal(currentCheck(waitingForOrder, partnerPath).decisions[0].status, 'accepted');
  assert.equal(currentCheck(waitingForOrder, partnerPath).outcome.status, 'missing');
  const { payload: { graph: waitingGraph } } = openSignedEnvelope(pendingGraph, 'trust-graph-impact', [verifying.coordinator]);
  assert.equal(waitingGraph.traceCoverage.reason, 'sampled');
  assert.equal(pendingCapture.enrollmentSha256, hash(pilotEnrollment));
  const describeService = ({ id, name }) => ({ id, name });
  const extraProvenance = { from: describeService(partnerPath.from), to: describeService(partnerPath.to), origins: [] };
  const addUnapprovedProvenance = graph => {
    graph.reviewedGraphPathStates = [{ path: partnerPath.id, status: 'present', ...extraProvenance }];
  };
  const extraProvenanceSha256 = hash({ [partnerPath.id]: extraProvenance });
  const invalidPendingGraphs = [
    [addUnapprovedProvenance, /Graph path provenance differs from signed workflow enrollment/],
    [graph => { graph.discoveryHealth.configurationSha256 = hash('different configuration on the same origins'); },
      /Connector discovery configuration changed after the approved baseline/],
    [graph => { graph.connectorOriginSha256.dynatrace = hash('another Dynatrace tenant'); },
      /Signed pilot graph connector origins differ from the reviewed preflights/],
    [graph => { graph.nodes.find(node => node.kind === 'service' && node.ref === partnerPath.to.id).owner.id = ciId('wrong support group'); },
      /Pilot graph routing differs from ServiceNow for the partner path/],
    [graph => { graph.nodes.find(node => node.kind === 'service' && node.ref === partnerPath.to.id).currentOwnership.ciId = ciId('different CI'); },
      /Current ServiceNow ownership differs for the partner path \(ciId\)/],
    [graph => { delete graph.nodes.find(node => node.kind === 'service' && node.ref === partnerPath.to.id).currentOwnership; },
      /Current ServiceNow ownership is unresolved for the partner path/],
  ];
  for (const [edit, error] of invalidPendingGraphs) {
    const invalidGraph = editGraphImpact(pendingGraph, edit);
    const { payload: { graph } } = openSignedEnvelope(invalidGraph, 'trust-graph-impact', [verifying.coordinator]);
    await assert.rejects(capturePilot('pending', captureInput, verifying, { prior: baselineCapture, fetcher: async url => {
      if (url.pathname.endsWith('/health-export')) return Response.json(waitingForOrder);
      if (url.pathname.endsWith('/graph')) return Response.json(graph);
      assert.ok(url.pathname.endsWith('/graph-impact'), 'The invalid graph must stop capture before incident export');
      return Response.json({ evidence: invalidGraph });
    } }), error);
    await assert.rejects(capturePilot('complete', captureInput, verifying, {
      prior: { ...pendingCapture, pendingGraph: invalidGraph },
      fetcher: () => assert.fail('The saved invalid graph must stop capture before any coordinator request'),
    }), error);
  }
  const changedPendingScope = seal({ ...openHealth(waitingForOrder), reviewedGraphPathDetailsSha256: extraProvenanceSha256 },
    coordinator.privateKey);
  const changedPendingGraph = editGraphImpact(pendingGraph, addUnapprovedProvenance);
  verifyHealth(changedPendingScope);
  assert.ok(verifyTrustExport(changedPendingGraph, 'trust-graph-impact', verifying));
  await assert.rejects(capturePilot('complete', captureInput, verifying, {
    prior: { ...pendingCapture, pending: changedPendingScope, pendingGraph: changedPendingGraph },
    fetcher: () => assert.fail('Changed provenance must stop capture before any coordinator request'),
  }), /Reviewed dependency provenance changed after the signed pilot baseline/);
  const { payload: openIncident } = openSignedEnvelope(pendingIncident, 'trust-incident', [verifying.coordinator]);
  const pendingReview = runPilotCheckpointReview('pending', pendingCaptureFile);
  assert.equal(pendingReview.checkpointSha256, hash(pendingCapture));
  assert.equal(pendingReview.pending.incident, incidentIdForPartner);
  assert.equal(pendingReview.pending.response.responseOperatorsVerified, true);
  assert.equal(pendingReview.currentOwnershipVerified, true);
  const unresolvedPending = structuredClone(openIncident);
  const pendingPath = unresolvedPending.checks[0].paths.find(item => item.path.id === partnerPath.id);
  pendingPath.currentOwnership.ownerId = null;
  assert.throws(() => runPilotCheckpointReview('pending', files('pending-unresolved-owner.json', { ...pendingCapture,
    pendingIncident: seal(unresolvedPending, coordinator.privateKey) })), /Current ServiceNow ownership is unresolved for the partner path/);
  assert.equal(pendingReview.pending.traceCoverage.status, 'unknown');
  assert.equal(pendingReview.pending.response.approvedOpening.primary.status, 'confirmed');
  assert.equal(pendingReview.pending.pathReview.status, 'reviewed');

  assert.throws(() => runPilotCheckpointReview('baseline', pendingCaptureFile));
  const lateBaseline = editGraphImpact(baselineGraph, (graph, _, payload) => { graph.at = payload.at = waitingGraph.at; });
  assert.throws(() => runPilotCheckpointReview('pending', files('late-baseline.json', { ...pendingCapture, baselineGraph: lateBaseline })),
    /baseline dependency graph must precede the signed opening failure/);
  assert.throws(() => runPilotCheckpointReview('pending', files('untrusted-pending.json', { ...pendingCapture,
    pendingIncident: seal(openIncident, observer.privateKey) })), /Untrusted signer/);
  assert.ok(openIncident.events.at(-1).open);
  for (const [action, message] of [['acknowledged', 'acknowledgment'], ['mitigation', 'mitigation']]) {
    for (const [actions, error] of [
      [openIncident.actions.filter(item => item.type !== action), 'requires a recorded ' + message + ' before recovery'],
      [openIncident.actions.map(item => item.type === action ? { ...item, actor: 'another-operator' } : item),
        message + ' was recorded by an unapproved operator'],
    ]) {
      const incident = seal({ ...openIncident, actions }, coordinator.privateKey);
      await assert.rejects(capturePilot('pending', { origin: base, token: reviewerAccess, enrollment: pilotEnrollment,
        authorization, preflights: pilotPreflights }, verifying, { prior: baselineCapture, fetcher: async url => {
        if (url.pathname.endsWith('/health-export')) return Response.json(waitingForOrder);
        if (url.pathname.endsWith('/graph')) return Response.json(waitingGraph);
        if (url.pathname.endsWith('/graph-impact')) return Response.json({ evidence: pendingGraph });
        assert.ok(url.pathname.endsWith('/incident-export'));
        return Response.json(incident);
      } }), new RegExp(error));
    }
  }
  const completedCaptureFile = join(dir, 'pilot-complete-capture.json');
  await assert.rejects(runCapture('complete', pendingCaptureFile, '--output', completedCaptureFile), /Wait for verified recovery/);
  assert.equal(existsSync(completedCaptureFile), false);
  assert.deepEqual(JSON.parse(readFileSync(pendingCaptureFile, 'utf8')), pendingCapture);
  const runtimeTelemetry = partnerAttempts.get(approvedOrder.operationSha256).telemetry;
  const runtimePath = root + '/' + partnerWorkflowId;
  assert.equal((await request(reviewerAccess, runtimePath + '/telemetry', runtimeTelemetry)).status, 403);
  assert.equal((await read(collectorAccess, runtimePath + '/telemetry', runtimeTelemetry)).accepted, 1);
  const correlationPath = runtimePath + '/runtime-report?includeWindowReceipts=true';
  assert.equal((await request(collectorAccess, correlationPath)).status, 403);
  assert.equal((await request(otherOperatorAccess, correlationPath)).status, 403);
  const reviewRuntimeOperation = async () => {
    const runtimeReport = await read(reviewerAccess, correlationPath);
    const verified = verifyTrustExport(runtimeReport.evidence, 'trust-runtime-report', verifying);
    assert.deepEqual(verified.windowCoverage, [{ source: 'partner-events', status: 'receipt-verified', receipts: 1 }]);
    assert.deepEqual(verified.heartbeatCoverage, [{ source: 'partner-events', status: 'receipt-verified', receipts: 1 }]);
    assert.deepEqual(verified.coordinatorBuild, coordinatorBuild);
    assert.equal(verified.operationLinks.length, 1);
    const [link] = verified.operationLinks;
    assert.equal(link.operationSha256, approvedOrder.operationSha256);
    assert.equal(link.probeResult, 'passed');
    assert.equal(link.verifierPolicyStatus, 'accepted');
    return { link, document: runtimeReport.evidence };
  };
  const webhookPendingFile = join(dir, 'webhook-pilot-pending.json');
  const webhookPending = await runWebhookCapture('pending', webhookBaselineFile, '--output', webhookPendingFile);
  const webhookPendingReview = JSON.parse(execFileSync(process.execPath,
    ['src/trust-pilot-capture.mjs', 'verify-pending', webhookConfig, webhookPendingFile], { encoding: 'utf8' }));
  assert.equal(webhookPendingReview.pending.webhookRuntime.operationSha256, approvedOrder.operationSha256);
  assert.equal(webhookPendingReview.pending.webhookRuntime.outcome, 'missing');
  const { link: pendingRuntimeOperation, document: pendingRuntime } = await reviewRuntimeOperation();
  assert.equal(pendingRuntimeOperation.outcomeResult, 'missing');
  assert.equal(pendingRuntimeOperation.outcomeReceiptSha256, null);
  acknowledgeOrders = true;
  const { promise: pauseRecoveryResponse, resolve: resumeRecoveryResponse } = Promise.withResolvers();
  pendingPartnerRecoveryResponse = pauseRecoveryResponse;
  let awaitingRecoveryNotice;
  try {
    await acknowledge(15);
    await partnerNotice('trust-incident-recovered');
    awaitingRecoveryNotice = await until('signed recovery before destination confirmation', async () => {
      const report = await partnerApi('incident-export?id=' + incidentIdForPartner);
      const { payload } = openSignedEnvelope(report, 'trust-incident', [verifying.coordinator]);
      const notice = payload.deliveries.find(delivery => delivery.kind === 'trust-incident-recovered');
      return !notice?.confirmedAt && notice?.routeStates?.some(route => route.name === 'partner-on-call' &&
        route.status === 'sending') ? report : null;
    });
    assert.equal(verifyTrustExport(awaitingRecoveryNotice, 'trust-incident', verifying).recoveryVerified, true);
  } finally {
    pendingPartnerRecoveryResponse = undefined;
    resumeRecoveryResponse();
  }
  const partnerRecovery = await until('partner incident delivery receipt', async () => {
    const report = await partnerApi('incident-export?id=' + incidentIdForPartner);
    const { payload } = openSignedEnvelope(report, 'trust-incident', [verifying.coordinator]);
    return payload.deliveries.some(delivery => delivery.kind === 'trust-incident-recovered' && delivery.deliveredAt) ? report : null;
  });
  assert.equal(verifyTrustExport(partnerRecovery, 'trust-incident', verifying).recoveryVerified, true);
  function withoutDeliveryAcceptance(document, kind) {
    const { payload } = openSignedEnvelope(document, 'trust-incident', [verifying.coordinator]);
    const queued = payload.deliveries.find(delivery => delivery.kind === kind);
    queued.attempts = 0;
    queued.deliveredAt = null;
    delete queued.confirmedAt;
    delete queued.acceptedDestinations;
    delete queued.routeStates;
    return seal(payload, coordinator.privateKey);
  }
  await assert.rejects(capturePilot('complete', { origin: base, token: reviewerAccess, enrollment: pilotEnrollment, authorization,
    preflights: pilotPreflights }, verifying, { prior: pendingCapture, fetcher: async url => {
    assert.equal(url.pathname, runtimePath + '/incident-export', 'Wait for delivery before collecting recovery evidence');
    assert.equal(url.searchParams.get('id'), incidentIdForPartner);
    return Response.json(awaitingRecoveryNotice);
  } }), /Wait for an approved destination to accept the recovery notice/);
  const recoveryCheckpoint = await capturePilot('recovery', captureInput, verifying, {
    prior: pendingCapture, fetcher: async url => {
      assert.equal(url.pathname, runtimePath + '/incident-export', 'Recovery capture needs only the signed incident');
      assert.equal(url.searchParams.get('id'), incidentIdForPartner);
      return Response.json(awaitingRecoveryNotice);
    },
  });
  assert.deepEqual(recoveryCheckpoint.recoveredIncident, awaitingRecoveryNotice);
  assert.equal(Object.hasOwn(recoveryCheckpoint, 'recoveredWebhookRuntime'), false);
  const recoveryCheckpointFile = files('pilot-recovery-checkpoint.json', recoveryCheckpoint);
  const recoveryCheckpointReview = runPilotCheckpointReview('recovery', recoveryCheckpointFile);
  assert.equal(recoveryCheckpointReview.stage, 'recovery');
  assert.equal(recoveryCheckpointReview.evidenceClass, 'fixture');
  assert.equal(recoveryCheckpointReview.recovery.operationSha256, approvedOrder.operationSha256);
  assert.match(recoveryCheckpointReview.recovery.application.receiptSha256, /^[a-f0-9]{64}$/);
  assert.equal(Object.hasOwn(recoveryCheckpointReview.recovery, 'webhookRuntime'), false);
  const openRecovery = files('pilot-recovery-still-open.json', { ...recoveryCheckpoint, recoveredIncident: pendingCapture.pendingIncident });
  assert.throws(() => runPilotCheckpointReview('recovery', openRecovery), /Wait for verified recovery of the recorded pilot incident/);
  const { link: recoveredRuntimeOperation, document: recoveredRuntime } = await reviewRuntimeOperation();
  const pilotWebhookRuntime = { pending: pendingRuntime, recovered: recoveredRuntime };
  const webhookRecoveryFile = join(dir, 'webhook-pilot-recovery.json');
  const webhookRecovered = await runWebhookCapture('recovery', webhookPendingFile, '--output', webhookRecoveryFile);
  assert.deepEqual(webhookRecovered.pendingWebhookRuntime, webhookPending.pendingWebhookRuntime);
  await assert.rejects(runWebhookCapture('recovery', webhookRecoveryFile), /already contains signed recovery evidence/);
  const webhookReviewConfig = files('webhook-pilot-review-config.json', {
    ...JSON.parse(readFileSync(reviewConfig, 'utf8')), enrollment: JSON.parse(readFileSync(webhookConfig, 'utf8')).enrollment,
  });
  const earlyReview = JSON.parse(execFileSync(process.execPath,
    ['src/trust-pilot-capture.mjs', 'verify-recovery', webhookReviewConfig, webhookRecoveryFile], { encoding: 'utf8' }));
  assert.equal(earlyReview.stage, 'recovery');
  assert.equal(earlyReview.pending.applicationOutcome, 'missing');
  assert.equal(earlyReview.recovery.webhookRuntime.outcome, 'passed');
  assert.deepEqual(earlyReview.pending.webhookRuntime.receipt, earlyReview.recovery.webhookRuntime.receipt);
  const missingIncidentFile = files('webhook-no-closure.json', { ...webhookRecovered, recoveredIncident: undefined });
  const borrowedIncidentFile = files('webhook-open-incident.json', { ...webhookRecovered, recoveredIncident: webhookRecovered.pendingIncident });
  for (const [file, reason] of [[missingIncidentFile, /requires the signed recovered incident/],
    [borrowedIncidentFile, /Wait for verified recovery of the recorded pilot incident/]]) {
    const denied = spawnSync(process.execPath, ['src/trust-pilot-capture.mjs', 'verify-recovery', webhookReviewConfig, file], { encoding: 'utf8' });
    assert.equal(denied.status, 2, denied.stderr);
    assert.match(denied.stderr, reason);
  }
  assert.equal(recoveredRuntimeOperation.eventSha256, pendingRuntimeOperation.eventSha256);
  assert.equal(recoveredRuntimeOperation.probeReceiptSha256, pendingRuntimeOperation.probeReceiptSha256);
  assert.equal(recoveredRuntimeOperation.verifierReceiptSha256, pendingRuntimeOperation.verifierReceiptSha256);
  assert.equal(recoveredRuntimeOperation.outcomeResult, 'passed');
  assert.equal(recoveredRuntimeOperation.outcomeProvenance, 'application');
  assert.match(recoveredRuntimeOperation.outcomeReceiptSha256, /^[a-f0-9]{64}$/);
  const measures = verifyIncidentMetrics(partnerRecovery, verifying);
  assert.equal(measures.openingNotice, 'confirmed');
  assert.equal(measures.recoveryNotice, 'confirmed');
  assert.ok(measures.routingMs !== null && measures.recoveryMs !== null);
  assert.equal(measures.openingCoverage.missingEvidencePairs, 1);
  assert.equal(measures.recoveryCoverage.coveredPairs, 4, JSON.stringify(measures.recoveryCoverage));
  const recoveredPartner = openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]).payload;
  assert.deepEqual(recoveredPartner.events[0].recipients, [partnerOwner]);
  assert.deepEqual(recoveredPartner.actions.map(action => action.type), ['acknowledged', 'mitigation', 'reassigned']);
  assert.equal(measures.acknowledgedAt, recoveredPartner.actions[0].at);
  assert.equal(measures.acknowledgedBy, 'operator');
  assert.equal(measures.mitigationRecordedAt, recoveredPartner.actions[1].at);
  assert.equal(measures.mitigationRecordedBy, 'operator');
  const [partnerAcknowledgment, partnerMitigation, retainedHandoff] = recoveredPartner.actions;
  assert.deepEqual(retainedHandoff, partnerHandoff);
  for (const [actions, expected] of [
    [[{ ...partnerAcknowledgment, actor: '' }, partnerMitigation], /Invalid incident response actor/],
    [[partnerAcknowledgment, { ...partnerMitigation, note: '' }], /invalid incident mitigation reason/],
    [[partnerAcknowledgment, { ...partnerMitigation, request: partnerAcknowledgment.request }], /Repeated incident response request/],
    [[partnerAcknowledgment, { ...partnerMitigation, at: new Date(Date.parse(recoveredPartner.at) + 1).toISOString() }],
      /response is outside the signed incident timeline/],
  ]) {
    assert.throws(() => verifyIncidentMetrics(seal({ ...recoveredPartner, actions: [...actions, retainedHandoff] }, coordinator.privateKey), verifying), expected);
  }
  assert.ok(measures.recoveryNoticeConfirmedAt >= measures.verifiedRecoveryAt);
  assert.ok(recoveredPartner.deliveries.some(delivery => delivery.kind === 'trust-incident-opened' && delivery.deliveredAt));
  assert.ok(recoveredPartner.deliveries.some(delivery => delivery.kind === 'trust-incident-recovered' && delivery.deliveredAt));
  const internalExpiry = Date.parse(lastInternalCheck.observedAt) + partnerScenario.maxAgeSeconds * 1000 + 10;
  await delay(Math.max(0, internalExpiry - 15_000 - Date.now()));
  await partnerApi('check', await probeGateway());
  await (await submitOrder(controlPath, 'control-partner'))();
  await (await submitOrder(partnerPath, 'replacement-partner'))();
  await delay(Math.max(0, internalExpiry - Date.now()));
  const cbomRoute = '/api/v1/trust-settings/' + manifest.targetId + '/';
  const cbomEvidenceAction = 'cbom?' + new URLSearchParams({ format: 'evidence', workflow: partnerWorkflowId });
  const inventoryPacket = await read(reviewerAccess, cbomRoute + cbomEvidenceAction);
  const { inventory: signedCbom, health: missingObserver } = inventoryPacket;
  const coverage = verifyWorkflowCbomEvidence(inventoryPacket, verifying);
  const affectedCertificate = coverage.pairs.find(pair => pair.path === partnerPath.id).certificateSha256;
  const partnerConsumerImpact = await until('signed consumer query for the current graph', async () => {
    const graphForConsumers = await (await setup('graph?workflow=' + partnerWorkflowId, 'operator')).json();
    const certificateNode = graphForConsumers.nodes.find(node => node.kind === 'certificate' && node.ref === affectedCertificate);
    assert.ok(certificateNode);
    const consumerResponse = await setup('graph-impact?workflow=' + partnerWorkflowId, 'operator', {
      revision: graphForConsumers.revision, subject: certificateNode.id, direction: 'consumers', action: 'rotate',
    });
    const reply = await consumerResponse.json();
    if (consumerResponse.status === 409 && reply.error === 'The graph changed; reload the current revision') return null;
    assert.equal(consumerResponse.status, 200, reply.error);
    return reply.evidence;
  });
  // Collect the comparison exports while they can still use the observations in this signed health checkpoint.
  const unboundCbom = await read(reviewerAccess, cbomRoute + scopedCbomAction);
  const targetCbom = await read(reviewerAccess, cbomRoute + 'cbom?format=signed');
  const importSources = [internalCbomImport];
  const importSourcesFile = files('pilot-cbom-imports.json', importSources);
  const automatedBundle = await runCapture('complete', recoveryCheckpointFile, '--cbom-imports', importSourcesFile, '--output', completedCaptureFile);
  const automatedReview = verifyPilotReviewBundle(automatedBundle, verifying);
  assert.deepEqual(automatedBundle.evidence.cbomImports, importSources);
  assert.equal(automatedReview.evidenceSha256.cbomImports, hash(importSources));
  assert.deepEqual(automatedReview.cbomImportSources, partnerWorkflow.cbomDeclarations);
  assert.equal(automatedReview.cbomCoverage.pairs.find(pair => pair.path === internalPath.id).tlsServerKeyCoverage, 'unknown');
  const changedImportSource = structuredClone(automatedBundle);
  changedImportSource.evidence.cbomImports[0].bom.version++;
  assert.throws(() => verifyPilotReviewBundle(changedImportSource, verifying), /CycloneDX selection differs from signed workflow health/);
  const { cbomImports: originalImports, ...olderBundleEvidence } = automatedBundle.evidence;
  const olderBundle = { ...automatedBundle, evidence: olderBundleEvidence };
  assert.equal(verifyPilotReviewBundle(olderBundle, verifying).cbomImportSources, undefined);
  const webhookBundleFile = join(dir, 'webhook-pilot-bundle.json');
  const webhookBundle = await runWebhookCapture('complete', webhookRecoveryFile, '--cbom-imports', importSourcesFile, '--output', webhookBundleFile);
  const webhookReview = verifyPilotReviewBundle(webhookBundle, verifying);
  const strictWebhookArgs = ['src/trust-pilot-review.mjs', 'verify-bundle', webhookBundleFile, pilotVerification,
    '--require-webhook-runtime', '--require-cbom-imports'];
  const strictWebhookReview = JSON.parse(execFileSync(process.execPath, strictWebhookArgs, { encoding: 'utf8' }));
  assert.deepEqual(strictWebhookReview, webhookReview);
  assert.equal(strictWebhookReview.cbomCoverage.pairs.find(pair => pair.path === internalPath.id).tlsServerKeyCoverage, 'unknown');
  const webhookWithoutBaseline = structuredClone(webhookBundle);
  delete webhookWithoutBaseline.evidence.baselineWebhookRuntime;
  assert.equal(verifyPilotReviewBundle(webhookWithoutBaseline, verifying).webhookRuntime.baseline, undefined);
  const withoutBaselineFile = files('webhook-pilot-without-source-baseline.json', webhookWithoutBaseline);
  const missingWebhookBaseline = spawnSync(process.execPath,
    strictWebhookArgs.map(arg => arg === webhookBundleFile ? withoutBaselineFile : arg), { encoding: 'utf8' });
  assert.equal(missingWebhookBaseline.status, 2);
  assert.match(missingWebhookBaseline.stderr, /requires the signed webhook source baseline/);
  assert.deepEqual(webhookBundle.evidence.recoveredWebhookRuntime, webhookRecovered.recoveredWebhookRuntime);
  assert.deepEqual(webhookBundle.evidence.baselineWebhookRuntime, webhookBaseline.baselineWebhookRuntime);
  assert.deepEqual(webhookReview.webhookRuntime.baseline, webhookSourceReview.baseline.webhookRuntime);
  assert.throws(() => verifyPilotReviewBundle({ ...webhookBundle, evidence: { ...webhookBundle.evidence,
    baselineWebhookRuntime: webhookBundle.evidence.pendingWebhookRuntime } }, verifying),
  /Capture the webhook source baseline before the opening failure/);
  assert.equal(webhookReview.webhookRuntime.pending.receipt.eventSha256, pendingRuntimeOperation.eventSha256);
  assert.deepEqual(webhookReview.webhookRuntime.pending.receipt, webhookReview.webhookRuntime.recovered.receipt);
  assert.equal(webhookReview.webhookRuntime.recovered.outcome, 'passed');
  const { pendingWebhookRuntime: omittedWebhookReport, ...omittedWebhookInputs } = webhookBundle.evidence;
  assert.throws(() => verifyPilotReviewBundle({ ...webhookBundle, evidence: omittedWebhookInputs }, verifying),
    /Supply the signed pending pilot webhook runtime report/);
  assert.throws(() => verifyPilotReviewBundle({ ...webhookBundle, evidence: { ...webhookBundle.evidence,
    recoveredWebhookRuntime: omittedWebhookReport } }, verifying), /outside the checkpoint monitoring session or order window/);
  assert.equal(automatedReview.completeBundleVerified, true);
  const routingBundle = await capturePilot('complete', routingInput, verifying, { prior: routingPending });
  const completedRoutingReview = verifyPilotReviewBundle(routingBundle, verifying);
  assert.equal(completedRoutingReview.completeBundleVerified, true);
  assert.deepEqual(completedRoutingReview.routingPreflight, reviewedRoutingBaseline.baseline.routingPreflight);
  assert.deepEqual(completedRoutingReview.baselineIncidentWindow, reviewedRoutingBaseline.baseline.incidentWindow);
  const { payload: lateBaselineWindow } = openSignedEnvelope(routingBundle.evidence.baselineIncidentWindow,
    'workflow-incident-window', [verifying.coordinator]);
  lateBaselineWindow.at = completedRoutingReview.recoveryVerifiedAt;
  assert.throws(() => verifyPilotReviewBundle({ ...routingBundle, evidence: { ...routingBundle.evidence,
    baselineIncidentWindow: seal(lateBaselineWindow, coordinator.privateKey) } }, verifying), /before the opening failure/);
  const { payload: openingRoutingIncident } = openSignedEnvelope(routingBundle.evidence.recovery, 'trust-incident', [verifying.coordinator]);
  const lateRouting = seal({ ...routingPayload, at: new Date(Date.parse(openingRoutingIncident.events[0].at) + 1).toISOString() },
    coordinator.privateKey);
  assert.throws(() => verifyPilotReviewBundle({ ...routingBundle, evidence: { ...routingBundle.evidence, baselineRouting: lateRouting } }, verifying),
    /Pilot routing preflight is outside the baseline window/);
  assert.equal(automatedReview.evidenceClass, 'fixture');
  assert.equal(automatedReview.pendingOrder.operationSha256, approvedOrder.operationSha256);
  assert.equal(automatedReview.evidenceSha256.pending, hash(waitingForOrder));
  assert.equal(automatedReview.evidenceSha256.baseline, hash(baselineHealth));
  assert.equal(automatedReview.baselineGraphVerified, true);
  assert.equal(automatedReview.evidenceSha256.baselineGraph, hash(baselineGraph));
  assert.equal(automatedReview.dependencyQueries.baseline.paths.partner.service, partnerPath.to.id);
  assert.ok(automatedReview.dependencyQueries.baseline.connectorOriginsMatched);
  if (coordinatorBuild) assert.ok(automatedReview.verifiedExportBuilds.includes('baseline-dependencies'));
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    baselineGraph: automatedBundle.evidence.pendingGraph } }, verifying), /complete baseline dependency graph captured.*before the pilot failure/);
  assert.equal(automatedReview.pendingResponseVerified, true);
  assert.equal(automatedReview.noticeSequenceVerified, true);
  assert.equal(automatedReview.noticeSequence.opening, 1);
  assert.ok(automatedReview.noticeSequence.recovery > automatedReview.noticeSequence.pendingThrough);
  const { payload: originalPilotApproval } = openSignedEnvelope(automatedBundle.enrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys);
  const sequenceApproval = approvePilotEnrollment({ ...pilotPlan, requireNoticeSequence: true },
    approver.privateKey, verifying, Date.parse(originalPilotApproval.approvedAt));
  const sequenceBundle = { ...automatedBundle, enrollment: sequenceApproval };
  assert.deepEqual(verifyPilotReviewBundle(sequenceBundle, verifying).noticeSequence, automatedReview.noticeSequence);
  const { pendingIncident: unusedNoticeCheckpoint, ...missingNoticeCheckpoint } = sequenceBundle.evidence;
  assert.throws(() => verifyPilotReviewBundle({ ...sequenceBundle, evidence: missingNoticeCheckpoint }, verifying),
    /requires complete signed notice sequences through pending response and recovery/);
  assert.equal(automatedReview.currentOwnershipVerified, true);
  assert.equal(automatedReview.pathReview.status, 'reviewed');
  const latePathBundle = { ...automatedBundle, evidence: { ...automatedBundle.evidence, pending: latePathCapture.pending,
    pendingGraph: latePathCapture.pendingGraph, pendingIncident: latePathCapture.pendingIncident } };
  const lateBundleReview = verifyPilotReviewBundle(latePathBundle, verifying);
  assert.equal(lateBundleReview.completeBundleVerified, true);
  assert.equal(lateBundleReview.orderAcknowledgmentSha256, automatedReview.orderAcknowledgmentSha256);
  assert.equal(lateBundleReview.pathReview.status, 'hold');
  assert.equal(lateBundleReview.pathReview.stages.recovery.status, 'reviewed');
  assert.deepEqual(lateBundleReview.pathReview.stages.pending.gaps, extraPathReview.gaps);
  const lateBundleFile = files('late-path-bundle.json', latePathBundle);
  const heldReview = spawnSync(process.execPath, ['src/trust-pilot-review.mjs', 'verify-bundle', lateBundleFile, pilotVerification,
    '--require-reviewed-paths'], { encoding: 'utf8' });
  assert.equal(heldReview.status, 2);
  assert.match(heldReview.stderr, /Review discovered and hidden required paths before qualifying the pilot/);
  assert.equal(automatedReview.pendingResponse.responseOperatorsVerified, true);
  assert.equal(automatedReview.responseOperatorsVerified, true);
  assert.deepEqual(automatedReview.approvedResponseOperators, pilotPlan.responseOperators);
  assert.equal(automatedReview.evidenceSha256.pendingIncident, hash(pendingIncident));
  assert.equal(automatedReview.pendingResponse.acknowledgedAt, measures.acknowledgedAt);
  assert.equal(automatedReview.pendingResponse.mitigationRecordedAt, measures.mitigationRecordedAt);
  assert.equal(automatedReview.pendingResponse.approvedOpening.primary.status, 'confirmed');

  const { payload: { approvedAt: handoffApprovedAt } } = openSignedEnvelope(pilotEnrollment,
    'trust-pilot-enrollment', verifying.trust.approvalKeys);
  const handoffApproval = { group: handoffGroup, destination: { route: 'order-operations', type: 'webhook',
    endpointSha256: incidentDestinationFingerprint(handoffDestination), receiptSigner: handoffReceiptSigner } };
  const approveHandoff = handoff => approvePilotEnrollment({ ...pilotPlan,
    preflightSha256: { dynatrace: hash(pilotPreflights.dynatrace), serviceNow: hash(pilotPreflights.serviceNow) },
    destinations: { ...destinations, handoff } }, approver.privateKey, verifying, Date.parse(handoffApprovedAt));
  assert.throws(() => approveHandoff({ ...handoffApproval, destination: { ...handoffApproval.destination, receiptSigner: partnerReceiptSigner } }),
    /separate named handoff destination and signing key/);
  const handoffBundle = { ...automatedBundle, enrollment: approveHandoff(handoffApproval) };
  const handoffReview = verifyPilotReviewBundle(handoffBundle, verifying);
  assert.equal(handoffReview.noticeSequenceVerified, true);
  assert.ok(handoffReview.noticeSequence.pendingThrough >= 2);
  assert.deepEqual(handoffReview.pendingResponse.handoff, handoffReview.approvedRouting.handoff);
  assert.equal(handoffReview.approvedRouting.handoff.group.id, handoffGroup);
  assert.equal(handoffReview.approvedRouting.handoffRecovery.status, 'confirmed');
  assert.ok(handoffReview.approvedRouting.handoff.acceptedAt <= handoffReview.orderAcknowledgedAt);
  const handoffReplay = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-review.mjs', 'verify-bundle',
    files('approved-handoff-bundle.json', handoffBundle), pilotVerification, '--require-pending-response'], { encoding: 'utf8' }));
  assert.deepEqual(handoffReplay.approvedRouting, handoffReview.approvedRouting);

  const wrongHandoff = { ...handoffApproval, destination: { ...handoffApproval.destination, endpointSha256: hash('different receiver') } };
  assert.throws(() => verifyPilotReviewBundle({ ...handoffBundle, enrollment: approveHandoff(wrongHandoff) }, verifying),
    /approved assigned team to accept the incident handoff/);
  assert.throws(() => approveHandoff({ ...handoffApproval, group: partnerOwner }), /different support group/);
  const unsignedHandoff = structuredClone(openIncident);
  const handoffNotice = unsignedHandoff.deliveries.find(item => item.kind === 'trust-incident-reassigned');
  delete handoffNotice.acceptedDestinations;
  assert.throws(() => verifyPilotReviewBundle({ ...handoffBundle, evidence: { ...handoffBundle.evidence,
    pendingIncident: seal(unsignedHandoff, coordinator.privateKey) } }, verifying), /approved assigned team to accept the incident handoff/);
  const changedPending = { ...openIncident, actions: openIncident.actions.map(action =>
    action.type === 'reassigned' ? { ...action, actor: 'unapproved-operator' } : action) };
  assert.throws(() => verifyPilotReviewBundle({ ...handoffBundle, evidence: { ...handoffBundle.evidence,
    pendingIncident: seal(changedPending, coordinator.privateKey) } }, verifying), /handoff was recorded by an unapproved operator/);
  const missingHandoffRecovery = structuredClone(recoveredPartner);
  const editedRecoveryNotice = missingHandoffRecovery.deliveries.find(item => item.kind === 'trust-incident-recovered');
  editedRecoveryNotice.acceptedDestinations = editedRecoveryNotice.acceptedDestinations.filter(item => item.group !== handoffGroup);
  editedRecoveryNotice.routeStates = editedRecoveryNotice.routeStates.filter(item => item.name !== handoffApproval.destination.route);
  assert.throws(() => verifyPilotReviewBundle({ ...handoffBundle, evidence: { ...handoffBundle.evidence,
    recovery: seal(missingHandoffRecovery, coordinator.privateKey) } }, verifying), /assigned team must accept the recovery notice/);
  assert.ok(automatedReview.pendingResponse.capturedAt <= automatedReview.orderAcknowledgedAt);
  if (coordinatorBuild) assert.ok(automatedReview.verifiedExportBuilds.includes('pending-incident'));
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    pendingIncident: automatedBundle.evidence.recovery } }, verifying), /approved incident must remain open/);
  const discardedAction = seal({ ...recoveredPartner, actions: recoveredPartner.actions.filter(item => item.type !== 'mitigation') },
    coordinator.privateKey);
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    recovery: discardedAction } }, verifying), /Recovery omitted a signed pending incident response action/);
  const earlierResponse = openSignedEnvelope(automatedBundle.evidence.pendingIncident, 'trust-incident', [verifying.coordinator]).payload;
  const completedResponse = openSignedEnvelope(automatedBundle.evidence.recovery, 'trust-incident', [verifying.coordinator]).payload;
  const handoffAcceptance = completedResponse.deliveries.find(item => item.kind === 'trust-incident-reassigned');
  assert.ok(earlierResponse.deliveries.find(item => item.id === handoffAcceptance.id)?.acceptedDestinations.length);
  const missingEarlierAcceptance = structuredClone(earlierResponse);
  const earlierHandoff = missingEarlierAcceptance.deliveries.find(item => item.id === handoffAcceptance.id);
  assert.ok(earlierHandoff.acceptedDestinations.every(receipt => receipt.acceptedAt < earlierResponse.at));
  delete earlierHandoff.acceptedDestinations;
  const incompletePendingResponse = seal(missingEarlierAcceptance, coordinator.privateKey);
  assert.equal(verifyTrustExport(incompletePendingResponse, 'trust-incident', verifying).status, 'open');
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    pendingIncident: incompletePendingResponse } }, verifying), /Recovery added a destination acceptance dated before the signed pending response/);
  delete handoffAcceptance.acceptedDestinations;
  const discardedAcceptance = seal(completedResponse, coordinator.privateKey);
  assert.equal(verifyTrustExport(discardedAcceptance, 'trust-incident', verifying).recoveryVerified, true);
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    recovery: discardedAcceptance } }, verifying), /Recovery omitted a signed pending destination acceptance/);
  const changedConfirmation = openSignedEnvelope(automatedBundle.evidence.recovery, 'trust-incident', [verifying.coordinator]).payload;
  const changedOpening = changedConfirmation.deliveries.find(item => item.kind === 'trust-incident-opened');
  assert.ok(changedOpening.confirmedAt < changedConfirmation.at);
  changedOpening.confirmedAt = new Date(Date.parse(changedOpening.confirmedAt) + 1).toISOString();
  const inconsistentRecovery = seal(changedConfirmation, coordinator.privateKey);
  assert.equal(verifyTrustExport(inconsistentRecovery, 'trust-incident', verifying).recoveryVerified, true);
  assert.throws(() => verifyPilotReviewBundle({ ...automatedBundle, evidence: { ...automatedBundle.evidence,
    recovery: inconsistentRecovery } }, verifying), /Recovery changed the signed pending notice confirmedAt/);
  assert.equal(automatedReview.cbomCoverage.workflowHealthBound, true);
  const { coordinatorBuild: approvalBuild, ...unpinnedPlan } = pilotPlan;
  const continuityEnrollment = approvePilotEnrollment({ ...unpinnedPlan, requireCoordinatorBuildContinuity: true },
    approver.privateKey, verifying, Date.parse(originalPilotApproval.approvedAt));
  const continuityBundle = { ...automatedBundle, enrollment: continuityEnrollment };
  const continuity = verifyPilotReviewBundle(continuityBundle, verifying);
  assert.equal(continuity.coordinatorBuildVerified, undefined);
  assert.deepEqual(continuity.coordinatorBuildContinuity, approvalBuild ?
    { status: 'verified', baseline: approvalBuild } : { status: 'unknown' });
  const substitutedBuild = { version: approvalBuild?.version ?? '2.0.0', sourceRevision: hash('substituted build').slice(0, 40) };
  function changeCoordinatorBuild(document, kind) {
    const { payload } = openSignedEnvelope(document, kind, [verifying.coordinator]);
    return seal({ ...payload, coordinatorBuild: substitutedBuild }, coordinator.privateKey);
  }
  for (const [field, kind] of [
    ['pending', 'workflow-health'], ['pendingGraph', 'trust-graph-impact'], ['recovery', 'trust-incident'],
    ['pendingIncident', 'trust-incident'], ['incidentWindow', 'workflow-incident-window'], ['consumerImpact', 'trust-graph-impact'],
  ]) {
    assert.throws(() => verifyPilotReviewBundle({ ...continuityBundle, evidence: { ...continuityBundle.evidence,
      [field]: changeCoordinatorBuild(continuityBundle.evidence[field], kind) } }, verifying),
    /differs from the signed baseline coordinator build/);
  }
  if (approvalBuild) {
    const pendingWithoutBuild = openHealth(continuityBundle.evidence.pending);
    delete pendingWithoutBuild.coordinatorBuild;
    assert.throws(() => verifyPilotReviewBundle({ ...continuityBundle, evidence: { ...continuityBundle.evidence,
      pending: seal(pendingWithoutBuild, coordinator.privateKey) } }, verifying), /differs from the signed baseline coordinator build/);
  }
  const changedHealth = changeCoordinatorBuild(continuityBundle.evidence.pending, 'workflow-health');
  await assert.rejects(capturePilot('pending', { ...captureInput, enrollment: continuityEnrollment }, verifying, {
    prior: { ...baselineCapture, enrollmentSha256: hash(continuityEnrollment) },
    fetcher: async url => {
      assert.equal(url.pathname, runtimePath + '/health-export', 'A changed build must hold before capturing pending dependencies');
      return Response.json(changedHealth);
    },
  }), /Pending workflow health differs from the signed baseline coordinator build/);
  const { coordinatorBuild: webhookApprovalBuild, ...unpinnedWebhookPlan } = webhookPlan;
  const { payload: originalWebhookApproval } = openSignedEnvelope(webhookEnrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys);
  const unpinnedWebhookEnrollment = approvePilotEnrollment({ ...unpinnedWebhookPlan, requireCoordinatorBuildContinuity: true },
    approver.privateKey, verifying, Date.parse(originalWebhookApproval.approvedAt));
  const changedWebhook = changeCoordinatorBuild(webhookBundle.evidence.recoveredWebhookRuntime, 'trust-runtime-report');
  assert.throws(() => verifyPilotReviewBundle({ ...webhookBundle, enrollment: unpinnedWebhookEnrollment,
    evidence: { ...webhookBundle.evidence, recoveredWebhookRuntime: changedWebhook } }, verifying),
  /Pilot webhook runtime differs from the signed baseline coordinator build/);
  const automatedBundleFile = files('captured-pilot-bundle.json', automatedBundle);
  const automatedReviewArgs = ['src/trust-pilot-review.mjs', 'verify-bundle', automatedBundleFile, pilotVerification,
    '--require-baseline-graph', '--require-pending-response', '--require-cbom-imports'];
  const missingSources = spawnSync(process.execPath, automatedReviewArgs.map(arg => arg === automatedBundleFile ?
    files('pilot-without-imports.json', olderBundle) : arg), { encoding: 'utf8' });
  assert.equal(missingSources.status, 2);
  assert.match(missingSources.stderr, /requires the original CycloneDX import sources and selections/);
  const expectedRevision = coordinatorBuild?.sourceRevision;
  const differentRevision = expectedRevision === '9'.repeat(40) ? '8'.repeat(40) : '9'.repeat(40);
  const wrongRevision = spawnSync(process.execPath, [...automatedReviewArgs, '--source-commit', differentRevision], { encoding: 'utf8' });
  assert.equal(wrongRevision.status, 2);
  assert.match(wrongRevision.stderr, coordinatorBuild ? /another coordinator source commit/ : /missing a verified coordinator build/);
  if (expectedRevision) {
    const reviewed = JSON.parse(execFileSync(process.execPath, [...automatedReviewArgs, '--source-commit', expectedRevision], { encoding: 'utf8' }));
    assert.equal(reviewed.sourceCommitVerified, true);
    assert.deepEqual(reviewed.verifiedExportBuilds, ['baseline-dependencies', 'cbom', 'certificate-impact', 'incident', 'incident-window',
      'pending-dependencies', 'pending-incident', 'recovery-dependencies']);
  }
  const pilotReviewer = key();
  const receiptRequirements = { requireNoticeSequence: true, sourceCommit: expectedRevision ?? null,
    requireReviewedPaths: true, requireDiscoveryCheckpoints: true };
  const importReceiptRequirements = { ...receiptRequirements, requireCbomImports: true };
  const reviewReceipt = signPilotReviewReceipt(automatedBundle, verifying, pilotReviewer.privateKey, importReceiptRequirements);
  assert.throws(() => signPilotReviewReceipt(olderBundle, verifying, pilotReviewer.privateKey, importReceiptRequirements),
    /requires the original CycloneDX import sources and selections/);
  const webhookReceiptRequirements = { ...importReceiptRequirements, requireWebhookRuntime: true };
  const webhookReviewReceipt = signPilotReviewReceipt(webhookBundle, verifying, pilotReviewer.privateKey, webhookReceiptRequirements);
  assert.deepEqual(verifyPilotReviewReceipt(webhookReviewReceipt, webhookBundle, verifying, pilotReviewer.publicKey,
    webhookReceiptRequirements).review.webhookRuntime, webhookReview.webhookRuntime);
  assert.throws(() => signPilotReviewReceipt(webhookWithoutBaseline, verifying, pilotReviewer.privateKey, webhookReceiptRequirements),
    /requires the signed webhook source baseline/);
  const optionalWebhookReceipt = signPilotReviewReceipt(webhookWithoutBaseline, verifying, pilotReviewer.privateKey, importReceiptRequirements);
  const { payload: missingWebhookSource } = openSignedEnvelope(optionalWebhookReceipt, 'trust-pilot-review-receipt',
    [createPublicKey(pilotReviewer.publicKey)]);
  missingWebhookSource.requirements.requireWebhookRuntime = true;
  assert.throws(() => verifyPilotReviewReceipt(seal(missingWebhookSource, pilotReviewer.privateKey), webhookWithoutBaseline,
    verifying, pilotReviewer.publicKey), /requires the signed webhook source baseline/);
  assert.throws(() => signPilotReviewReceipt(automatedBundle, verifying, pilotReviewer.privateKey, webhookReceiptRequirements),
    /Pilot review requires verified webhook runtime/);
  const handoffReviewReceipt = signPilotReviewReceipt(handoffBundle, verifying, pilotReviewer.privateKey, importReceiptRequirements);
  const routingReceiptRequirements = { ...receiptRequirements, requireRoutingPreflight: true, requireIncidentWindowCheckpoints: true };
  const routingReviewReceipt = signPilotReviewReceipt(routingBundle, verifying, pilotReviewer.privateKey, routingReceiptRequirements);
  const verifyReceipt = (document, bundle, scope = verifying, reviewerKey = pilotReviewer.publicKey, requirements = receiptRequirements) =>
    verifyPilotReviewReceipt(document, bundle, scope, reviewerKey, requirements);
  const auditedReceipt = verifyReceipt(reviewReceipt, automatedBundle, verifying, pilotReviewer.publicKey, importReceiptRequirements);
  assert.deepEqual(auditedReceipt.review, automatedReview);
  assert.ok(auditedReceipt.completedEvidenceAt <= auditedReceipt.signedAt);
  assert.ok(auditedReceipt.completedEvidenceAt >= automatedReview.incidentWindow.at);
  const { payload: delayedWindow } = openSignedEnvelope(automatedBundle.evidence.incidentWindow, 'workflow-incident-window', [verifying.coordinator]);
  const firstReviewTime = Date.parse(auditedReceipt.completedEvidenceAt);
  delayedWindow.at = new Date(firstReviewTime + 1000).toISOString();
  const delayedHandoff = { ...automatedBundle, evidence: { ...automatedBundle.evidence,
    incidentWindow: seal(delayedWindow, coordinator.privateKey) } };
  assert.equal(verifyPilotReviewBundle(delayedHandoff, verifying, false, firstReviewTime).incidentWindow.at, delayedWindow.at);
  assert.throws(() => signPilotReviewReceipt(delayedHandoff, verifying, pilotReviewer.privateKey, importReceiptRequirements, firstReviewTime),
    /must follow the last completed pilot evidence capture/);
  const { payload: legacyCutoffReceipt } = openSignedEnvelope(reviewReceipt, 'trust-pilot-review-receipt',
    [createPublicKey(pilotReviewer.publicKey)]);
  const earlierCompletion = new Date(firstReviewTime - 1).toISOString();
  assert.throws(() => verifyReceipt(seal({ ...legacyCutoffReceipt, completedEvidenceAt: earlierCompletion }, pilotReviewer.privateKey),
    automatedBundle), /Signed pilot review receipt differs from the recomputed review/);
  delete legacyCutoffReceipt.completedEvidenceAt;
  assert.equal(verifyReceipt(seal(legacyCutoffReceipt, pilotReviewer.privateKey), automatedBundle).completedEvidenceAt, undefined);
  assert.deepEqual(verifyReceipt(handoffReviewReceipt, handoffBundle, verifying, pilotReviewer.publicKey, importReceiptRequirements).review, handoffReview);
  assert.throws(() => verifyReceipt(reviewReceipt, olderBundle), /Pilot bundle differs from the signed review receipt/);
  assert.deepEqual(verifyReceipt(routingReviewReceipt, routingBundle, verifying, pilotReviewer.publicKey, routingReceiptRequirements)
    .review.routingPreflight, completedRoutingReview.routingPreflight);
  assert.throws(() => signPilotReviewReceipt(automatedBundle, verifying, pilotReviewer.privateKey, routingReceiptRequirements),
    /requires a verified baseline routing preflight/);
  const originalRoutingReceipt = signPilotReviewReceipt(routingBundle, verifying, pilotReviewer.privateKey, receiptRequirements);
  assert.deepEqual(verifyReceipt(originalRoutingReceipt, routingBundle).review.routingPreflight, completedRoutingReview.routingPreflight);
  assert.throws(() => verifyReceipt(originalRoutingReceipt, routingBundle, verifying, pilotReviewer.publicKey,
    { requireRoutingPreflight: true }), /receipt did not require the baseline routing preflight/);
  const heldRequirements = { requireNoticeSequence: true, sourceCommit: expectedRevision ?? null, requireDiscoveryCheckpoints: true };
  const heldReviewReceipt = signPilotReviewReceipt(latePathBundle, verifying, pilotReviewer.privateKey, heldRequirements);
  assert.equal(verifyReceipt(heldReviewReceipt, latePathBundle, verifying, pilotReviewer.publicKey, heldRequirements).review.pathReview.status, 'hold');
  assert.throws(() => verifyReceipt(heldReviewReceipt, latePathBundle), /receipt did not require reviewed workflow paths/);
  assert.throws(() => signPilotReviewReceipt(latePathBundle, verifying, pilotReviewer.privateKey, receiptRequirements),
    /Review discovered and hidden required paths before qualifying the pilot/);
  const { payload: qualifiedHold } = openSignedEnvelope(heldReviewReceipt, 'trust-pilot-review-receipt', [createPublicKey(pilotReviewer.publicKey)]);
  qualifiedHold.requirements.requireReviewedPaths = true;
  assert.throws(() => verifyReceipt(seal(qualifiedHold, pilotReviewer.privateKey), latePathBundle),
    /Review discovered and hidden required paths before qualifying the pilot/);
  const olderReceipt = signPilotReviewReceipt(automatedBundle, verifying, pilotReviewer.privateKey, {
    requireNoticeSequence: true, requireReviewedPaths: true, sourceCommit: expectedRevision ?? null,
  });
  assert.throws(() => verifyReceipt(olderReceipt, automatedBundle), /receipt did not require connector discovery checkpoints/);
  assert.throws(() => verifyReceipt(reviewReceipt, handoffBundle), /Pilot bundle differs from the signed review receipt/);
  assert.throws(() => verifyReceipt(reviewReceipt, automatedBundle, verifying, pilotReviewer.publicKey,
    { requireIncidentWindowCheckpoints: true }), /receipt did not require verified incident window checkpoints/);
  assert.throws(() => verifyReceipt(reviewReceipt, automatedBundle, verificationScope(otherVerification)),
    /Target verification differs from the signed review receipt/);
  assert.throws(() => verifyReceipt(reviewReceipt, automatedBundle, verifying, key().publicKey));
  assert.throws(() => verifyReceipt(reviewReceipt, automatedBundle, verifying, pilotReviewer.publicKey, { requireLiveEvidence: true }),
    /receipt did not require live-customer evidence/);
  assert.throws(() => signPilotReviewReceipt(automatedBundle, verifying, coordinator.privateKey, receiptRequirements),
    /reviewer requires a separate signing key/);
  const { payload: alteredReviewReceipt } = openSignedEnvelope(reviewReceipt, 'trust-pilot-review-receipt', [createPublicKey(pilotReviewer.publicKey)]);
  alteredReviewReceipt.reviewSha256 = hash('different review result');
  assert.throws(() => verifyReceipt(seal(alteredReviewReceipt, pilotReviewer.privateKey), automatedBundle),
    /Signed pilot review receipt differs from the recomputed review/);
  if (process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE) {
    mkdirSync(process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE, { recursive: true });
    writeFileSync(join(process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE, 'bundle.json'), JSON.stringify(automatedBundle) + '\n');
    const packageFile = (path, data) => writeFileSync(join(process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE, path), data);
    packageFile('approved-handoff-bundle.json', JSON.stringify(handoffBundle) + '\n');
    packageFile('review-receipt.json', JSON.stringify(reviewReceipt) + '\n');
    packageFile('cbom-imports.json', JSON.stringify(originalImports) + '\n');
    packageFile('handoff-review-receipt.json', JSON.stringify(handoffReviewReceipt) + '\n');
    packageFile('routing-review-receipt.json', JSON.stringify(routingReviewReceipt) + '\n');
    packageFile('routing-bundle.json', JSON.stringify(routingBundle) + '\n');
    packageFile('coordinator-continuity-bundle.json', JSON.stringify(continuityBundle) + '\n');
    packageFile('routing-enrollment.json', JSON.stringify(routingEnrollment) + '\n');
    packageFile('routing-checkpoints.json', JSON.stringify({ schemaVersion: 1, verification: 'verification.json',
      enrollment: 'routing-enrollment.json', authorization: 'authorization.bin', dynatrace: 'dynatrace.json', serviceNow: 'servicenow.json' }) + '\n');
    packageFile('routing-baseline.json', JSON.stringify(routingBaseline) + '\n');
    packageFile('routing-inspection.json', JSON.stringify(routingInspection) + '\n');
    packageFile('webhook-inspection.json', JSON.stringify(webhookInspection) + '\n');
    packageFile('routing-pending.json', JSON.stringify(routingPending) + '\n');
    packageFile('held-review-receipt.json', JSON.stringify(heldReviewReceipt) + '\n');
    packageFile('reviewer-public.pem', pilotReviewer.publicKey);
    packageFile('webhook-checkpoint-config.json', JSON.stringify({ schemaVersion: 1, verification: 'verification.json',
      enrollment: 'webhook-enrollment.json', authorization: 'authorization.bin', dynatrace: 'dynatrace.json', serviceNow: 'servicenow.json' }) + '\n');
    packageFile('webhook-enrollment.json', JSON.stringify(webhookEnrollment) + '\n');
    packageFile('webhook-recovery.json', JSON.stringify(webhookRecovered) + '\n');
    packageFile('webhook-bundle.json', JSON.stringify(webhookBundle) + '\n');
    packageFile('webhook-review-receipt.json', JSON.stringify(webhookReviewReceipt) + '\n');
    packageFile('verification.json', JSON.stringify(verification) + '\n');
    packageFile('checkpoints.json', JSON.stringify({ schemaVersion: 1, verification: 'verification.json',
      enrollment: 'enrollment.json', authorization: 'authorization.bin', dynatrace: 'dynatrace.json', serviceNow: 'servicenow.json' }) + '\n');
    packageFile('baseline.json', readFileSync(baselineCaptureFile));
    packageFile('baseline-ownership-drift.json', readFileSync(driftedCaptureFile));
    packageFile('late-path-bundle.json', readFileSync(lateBundleFile));
    packageFile('pending.json', readFileSync(pendingCaptureFile));
    packageFile('recovery.json', readFileSync(recoveryCheckpointFile));
    packageFile('enrollment.json', JSON.stringify(pilotEnrollment) + '\n');
    packageFile('authorization.bin', authorization);
    packageFile('dynatrace.json', JSON.stringify(dynatrace) + '\n');
    packageFile('servicenow.json', JSON.stringify(serviceNow) + '\n');
  }
  assert.equal(verifyHealth(missingObserver).status, 'unverified');
  assert.equal(currentCheck(missingObserver, internalPath).status, 'unverified');
  assert.equal(currentCheck(missingObserver, partnerPath).status, 'healthy');
  assert.equal(currentCheck(missingObserver, controlPath).status, 'healthy');
  const impactGraph = await (await setup('graph?workflow=' + partnerWorkflowId, 'operator')).json();
  assert.equal(impactGraph.traceCoverage.reason, 'sampled');
  assert.ok(impactGraph.gaps.some(gap => gap.source === 'dynatrace-traces'));
  assert.ok(impactGraph.edges.every(edge => edge.sources.every(source => source.kind !== 'trace' || source.status === 'unknown')));
  const pathImpactResponse = await setup('graph-impact?workflow=' + partnerWorkflowId, 'operator', {
    revision: impactGraph.revision, subject: impactGraph.root, direction: 'dependencies', action: 'rotate',
  });
  assert.equal(pathImpactResponse.status, 200);
  const { evidence: dependencyGraph } = await pathImpactResponse.json();
  verifyTrustExport(dependencyGraph, 'trust-graph-impact', verifying);
  const controlRelationship = { ...partnerRelationship, to: controlPath.to.ci.id };
  const controlSources = impactGraph.edges.find(edge => edge.from === impactGraph.nodes.find(node => node.ref === controlPath.from.id)?.id &&
    edge.to === impactGraph.nodes.find(node => node.ref === controlPath.to.id)?.id).sources;
  assert.ok(controlSources.some(source => source.kind === 'cmdb' && source.relationshipSha256.includes(hash(controlRelationship))));
  const pilotWindow = await partnerApi('incident-window?' + new URLSearchParams({
    from: openHealth(baselineHealth).at, to: measures.verifiedRecoveryAt, includeCarryIn: 'true', includeCheckpoints: 'true',
  }));
  const pilotSnapshots = { baseline: baselineHealth, baselineGraph, pending: waitingForOrder, recovery: partnerRecovery,
    graph: dependencyGraph, pendingGraph, incidentWindow: pilotWindow, preflights: pilotPreflights };
  const recoveredOrder = observation(openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]).payload.checks.at(-1), partnerPath);
  assert.ok(recoveredOrder.outcome.observedAt < recoveredOrder.outcome.receivedAt);
  const { payload: { enrollment: approvedPlan, evidenceClass, workflowOwner, authorizationSha256, approvedAt } } =
    openSignedEnvelope(pilotEnrollment, 'trust-pilot-enrollment', verifying.trust.approvalKeys);
  const liveReviewInputs = { ...pilotSnapshots, authorization };
  const signedLiveInputs = { ...liveReviewInputs, pendingIncident, baselineRouting: liveBaseline.baselineRouting };
  const strictLive = verifyPilotReview(liveEnrollment, signedLiveInputs, verifying);
  assert.equal(strictLive.routingPreflight.status, 'matched');
  assert.equal(strictLive.noticeSequenceVerified, true);
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, baselineRouting: undefined }, verifying),
    /Supply the signed pilot routing preflight/);
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, pendingIncident: undefined }, verifying),
    /requires complete signed notice sequences through pending response and recovery/);
  const replayLiveVariant = (approval, overrides = {}) => verifyPilotReview(approval, { ...signedLiveInputs, ...overrides,
    baselineRouting: seal({ ...liveRouteCheck, approvalSha256: hash(approval) }, coordinator.privateKey) }, verifying);
  const { requireOrderReceiptWindow, ...historicPlan } = pilotPlan;
  const narrowOrder = { ...approvedOrder, to: recoveredOrder.outcome.observedAt };
  const narrowPlan = { ...historicPlan, preflightSha256: livePlan.preflightSha256, approvedOrder: narrowOrder };
  const delayedApproval = approvePilotEnrollment({ ...narrowPlan, requireOrderReceiptWindow }, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(delayedApproval, liveReviewInputs, verifying),
    /Recovery application acknowledgment receipt is Unknown or outside the approved order window/);
  const legacyReceiptWindow = approvePilotEnrollment(narrowPlan, approver.privateKey, verifying, Date.parse(approvedAt));
  const legacyReceiptReview = verifyPilotReview(legacyReceiptWindow, liveReviewInputs, verifying);
  assert.equal(legacyReceiptReview.approvedOrderVerified, true);
  assert.equal(legacyReceiptReview.orderReceiptWindow, undefined);
  assert.deepEqual(strictLive.orderReceiptWindow.recovery.application, {
    observedAt: recoveredOrder.outcome.observedAt, receivedAt: recoveredOrder.outcome.receivedAt, receiptSha256: hash(recoveredOrder.outcome.evidence),
  });
  const missingTiming = openHealth(waitingForOrder);
  observation(missingTiming, partnerPath).probeReceivedAt = null;
  missingTiming.paths.find(item => item.path.id === partnerPath.id).probeReceivedAt = null;
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...liveReviewInputs, pending: seal(missingTiming, coordinator.privateKey) }, verifying),
    /Pending probe receipt is Unknown or outside the approved order window/);

  const liveCaptureInput = { ...captureInput, enrollment: liveEnrollment };
  const { baselineRouting: omittedLiveRouting, ...liveBaselineWithoutRouting } = liveBaseline;
  await assert.rejects(capturePilot('pending', liveCaptureInput, verifying, {
    prior: liveBaselineWithoutRouting,
    fetcher: () => assert.fail('Live capture must check the baseline routing receipt before making requests'),
  }), /Supply the signed pilot routing preflight/);
  const { baselineGraph: omittedBaselineGraph, pendingIncident: omittedPendingIncident, ...legacyCapture } = pendingCapture;
  for (const [prior, error] of [
    [{ ...legacyCapture, schemaVersion: 1 }, /Live pilot capture requires the signed baseline dependency graph/],
    [{ ...legacyCapture, schemaVersion: 2, baselineGraph }, /Live pilot capture requires the signed pending incident response/],
  ]) {
    await assert.rejects(capturePilot('complete', liveCaptureInput, verifying, {
      prior: { ...prior, enrollmentSha256: hash(liveEnrollment) },
      fetcher: () => assert.fail('The live capture must require all saved checkpoints before requesting recovery'),
    }), error);
  }
  const { responseOperators, requireCurrentOwnership: previousOwnershipRequirement,
    requireDiscoveryCheckpoints: previousDiscoveryRequirement, ...legacyLivePlan } = livePlan;
  assert.throws(() => approvePilotEnrollment(legacyLivePlan, approver.privateKey, verifying, Date.parse(approvedAt)),
    /requires approved response operators/);
  assert.throws(() => approvePilotEnrollment({ ...livePlan, responseOperators: ['operator', 'operator'] },
    approver.privateKey, verifying, Date.parse(approvedAt)), /distinct coordinator principal IDs/);
  const legacyLiveApproval = seal({ ...legacyLivePlan, schemaVersion: 1, kind: 'trust-pilot-enrollment', approvedAt }, approver.privateKey);
  const archivedLive = verifyPilotReview(legacyLiveApproval, liveReviewInputs, verifying);
  assert.equal(archivedLive.responseOperatorsVerified, false);
  assert.equal(archivedLive.routingPreflight, undefined);
  assert.equal(strictLive.responseOperatorsVerified, true);
  const otherResponseOperators = approvePilotEnrollment({ ...livePlan, responseOperators: ['another-operator'] },
    approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => replayLiveVariant(otherResponseOperators),
    /acknowledgment was recorded by an unapproved operator/);
  const { partnerRelationship: unusedRelationship, ...planWithoutRelationship } = livePlan;
  assert.throws(() => approvePilotEnrollment(planWithoutRelationship, approver.privateKey, verifying, Date.parse(approvedAt)),
    /requires a reviewed ServiceNow partner relationship/);
  const noManualPath = { ...livePlan.enrollment, manualDependency: false };
  const manualFlagOmitted = approvePilotEnrollment({ ...livePlan, enrollment: noManualPath }, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => replayLiveVariant(manualFlagOmitted),
    /unverified ServiceNow partner relationship requires an approved manual dependency/);
  const [controlLink, partnerLink] = serviceNow.links;
  const reversed = { ...partnerRelationship, from: partnerRelationship.to, to: partnerRelationship.from };
  for (const [relationship, links, enrollment, expected] of [
    [partnerRelationship, [controlLink], livePlan.enrollment, /exactly one preflight check for the approved ServiceNow partner relationship/],
    [partnerRelationship, [controlLink, partnerLink, partnerLink], livePlan.enrollment,
      /exactly one preflight check for the approved ServiceNow partner relationship/],
    [reversed, [controlLink, { ...reversed, status: 'missing' }], livePlan.enrollment,
      /does not connect the enrolled partner CIs/],
    [partnerRelationship, [controlLink, { ...partnerLink, status: 'observed' }], noManualPath,
      /missing ServiceNow provenance for the approved partner relationship/],
  ]) {
    const preflights = { dynatrace, serviceNow: { ...serviceNow, links } };
    const approval = approvePilotEnrollment({ ...livePlan, partnerRelationship: relationship, enrollment,
      preflightSha256: { dynatrace: hash(dynatrace), serviceNow: hash(preflights.serviceNow) },
    }, approver.privateKey, verifying, Date.parse(approvedAt));
    assert.throws(() => replayLiveVariant(approval, { preflights }), expected);
  }
  const { capture: serviceNowCapture, ...serviceNowWithoutCapture } = serviceNow;
  for (const [report, expected] of [
    [serviceNowWithoutCapture, /requires recorded capture times for both connector preflights/],
    [{ ...serviceNow, capture: { ...serviceNowCapture, completedAt: new Date(Date.parse(approvedAt) + 1).toISOString() } },
      /serviceNow connector preflight finished after pilot approval/],
    [{ ...serviceNow, capture: { ...serviceNowCapture, startedAt: new Date(Date.parse(approvedOrder.from) - 1).toISOString() } },
      /serviceNow connector preflight began before the approved capture time/],
  ]) {
    const preflights = { dynatrace, serviceNow: report };
    const approval = approvePilotEnrollment({ ...livePlan,
      preflightSha256: { dynatrace: hash(dynatrace), serviceNow: hash(report) },
    }, approver.privateKey, verifying, Date.parse(approvedAt));
    assert.throws(() => replayLiveVariant(approval, { preflights }), expected);
  }
  for (const [inputs, expected] of [
    [{ ...signedLiveInputs, authorization: undefined }, /requires the reviewed authorization and both connector reports/],
    [{ ...signedLiveInputs, preflights: undefined }, /requires the reviewed authorization and both connector reports/],
    [{ ...signedLiveInputs, incidentWindow: undefined }, /requires the signed incident window/],
  ]) assert.throws(() => verifyPilotReview(liveEnrollment, inputs, verifying), expected);
  const emptyAuthorization = Buffer.alloc(0);
  const withoutAuthorizationRecord = approvePilotEnrollment({ ...livePlan, authorizationSha256: digest(emptyAuthorization) },
    approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => replayLiveVariant(withoutAuthorizationRecord, { authorization: emptyAuthorization }),
    /Supply a nonempty reviewed pilot authorization record/);
  const liveApprovalWithoutFiles = spawnSync(process.execPath, ['src/trust-pilot-review.mjs', 'approve',
    files('live-approval-draft.json', { ...pilotPlan, evidenceClass: 'live-customer' }), pilotVerification, files('pilot-approver.pem'),
  ], { encoding: 'utf8' });
  assert.equal(liveApprovalWithoutFiles.status, 2);
  assert.match(liveApprovalWithoutFiles.stderr, /Live pilot approval requires --authorization and both connector reports/);
  assert.equal(liveApprovalWithoutFiles.stdout, '');
  const misplacedIngress = approvePilotEnrollment({ evidenceClass, workflowOwner, authorizationSha256, preflightSha256: pilotPlan.preflightSha256,
    enrollment: { ...approvedPlan, paths: { ...approvedPlan.paths, ingress: approvedPlan.paths.control, control: approvedPlan.paths.ingress } },
  }, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(misplacedIngress, pilotSnapshots, verifying), /approved pilot paths must connect/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, authorization: authorization + '\n' }, verifying),
    /authorization record does not match/);
  assert.throws(() => verifyPilotReview(approvedPlan, { ...pilotSnapshots, authorization }, verifying), /requires a signed pilot enrollment/);
  const pilotIncidentFile = files('pilot-incident.json', partnerRecovery);
  const pilotReviewArgs = ['src/trust-pilot-review.mjs',
    enrollmentFile, pilotVerification,
    files('pilot-baseline.json', baselineHealth), files('pilot-pending.json', waitingForOrder),
    pilotIncidentFile, files('pilot-graph.json', dependencyGraph),
    files('pilot-pending-graph.json', pendingGraph)];
  const reviewArgs = [...pilotReviewArgs, '--authorization', authorizationFile, ...preflightArgs,
    '--incident-window', files('pilot-incident-window.json', pilotWindow)];
  const baselineGraphArgs = ['--baseline-graph', files('baseline-graph.json', baselineGraph)];
  const fullReviewArgs = [...reviewArgs, ...baselineGraphArgs];
  const pilotReview = JSON.parse(execFileSync(process.execPath, fullReviewArgs, { encoding: 'utf8' }));
  assert.equal(pilotReview.connectorReview.captureVerified, true);
  assert.equal(pilotReview.connectorOriginsVerified, true);
  assert.deepEqual(pilotReview.partnerRelationship, { ...partnerRelationship, status: 'missing',
    provenance: 'signed-manual', declarationSha256: graphDeclaration(dependencyGraph).reference });
  function graphDeclaration(document) {
    const { payload: { graph } } = openSignedEnvelope(document, 'trust-graph-impact', [verifying.coordinator]);
    return graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'manual' && source.reference);
  }
  const liveEnrollmentFile = files('live-enrollment-scope-test.json', liveEnrollment);
  const liveReviewArgs = reviewArgs.map(file => file === enrollmentFile ? liveEnrollmentFile : file);
  liveReviewArgs.push('--require-live-evidence', '--baseline-routing', files('live-baseline-routing.json', liveBaseline.baselineRouting));
  const pendingIncidentArgs = ['--pending-incident', files('pending-incident.json', pendingIncident)];
  for (const [args, error] of [
    [pendingIncidentArgs, /Live pilot verification requires the signed baseline dependency graph/],
    [baselineGraphArgs, /requires complete signed notice sequences through pending response and recovery/],
  ]) {
    const result = spawnSync(process.execPath, [...liveReviewArgs, ...args], { encoding: 'utf8' });
    assert.equal(result.status, 2);
    assert.match(result.stderr, error);
    assert.equal(result.stdout, '');
  }
  const strictLiveReview = JSON.parse(execFileSync(process.execPath, [...liveReviewArgs, ...baselineGraphArgs, ...pendingIncidentArgs],
    { encoding: 'utf8' }));
  assert.equal(strictLiveReview.baselineGraphVerified, true);
  assert.equal(strictLiveReview.pendingResponseVerified, true);
  assert.equal(strictLiveReview.routingPreflight.status, 'matched');
  assert.equal(strictLiveReview.noticeSequenceVerified, true);
  const implicitLiveArgs = pilotReviewArgs.map(file => file === enrollmentFile ? liveEnrollmentFile : file);
  const implicitLiveReview = spawnSync(process.execPath, implicitLiveArgs, { encoding: 'utf8' });
  assert.equal(implicitLiveReview.status, 2);
  assert.match(implicitLiveReview.stderr, /requires the reviewed authorization and both connector reports/);
  assert.equal(implicitLiveReview.stdout, '');
  for (const [args, expected] of [
    [pilotReviewArgs, /requires --authorization and both connector reports/],
    [fullReviewArgs, /requires a signed live-customer enrollment/],
  ]) {
    const strictReview = spawnSync(process.execPath, [...args, '--require-live-evidence'], { encoding: 'utf8' });
    assert.equal(strictReview.status, 2);
    assert.match(strictReview.stderr, expected);
    assert.equal(strictReview.stdout, '');
  }
  assert.equal(pilotReview.incidentWindow.from, openHealth(baselineHealth).at);
  assert.equal(pilotReview.incidentWindow.to, measures.verifiedRecoveryAt);
  assert.equal(pilotReview.incidentWindow.recordedIncidents, 1);
  assert.equal(pilotReview.incidentWindow.checkpointsVerified, true);
  assert.equal(pilotReview.incidentWindow.includesEarlierSessions, true);
  assert.equal(pilotReview.incidentWindow.evidenceSha256, hash(pilotWindow));
  const { payload: wrongInterval } = openSignedEnvelope(pilotWindow, 'workflow-incident-window', [verifying.coordinator]);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots,
    incidentWindow: seal({ ...wrongInterval, from: wrongInterval.monitoringSince }, coordinator.privateKey) }, verifying),
    /must start at the baseline capture/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots,
    incidentWindow: seal({ ...wrongInterval, incidents: [] }, coordinator.privateKey) }, verifying),
    /must contain exactly the approved incident/);
  const anAdditionalIncident = { id: hash('another incident in the approved test window'),
    openedAt: new Date(Date.parse(wrongInterval.incidents[0].openedAt) + 1).toISOString(), closedAt: null,
    openingCheckpointSha256: hash('another incident opening'), closingCheckpointSha256: null };
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, incidentWindow: seal({
    ...wrongInterval, incidents: [...wrongInterval.incidents, anAdditionalIncident],
  }, coordinator.privateKey) }, verifying), /must contain exactly the approved incident/);
  const windowWithoutCoverage = structuredClone(wrongInterval);
  delete windowWithoutCoverage.includesEarlierSessions;
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs,
    incidentWindow: seal(windowWithoutCoverage, coordinator.privateKey) }, verifying), /carry-in across monitoring sessions/);
  for (const [field, checkpoint] of [['openingCheckpointSha256', 'opening'], ['closingCheckpointSha256', 'recovery']]) {
    const changedWindow = structuredClone(wrongInterval);
    changedWindow.incidents[0][field] = hash('unrelated ' + checkpoint);
    const changed = seal(changedWindow, coordinator.privateKey);
    verifyTrustExport(changed, 'workflow-incident-window', verifying);
    assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, incidentWindow: changed }, verifying),
      new RegExp('Incident window ' + checkpoint + ' checkpoint differs'));
  }
  const legacyWindow = await partnerApi('incident-window?' + new URLSearchParams({
    from: wrongInterval.from, to: wrongInterval.to,
  }));
  assert.equal(verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, incidentWindow: legacyWindow }, verifying)
    .incidentWindow.checkpointsVerified, undefined);
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, incidentWindow: legacyWindow }, verifying),
    /must include signed checkpoints and carry-in/);
  const { payload: legacyBundleWindow } = openSignedEnvelope(automatedBundle.evidence.incidentWindow,
    'workflow-incident-window', [verifying.coordinator]);
  delete legacyBundleWindow.includesCheckpoints;
  legacyBundleWindow.incidents = legacyBundleWindow.incidents.map(({ id, openedAt, closedAt }) => ({ id, openedAt, closedAt }));
  const legacyWindowBundle = { ...automatedBundle, evidence: { ...automatedBundle.evidence,
    incidentWindow: seal(legacyBundleWindow, coordinator.privateKey) } };
  assert.throws(() => signPilotReviewReceipt(legacyWindowBundle, verifying, pilotReviewer.privateKey, { requireIncidentWindowCheckpoints: true }),
    /requires verified incident window checkpoints and carry-in/);
  assert.equal(pilotReview.manualDependencyRecorded, true);
  assert.equal(pilotReview.internalObserverGap.status, 'stale');
  assert.equal(pilotReview.internalObserverGap.observer, internalVantage);
  assert.equal(pilotReview.internalObserverGap.graphProbeSha256, hash(currentCheck(missingObserver, internalPath).evidence));
  assert.ok(pilotReview.recoveryVerifiedAt < pilotReview.internalObserverGap.expiresAt);
  assert.ok(pilotReview.internalObserverGap.expiresAt <= pilotReview.internalObserverGap.graphAt);
  assert.equal(pilotReview.authorizationRecordVerified, true);
  assert.equal(pilotReview.connectorPreflightsVerified, true);
  assert.equal(pilotReview.connectorReview.ingressCorrelation, 'matched');
  assert.equal(pilotReview.connectorReview.entryCiVerified, true);
  assert.equal(pilotReview.connectorReview.smartscapeIngressVerified, true);
  assert.equal(Object.keys(pilotReview.pathOwnership).length, 4);
  assert.equal(pilotReview.pathOwnership.partner.supportGroupId, partnerOwner);
  assert.equal(pilotReview.pathOwnership.partner.ownerId, ciId('trading-partner owner'));
  assert.equal(pilotReview.approvedOrderVerified, true);
  assert.equal(pilotReview.httpsEndpointsVerified, true);
  const wrongEndpointPlan = structuredClone(pilotPlan);
  wrongEndpointPlan.enrollment.paths.partner.httpsObserver.endpoint.requestTargetSha256 = digest('/different-order-route');
  const wrongEndpointApproval = approvePilotEnrollment(wrongEndpointPlan, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(wrongEndpointApproval, pilotSnapshots, verifying), /approved HTTPS observer and endpoint/);
  assert.deepEqual(pilotReview.approvedOrder, approvedOrder);
  assert.equal(pilotReview.openingFailure.operationSha256, approvedOrder.failureOperationSha256);
  assert.equal(pilotReview.openingFailure.probeSha256, hash(failureReceipt));
  assert.equal(pilotReview.openingFailure.transportConfirmation.priorProbeSha256, hash(firstRejection));
  assert.equal(pilotReview.openingFailure.transportConfirmation.receiptTimingVerified, true);
  const pilotIncident = openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]).payload;
  assert.ok(pilotIncident.checks.length > 2);
  assert.equal(pilotReview.controlCoverage.path, controlPath.id);
  assert.deepEqual(pilotReview.controlCoverage.approvedOutcome, partnerOutcome);
  assert.equal(pilotReview.controlCoverage.applicationOutcomeVerified, true);
  const transportOnly = openHealth(baselineHealth);
  delete transportOnly.requiredOutcomes[controlPath.id];
  delete observation(transportOnly, controlPath).outcome;
  const transportOnlyBaseline = seal(transportOnly, coordinator.privateKey);
  assert.equal(verifyHealth(transportOnlyBaseline).status, 'healthy');
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, baseline: transportOnlyBaseline }, verifying),
    /Signed control outcome requirement differs from the approved application outcome at baseline/);
  const { controlOutcome, ...legacyEnrollment } = pilotPlan.enrollment;
  assert.throws(() => approvePilotEnrollment({ ...pilotPlan, evidenceClass: 'live-customer', enrollment: legacyEnrollment },
    approver.privateKey, verifying), /Live pilot enrollment requires an approved control application outcome/);
  const differentControl = approvePilotEnrollment({ ...pilotPlan, enrollment: { ...pilotPlan.enrollment,
    controlOutcome: { ...controlOutcome, assertion: 'different-control-assertion' } } }, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(differentControl, pilotSnapshots, verifying),
    /Signed control outcome requirement differs from the approved application outcome at baseline/);
  assert.equal(pilotReview.controlCoverage.checkpoints.length, pilotIncident.events.length + 2);
  assert.ok(pilotReview.controlCoverage.checkpoints.every(check => check.probeSha256 && check.outcomeSha256));
  const controlOperation = currentCheck(baselineHealth, controlPath).operationSha256;
  const reusedFailure = approvePilotEnrollment({ ...pilotPlan, approvedOrder: { ...approvedOrder, failureOperationSha256: controlOperation } },
    approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(reusedFailure, pilotSnapshots, verifying), /Use a distinct control operation from the approved failure/);
  const missingMiddle = structuredClone(pilotIncident);
  missingMiddle.checks[1] = null;
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, recovery: seal(missingMiddle, coordinator.privateKey) }, verifying),
    /signed evidence for every recorded checkpoint/);
  const failedMiddle = structuredClone(pilotIncident);
  const failedControlPath = failedMiddle.checks[1].paths.find(path => path.path.id === controlPath.id);
  const failedControl = pathChecks(failedControlPath)[0];
  const signedOutcome = openSignedEnvelope(failedControl.outcome.evidence, 'workflow-outcome', verifying.trust.evidenceKeys).payload;
  failedControl.status = 'broken';
  failedControlPath.status = 'broken';
  failedControl.outcome = { ...failedControl.outcome, status: 'failed',
    evidence: seal({ ...signedOutcome, result: 'failed' }, application.privateKey) };
  const failedControlPacket = seal(failedMiddle, coordinator.privateKey);
  assert.equal(verifyTrustExport(failedControlPacket, 'trust-incident', verifying).recoveryVerified, true);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, recovery: failedControlPacket }, verifying),
    /Healthy control evidence is missing at incident-updated/);
  const pendingPayload = openHealth(waitingForOrder);
  const pendingPartner = observation(pendingPayload, partnerPath);
  const pendingDecision = pendingPartner.decisions.find(item => item.purpose === 'operation');
  assert.deepEqual(pilotReview.pendingOrder, { operationSha256: approvedOrder.operationSha256, checkpointAt: pendingPayload.at,
    transport: { observedAt: pendingPartner.observedAt, probeSha256: hash(pendingPartner.evidence) },
    verifier: { observedAt: pendingDecision.observedAt, decisionSha256: hash(pendingDecision.evidence) }, acknowledgment: 'missing' });
  assert.equal(pilotReview.orderAcknowledgmentSha256, hash(observation(pilotIncident.checks.at(-1), partnerPath).outcome.evidence));
  const pendingAfter = new Date(Date.parse(pendingPayload.at) + 1).toISOString();
  const futureVerifier = structuredClone(pendingPayload);
  const decisionAfter = observation(futureVerifier, partnerPath).decisions[0];
  decisionAfter.decision.observedAt = pendingAfter;
  decisionAfter.observedAt = pendingAfter;
  decisionAfter.expiresAt = new Date(Date.parse(pendingAfter) + pendingPayload.maxAgeSeconds * 1000).toISOString();
  decisionAfter.evidence = seal(decisionAfter.decision, verifier.privateKey);
  const futureVerifierHealth = seal(futureVerifier, coordinator.privateKey);
  assert.throws(() => verifyHealth(futureVerifierHealth), /Verifier decision was outside the evidence window/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: futureVerifierHealth }, verifying),
    /Verifier decision was outside the evidence window/);
  const skewedVerifier = structuredClone(pendingPayload);
  const skewedDecision = observation(skewedVerifier, partnerPath).decisions[0];
  skewedDecision.receivedAt = new Date(Date.parse(skewedDecision.observedAt) - 5001).toISOString();
  assert.throws(() => verifyHealth(seal(skewedVerifier, coordinator.privateKey)), /Verifier decision receipt is outside the workflow evidence cutoff/);
  const lateAcknowledgment = structuredClone(pendingPayload);
  const lateOutcome = observation(lateAcknowledgment, controlPath).outcome;
  lateOutcome.receivedAt = pendingAfter;
  assert.throws(() => verifyHealth(seal(lateAcknowledgment, coordinator.privateKey)), /Application outcome receipt is outside the workflow evidence cutoff/);
  const futureAcknowledgment = structuredClone(pendingPayload);
  const futureOutcome = observation(futureAcknowledgment, controlPath).outcome;
  const { payload: signedControlOutcome } = openSignedEnvelope(futureOutcome.evidence, 'workflow-outcome', verifying.trust.evidenceKeys);
  futureOutcome.observedAt = pendingAfter;
  futureOutcome.expiresAt = new Date(Date.parse(pendingAfter) + pendingPayload.maxAgeSeconds * 1000).toISOString();
  futureOutcome.evidence = seal({ ...signedControlOutcome, observedAt: pendingAfter }, application.privateKey);
  assert.throws(() => verifyHealth(seal(futureAcknowledgment, coordinator.privateKey)), /Application outcome was outside the evidence window/);
  const futureTransport = structuredClone(pendingPayload);
  const probeAfter = observation(futureTransport, partnerPath);
  const { payload: signedProbe } = openSignedEnvelope(probeAfter.evidence, 'workflow-check', verifying.trust.evidenceKeys);
  probeAfter.observedAt = pendingAfter;
  probeAfter.expiresAt = new Date(Date.parse(pendingAfter) + pendingPayload.maxAgeSeconds * 1000).toISOString();
  probeAfter.evidence = seal({ ...signedProbe, observedAt: pendingAfter }, observer.privateKey);
  const futureTransportHealth = seal(futureTransport, coordinator.privateKey);
  assert.throws(() => verifyHealth(futureTransportHealth), /Probe observation is after the workflow evidence cutoff/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: futureTransportHealth }, verifying),
    /Probe observation is after the workflow evidence cutoff/);
  const lateProbeReceipt = structuredClone(pendingPayload);
  observation(lateProbeReceipt, partnerPath).probeReceivedAt = pendingAfter;
  const lateProbeHealth = seal(lateProbeReceipt, coordinator.privateKey);
  assert.throws(() => verifyHealth(lateProbeHealth), /Probe receipt is outside the workflow evidence cutoff/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: lateProbeHealth }, verifying),
    /Probe receipt is outside the workflow evidence cutoff/);
  const differentAcknowledgment = structuredClone(pendingPayload);
  differentAcknowledgment.requiredOutcomes[partnerPath.id].assertion = 'different-order-assertion';
  const differentOutcome = observation(differentAcknowledgment, partnerPath).outcome;
  differentOutcome.assertion = 'different-order-assertion';
  differentOutcome.coverageBasis = null;
  differentOutcome.coverageExpiresAt = new Date(Date.parse(differentAcknowledgment.since) +
    differentAcknowledgment.maxAgeSeconds * 1000).toISOString();
  const differentAcknowledgmentHealth = seal(differentAcknowledgment, coordinator.privateKey);
  assert.equal(verifyHealth(differentAcknowledgmentHealth).status, 'unverified');
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: differentAcknowledgmentHealth }, verifying),
    /pending and recovered order use different application acknowledgment requirements/);
  const otherSession = seal({ ...pendingPayload, since: new Date(Date.parse(pendingPayload.since) - 1000).toISOString() }, coordinator.privateKey);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: otherSession }, verifying),
    /Pilot checkpoints belong to different monitoring sessions/);
  if (coordinatorBuild) {
    assert.equal(coordinatorBuild.sourceRevision, process.env.GITHUB_SHA);
    assert.equal(pilotReview.coordinatorBuildVerified, true);
    assert.deepEqual(pilotReview.coordinatorBuild, coordinatorBuild);
    const otherBuild = { ...coordinatorBuild, sourceRevision: hash('another coordinator build').slice(0, 40) };
    const wrongBuild = approvePilotEnrollment({ ...pilotPlan, preflightSha256: enrollmentReview.connectorReview.preflightSha256,
      coordinatorBuild: otherBuild,
    }, approver.privateKey, verifying, Date.parse(approvedAt));
    assert.throws(() => verifyPilotReview(wrongBuild, { ...pilotSnapshots, preflights: pilotPreflights }, verifying),
      /checkpoint differs from the approved coordinator build/);
    const changedBuildCheckpoint = seal({ ...openHealth(waitingForOrder), coordinatorBuild: otherBuild }, coordinator.privateKey);
    assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, pending: changedBuildCheckpoint, preflights: pilotPreflights },
      verifying), /checkpoint differs from the approved coordinator build/);
  }
  const preflightSha256 = enrollmentReview.connectorReview.preflightSha256;
  for (const [order, expected] of [
    [{ ...approvedOrder, operationSha256: hash('another approved order') }, /belongs to another approved order/],
    [{ ...approvedOrder, failureOperationSha256: hash('another controlled failure') }, /probe refers to a different failure operation/],
    [{ ...approvedOrder, from: openHealth(waitingForOrder).at }, /outside the approved order window/],
    [{ ...approvedOrder, to: openHealth(waitingForOrder).at }, /outside the approved order window/],
  ]) {
    const approval = approvePilotEnrollment({ ...pilotPlan, preflightSha256, approvedOrder: order },
      approver.privateKey, verifying, Date.parse(approvedAt));
    assert.throws(() => verifyPilotReview(approval, { ...pilotSnapshots, preflights: pilotPreflights }, verifying), expected);
  }
  const { approvedOrder: unusedApprovedOrder, ...earlierPlan } = pilotPlan;
  assert.throws(() => approvePilotEnrollment({ ...earlierPlan, evidenceClass: 'live-customer' }, approver.privateKey, verifying),
    /requires an approved test order and window/);
  const { failureOperationSha256, ...legacyOrder } = approvedOrder;
  assert.throws(() => approvePilotEnrollment({ ...pilotPlan, evidenceClass: 'live-customer', approvedOrder: legacyOrder },
    approver.privateKey, verifying), /requires an approved failure operation/);
  assert.throws(() => approvePilotEnrollment({ ...pilotPlan, approvedOrder: { ...approvedOrder, failureOperationSha256: approvedOrder.operationSha256 } },
    approver.privateKey, verifying), /distinct operation references/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, preflights: undefined }, verifying),
    /Current pilot ownership requires per-CI ServiceNow ownership records/);
  assert.equal(verifyPilotReview(pilotEnrollment, pilotSnapshots, verifying).connectorPreflightsVerified, true);
  const changedPreflights = { ...pilotPreflights, serviceNow: { ...pilotPreflights.serviceNow, ownershipReady: false } };
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, preflights: changedPreflights }, verifying),
    /Connector reports differ from the signed pilot enrollment/);
  const [ingressCiOwnership, partnerCiOwnership, ...otherCis] = scopedPilotCis;
  const otherCi = { ...pilotPreflights, serviceNow: { ...pilotPreflights.serviceNow, entryCiId: ciId('trading-partner'),
    cis: [partnerCiOwnership, ingressCiOwnership, ...otherCis] } };
  const otherCiApproval = approvePilotEnrollment({
    ...pilotPlan, preflightSha256: { dynatrace: hash(otherCi.dynatrace), serviceNow: hash(otherCi.serviceNow) },
  }, approver.privateKey, verifying, Date.parse(approvedAt));
  assert.throws(() => verifyPilotReview(otherCiApproval, { ...pilotSnapshots, preflights: otherCi }, verifying),
    /enrolled entry CI/);
  for (const [ciRows, expected] of [
    [[ingressCiOwnership, ...otherCis], /ownership is missing for the approved partner path/],
    [[ingressCiOwnership, { ...partnerCiOwnership, ownerId: ciId('other owner') }, ...otherCis],
      /Enrolled CI owner differs from ServiceNow for the partner path/],
    [[ingressCiOwnership, { ...partnerCiOwnership, supportGroupId: ciId('other group') }, ...otherCis],
      /Enrolled CI support group differs from ServiceNow for the partner path/],
  ]) {
    const preflights = { ...pilotPreflights, serviceNow: { ...pilotPreflights.serviceNow, cis: ciRows } };
    const approval = approvePilotEnrollment({ ...pilotPlan,
      preflightSha256: { dynatrace: hash(preflights.dynatrace), serviceNow: hash(preflights.serviceNow) },
    }, approver.privateKey, verifying, Date.parse(approvedAt));
    assert.throws(() => verifyPilotReview(approval, { ...pilotSnapshots, preflights }, verifying), expected);
  }
  const controlFallbackHealth = openHealth(waitingForOrder);
  controlFallbackHealth.paths.find(item => item.path.id === controlPath.id).ownerSource = 'workflow-fallback';
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, preflights: pilotPreflights,
    pending: seal(controlFallbackHealth, coordinator.privateKey) }, verifying), /checkpoint routing differs from ServiceNow for the control path/);
  assert.equal(pilotReview.pendingCoverage.workflowRevision, partnerWorkflow.version);
  assert.equal(pilotReview.pendingCoverage.missingEvidencePairs, 1);
  assert.deepEqual(pilotReview.incidentMetrics, measures);
  const incidentWithoutOpeningNotice = withoutDeliveryAcceptance(partnerRecovery, 'trust-incident-opened');
  const reviewWithoutOpeningNotice = verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, recovery: incidentWithoutOpeningNotice }, verifying);
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, recovery: incidentWithoutOpeningNotice }, verifying),
    /Recovery omitted a signed pending destination acceptance/);
  assert.equal(reviewWithoutOpeningNotice.incidentMetrics.openingNotice, 'unconfirmed');
  assert.equal(reviewWithoutOpeningNotice.responseOperatorsVerified, true);
  assert.equal(reviewWithoutOpeningNotice.incidentMetrics.routingMs, null);
  assert.equal(reviewWithoutOpeningNotice.incidentMetrics.recoveryNotice, 'confirmed');
  assert.equal(reviewWithoutOpeningNotice.incidentMetrics.recoveryMs, pilotReview.incidentMetrics.recoveryMs);
  const responseArgs = [...fullReviewArgs, '--require-incident-response'];
  const responseReview = JSON.parse(execFileSync(process.execPath, responseArgs, { encoding: 'utf8' }));
  assert.deepEqual(responseReview, pilotReview);
  for (const [name, incident, diagnostic] of [
    ['opening', incidentWithoutOpeningNotice, /requires a confirmed opening notice/],
    ['recovery', withoutDeliveryAcceptance(partnerRecovery, 'trust-incident-recovered'), /requires a confirmed recovery notice/],
    ...['acknowledged', 'mitigation'].map(type => [type, seal({ ...recoveredPartner,
      actions: recoveredPartner.actions.filter(action => action.type !== type),
    }, coordinator.privateKey), type === 'acknowledged' ? /requires a recorded acknowledgment/ : /requires a recorded mitigation/]),
  ]) {
    const missing = files('pilot-missing-' + name + '.json', incident);
    const args = responseArgs.map(file => file === pilotIncidentFile ? missing : file);
    const result = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(result.status, 2);
    assert.match(result.stderr, diagnostic);
    assert.equal(result.stdout, '');
  }
  assert.equal((await request(otherOperatorAccess, cbomRoute + cbomEvidenceAction)).status, 403);
  assert.equal((await request(reviewerAccess, cbomRoute + 'cbom?format=evidence')).status, 400);
  assert.equal((await request(reviewerAccess, cbomRoute + scopedCbomAction + '&workflow=checkout')).status, 400);
  assert.equal((await request(reviewerAccess, cbomRoute + 'cbom?workflow=missing-workflow')).status, 409);
  const verifiedCbom = verifyTrustExport(signedCbom, 'trust-cbom', verifying);
  assert.ok(verifiedCbom.tlsUnknown > 0);
  const { payload: portableInventory } = openSignedEnvelope(signedCbom, 'trust-cbom', [verifying.coordinator]);
  assert.doesNotMatch(JSON.stringify(portableInventory.bom), /internal-order-observer|partner on-call|localhost/);
  assert.equal(coverage.workflowScoped, true);
  assert.equal(coverage.workflowHealthBound, true);
  assert.equal(coverage.at, coverage.healthAt);
  const separatelyCapturedHealth = await partnerApi('health-export');
  assert.notEqual(hash(separatelyCapturedHealth), hash(missingObserver));
  assert.throws(() => verifyWorkflowCbomEvidence({ ...inventoryPacket, health: separatelyCapturedHealth }, verifying),
    /CBOM was captured with a different signed workflow health export/);
  const mismatchedCaptureTime = structuredClone(portableInventory);
  mismatchedCaptureTime.at = mismatchedCaptureTime.bom.metadata.timestamp = new Date(Date.parse(coverage.at) + 1).toISOString();
  assert.throws(() => verifyWorkflowCbomEvidence({ ...inventoryPacket, inventory: seal(mismatchedCaptureTime, coordinator.privateKey) }, verifying),
    /Bound CBOM and workflow health have different capture times/);
  if (coordinatorBuild) {
    for (const build of [{ ...coordinatorBuild, sourceRevision: '9'.repeat(40) }, null]) {
      const health = openHealth(missingObserver);
      if (build) health.coordinatorBuild = build;
      else delete health.coordinatorBuild;
      const signedHealth = seal(health, coordinator.privateKey);
      const reboundInventory = seal({ ...portableInventory, workflowHealthSha256: hash(signedHealth) }, coordinator.privateKey);
      assert.ok(verifyTrustExport(reboundInventory, 'trust-cbom', verifying));
      assert.ok(verifyTrustExport(signedHealth, 'workflow-health', verifying));
      assert.throws(() => verifyWorkflowCbomEvidence({ ...inventoryPacket, inventory: reboundInventory, health: signedHealth }, verifying),
        /Bound CBOM and workflow health identify different coordinator builds/);
    }
  }
  assert.throws(() => verifyWorkflowCbomEvidence({ ...inventoryPacket, inventory: unboundCbom }, verifying),
    /Workflow CBOM evidence requires a signed health commitment/);
  assert.equal(verifyPilotReview(liveEnrollment, { ...signedLiveInputs,
    cbomEvidence: { inventory: signedCbom, health: missingObserver },
  }, verifying).cbomCoverage.workflowScoped, true);
  assert.equal(verifiedCbom.required, coverage.requiredPairs);
  assert.equal(coverage.unknownPairs, 1);
  const staleIntake = coverage.pairs.find(pair => pair.path === internalPath.id && pair.observer === internalVantage);
  assert.equal(staleIntake.tlsServerKeyCoverage, 'unknown');
  assert.equal(staleIntake.cbomDeclarations[0].bomSha256, hash(internalCbomImport.bom));
  assert.equal(staleIntake.cbomDeclarations[0].references.length, 2);
  const { payload: targetInventory } = openSignedEnvelope(targetCbom, 'trust-cbom', [verifying.coordinator]);
  assert.ok(targetInventory.bom.services.length > verifiedCbom.required);
  assert.deepEqual(verifyCbomCoverage(targetCbom, missingObserver, verifying).pairs, coverage.pairs);
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs,
    cbomEvidence: { inventory: targetCbom, health: missingObserver },
  }, verifying), /Live pilot review requires a workflow-scoped CBOM/);
  const scopeProperty = portableInventory.bom.metadata.properties.find(item => item.name === 'trustspan:workflow-scope');
  const wrongScopeCbom = structuredClone(portableInventory);
  wrongScopeCbom.bom.metadata.properties.find(item => item.name === scopeProperty.name).value =
    cbomReference(coverage.targetSha256, 'workflow', { id: 'checkout' });
  assert.throws(() => verifyCbomCoverage(seal(wrongScopeCbom, coordinator.privateKey), missingObserver, verifying),
    /CBOM workflow scope differs from signed workflow health/);
  targetInventory.bom.metadata.properties.push(scopeProperty);
  assert.throws(() => verifyCbomCoverage(seal(targetInventory, coordinator.privateKey), missingObserver, verifying),
    /Workflow CBOM contains assets outside its declared services|Workflow CBOM includes services outside signed health/);
  const unrelatedComponent = structuredClone(portableInventory);
  unrelatedComponent.bom.components.push({ type: 'file', name: 'Unrelated target asset',
    'bom-ref': cbomReference(coverage.targetSha256, 'artifact', hash('unrelated target artifact')) });
  assert.throws(() => verifyCbomCoverage(seal(unrelatedComponent, coordinator.privateKey), missingObserver, verifying),
    /Workflow CBOM contains assets outside its declared services/);
  const invalidCycloneDx = structuredClone(portableInventory);
  invalidCycloneDx.bom.version = 0;
  assert.throws(() => verifyCbomCoverage(seal(invalidCycloneDx, coordinator.privateKey), missingObserver, verifying),
    /Invalid CycloneDX 1\.6 CBOM at \/version/);
  assert.equal(pilotReview.cbomCoverage, undefined);
  const cbomFile = files('pilot-cbom.json', signedCbom);
  const cbomHealthFile = files('pilot-cbom-health.json', missingObserver);
  const inventoryPacketFile = files('pilot-cbom-evidence.json', inventoryPacket);
  const inventoryReview = JSON.parse(execFileSync(process.execPath, ['src/trust-cbom-coverage.mjs', '--bundle', inventoryPacketFile,
    pilotVerification], { encoding: 'utf8' }));
  assert.deepEqual(inventoryReview, coverage);
  const cbomReviewArgs = [...fullReviewArgs, '--cbom', cbomFile, '--cbom-health', cbomHealthFile];
  const reviewWithCbom = JSON.parse(execFileSync(process.execPath, cbomReviewArgs, { encoding: 'utf8' }));
  assert.deepEqual(reviewWithCbom.cbomCoverage, coverage);
  assert.ok(reviewWithCbom.cbomCoverage.healthAt >= reviewWithCbom.recoveryVerifiedAt);
  const postRecoveryHealth = openHealth(missingObserver);
  const postRecoveryControl = observation(postRecoveryHealth, controlPath);
  assert.deepEqual(reviewWithCbom.controlCoverage.postRecovery, {
    checkpoint: 'post-recovery-cbom', at: postRecoveryHealth.at, observedAt: postRecoveryControl.observedAt,
    probeSha256: hash(postRecoveryControl.evidence), outcomeSha256: hash(postRecoveryControl.outcome.evidence),
  });
  const transportOnlyHandoff = structuredClone(postRecoveryHealth);
  delete transportOnlyHandoff.requiredOutcomes[controlPath.id];
  delete observation(transportOnlyHandoff, controlPath).outcome;
  const transportHandoff = seal(transportOnlyHandoff, coordinator.privateKey);
  assert.equal(verifyHealth(transportHandoff).status, 'unverified');
  assert.deepEqual(verifyCbomCoverage(unboundCbom, transportHandoff, verifying).pairs, coverage.pairs);
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, preflights: pilotPreflights,
    cbomEvidence: { inventory: unboundCbom, health: transportHandoff },
  }, verifying), /Signed control outcome requirement differs from the approved application outcome at post-recovery-cbom/);
  const incompleteCbomReview = spawnSync(process.execPath, [...fullReviewArgs, '--cbom', cbomFile], { encoding: 'utf8' });
  assert.equal(incompleteCbomReview.status, 2);
  assert.match(incompleteCbomReview.stderr, /Supply both --cbom and --cbom-health/);
  assert.throws(() => verifyPilotReview(pilotEnrollment, {
    ...pilotSnapshots, cbomEvidence: { inventory: baselineCbom, health: baselineHealth },
  }, verifying), /requires signed workflow health captured at or after recovery/);
  const impactFile = files('pilot-consumer-impact.json', partnerConsumerImpact);
  const reviewWithImpact = JSON.parse(execFileSync(process.execPath,
    [...cbomReviewArgs, '--consumer-impact', impactFile], { encoding: 'utf8' }));
  assert.equal(reviewWithImpact.certificateImpact.certificateSha256, affectedCertificate);
  assert.equal(reviewWithImpact.certificateImpact.path, partnerPath.id);
  assert.deepEqual(reviewWithImpact.certificateImpact.tlsCertificateRoles, ['tls-server-certificate']);
  assert.ok(reviewWithImpact.certificateImpact.matches.some(match => match.owner?.id === partnerOwner));
  assert.ok(reviewWithImpact.certificateImpact.gaps.some(gap => gap.vantage === internalVantage));
  const internalCertificateGap = reviewWithImpact.certificateImpact.tlsCertificateCoverageGaps.find(gap => gap.vantage === internalVantage);
  assert.equal(internalCertificateGap.path, internalPath.id);
  assert.equal(internalCertificateGap.certificateRole, 'tls-server-certificate');
  assert.equal(internalCertificateGap.owner.id, internalPath.to.ci.support.id);
  assert.equal(internalCertificateGap.reason, 'No current accepted TLS observation');
  assert.ok(internalCertificateGap.evidenceSha256);
  assert.equal(reviewWithImpact.evidenceSha256.consumerImpact, hash(partnerConsumerImpact));
  const partnerHealthProbe = currentCheck(missingObserver, partnerPath).evidence;
  assert.equal(reviewWithImpact.certificateImpact.probeSha256, hash(partnerHealthProbe));
  assert.equal(reviewWithImpact.certificateImpact.probeReceivedAt, currentCheck(missingObserver, partnerPath).probeReceivedAt);
  assert.throws(() => verifyPilotReview(pilotEnrollment, {
    ...pilotSnapshots, cbomEvidence: { inventory: signedCbom, health: missingObserver }, consumerImpact: dependencyGraph,
  }, verifying), /reverse impact query/);
  const bundleArgs = [pilotReviewArgs[0], 'create-bundle', ...fullReviewArgs.slice(1), '--cbom-evidence', inventoryPacketFile,
    '--consumer-impact', impactFile];
  const bundle = JSON.parse(execFileSync(process.execPath, bundleArgs, { encoding: 'utf8' }));
  const changedCbomHealth = seal({ ...openHealth(bundle.evidence.cbomEvidence.health),
    reviewedGraphPathDetailsSha256: extraProvenanceSha256 }, coordinator.privateKey);
  const { payload: cbomWithChangedScope } = openSignedEnvelope(bundle.evidence.cbomEvidence.inventory, 'trust-cbom', [verifying.coordinator]);
  cbomWithChangedScope.workflowHealthSha256 = hash(changedCbomHealth);
  const changedCbomEvidence = { ...bundle.evidence.cbomEvidence, health: changedCbomHealth,
    inventory: seal(cbomWithChangedScope, coordinator.privateKey) };
  assert.ok(verifyWorkflowCbomEvidence(changedCbomEvidence, verifying).workflowHealthBound);
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, cbomEvidence: changedCbomEvidence } }, verifying),
    /Reviewed dependency provenance changed after the signed pilot baseline/);
  const bundleFile = files('pilot-review-bundle.json', bundle);
  const bundleReviewArgs = [pilotReviewArgs[0], 'verify-bundle', bundleFile, pilotVerification];
  const bundleReview = JSON.parse(execFileSync(process.execPath, bundleReviewArgs, { encoding: 'utf8' }));
  assert.equal(bundleReview.completeBundleVerified, true);
  assert.equal(bundleReview.cbomCoverage.workflowHealthBound, true);
  const healthOutsidePilotSession = openHealth(missingObserver);
  healthOutsidePilotSession.since = new Date(Date.parse(healthOutsidePilotSession.since) - 1).toISOString();
  const otherSessionHealth = seal(healthOutsidePilotSession, coordinator.privateKey);
  const otherSessionInventory = structuredClone(portableInventory);
  otherSessionInventory.workflowHealthSha256 = hash(otherSessionHealth);
  otherSessionInventory.bom.metadata.properties.find(item => item.name === 'trustspan:workflow-scope').value =
    cbomWorkflowReference(coverage.targetSha256, healthOutsidePilotSession.workflow, healthOutsidePilotSession.version,
      healthOutsidePilotSession.policy, healthOutsidePilotSession.since);
  const otherSessionCbom = { ...inventoryPacket, inventory: seal(otherSessionInventory, coordinator.privateKey), health: otherSessionHealth };
  assert.equal(verifyWorkflowCbomEvidence(otherSessionCbom, verifying).workflowHealthBound, true);
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, cbomEvidence: otherSessionCbom } }, verifying),
    /Post-recovery CBOM belongs to another monitoring session/);
  assert.deepEqual(bundleReview.controlCoverage.postRecovery, reviewWithCbom.controlCoverage.postRecovery);
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence,
    cbomEvidence: { inventory: unboundCbom, health: transportHandoff },
  } }, verifying), /Signed control outcome requirement differs from the approved application outcome at post-recovery-cbom/);
  assert.equal(bundleReview.connectorOriginsVerified, true);
  assert.deepEqual(bundleReview.partnerRelationship, pilotReview.partnerRelationship);
  if (coordinatorBuild) {
    assert.deepEqual(bundleReview.verifiedExportBuilds,
      ['baseline-dependencies', 'cbom', 'certificate-impact', 'incident', 'incident-window', 'pending-dependencies', 'recovery-dependencies']);
    const otherBuild = { ...coordinatorBuild, sourceRevision: '9'.repeat(40) };
    for (const [field, kind, exportName] of [
      ['recovery', 'trust-incident', 'incident'],
      ['incidentWindow', 'workflow-incident-window', 'incident-window'],
      ['baselineGraph', 'trust-graph-impact', 'baseline-dependencies'],
      ['pendingGraph', 'trust-graph-impact', 'pending-dependencies'],
      ['graph', 'trust-graph-impact', 'recovery-dependencies'],
      ['consumerImpact', 'trust-graph-impact', 'certificate-impact'],
      ['cbomEvidence', 'trust-cbom', 'cbom'],
    ]) {
      const document = field === 'cbomEvidence' ? bundle.evidence.cbomEvidence.inventory : bundle.evidence[field];
      const { payload } = openSignedEnvelope(document, kind, [verifying.coordinator]);
      let replacement;
      if (field === 'cbomEvidence') {
        const health = seal({ ...openHealth(bundle.evidence.cbomEvidence.health), coordinatorBuild: otherBuild }, coordinator.privateKey);
        const inventory = seal({ ...payload, coordinatorBuild: otherBuild, workflowHealthSha256: hash(health) }, coordinator.privateKey);
        replacement = { ...bundle.evidence.cbomEvidence, inventory, health };
      } else {
        replacement = seal({ ...payload, coordinatorBuild: otherBuild }, coordinator.privateKey);
      }
      assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, [field]: replacement } }, verifying),
        new RegExp(exportName + ' differs from the approved coordinator build'));
    }
    const { payload: { coordinatorBuild: unusedBuild, ...withoutBuild } } = openSignedEnvelope(pendingGraph, 'trust-graph-impact',
      [verifying.coordinator]);
    assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, pendingGraph: seal(withoutBuild, coordinator.privateKey) }, verifying),
      /pending-dependencies differs from the approved coordinator build/);
  }
  assert.equal(bundleReview.incidentWindow.evidenceSha256, hash(pilotWindow));
  assertPilotApprovedDestinations(bundleReview);
  const unknownDelivery = { status: 'unknown', acceptedAt: null, elapsedMs: null, deliveryId: null };
  for (const kind of ['opening', 'recovery']) {
    assert.equal(bundleReview.destinationDeliveries[kind].length, 1);
    const { route, type, endpointSha256, group, backup, acceptedAt, deliveryId, receiptSigner, receiverReceipt } =
      bundleReview.destinationDeliveries[kind][0];
    assert.deepEqual({ route, type, endpointSha256, receiptSigner }, destinations.primary);
    assert.equal(openSignedEnvelope(receiverReceipt, 'trust-webhook-acceptance', [createPublicKey(partnerReceiver.publicKey)])
      .payload.deliveryId, deliveryId);
    assert.equal(group, partnerOwner);
    assert.equal(backup, false);
    const noticeAt = (kind === 'opening' ? recoveredPartner.events[0] : recoveredPartner.events.at(-1)).at;
    assert.deepEqual(bundleReview.approvedRouting[kind], { noticeAt,
      primary: { status: 'confirmed', acceptedAt, elapsedMs: Date.parse(acceptedAt) - Date.parse(noticeAt), deliveryId },
      backup: unknownDelivery });
  }
  const backupDestination = { route: 'pilot-backup', type: 'webhook', endpointSha256: incidentDestinationFingerprint(origin + '/route/pilot-backup') };
  const withBackup = approvePilotEnrollment({ ...pilotPlan, preflightSha256: enrollmentReview.connectorReview.preflightSha256,
    destinations: { ...destinations, backup: backupDestination } }, approver.privateKey, verifying, Date.parse(enrollmentReview.approvedAt));
  const { payload: backupOnlyRecovery } = openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]);
  const backupNotice = backupOnlyRecovery.deliveries.find(delivery => delivery.kind === 'trust-incident-recovered');
  const { receiverReceipt: unusedReceipt, receiptSigner: unusedSigner, ...primaryReceipt } =
    backupNotice.acceptedDestinations.find(receipt => receipt.group === partnerOwner);
  const backupDeliveryId = hash({ event: backupNotice.id, destination: incidentBackupRouteId(backupDestination.type, backupDestination.route) });
  backupNotice.acceptedDestinations = [{ ...primaryReceipt, ...backupDestination, deliveryId: backupDeliveryId, group: null, backup: true }];
  const primaryState = backupNotice.routeStates.find(route => route.deliveryId === primaryReceipt.deliveryId);
  backupNotice.routeStates = [{ ...primaryState, deliveryId: backupDeliveryId, kind: backupDestination.type, name: backupDestination.route }];
  backupNotice.backup = { route: backupDestination.route, type: backupDestination.type, deliveryId: backupDeliveryId, reason: 'primary-unavailable' };
  const backupBundle = { ...bundle, enrollment: withBackup,
    evidence: { ...bundle.evidence, recovery: seal(backupOnlyRecovery, coordinator.privateKey) } };
  const backupReview = verifyPilotReviewBundle(backupBundle, verifying);
  assert.equal(backupReview.completeBundleVerified, true);
  assert.deepEqual(backupReview.approvedRouting.opening, bundleReview.approvedRouting.opening);
  assert.deepEqual(backupReview.approvedRouting.recovery, { noticeAt: bundleReview.approvedRouting.recovery.noticeAt,
    primary: unknownDelivery, backup: { ...bundleReview.approvedRouting.recovery.primary, deliveryId: backupDeliveryId } });
  assert.throws(() => verifyPilotReviewBundle({ ...backupBundle, enrollment: bundle.enrollment }, verifying),
    /approved destination must accept the recovery notice/);
  assert.ok(!JSON.stringify(recoveredPartner).includes(partnerDestination), 'Destination secrets must be excluded from signed incident evidence');
  const wrongDestination = approvePilotEnrollment({ ...pilotPlan, preflightSha256: enrollmentReview.connectorReview.preflightSha256,
    destinations: { primary: { ...destinations.primary, endpointSha256: incidentDestinationFingerprint(origin + '/teams?sig=other') } } },
  approver.privateKey, verifying, Date.parse(enrollmentReview.approvedAt));
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, enrollment: wrongDestination }, verifying),
    /approved destination must accept the opening notice/);
  const { payload: genericDelivery } = openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]);
  genericDelivery.deliveries.find(delivery => delivery.kind === 'trust-incident-recovered').acceptedDestinations
    .find(receipt => receipt.group === partnerOwner).group = null;
  assert.throws(() => verifyPilotReviewBundle({ ...bundle,
    evidence: { ...bundle.evidence, recovery: seal(genericDelivery, coordinator.privateKey) } }, verifying),
  /approved destination must accept the recovery notice/);
  const { payload: borrowedDestination } = openSignedEnvelope(partnerRecovery, 'trust-incident', [verifying.coordinator]);
  const [openingDelivery, recoveryDelivery] = ['trust-incident-opened', 'trust-incident-recovered']
    .map(kind => borrowedDestination.deliveries.find(delivery => delivery.kind === kind));
  recoveryDelivery.acceptedDestinations.find(receipt => receipt.group === partnerOwner).receiverReceipt =
    openingDelivery.acceptedDestinations.find(receipt => receipt.group === partnerOwner).receiverReceipt;
  assert.throws(() => verifyTrustExport(seal(borrowedDestination, coordinator.privateKey), 'trust-incident', verifying),
    /Webhook receipt belongs to a different target, notification, or destination/);
  recoveryDelivery.acceptedDestinations = openingDelivery.acceptedDestinations;
  assert.throws(() => verifyTrustExport(seal(borrowedDestination, coordinator.privateKey), 'trust-incident', verifying),
    /Destination receipt belongs to another notification/);
  assert.equal(bundleReview.bundleSha256, hash(bundle));
  assert.deepEqual(bundleReview.evidenceSha256, reviewWithImpact.evidenceSha256);
  assert.deepEqual(bundleReview.certificateImpact, reviewWithImpact.certificateImpact);
  assert.equal(bundleReview.cbomCoverage.unknownPairs, 1);
  const missingImpact = spawnSync(process.execPath, bundleArgs.slice(0, -2), { encoding: 'utf8' });
  assert.equal(missingImpact.status, 2);
  assert.match(missingImpact.stderr, /requires both preflights, all snapshots, scoped CBOM, and reverse impact evidence/);
  assert.equal(missingImpact.stdout, '');
  const liveBundle = spawnSync(process.execPath, [...bundleReviewArgs, '--require-live-evidence'], { encoding: 'utf8' });
  assert.equal(liveBundle.status, 2);
  assert.match(liveBundle.stderr, /requires a signed live-customer enrollment/);
  const completeLiveBundle = { ...automatedBundle, enrollment: liveEnrollment,
    evidence: { ...automatedBundle.evidence, baselineRouting: liveBaseline.baselineRouting } };
  const completeLiveReview = verifyPilotReviewBundle(completeLiveBundle, verifying, true);
  assert.equal(completeLiveReview.baselineGraphVerified, true);
  assert.equal(completeLiveReview.pendingResponseVerified, true);
  for (const [field, error] of [
    ['baselineGraph', /Live pilot verification requires the signed baseline dependency graph/],
    ['pendingIncident', /requires complete signed notice sequences through pending response and recovery/],
    ['baselineRouting', /Supply the signed pilot routing preflight/],
  ]) {
    const evidence = { ...completeLiveBundle.evidence };
    delete evidence[field];
    assert.throws(() => verifyPilotReviewBundle({ ...completeLiveBundle, evidence }, verifying), error);
  }
  for (const [substituted, error] of [
    [{ ...bundle, authorization: Buffer.from(authorization + '\n').toString('base64url') }, /authorization record does not match/],
    [{ ...bundle, preflights: changedPreflights }, /Connector reports differ/],
    [{ ...bundle, evidence: { ...bundle.evidence, recovery: incidentWithoutOpeningNotice } }, /requires a confirmed opening notice/],
    [{ ...bundle, enrollment: liveEnrollment, evidence: { ...bundle.evidence, incidentWindow: undefined } }, /requires the signed incident window/],
    [{ ...bundle, evidence: { ...bundle.evidence, consumerImpact: dependencyGraph } }, /reverse impact query/],
  ]) assert.throws(() => verifyPilotReviewBundle(substituted, verifying), error);
  assert.throws(() => verifyPilotReviewBundle(bundle, verificationScope(otherVerification)));
  function editGraphImpact(document, edit) {
    const { payload } = openSignedEnvelope(document, 'trust-graph-impact', [verifying.coordinator]);
    edit(payload.graph, payload.input, payload);
    const { revision, at, name, configuration, evidenceSources, documents, consumerCoverageEvidence, ...projection } = payload.graph;
    payload.graph.revision = payload.input.revision = hash(projection);
    payload.result = traverseGraph(payload.graph, payload.input);
    return seal(payload, coordinator.privateKey);
  }
  for (const key of ['pendingGraph', 'graph']) {
    const capped = editGraphImpact(bundle.evidence[key], (graph, input, payload) => {
      let parent = graph.nodes.find(node => node.kind === 'service' && node.ref === internalPath.to.id);
      for (let hop = 0; hop < 13; hop++) {
        const node = { kind: 'queue', ref: 'fixture-downstream-' + hop, name: 'Downstream queue ' + hop };
        node.id = hash({ kind: node.kind, ref: node.ref });
        graph.nodes.push(node);
        const edge = { from: parent.id, to: node.id, relation: 'publishes-to' };
        graph.edges.push({ id: hash(edge), ...edge,
          sources: [{ name: 'topology', kind: 'topology', status: 'declared', at: null, reference: null }] });
        parent = node;
      }
      delete payload.queryMeasurement;
      assert.equal(graph.truncated, false);
    });
    assert.equal(verifyTrustExport(capped, 'trust-graph-impact', verifying).truncated, true);
    assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, [key]: capped } }, verifying),
      key === 'pendingGraph' ? /complete dependency graph captured while the pilot order was awaiting acknowledgment/ :
        /complete post-recovery dependency graph from the workflow entry/);
  }
  assert.equal(bundleReview.dependencyQueries.pending.paths.partner.service, partnerPath.to.id);
  assert.equal(bundleReview.dependencyQueries.recovery.paths.internal.service, internalPath.to.id);
  assert.equal(bundleReview.dependencyQueries.recovery.paths.internal.confidence, 'potential');
  for (const [key, provider] of [['graph', 'serviceNow'], ['pendingGraph', 'dynatrace'], ['consumerImpact', 'serviceNow']]) {
    const changed = editGraphImpact(bundle.evidence[key], graph => {
      graph.connectorOriginSha256[provider] = hash('another connector origin');
    });
    assert.ok(verifyTrustExport(changed, 'trust-graph-impact', verifying));
    assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, [key]: changed } }, verifying),
      /Signed pilot graph connector origins differ from the reviewed preflights/);
  }
  const discoveryStages = [bundleReview.dependencyQueries.baseline.discovery, bundleReview.dependencyQueries.pending.discovery,
    bundleReview.dependencyQueries.recovery.discovery, bundleReview.certificateImpact.discovery];
  assert.ok(discoveryStages.every(stage => stage.configurationSha256 === discoveryStages[0].configurationSha256));
  assert.deepEqual(discoveryStages[1].coverage, { status: 'partial', reason: 'sampled' });
  assert.ok(discoveryStages[0].snapshotAt < discoveryStages[1].snapshotAt);
  for (const key of ['baselineGraph', 'pendingGraph', 'graph', 'consumerImpact']) {
    const document = editGraphImpact(bundle.evidence[key], graph => { delete graph.discoveryHealth; });
    assert.ok(verifyTrustExport(document, 'trust-graph-impact', verifying));
    assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, [key]: document } }, verifying),
      /signed current connector discovery checkpoint/);
  }
  const driftedDiscovery = editGraphImpact(bundle.evidence.pendingGraph, graph => {
    graph.discoveryHealth.configurationSha256 = hash('another connector configuration on the same origins');
  });
  assert.ok(verifyTrustExport(driftedDiscovery, 'trust-graph-impact', verifying));
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, pendingGraph: driftedDiscovery } }, verifying),
    /Connector discovery configuration changed after the approved baseline/);
  const reverseCapturedAt = openSignedEnvelope(partnerConsumerImpact, 'trust-graph-impact', [verifying.coordinator]).payload.at;
  const afterImpact = offset => new Date(Date.parse(reverseCapturedAt) + offset).toISOString();
  const recaptureDiscovery = (document, capturedAt, snapshotAt) => editGraphImpact(document, (graph, input, payload) => {
    graph.at = payload.at = capturedAt;
    const health = graph.discoveryHealth;
    if (snapshotAt) {
      health.snapshotAt = health.lastAttempt = health.success.at = graph.traceCoverage.at = snapshotAt;
      health.success.snapshotSha256 = hash({ snapshotAt, capture: 'fixture discovery recapture' });
      health.failure = null;
    }
  });
  const refreshedForward = recaptureDiscovery(dependencyGraph, afterImpact(2), afterImpact(1));
  const reviewRecapture = (graph, consumerImpact = partnerConsumerImpact) =>
    verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, graph, consumerImpact } }, verifying);
  await delay(5);
  const recaptured = reviewRecapture(refreshedForward);
  assert.equal(recaptured.dependencyQueries.recovery.discovery.snapshotAt, afterImpact(1));
  assert.equal(recaptured.certificateImpact.discovery.snapshotAt, discoveryStages[3].snapshotAt);
  assert.throws(() => reviewRecapture(refreshedForward, recaptureDiscovery(partnerConsumerImpact, afterImpact(3))),
    /Connector discovery snapshot moved backwards during the pilot/);
  const beforePending = new Date(Date.parse(discoveryStages[1].snapshotAt) - 1).toISOString();
  const staleReverse = recaptureDiscovery(partnerConsumerImpact, reverseCapturedAt, beforePending);
  assert.ok(verifyTrustExport(staleReverse, 'trust-graph-impact', verifying).rootAffected);
  assert.throws(() => reviewRecapture(refreshedForward, staleReverse), /Connector discovery snapshot moved backwards during the pilot/);
  const pendingWithoutOrigins = editGraphImpact(pendingGraph, graph => { delete graph.connectorOriginSha256; });
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, pendingGraph: pendingWithoutOrigins }, verifying),
    /signed pilot graph is missing connector origin digests/);
  const observedPreflights = { dynatrace, serviceNow: { ...serviceNow, links: [controlLink, { ...partnerLink, status: 'observed' }] } };
  const observedEnrollment = approvePilotEnrollment({ ...livePlan, enrollment: noManualPath,
    preflightSha256: { dynatrace: hash(dynatrace), serviceNow: hash(observedPreflights.serviceNow) },
  }, approver.privateKey, verifying, Date.parse(approvedAt));
  function addCmdbPartner(document, relationship) {
    return editGraphImpact(document, graph => {
      const declaration = graphDeclaration(document);
      const partner = graph.edges.find(edge => edge.sources.some(source => source.reference === declaration.reference));
      partner.sources.push({ name: 'cmdb', kind: 'cmdb', status: 'declared', at: null, reference: null,
        relationshipSha256: [hash(relationship)] });
    });
  }
  const currentRelationship = { ...liveReviewInputs, preflights: observedPreflights,
    graph: addCmdbPartner(dependencyGraph, partnerRelationship), pendingGraph: addCmdbPartner(pendingGraph, partnerRelationship),
    baselineGraph: addCmdbPartner(baselineGraph, partnerRelationship) };
  assert.deepEqual(replayLiveVariant(observedEnrollment, currentRelationship).partnerRelationship,
    { ...partnerRelationship, status: 'observed', provenance: 'servicenow' });
  assert.throws(() => replayLiveVariant(observedEnrollment, { ...currentRelationship,
    pendingGraph: addCmdbPartner(pendingGraph, { ...partnerRelationship, typeId: ciId('incorrect type') }),
  }), /missing ServiceNow provenance for the approved partner relationship/);
  const lateDeclaration = editGraphImpact(dependencyGraph, graph => {
    const { reference } = graphDeclaration(dependencyGraph);
    const source = graph.edges.flatMap(edge => edge.sources).find(item => item.reference === reference);
    const { payload } = openSignedEnvelope(graph.documents[reference], 'trust-path-declaration', [verifying.coordinator]);
    const at = new Date(Date.parse(openHealth(baselineHealth).at) + 1).toISOString();
    const revised = seal({ ...payload, at }, coordinator.privateKey);
    delete graph.documents[reference];
    source.at = at;
    source.reference = hash(revised);
    graph.documents[source.reference] = revised;
  });
  assert.throws(() => verifyPilotReview(liveEnrollment, { ...signedLiveInputs, graph: lateDeclaration }, verifying),
    /Declare the partner relationship before the signed baseline/);
  const editReverseImpact = edit => editGraphImpact(partnerConsumerImpact, edit);
  const cappedImpact = editReverseImpact(graph => { graph.truncated = true; });
  assert.equal(verifyTrustExport(cappedImpact, 'trust-graph-impact', verifying).truncated, true);
  assert.throws(() => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, consumerImpact: cappedImpact } }, verifying),
    /complete reverse certificate impact query/);
  const reviewReverseImpact = consumerImpact => verifyPilotReviewBundle({ ...bundle, evidence: { ...bundle.evidence, consumerImpact } }, verifying);
  const impactEnrollment = approvePilotEnrollment({ ...pilotPlan, requireImpactObserverContinuity: true, requireRecoveryCertificateContinuity: true },
    approver.privateKey, verifying, Date.parse(approvedAt));
  const impactBundle = { ...bundle, enrollment: impactEnrollment };
  const reconcileReverseImpact = consumerImpact =>
    verifyPilotReviewBundle({ ...impactBundle, evidence: { ...impactBundle.evidence, consumerImpact } }, verifying);
  const boundImpact = reconcileReverseImpact(partnerConsumerImpact);
  const reconciled = boundImpact.certificateImpact.observers;
  assert.equal(boundImpact.certificateImpact.recoveryCertificateVerified, true);
  assert.equal(boundImpact.recoveryCertificate.status, 'observed');
  assert.equal(boundImpact.recoveryCertificate.certificateSha256, affectedCertificate);
  assert.equal(boundImpact.recoveryCertificate.operationSha256, approvedOrder.operationSha256);
  const { payload: alternateRecovery } = openSignedEnvelope(impactBundle.evidence.recovery, 'trust-incident', [verifying.coordinator]);
  const closureCheck = alternateRecovery.checks.at(-1);
  const alternateProbe = observation(closureCheck, partnerPath);
  const { payload: originalRecoveryProbe } = openSignedEnvelope(alternateProbe.evidence, 'workflow-check', verifying.trust.evidenceKeys);
  assert.equal(boundImpact.recoveryCertificate.probeSha256, hash(alternateProbe.evidence));
  alternateProbe.identitySha256 = hash('certificate used before the inventory observation');
  alternateProbe.evidence = seal({ ...originalRecoveryProbe, identitySha256: alternateProbe.identitySha256 }, observer.privateKey);
  const recoveryWithDifferentCertificate = seal(alternateRecovery, coordinator.privateKey);
  assert.equal(verifyTrustExport(recoveryWithDifferentCertificate, 'trust-incident', verifying).recoveryVerified, true);
  const { payload: alternateWindow } = openSignedEnvelope(impactBundle.evidence.incidentWindow, 'workflow-incident-window', [verifying.coordinator]);
  alternateWindow.incidents[0].closingCheckpointSha256 = hash({ event: alternateRecovery.events.at(-1), check: closureCheck });
  const driftBundle = { ...impactBundle, evidence: { ...impactBundle.evidence, recovery: recoveryWithDifferentCertificate,
    incidentWindow: seal(alternateWindow, coordinator.privateKey) } };
  const driftCheckpoint = { ...driftBundle.evidence };
  delete driftCheckpoint.cbomEvidence;
  delete driftCheckpoint.consumerImpact;
  const recoveredDespiteDrift = verifyPilotReview(impactEnrollment, { ...driftCheckpoint, authorization, preflights: pilotPreflights }, verifying);
  assert.equal(recoveredDespiteDrift.orderAcknowledgmentSha256, boundImpact.orderAcknowledgmentSha256);
  assert.equal(recoveredDespiteDrift.recoveryCertificate.certificateSha256, alternateProbe.identitySha256);
  assert.throws(() => verifyPilotReviewBundle(driftBundle, verifying), /CBOM certificate differs from the signed recovery probe/);
  const certificateReceiptRequirements = { requireRecoveryCertificateContinuity: true, sourceCommit: expectedRevision ?? null };
  assert.throws(() => verifyPilotReview(impactEnrollment, { ...driftCheckpoint, authorization, preflights: pilotPreflights },
    verifying, Date.now(), certificateReceiptRequirements), /needs scoped CBOM and reverse impact evidence/);
  const legacyDriftBundle = { ...driftBundle, enrollment: bundle.enrollment };
  assert.equal(verifyPilotReviewBundle(bundle, verifying).certificateImpact.recoveryCertificateVerified, undefined);
  assert.equal(verifyPilotReviewBundle(legacyDriftBundle, verifying).certificateImpact.recoveryCertificateVerified, undefined);
  assert.throws(() => verifyPilotReviewBundle(legacyDriftBundle, verifying, false, Date.now(), certificateReceiptRequirements),
    /CBOM certificate differs from the signed recovery probe/);
  const originalCertificateReceipt = signPilotReviewReceipt(bundle, verifying, pilotReviewer.privateKey);
  assert.equal(verifyReceipt(originalCertificateReceipt, bundle, verifying, pilotReviewer.publicKey, {}).review.certificateImpact.recoveryCertificateVerified,
    undefined);
  assert.throws(() => verifyReceipt(originalCertificateReceipt, bundle, verifying, pilotReviewer.publicKey, certificateReceiptRequirements),
    /receipt did not require the recovery certificate to match the impact evidence/);
  assert.throws(() => signPilotReviewReceipt(legacyDriftBundle, verifying, pilotReviewer.privateKey, certificateReceiptRequirements),
    /CBOM certificate differs from the signed recovery probe/);
  const certificateBundleFile = files('reviewer-selected-certificate-bundle.json', bundle);
  const certificateReviewArgs = ['src/trust-pilot-review.mjs', 'verify-bundle', certificateBundleFile, pilotVerification,
    '--require-recovery-certificate'];
  const reviewerCertificate = JSON.parse(execFileSync(process.execPath, certificateReviewArgs, { encoding: 'utf8' }));
  assert.deepEqual(reviewerCertificate.recoveryCertificate, boundImpact.recoveryCertificate);
  assert.equal(reviewerCertificate.certificateImpact.recoveryCertificateVerified, true);
  const driftReview = spawnSync(process.execPath,
    certificateReviewArgs.map(arg => arg === certificateBundleFile ? files('reviewer-certificate-drift.json', legacyDriftBundle) : arg),
    { encoding: 'utf8' });
  assert.equal(driftReview.status, 2);
  assert.match(driftReview.stderr, /CBOM certificate differs from the signed recovery probe/);
  assert.equal(driftReview.stdout, '');
  const certificateReceiptArgs = ['--require-recovery-certificate', ...(expectedRevision ? ['--source-commit', expectedRevision] : [])];
  const certificateReceipt = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-review-receipt.mjs', 'sign',
    certificateBundleFile, pilotVerification, files('certificate-reviewer-private.pem', pilotReviewer.privateKey), ...certificateReceiptArgs],
  { encoding: 'utf8' }));
  const certificateReceiptFile = files('reviewer-certificate-receipt.json', certificateReceipt);
  const verifiedCertificateReceipt = JSON.parse(execFileSync(process.execPath, ['src/trust-pilot-review-receipt.mjs', 'verify',
    certificateBundleFile, pilotVerification, certificateReceiptFile, files('certificate-reviewer-public.pem', pilotReviewer.publicKey),
    ...certificateReceiptArgs], { encoding: 'utf8' }));
  assert.equal(verifiedCertificateReceipt.requirements.requireRecoveryCertificateContinuity, true);
  assert.deepEqual(verifiedCertificateReceipt.review, reviewerCertificate);
  await assert.rejects(capturePilot('complete', { ...captureInput, enrollment: impactEnrollment }, verifying, {
    prior: { ...pendingCapture, enrollmentSha256: hash(impactEnrollment) },
    fetcher: async url => {
      if (url.pathname.endsWith('/incident-export')) return Response.json(recoveryWithDifferentCertificate);
      if (url.pathname.endsWith('/cbom')) return Response.json(driftBundle.evidence.cbomEvidence);
      assert.fail('Certificate drift must hold capture before a reverse query');
    },
  }), /CBOM certificate differs from the signed recovery probe/);
  assert.deepEqual(Object.keys(reconciled).sort(), ['control', 'ingress', 'internal', 'partner']);
  assert.equal(reconciled.internal.status, 'unknown');
  assert.equal(reconciled.internal.reason, 'probe-stale');
  assert.equal(reconciled.control.status, 'observed');
  assert.match(reconciled.partner.verifierSha256, /^[a-f0-9]{64}$/);
  assert.equal(reconciled.partner.verifierStatus, 'observed');
  function shiftImpactReceipt(reference) {
    return editReverseImpact(graph => {
      graph.workflowEvidenceReceiptTimes[reference] = new Date(Date.parse(graph.workflowEvidenceReceiptTimes[reference]) + 1).toISOString();
    });
  }
  const changedControlReceipt = shiftImpactReceipt(reconciled.control.probeSha256);
  assert.equal(verifyTrustExport(changedControlReceipt, 'trust-graph-impact', verifying).rootAffected, true);
  assert.throws(() => reconcileReverseImpact(changedControlReceipt), /disagree on the control probe receipt time/);
  const changedVerifierReceipt = shiftImpactReceipt(reconciled.partner.verifierSha256);
  assert.equal(verifyTrustExport(changedVerifierReceipt, 'trust-graph-impact', verifying).rootAffected, true);
  assert.throws(() => reconcileReverseImpact(changedVerifierReceipt), /disagree on the partner verifier receipt time/);
  const omittedInternalProbe = editReverseImpact((graph, input, payload) => {
    const reference = reconciled.internal.probeSha256;
    for (const edge of graph.edges) edge.sources = edge.sources.filter(source => source.reference !== reference);
    graph.edges = graph.edges.filter(edge => edge.sources.length);
    delete graph.documents[reference];
    delete graph.workflowEvidenceReceiptTimes[reference];
    delete payload.queryMeasurement;
  });
  assert.equal(verifyTrustExport(omittedInternalProbe, 'trust-graph-impact', verifying).rootAffected, true);
  assert.throws(() => reconcileReverseImpact(omittedInternalProbe), /omitted the signed health probe for the approved internal observer/);
  const changedPartnerOwner = editReverseImpact(graph => {
    const partner = graph.nodes.find(node => node.kind === 'service' && node.ref === partnerPath.to.id);
    partner.owner = { id: 'different-team', name: 'Different team' };
  });
  assert.ok(verifyTrustExport(changedPartnerOwner, 'trust-graph-impact', verifying).rootAffected);
  assert.throws(() => reviewReverseImpact(changedPartnerOwner), /routing differs from ServiceNow/);
  const earlierSession = editReverseImpact(graph => {
    graph.monitoringSince = new Date(Date.parse(graph.monitoringSince) - 1000).toISOString();
  });
  assert.ok(verifyTrustExport(earlierSession, 'trust-graph-impact', verifying).rootAffected);
  assert.throws(() => reviewReverseImpact(earlierSession), /Reverse impact belongs to another monitoring session/);
  const changedReceiptTime = editReverseImpact(graph => {
    const reference = hash(partnerHealthProbe);
    const receivedAt = graph.workflowEvidenceReceiptTimes[reference];
    graph.workflowEvidenceReceiptTimes[reference] = new Date(Date.parse(receivedAt) + 1).toISOString();
  });
  assert.throws(() => reviewReverseImpact(changedReceiptTime), /Reverse impact and workflow health disagree on the partner probe receipt time/);
  const laterProbe = (key, coincidentReceipt = false) => editReverseImpact((graph, input) => {
    const certificate = graph.edges.find(edge => edge.to === input.subject && edge.sources.some(source => source.path === partnerPath.id));
    const source = certificate.sources.find(source => source.reference === hash(partnerHealthProbe));
    const previous = source.reference;
    const { payload } = openSignedEnvelope(graph.documents[previous], 'workflow-check', verifying.trust.evidenceKeys);
    const healthAt = openHealth(missingObserver).at;
    assert.ok(healthAt > payload.observedAt);
    payload.observedAt = coincidentReceipt ? healthAt : new Date(Date.parse(healthAt) + 1).toISOString();
    assert.ok(payload.observedAt <= graph.at);
    const receipt = seal(payload, key);
    const reference = hash(receipt);
    graph.documents[reference] = receipt;
    graph.workflowEvidenceReceiptTimes[reference] = payload.observedAt;
    delete graph.workflowEvidenceReceiptTimes[previous];
    for (const edge of graph.edges) {
      for (const linked of edge.sources) {
        if (linked.kind === 'probe' && linked.reference === previous) {
          linked.at = payload.observedAt;
          linked.reference = reference;
        }
        if (linked.probe === previous) linked.probe = reference;
      }
    }
    for (const gap of [...graph.gaps, ...graph.tlsAlgorithmGaps, ...graph.tlsTrustAnchorGaps]) {
      if (gap.evidenceSha256 === previous) gap.evidenceSha256 = reference;
    }
  });
  assert.notEqual(reviewReverseImpact(laterProbe(observer.privateKey)).certificateImpact.probeSha256, hash(partnerHealthProbe));
  assert.notEqual(reconcileReverseImpact(laterProbe(observer.privateKey)).certificateImpact.observers.partner.probeSha256, hash(partnerHealthProbe));
  if (process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE) {
    const evidenceDirectory = process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE;
    writeFileSync(join(evidenceDirectory, 'impact-observer-continuity-bundle.json'), JSON.stringify(impactBundle) + '\n');
    writeFileSync(join(evidenceDirectory, 'recovery-certificate-drift-bundle.json'), JSON.stringify(driftBundle) + '\n');
    writeFileSync(join(evidenceDirectory, 'reviewer-selected-certificate-bundle.json'), JSON.stringify(bundle) + '\n');
    writeFileSync(join(evidenceDirectory, 'reviewer-certificate-receipt.json'), JSON.stringify(certificateReceipt) + '\n');
  }
  const coincidentProbe = reviewReverseImpact(laterProbe(observer.privateKey, true)).certificateImpact;
  assert.notEqual(coincidentProbe.probeSha256, hash(partnerHealthProbe));
  assert.equal(coincidentProbe.probeReceivedAt, openHealth(missingObserver).at);
  const differentObserver = laterProbe(internalObserver.privateKey);
  assert.throws(() => reviewReverseImpact(differentObserver), /enrolled HTTPS observer and endpoint/);
  if (process.env.TRUSTSPAN_PARTNER_BUNDLE_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_PARTNER_BUNDLE_EVIDENCE, JSON.stringify(bundle, null, 2) + '\n');
  }
  const mismatched = structuredClone(portableInventory);
  const observationTimestamp = mismatched.bom.services
    .filter(service => service.properties.some(property =>
      property.name === 'trustspan:workflow-revision' && property.value === partnerWorkflow.version))
    .flatMap(service => service.properties).find(property => property.name === 'trustspan:observed-at');
  assert.ok(observationTimestamp);
  observationTimestamp.value = mismatched.at;
  const mismatchedCbom = seal(mismatched, coordinator.privateKey);
  assert.throws(() => verifyCbomCoverage(mismatchedCbom, missingObserver, verifying), /CBOM TLS timestamp differs/);

  const observedTls = coverage.pairs.find(pair => pair.transport?.publicKeyAlgorithm);
  assert.ok(observedTls);
  const { protocol, cipher, signatureOid, publicKeyAlgorithm, rsaBits, curve } = observedTls.transport;
  const tlsRef = cbomReference(coverage.targetSha256, 'tls', { protocol, cipher });
  const keyRef = cbomReference(coverage.targetSha256, 'algorithm', {
    purpose: 'server-public-key', value: publicKeyAlgorithm, detail: { 'rsa-modulus-bits': rsaBits, curve },
  });
  for (const [ref, label] of [[tlsRef, 'Wrong cipher suite'], [keyRef, 'Wrong certificate public key']]) {
    const disagreeingInventory = structuredClone(portableInventory);
    disagreeingInventory.bom.components.find(component => component['bom-ref'] === ref).name = label;
    assert.throws(() => verifyCbomCoverage(seal(disagreeingInventory, coordinator.privateKey), missingObserver, verifying),
      /CBOM TLS component details differ/);
  }
  assert.ok(signatureOid);
  const certificateRef = cbomReference(coverage.targetSha256, 'certificate', observedTls.certificateSha256);
  const wrongSignatureLink = structuredClone(portableInventory);
  const certificate = wrongSignatureLink.bom.components.find(component => component['bom-ref'] === certificateRef);
  certificate.cryptoProperties.certificateProperties.signatureAlgorithmRef = keyRef;
  assert.throws(() => verifyCbomCoverage(seal(wrongSignatureLink, coordinator.privateKey), missingObserver, verifying),
    /CBOM certificate signature link differs/);

  const staleObserver = coverage.pairs.find(pair => pair.tlsCoverage === 'unknown');
  assert.equal(staleObserver.observer, internalVantage);
  const staleRef = cbomReference(coverage.targetSha256, 'path', {
    workflow: coverage.workflow, path: staleObserver.path, vantage: staleObserver.observer,
  });
  const wrongStaleCoverage = structuredClone(portableInventory);
  const staleDependencies = wrongStaleCoverage.bom.dependencies.find(dependency => dependency.ref === staleRef);
  if (staleDependencies) staleDependencies.dependsOn.push(tlsRef);
  else wrongStaleCoverage.bom.dependencies.push({ ref: staleRef, dependsOn: [tlsRef] });
  assert.throws(() => verifyCbomCoverage(seal(wrongStaleCoverage, coordinator.privateKey), missingObserver, verifying),
    /CBOM claims a TLS protocol without a current observation/);
  await partnerApi('check', await probeGateway());
  await (await submitOrder(controlPath, 'control-partner'))();
  await (await submitOrder(partnerPath, 'replacement-partner'))();
  await partnerApi('check', await probeInternal());
  const freshPostRecoveryHealth = await partnerApi('health-export');
  assert.equal(verifyHealth(freshPostRecoveryHealth).status, 'healthy');
  const freshPostRecoveryInventory = await setup(scopedCbomAction, 'operator');
  assert.equal(freshPostRecoveryInventory.status, 200);
  const freshPostRecoveryCbom = await freshPostRecoveryInventory.json();
  assert.throws(() => verifyPilotReview(pilotEnrollment, { ...pilotSnapshots, preflights: pilotPreflights,
    cbomEvidence: { health: freshPostRecoveryHealth, inventory: freshPostRecoveryCbom } }, verifying),
  /Post-recovery health and the graph use different internal observer evidence/);
  sampledPartnerTraces = false;
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('complete partner trace refresh after sampling', async () => {
    const state = await api('');
    return state.snapshot?.traceCoverage ? null : partnerDraft(state, 'manual');
  });
  unavailablePartnerTraces = true;
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  const afterTraceOutage = await until('partner ownership persists through trace outage', async () => {
    const state = await api('');
    return state.snapshot?.traceCoverage?.reason === 'unavailable' ? partnerDraft(state, 'manual') : null;
  });
  assert.equal(afterTraceOutage.edge.to.ci.support.id, partnerOwner);
  const outageGraph = await (await setup('graph?workflow=' + partnerWorkflowId, 'operator')).json();
  const archiveNode = outageGraph.nodes.find(node => node.ref === 'SERVICE-receipt-archive');
  assert.ok(archiveNode && outageGraph.edges.some(edge => edge.to === archiveNode.id &&
    edge.sources.some(source => source.name === 'trace-history' && source.status === 'unknown')));
  const outageResponse = await setup('graph-impact?workflow=' + partnerWorkflowId, 'operator', {
    revision: outageGraph.revision, subject: outageGraph.root, direction: 'dependencies', action: 'rotate',
  });
  assert.equal(outageResponse.status, 200);
  const { evidence: traceOutageGraph } = await outageResponse.json();
  verifyTrustExport(traceOutageGraph, 'trust-graph-impact', verifying);
  assert.equal(verifyHealth(await partnerApi('health-export')).status, 'healthy');
  unavailablePartnerTraces = false;
  assert.equal((await setup('discover', 'operator', {})).status, 202);
  await until('complete partner trace refresh after outage', async () => {
    const state = await api('');
    return state.snapshot?.traceCoverage ? null : partnerDraft(state, 'manual');
  });

  if (process.env.TRUSTSPAN_PARTNER_OUTAGE_EVIDENCE) {
    const packageEvidence = { baselineHealth, transportFailed, deniedPartner, waitingForOrder, partnerRecovery, missingObserver,
      pendingGraph, dependencyGraph, signedCbom, cbomImport: internalCbomImport, traceOutageGraph, pilotEnrollment, pilotPreflights,
      partnerConsumerImpact, pilotIncidentWindow: pilotWindow, pilotBaselineGraph: baselineGraph, pilotWebhookRuntime };
    writeFileSync(process.env.TRUSTSPAN_PARTNER_OUTAGE_EVIDENCE, JSON.stringify({
      schemaVersion: 1, scenario: 'unexpected-partner-trust-break', environment: 'Local HTTPS coordinator and connector fixtures',
      ...(process.env.GITHUB_SHA && { sourceRevision: process.env.GITHUB_SHA }),
      scenarioBinding: seal({ kind: 'acceptance-scenario', schemaVersion: 1, scenario: partnerScenario.scenario,
        evidenceClass: partnerScenario.evidenceClass, manifestSha256: hash(partnerScenario),
        sourceRevision: process.env.GITHUB_SHA ?? null, workflowRevision: partnerWorkflow.version,
        evidenceSha256: hash(packageEvidence) }, coordinator.privateKey),
      verification, manifest: { workflow: partnerWorkflowId, version: partnerWorkflow.version, policy: partnerPolicy,
        paths: { gateway: gatewayPath.id, partner: partnerPath.id, control: controlPath.id, internal: internalPath.id },
        internalVantage, supportGroup: partnerOwner,
        outcome: partnerOutcome.assertion, verify: 'node src/trust-verify.mjs <kind> <report.json> <verification.json>' },
      ...packageEvidence,
    }, null, 2) + '\n');
  }

  const graphRoute = '/api/v1/trust-settings/' + manifest.targetId;
  const graphQuery = '?workflow=' + partnerWorkflowId;
  const enrolledGraph = await read(reviewerAccess, graphRoute + '/graph' + graphQuery);
  const adapterSource = { id: 'partner-adapter-exercise', kind: 'runtime', signer: evidenceKeyId(graphSourceSigner.publicKey),
    maxAgeSeconds: 60 };
  const adapterConfiguration = await read(access, graphRoute + '/graph' + graphQuery, {
    version: enrolledGraph.version, revision: enrolledGraph.configuration.revision, declared: [],
    sources: [adapterSource],
  });
  const queue = { kind: 'queue', ref: 'adapter-order-queue', name: 'Adapter order queue' };
  const observedGraph = { targetSha256: selected.targetSha256, workflow: partnerWorkflowId, version: enrolledGraph.version,
    enrollment: adapterConfiguration.sources[0].enrollment, source: adapterSource.id,
    observedAt: new Date().toISOString(), coverage: 'complete',
    edges: [{ from: { kind: 'service', ref: partnerPath.to.id, name: partnerPath.to.name }, to: queue, relation: 'publishes-to' }],
  };
  const adapterKey = files('graph-adapter.pem', graphSourceSigner.privateKey);
  async function collectGraph(snapshot, ...flags) {
    const collectorConfig = files('graph-collector.json', { snapshot, signingKeyFile: adapterKey,
      coordinator: { origin: base, target: manifest.targetId, tokenEnv: 'TRUSTSPAN_GRAPH_TEST_TOKEN' } });
    const result = await promisify(execFile)(process.execPath, ['src/trust-graph-collector.mjs', collectorConfig, ...flags], {
      env: { ...process.env, TRUSTSPAN_GRAPH_TEST_TOKEN: collectorAccess }, encoding: 'utf8',
    });
    return JSON.parse(result.stdout);
  }
  const appliedGraph = await collectGraph(observedGraph, '--include-submission');
  const duplicateGraph = await collectGraph(observedGraph, '--include-submission');
  const olderGraph = await collectGraph({ ...observedGraph, coverage: 'unavailable', edges: [],
    observedAt: new Date(Date.parse(observedGraph.observedAt) - 1).toISOString() }, '--include-submission');
  assert.equal((await collectGraph(observedGraph)).submission, undefined);
  const adapterChecks = [appliedGraph, duplicateGraph, olderGraph].map(result => verifyGraphSourceIngestion(result, verifying));
  assert.deepEqual(adapterChecks.map(receipt => receipt.disposition), ['applied', 'duplicate', 'older']);
  assert.ok(adapterChecks.every(receipt => receipt.currentSnapshotSha256 === hash(appliedGraph.submission)));
  assert.throws(() => verifyGraphSourceIngestion({ ...appliedGraph, applied: false }, verifying), /differs from the signed receipt/);
  const mismatchedAdapter = { ...appliedGraph, submission: olderGraph.submission };
  assert.throws(() => verifyGraphSourceIngestion(mismatchedAdapter, verifying), /differs from its signed ingestion receipt/);
  const adapterCLI = ['src/trust-graph-source-review.mjs', '--verify-ingestion', pilotVerification];
  const replay = JSON.parse(execFileSync(process.execPath, [...adapterCLI, files('adapter-applied.json', appliedGraph)], { encoding: 'utf8' }));
  assert.deepEqual(replay, adapterChecks[0]);
  const badReplay = spawnSync(process.execPath, [...adapterCLI, files('adapter-mismatched.json', mismatchedAdapter)], { encoding: 'utf8' });
  assert.equal(badReplay.status, 2);
  assert.match(badReplay.stderr, /differs from its signed ingestion receipt/);
  const adapterEndpoint = root + '/' + partnerWorkflowId + '/graph-source';
  assert.equal((await request(reviewerAccess, adapterEndpoint, appliedGraph.submission)).status, 403);
  assert.equal((await request(collectorAccess, graphRoute + '/graph' + graphQuery)).status, 403);
  assert.equal((await request(otherOperatorAccess, graphRoute + '/graph' + graphQuery)).status, 403);
  const adaptedView = await read(reviewerAccess, graphRoute + '/graph' + graphQuery);
  const adaptedNode = adaptedView.nodes.find(node => node.kind === queue.kind && node.ref === queue.ref);
  assert.ok(adaptedNode, 'The enrolled source should add the order queue');
  const { evidence: adapterImpact } = await read(reviewerAccess, graphRoute + '/graph-impact' + graphQuery, {
    revision: adaptedView.revision, subject: adaptedNode.id, direction: 'consumers', action: 'rotate',
  });
  assert.equal(verifyTrustExport(adapterImpact, 'trust-graph-impact', verifying).rootAffected, true);
  const adapterPayload = openSignedEnvelope(adapterImpact, 'trust-graph-impact', [verifying.coordinator]).payload;
  assert.ok(adapterPayload.graph.edges.some(edge => edge.to === adaptedNode.id && edge.sources.some(source =>
    source.name === adapterSource.id && source.reference === hash(appliedGraph.submission))));
  if (process.env.TRUSTSPAN_GRAPH_INGESTION_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_GRAPH_INGESTION_EVIDENCE, JSON.stringify({
      evidenceClass: 'fixture', sourceRevision: process.env.GITHUB_SHA, verification,
      applied: appliedGraph, duplicate: duplicateGraph, older: olderGraph, impact: adapterImpact,
    }, null, 2) + '\n');
  }
  const qualificationQueue = { kind: 'queue', ref: 'qualified-order-queue', name: 'Qualified order queue' };
  const qualificationSnapshot = { schemaVersion: 1, kind: 'trust-graph-source', ...observedGraph,
    observedAt: new Date().toISOString(), edges: [{ ...observedGraph.edges[0], to: qualificationQueue }] };
  function signAdapterSnapshot(snapshot, key = adapterKey) {
    return JSON.parse(execFileSync(process.execPath, ['fixtures/sign-graph-source.mjs',
      files('independent-source-snapshot.json', snapshot), key], { encoding: 'utf8' }));
  }
  async function submitAdapterSnapshot(submission) {
    const response = await read(collectorAccess, adapterEndpoint, submission);
    return { receipt: response.receipt, submission };
  }
  const submission = signAdapterSnapshot(qualificationSnapshot);
  const preflight = verifyGraphSourceSubmission(submission, adapterImpact, verifying);
  assert.equal(preflight.expectedDisposition, 'applied');
  assert.equal(preflight.currentSnapshotSha256, hash(appliedGraph.submission));
  assert.deepEqual(JSON.parse(execFileSync(process.execPath, ['src/trust-graph-source-review.mjs', '--verify-submission',
    pilotVerification, files('adapter-prior-graph.json', adapterImpact), files('adapter-signed-submission.json', submission)],
  { encoding: 'utf8' })), preflight);
  assert.throws(() => verifyGraphSourceSubmission(signAdapterSnapshot(qualificationSnapshot, signingKeyFile), adapterImpact, verifying),
    /outside the enrolled source or signer/);
  const applied = await submitAdapterSnapshot(submission);
  const duplicate = await submitAdapterSnapshot(submission);
  const older = await submitAdapterSnapshot(signAdapterSnapshot({ ...qualificationSnapshot, coverage: 'unavailable', edges: [],
    observedAt: new Date(Date.parse(qualificationSnapshot.observedAt) - 1).toISOString() }));
  const currentGraph = await read(reviewerAccess, graphRoute + '/graph' + graphQuery);
  const queueId = currentGraph.nodes.find(node => node.kind === qualificationQueue.kind && node.ref === qualificationQueue.ref).id;
  const queryFor = subject => read(reviewerAccess, graphRoute + '/graph-impact' + graphQuery, {
    revision: currentGraph.revision, subject, direction: 'consumers', action: 'rotate',
  });
  const { evidence: qualificationImpact } = await queryFor(queueId);
  assert.equal(verifyGraphSourceSubmission(submission, qualificationImpact, verifying).expectedDisposition, 'duplicate');
  assert.equal(verifyGraphSourceSubmission(older.submission, qualificationImpact, verifying).expectedDisposition, 'older');
  const conflicting = signAdapterSnapshot({ ...qualificationSnapshot, coverage: 'partial' });
  assert.throws(() => verifyGraphSourceSubmission(conflicting, qualificationImpact, verifying), /Conflicting graph source snapshot timestamp/);
  const qualification = { schemaVersion: 1, kind: 'graph-source-qualification', evidenceClass: 'fixture', applied, duplicate, older,
    impact: qualificationImpact };
  const adapterReview = verifyGraphSourceQualification(qualification, verifying);
  assert.equal(adapterReview.workflow, partnerWorkflowId);
  assert.equal(adapterReview.query.subject.ref, qualificationQueue.ref);
  assert.equal(adapterReview.retainedSnapshotSha256, hash(submission));
  assert.deepEqual(adapterReview.receipts.map(receipt => receipt.disposition), ['applied', 'duplicate', 'older']);
  const entryMatch = adapterReview.query.matches[0];
  assert.equal(entryMatch.node.id, currentGraph.root);
  assert.ok(entryMatch.owner?.id);
  assert.equal(entryMatch.relationships.length, 1);
  assert.throws(() => verifyGraphSourceQualification({ ...qualification, duplicate: older }, verifying), /signed duplicate ingestion result/);
  assert.throws(() => verifyGraphSourceQualification({ ...qualification, impact: adapterImpact }, verifying),
    /complete graph query after the last submission/);
  const partnerNode = currentGraph.nodes.find(node => node.kind === 'service' && node.ref === partnerPath.to.id);
  const { evidence: unrelatedQuery } = await queryFor(partnerNode.id);
  assert.equal(verifyTrustExport(unrelatedQuery, 'trust-graph-impact', verifying).rootAffected, true);
  assert.throws(() => verifyGraphSourceQualification({ ...qualification, impact: unrelatedQuery }, verifying),
    /signed workflow query must traverse a relationship from the applied snapshot/);
  const qualificationFile = files('graph-source-qualification.json', qualification);
  assert.deepEqual(JSON.parse(execFileSync(process.execPath,
    ['src/trust-graph-source-review.mjs', '--verify-qualification', pilotVerification, qualificationFile], { encoding: 'utf8' })), adapterReview);
  if (process.env.TRUSTSPAN_GRAPH_QUALIFICATION_EVIDENCE) {
    const directory = process.env.TRUSTSPAN_GRAPH_QUALIFICATION_EVIDENCE;
    mkdirSync(directory, { recursive: true });
    writeFileSync(join(directory, 'qualification.json'), JSON.stringify(qualification, null, 2) + '\n');
    writeFileSync(join(directory, 'verification.json'), JSON.stringify(verification, null, 2) + '\n');
  }
  const discoveryKind = 'trust-discovery-health';
  const discoveryExport = root + '/discovery-health';
  const getDiscovery = () => read(reviewerAccess, discoveryExport);
  const discoveryReports = {};
  async function captureDiscoveryImpact(status, staleReason = 'refresh-failed') {
    const view = await read(reviewerAccess, graphRoute + '/graph' + graphQuery);
    const archive = view.nodes.find(node => node.ref === 'SERVICE-receipt-archive');
    assert.ok(archive, 'The retained topology must include the trace-only dependency');
    const { evidence } = await read(reviewerAccess, graphRoute + '/graph-impact' + graphQuery, {
      revision: view.revision, subject: view.root, direction: 'dependencies', action: 'rotate',
    });
    const reviewed = verifyTrustExport(evidence, 'trust-graph-impact', verifying);
    const { payload } = openSignedEnvelope(evidence, 'trust-graph-impact', [verifying.coordinator]);
    const sources = payload.graph.edges.filter(edge => edge.to === archive.id).flatMap(edge => edge.sources);
    assert.ok(sources.some(source => source.name === 'trace' && source.status === status));
    if (status === 'unknown') {
      assert.deepEqual(reviewed.discoveryCoverage, { status: 'stale', reason: staleReason });
      assert.equal(payload.result.matches.find(match => match.node.id === archive.id).confidence, 'unknown');
      assert.ok(payload.graph.edges.some(edge => edge.sources.some(source => source.kind === 'manual' && source.status === 'declared')));
    }
    return evidence;
  }
  async function captureDiscovery(name, status, reason) {
    const previous = verifyTrustExport(await getDiscovery(), discoveryKind, verifying).lastAttempt;
    await api('/discover', {});
    const current = await until(name + ' discovery snapshot', async () => {
      const view = await read(reviewerAccess, root);
      return !view.discovery.refreshing && view.discovery.lastAttempt > previous ? view : null;
    });
    const document = await getDiscovery();
    const report = verifyTrustExport(document, discoveryKind, verifying);
    assert.deepEqual(report.coverage, { status, reason });
    assert.deepEqual(report.coverage, current.discovery.coverage);
    assert.equal(report.snapshotAt, current.snapshot.refreshedAt);
    assert.doesNotMatch(JSON.stringify(report), /endpoint unavailable|dt-access|sn-access|https:\/\//);
    discoveryReports[name] = document;
    return report;
  }
  assert.equal((await request(otherOperatorAccess, discoveryExport)).status, 403);
  const baselineDiscovery = await captureDiscovery('baseline', 'current', null);
  unavailablePartnerTraces = true;
  await captureDiscovery('partial', 'partial', 'unavailable');
  unavailablePartnerTraces = false;
  const beforeFailure = await captureDiscovery('before-failure', 'current', null);
  discoveryReports['current-impact'] = await captureDiscoveryImpact('observed');
  unavailableCmdb = true;
  const failedDiscovery = await captureDiscovery('failed', 'stale', 'refresh-failed');
  assert.deepEqual(failedDiscovery.success, beforeFailure.success);
  assert.deepEqual(failedDiscovery.failure.issues, [{ stage: 'servicenow-cmdb', reason: 'unavailable' }]);
  discoveryReports['stale-impact'] = await captureDiscoveryImpact('unknown');
  assert.deepEqual(verifyTrustExport(discoveryReports['stale-impact'], 'trust-graph-impact', verifying).discoveryFailureIssues,
    failedDiscovery.failure.issues);
  const overstatedImpact = editGraphImpact(discoveryReports['stale-impact'], graph => {
    graph.edges.flatMap(edge => edge.sources).find(source => source.name === 'trace').status = 'observed';
  });
  assert.throws(() => verifyTrustExport(overstatedImpact, 'trust-graph-impact', verifying), /Retained connector evidence cannot confirm/);
  const wrongMonitor = editGraphImpact(syntheticImpact, graph => {
    graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'synthetic').monitor = 'HTTP_MONITOR-0000000000000000';
  });
  assert.throws(() => verifyTrustExport(wrongMonitor, 'trust-graph-impact', verifying), /monitor differs from the workflow enrollment/);
  child.kill();
  await childExit;
  await startCoordinator();
  discoveryReports.restarted = await getDiscovery();
  const restarted = verifyTrustExport(discoveryReports.restarted, discoveryKind, verifying);
  assert.deepEqual(restarted, { ...failedDiscovery, at: restarted.at }, 'The coordinator must retain discovery health after restart');
  unavailableCmdb = false;
  deniedTopology = true;
  const topologyDenied = await captureDiscovery('topology-denied', 'stale', 'refresh-failed');
  assert.deepEqual(topologyDenied.failure.issues, [{ stage: 'dynatrace-topology', reason: 'access-denied' }]);
  assert.deepEqual(topologyDenied.success, beforeFailure.success);
  discoveryReports['topology-denied-impact'] = await captureDiscoveryImpact('unknown');
  assert.deepEqual(verifyTrustExport(discoveryReports['topology-denied-impact'], 'trust-graph-impact', verifying).discoveryFailureIssues,
    topologyDenied.failure.issues);
  const { payload: invalidDiagnosis } = openSignedEnvelope(discoveryReports['topology-denied'], discoveryKind, [verifying.coordinator]);
  invalidDiagnosis.failure.issues[0].reason = 'Fixture scoped topology denied';
  assert.throws(() => verifyTrustExport(seal(invalidDiagnosis, coordinator.privateKey), discoveryKind, verifying),
    /Unknown discovery issue stage or reason/);
  deniedTopology = false;
  const restoredDiscovery = await captureDiscovery('restored', 'current', null);
  discoveryReports['restored-impact'] = await captureDiscoveryImpact('observed');
  discoveryReports['synthetic-impact'] = syntheticImpact;
  assert.deepEqual(restoredDiscovery.failure, topologyDenied.failure);
  assert.equal(verifyTrustExport(discoveryReports['restored-impact'], 'trust-graph-impact', verifying).discoveryFailureIssues, undefined);
  assert.notEqual(restoredDiscovery.success.snapshotSha256, baselineDiscovery.success.snapshotSha256);
  const canary = 'storage-key-checkout';
  const topologyBeforeCanary = await (await setup('topology', 'operator')).json();
  assert.equal((await setup('topology', 'operator', {
    revision: topologyBeforeCanary.revision, kind: 'workflow', id: canary,
    value: { name: 'Storage key checkout', entry: partnerTo },
  })).status, 200);
  const canaryDraft = await api('');
  const [canaryPath] = canaryDraft.snapshot.workflows.find(item => item.id === canary).edges;
  const canaryWorkflow = await api('/' + canary + '/confirm', { snapshot: canaryDraft.snapshotHash, requiredPaths: [canaryPath.id],
    successCriterion: 'Checkout recorded', maxAgeSeconds: 120, outcomes: { [canaryPath.id]: partnerOutcome } });
  const canaryPolicy = hash('storage key checkout policy');
  const canaryApi = (action, input) => api('/' + canary + '/' + action, input);
  await canaryApi('monitor', { version: canaryWorkflow.version, policy: canaryPolicy });
  const canaryBinding = { targetSha256: selected.targetSha256, workflow: canary, version: canaryWorkflow.version,
    path: canaryPath.id, policy: canaryPolicy, lane: 'live' };
  const canaryProbe = provider => runTrustProbe({ ...canaryBinding, url: provider + '/checkout', expectedStatus: 200,
    expectedBodySha256, disallowedIdentities: [], caFile: trusted.cert, signingKeyFile, correlateOutcome: true });
  async function recordCanaryOrder() {
    const { operationSha256 } = await canaryApi('check', await canaryProbe(origin));
    assert.ok(applicationOperations.has(operationSha256));
    await canaryApi('outcome', signWorkflowOutcome({ ...canaryBinding, operationSha256,
      assertion: partnerOutcome.assertion, source: partnerOutcome.source, provenance: partnerOutcome.provenance,
      eventSha256: hash({ operationSha256, kind: 'recorded' }), observedAt: new Date().toISOString(), result: 'passed' }, application.privateKey));
  }
  await recordCanaryOrder();
  child.kill();
  await childExit;
  await startCoordinator(randomBytes(32).toString('hex'));
  discoveryReports['storage-key-unavailable'] = await getDiscovery();
  const keyUnavailable = verifyTrustExport(discoveryReports['storage-key-unavailable'], discoveryKind, verifying);
  assert.deepEqual(keyUnavailable.coverage, { status: 'stale', reason: 'credentials-unavailable' });
  assert.deepEqual(keyUnavailable.success, restoredDiscovery.success);
  assert.deepEqual(keyUnavailable.failure, restoredDiscovery.failure);
  const lockedView = await read(reviewerAccess, root);
  assert.equal(lockedView.discovery.configured, true);
  assert.ok(lockedView.workflows.some(item => item.id === partnerWorkflowId));
  const lockedSettings = await (await setup('integrations', 'operator')).json();
  assert.equal(lockedSettings.credentialsUnavailable, true);
  assert.deepEqual(lockedSettings.credentials, []);
  assert.equal((await request(access, root + '/discover', {})).status, 409);
  assert.equal((await setup('discover', 'operator', {})).status, 409);
  discoveryReports['storage-key-impact'] = await captureDiscoveryImpact('unknown', 'credentials-unavailable');
  const existingRecovery = await read(reviewerAccess, root + '/' + partnerWorkflowId + '/incident-export?id=' + incidentIdForPartner);
  assert.equal(verifyTrustExport(existingRecovery, 'trust-incident', verifying).recoveryVerified, true);

  assert.equal(verifyHealth(await canaryApi('health-export')).status, 'healthy');
  for (let attempt = 0; attempt < 2; attempt++) {
    await delay(5);
    const rejection = await canaryApi('check', await canaryProbe(badOrigin));
    assert.equal(rejection.trust, 'rejected');
  }
  const lockedIncident = verifyHealth(await canaryApi('health-export')).incident;
  assert.equal(lockedIncident.open, true);
  await recordCanaryOrder();
  const lockedIncidentExport = () => read(reviewerAccess, root + '/' + canary + '/incident-export?id=' + lockedIncident.id);
  await delay(1100);
  discoveryReports['storage-key-queued-incident'] = await lockedIncidentExport();
  assert.equal(verifyTrustExport(discoveryReports['storage-key-queued-incident'], 'trust-incident', verifying).recoveryVerified, true);
  const queued = openSignedEnvelope(discoveryReports['storage-key-queued-incident'], 'trust-incident', [verifying.coordinator]).payload.deliveries;
  assert.deepEqual(queued.map(delivery => delivery.kind), ['trust-incident-opened', 'trust-incident-recovered']);
  assert.ok(queued.every(delivery => delivery.deliveredAt === null && delivery.attempts === 0 && !delivery.acceptedDestinations));

  child.kill();
  await childExit;
  await startCoordinator();
  discoveryReports['storage-key-restored'] = await getDiscovery();
  const keyRestored = verifyTrustExport(discoveryReports['storage-key-restored'], discoveryKind, verifying);
  assert.deepEqual(keyRestored.coverage, { status: 'current', reason: null });
  assert.deepEqual(keyRestored.success, keyUnavailable.success);
  discoveryReports['storage-key-delivered-incident'] = await until('queued incident delivery after restoring the storage key', async () => {
    const evidence = await lockedIncidentExport();
    const { payload } = openSignedEnvelope(evidence, 'trust-incident', [verifying.coordinator]);
    if (!payload.deliveries.every(delivery => delivery.deliveredAt)) return null;
    assert.deepEqual(payload.deliveries.map(delivery => delivery.id), queued.map(delivery => delivery.id));
    return evidence;
  });
  assert.equal(verifyTrustExport(discoveryReports['storage-key-delivered-incident'], 'trust-incident', verifying).recoveryVerified, true);
  const integrationHistoryPath = graphRoute + '/integration-history';
  assert.equal((await request(reviewerAccess, integrationHistoryPath)).status, 403);
  assert.equal((await request(otherOperatorAccess, integrationHistoryPath)).status, 403);
  const priorConnection = await (await setup('integrations', 'operator')).json();
  dynatraceAccess = 'fixture-rotated-dynatrace-credential';
  const rotated = await read(access, graphRoute + '/integrations', { revision: priorConnection.revision,
    config: priorConnection.config, credentials: { dynatraceToken: dynatraceAccess } });
  discoveryReports['integration-history'] = await read(access, integrationHistoryPath);
  const integrationHistory = verifyTrustExport(discoveryReports['integration-history'], 'trust-integration-history', verifying);
  assert.equal(integrationHistory.currentRevision, rotated.revision);
  assert.equal(integrationHistory.changes.at(-1).priorRevision, priorConnection.revision);
  assert.equal(integrationHistory.changes.at(-1).actor, 'operator');
  assert.deepEqual(integrationHistory.changes.at(-1).changedConfiguration, []);
  assert.deepEqual(integrationHistory.changes.at(-1).changedCredentials, ['dynatraceToken']);
  assert.doesNotMatch(JSON.stringify(integrationHistory), /fixture-rotated-dynatrace-credential|dt-access|sn-access|https:\/\//);
  await until('discovery with the rotated Dynatrace credential', async () => {
    const reviewed = verifyTrustExport(await getDiscovery(), discoveryKind, verifying);
    return reviewed.success?.currentConfiguration && reviewed.coverage.status === 'current' ? reviewed : null;
  });
  discoveryReports['credential-rotation'] = await getDiscovery();
  const rotatedHealth = verifyTrustExport(discoveryReports['credential-rotation'], discoveryKind, verifying);
  assert.equal(rotatedHealth.configurationRevision, integrationHistory.currentRevision);
  assert.ok(rotatedHealth.success.at >= integrationHistory.changes.at(-1).at);
  if (process.env.TRUSTSPAN_DISCOVERY_HEALTH_EVIDENCE) {
    const directory = process.env.TRUSTSPAN_DISCOVERY_HEALTH_EVIDENCE;
    mkdirSync(directory, { recursive: true });
    for (const [name, doc] of Object.entries({ verification, ...discoveryReports })) {
      writeFileSync(join(directory, name + '.json'), JSON.stringify(doc) + '\n');
    }
  }
  await refreshExtraPartnerPath(true);
  const currentScope = { snapshot: (await api('')).snapshotHash,
    requiredPaths: partnerWorkflow.paths.map(path => path.id), successCriterion: partnerWorkflow.successCriterion,
    maxAgeSeconds: partnerWorkflow.maxAgeSeconds };
  const reconfirmed = await partnerApi('confirm', currentScope);
  assert.notEqual(reconfirmed.version, partnerWorkflow.version);
  assert.equal((await partnerApi('confirm', currentScope)).version, reconfirmed.version);
  assert.ok(reconfirmed.reviewedPaths.includes(latePath.path));
  assert.ok(!reconfirmed.paths.some(path => path.id === latePath.path));
  assert.equal(verifyHealth(await partnerApi('health-export')).status, 'unverified');
  await assert.rejects(runCapture('baseline'), /Workflow health differs from the approved pilot version/);

  activePartnerVersion = reconfirmed.version;
  await partnerApi('check', await probeInternal());
  await partnerApi('check', await probeGateway());
  await (await submitOrder(controlPath, 'control-partner'))();
  await (await submitOrder(partnerPath, 'replacement-partner'))();
  const previousCheckpointSha256 = hash(baselineCapture);
  const replacementAuthorization = canonicalJSON({ ...partnerScenario, approvedRevision: reconfirmed.version, previousCheckpointSha256 });
  const replacementPlan = { ...pilotPlan, authorizationSha256: digest(replacementAuthorization),
    replacesBaselineSha256: previousCheckpointSha256, enrollment: { ...pilotPlan.enrollment, version: reconfirmed.version } };
  const replacementEnrollment = approvePilotEnrollment(replacementPlan, approver.privateKey, verifying);
  const replacementConfig = { schemaVersion: 1, verification: pilotVerification,
    enrollment: files('replacement-enrollment.json', replacementEnrollment),
    authorization: files('replacement-authorization.bin', replacementAuthorization), dynatrace: dynatraceArgs[1], serviceNow: preflightArgs.at(-1) };
  const replacementReviewFile = files('replacement-checkpoints.json', replacementConfig);
  const replacementCapture = await capturePilot('baseline', { origin: base, token: reviewerAccess, enrollment: replacementEnrollment,
    authorization: replacementAuthorization, preflights: pilotPreflights }, verifying);
  const replacementCaptureFile = files('replacement-baseline.json', replacementCapture);
  const reapprovalCommand = ['src/trust-pilot-capture.mjs', 'verify-reapproval', reviewConfig, baselineCaptureFile];
  const reapprovalArgs = [...reapprovalCommand, replacementReviewFile, replacementCaptureFile];
  const reapproval = JSON.parse(execFileSync(process.execPath, reapprovalArgs, { encoding: 'utf8' }));
  assert.equal(reapproval.evidenceClass, 'fixture');
  assert.equal(reapproval.previous.workflowRevision, partnerWorkflow.version);
  assert.equal(reapproval.replacement.workflowRevision, reconfirmed.version);
  assert.deepEqual(reapproval.changes, [{ path: latePath.path, previousRole: null, replacementRole: 'optional',
    from: latePath.from, to: latePath.to }]);
  const unrelatedApproval = approvePilotEnrollment({ ...replacementPlan, replacesBaselineSha256: hash('unrelated-baseline') },
    approver.privateKey, verifying, Date.parse(reapproval.replacement.approval.at));
  const unrelatedConfig = files('unrelated-replacement-config.json', { ...replacementConfig, enrollment: files('unrelated.json', unrelatedApproval) });
  const unrelatedCapture = files('unrelated-baseline.json', { ...replacementCapture, enrollmentSha256: hash(unrelatedApproval) });
  for (const [args, message] of [
    [[...reapprovalCommand, unrelatedConfig, unrelatedCapture], /does not name the supplied previous baseline/],
    [[...reapprovalCommand, replacementReviewFile, baselineCaptureFile], /belongs to another signed pilot approval/],
    [[...reapprovalArgs, '--require-live-evidence'], /requires a signed live-customer enrollment/],
  ]) {
    const rejected = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, message);
    assert.equal(rejected.stdout, '');
  }
  if (process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE) {
    const directory = process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE;
    for (const [filename, content] of Object.entries({
      'replacement-baseline.json': replacementCapture,
      'replacement-enrollment.json': replacementEnrollment,
      'replacement-authorization.bin': replacementAuthorization,
      'replacement-checkpoints.json': { schemaVersion: 1, verification: 'verification.json', enrollment: 'replacement-enrollment.json',
        authorization: 'replacement-authorization.bin', dynatrace: 'dynatrace.json', serviceNow: 'servicenow.json' },
    })) {
      writeFileSync(join(directory, filename), typeof content === 'string' ? content : JSON.stringify(content) + '\n');
    }
  }

  const archive = { kind: 'service', ref: 'SERVICE-adapter-archive', name: 'Adapter receipt archive' };
  const archiveCall = { from: { kind: 'service', ref: partnerPath.to.id, name: partnerPath.to.name }, to: archive, relation: 'calls' };
  const archivePath = hash({ from: archiveCall.from.ref, to: archive.ref });
  let archiveEnrollment = adapterConfiguration.sources[0].enrollment;
  let archiveKey = adapterKey;
  const ingestArchivePath = async (version, coverage, edges = [archiveCall]) => {
    const submission = signAdapterSnapshot({ ...qualificationSnapshot, version, enrollment: archiveEnrollment,
      observedAt: new Date().toISOString(), coverage, edges }, archiveKey);
    const result = await read(collectorAccess, adapterEndpoint, submission);
    assert.equal(verifyGraphSourceIngestion({ ...result, submission }, verifying).disposition, 'applied');
  };
  const operatorWorkflow = async () => (await api('')).workflows.find(item => item.id === partnerWorkflowId);
  const queryArchiveScope = async () => {
    const view = await read(reviewerAccess, graphRoute + '/graph' + graphQuery);
    const { evidence } = await read(reviewerAccess, graphRoute + '/graph-impact' + graphQuery, {
      revision: view.revision, subject: view.root, direction: 'dependencies', action: 'rotate',
    });
    verifyTrustExport(evidence, 'trust-graph-impact', verifying);
    const { payload } = openSignedEnvelope(evidence, 'trust-graph-impact', [verifying.coordinator]);
    return { evidence, graph: payload.graph, gaps: graphPathReviewGaps(payload.graph) };
  };

  await ingestArchivePath(reconfirmed.version, 'partial');
  const partialScope = (await operatorWorkflow()).graphPathReview;
  assert.deepEqual(partialScope.paths[0].sources, [{ id: adapterSource.id, status: 'partial' }]);
  assert.equal(partialScope.paths[0].reviewable, false);
  const adapterReviewInput = revision => ({ ...currentScope, graphPathReview: { revision, paths: [archivePath] } });
  await assert.rejects(partnerApi('confirm', adapterReviewInput(partialScope.revision)), /Review only graph paths that have current evidence/);
  await ingestArchivePath(reconfirmed.version, 'complete');
  const outstanding = await operatorWorkflow();
  assert.equal(outstanding.unreviewedPaths, 1);
  assert.equal(outstanding.graphPathReview.paths[0].id, archivePath);
  assert.equal(outstanding.graphPathReview.paths[0].reviewable, true);
  await assert.rejects(partnerApi('confirm', adapterReviewInput(partialScope.revision)), /Graph paths changed; reload before confirming/);
  await assert.rejects(partnerApi('confirm', { ...currentScope, successCriterion: 'Confirm a revised outcome' }),
    /Review remaining graph paths before changing the workflow revision/);
  const adapterPending = await queryArchiveScope();
  assert.equal(adapterPending.gaps[0].path, archivePath);
  assert.equal(adapterPending.gaps[0].ownerSource, 'workflow-fallback');
  assert.equal(adapterPending.gaps[0].status, 'unknown');
  assert.equal((await request(reviewerAccess, root + '/' + partnerWorkflowId + '/confirm',
    adapterReviewInput(outstanding.graphPathReview.revision))).status, 403);

  const adapterConfirmed = await partnerApi('confirm', adapterReviewInput(outstanding.graphPathReview.revision));
  assert.notEqual(adapterConfirmed.version, reconfirmed.version);
  assert.deepEqual(adapterConfirmed.reviewedGraphPaths, [archivePath]);
  assert.deepEqual(adapterConfirmed.paths.map(path => path.id), reconfirmed.paths.map(path => path.id));
  const adapterUnrefreshed = await queryArchiveScope();
  assert.equal(adapterUnrefreshed.graph.sources.find(source => source.id === adapterSource.id).status, 'missing');
  assert.equal(adapterUnrefreshed.graph.workflowPathReview.reviewed.includes(archivePath), true);
  await ingestArchivePath(adapterConfirmed.version, 'complete');
  assert.equal((await operatorWorkflow()).unreviewedPaths, 0);
  const adapterAccepted = await queryArchiveScope();
  assert.equal(adapterAccepted.graph.sources.find(source => source.id === adapterSource.id).status, 'current');
  assert.equal(adapterAccepted.gaps.length, 0);
  assert.ok(adapterAccepted.graph.workflowPathReview.reviewed.includes(archivePath));
  assert.ok(!adapterAccepted.graph.workflowPathReview.required.includes(archivePath));
  const adapterHealth = await partnerApi('health-export');
  verifyHealth(adapterHealth);
  assert.equal(openHealth(adapterHealth).reviewedPathsSha256, hash(adapterAccepted.graph.workflowPathReview.reviewed));
  assert.equal((await partnerApi('confirm', currentScope)).version, adapterConfirmed.version);

  const originalSourceBaseline = await captureArchiveBaseline(adapterConfirmed, replacementCapture);
  const replacementSource = { ...adapterSource, signer: evidenceKeyId(replacementGraphSourceSigner.publicKey) };
  const replacementSourceConfiguration = await read(access, graphRoute + '/graph' + graphQuery, {
    version: adapterConfirmed.version, revision: adapterAccepted.graph.configuration.revision, declared: [], sources: [replacementSource],
  });
  archiveEnrollment = replacementSourceConfiguration.sources[0].enrollment;
  archiveKey = files('replacement-graph-adapter.pem', replacementGraphSourceSigner.privateKey);
  await ingestArchivePath(adapterConfirmed.version, 'complete');
  const revisedSourceScope = (await operatorWorkflow()).graphPathReview;
  const revisedSourcePath = revisedSourceScope.paths.find(path => path.id === archivePath);
  assert.equal(revisedSourcePath.provenanceChanged, true);
  assert.deepEqual(revisedSourcePath.details.origins, [{ id: adapterSource.id, signer: replacementSource.signer }]);
  await assert.rejects(capturePilot('baseline', { origin: base, token: reviewerAccess, ...originalSourceBaseline.input }, verifying),
    /Review discovered and hidden required paths before qualifying the pilot/);
  const unchanged = await partnerApi('confirm', currentScope);
  assert.equal(unchanged.version, adapterConfirmed.version);
  assert.deepEqual(unchanged.reviewedGraphPathDetails, adapterConfirmed.reviewedGraphPathDetails);

  const sourceReapproved = await partnerApi('confirm', adapterReviewInput(revisedSourceScope.revision));
  assert.notEqual(sourceReapproved.version, adapterConfirmed.version);
  assert.deepEqual(sourceReapproved.reviewedPaths, adapterConfirmed.reviewedPaths);
  await ingestArchivePath(sourceReapproved.version, 'complete');
  assert.equal((await operatorWorkflow()).graphPathReview.paths.find(path => path.id === archivePath).provenanceChanged, undefined);
  await assert.rejects(capturePilot('baseline', { origin: base, token: reviewerAccess, ...originalSourceBaseline.input }, verifying),
    /Workflow health differs from the approved pilot version/);
  const reapprovedSourceBaseline = await captureArchiveBaseline(sourceReapproved, originalSourceBaseline.capture);
  const sourceReapproval = verifyPilotReapproval(originalSourceBaseline, reapprovedSourceBaseline, verifying);
  assert.deepEqual(sourceReapproval.changes, [{ path: archivePath, previousRole: 'optional', replacementRole: 'optional',
    from: archiveCall.from.ref, to: archive.ref, previousProvenance: adapterConfirmed.reviewedGraphPathDetails[archivePath],
    replacementProvenance: sourceReapproved.reviewedGraphPathDetails[archivePath] }]);

  const removeArchivePath = revision => ({ ...currentScope, graphPathReview: { revision, paths: [], remove: [archivePath] } });
  const assertRemovalHeld = async coverage => {
    await ingestArchivePath(sourceReapproved.version, coverage, []);
    const { graphPathReview } = await operatorWorkflow();
    assert.equal(graphPathReview.paths[0].status, 'unknown');
    assert.equal(graphPathReview.paths[0].removable, false);
    await assert.rejects(partnerApi('confirm', removeArchivePath(graphPathReview.revision)), /current evidence of absence/);
    return queryArchiveScope();
  };
  await assertRemovalHeld('unavailable');
  const partialArchive = await assertRemovalHeld('partial');
  assert.equal(partialArchive.graph.reviewedGraphPathStates[0].status, 'unknown');
  const forgedAbsence = editGraphImpact(partialArchive.evidence, graph => { graph.reviewedGraphPathStates[0].status = 'absent'; });
  assert.throws(() => verifyTrustExport(forgedAbsence, 'trust-graph-impact', verifying),
    /Reviewed graph path states differ from signed graph coverage/);

  const absentScope = async () => {
    await ingestArchivePath(sourceReapproved.version, 'complete', []);
    const { graphPathReview } = await operatorWorkflow();
    assert.equal(graphPathReview.paths[0].status, 'absent');
    assert.equal(graphPathReview.paths[0].removable, true);
    return graphPathReview;
  };
  const firstAbsence = await absentScope();
  await ingestArchivePath(sourceReapproved.version, 'complete');
  await assert.rejects(partnerApi('confirm', removeArchivePath(firstAbsence.revision)), /Graph paths changed; reload before confirming/);
  const absence = await absentScope();

  async function captureArchiveBaseline(workflow, replaces) {
    activePartnerVersion = workflow.version;
    await partnerApi('check', await probeInternal());
    await partnerApi('check', await probeGateway());
    await (await submitOrder(controlPath, 'control-partner'))();
    await (await submitOrder(partnerPath, 'replacement-partner'))();
    const replacesBaselineSha256 = hash(replaces);
    const authorization = canonicalJSON({ ...partnerScenario, approvedRevision: workflow.version, replacesBaselineSha256 });
    const enrollment = approvePilotEnrollment({ ...replacementPlan, authorizationSha256: digest(authorization), replacesBaselineSha256,
      enrollment: { ...pilotPlan.enrollment, version: workflow.version } }, approver.privateKey, verifying);
    const input = { enrollment, authorization, preflights: pilotPreflights };
    const capture = await capturePilot('baseline', { origin: base, token: reviewerAccess, ...input }, verifying);
    return { capture, input };
  }
  const absentBaseline = await captureArchiveBaseline(sourceReapproved, reapprovedSourceBaseline.capture);
  const absentGraph = verifyTrustExport(absentBaseline.capture.baselineGraph, 'trust-graph-impact', verifying);
  assert.equal(absentGraph.reviewedGraphPathStates[0].status, 'absent');
  const archiveRemoved = await partnerApi('confirm', removeArchivePath(absence.revision));
  assert.notEqual(archiveRemoved.version, sourceReapproved.version);
  assert.ok(!archiveRemoved.reviewedPaths.includes(archivePath));
  assert.deepEqual(archiveRemoved.paths.map(path => path.id), adapterConfirmed.paths.map(path => path.id));
  await ingestArchivePath(archiveRemoved.version, 'complete', []);
  await assert.rejects(capturePilot('baseline', { origin: base, token: reviewerAccess, ...absentBaseline.input }, verifying),
    /Workflow health differs from the approved pilot version/);
  const removedBaseline = await captureArchiveBaseline(archiveRemoved, absentBaseline.capture);
  const removedReview = verifyPilotReapproval(absentBaseline, removedBaseline, verifying);
  assert.deepEqual(removedReview.changes, [{ path: archivePath, previousRole: 'optional', replacementRole: null,
    from: archiveCall.from.ref, to: archive.ref, previousCoverage: 'absent' }]);

  if (process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE) {
    const directory = process.env.TRUSTSPAN_PILOT_CAPTURE_EVIDENCE;
    for (const [prefix, stage] of [['archive-source-original', originalSourceBaseline], ['archive-source-reapproved', reapprovedSourceBaseline],
      ['archive-absent', absentBaseline], ['archive-removed', removedBaseline]]) {
      const resumeConfig = { schemaVersion: 1, verification: 'verification.json', enrollment: prefix + '-enrollment.json',
        authorization: prefix + '-authorization.bin', dynatrace: 'dynatrace.json', serviceNow: 'servicenow.json' };
      for (const [suffix, content] of Object.entries({ 'baseline.json': stage.capture, 'enrollment.json': stage.input.enrollment,
        'authorization.bin': stage.input.authorization, 'checkpoints.json': resumeConfig })) {
        writeFileSync(join(directory, prefix + '-' + suffix), typeof content === 'string' ? content : JSON.stringify(content) + '\n');
      }
    }
    for (const [name, document] of Object.entries({ 'adapter-path-pending': adapterPending.evidence,
      'adapter-path-unrefreshed': adapterUnrefreshed.evidence, 'adapter-path-reviewed': adapterAccepted.evidence, 'adapter-path-health': adapterHealth })) {
      writeFileSync(join(directory, name + '.json'), JSON.stringify(document) + '\n');
    }
  }
  const scopeView = await otherApi('');
  const scopedConsumer = { id: 'isolated-partner', path: otherEntry.id, vantage: null, store: 'static-bundle', refresh: 'manual',
    bundlePem: readFileSync(trusted.cert, 'ascii'), issuer: null, distribution: null, runtime: null };
  const bundleWorkflow = await otherApi('/checkout/confirm', { snapshot: scopeView.snapshotHash,
    requiredPaths: [otherEntry.id], successCriterion: workflowResponse, maxAgeSeconds: 90, consumers: [scopedConsumer] });
  await otherApi('/checkout/monitor', { version: bundleWorkflow.version, policy: oldPolicy });
  const bundleRoute = '/api/v1/trust-settings/' + otherManifest.targetId + '/cbom?workflow=checkout';
  const reviewerCbom = await read(otherReviewerAccess, bundleRoute + '&format=evidence');
  const bundleCoverage = verifyWorkflowCbomEvidence(reviewerCbom, otherScope);
  assert.deepEqual(bundleCoverage.consumerBundles, { verified: 1, current: 0, declaredOnly: 1, gaps: [
    { consumer: scopedConsumer.id, path: otherEntry.id, observer: null, load: 'source-unenrolled', use: 'source-unenrolled' },
  ] });
  const opaqueCbom = await read(otherReviewerAccess, bundleRoute + '&format=signed');
  assert.equal(openSignedEnvelope(opaqueCbom, 'trust-cbom', [otherScope.coordinator]).payload.consumerEvidence, undefined);
  assert.equal((await request(reviewerAccess, bundleRoute + '&format=evidence')).status, 403);

  assert.deepEqual(fixtureErrors, []);
  if (process.env.TRUSTSPAN_CONNECTED_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_CONNECTED_EVIDENCE, JSON.stringify({
      schemaVersion: 1, scenario: 'connected-checkout-fixture', scope: 'Local HTTPS connector fixtures and webhook receiver',
      outcomes: { tracedPaymentPath: true, declaredSettlementPath: true, updatedSupportGroup: true, workflowSupportFallback: true,
        liveTlsFailure: true, incidentDelivered: true, recoveryDelivered: true, candidateRehearsalVerifiedOffline: true,
        signedDirectoryCaCompromiseDelivered: true, dnsFailureClassifiedAndRecoveryDelivered: true,
        transitiveImpactWithCoverageGaps: true, windowsStoreInventoryJoinedAsPotentialImpact: true, independentApplicationRecovery: true,
        delegatedAuthorizationAndRetirement: true, delegatedCredentialTransition: true },
      verification, reassignedRouting, fallbackRouting, backupRouting, rehearsal: evidence, impact: observed.evidence,
      targetIsolation: { reviewerHealth, reviewerIncident, otherVerification, otherHealth, otherIncident: otherExport, reviewerCbom },
      incident: incidentBundle, applicationIncident: recoveredOutcomeIncident,
      delegationIncident, credentialImpact: grantImpact.evidence, graphImpact: graphReport.evidence, transition: transition.evidence,
    }, null, 2) + '\n');
  }
  console.log('Connected checkout verified discovery, inventory, DNS and TLS failures, application and delegated action recovery, notifications, signed reports, and CBOM.');
} finally {
  if (child && child.exitCode === null && child.signalCode === null) child.kill();
  await childExit;
  await Promise.all([fixture, outsider, partnerTls].filter(Boolean).map(server => new Promise(resolve => server.close(resolve))));
  rmSync(dir, { recursive: true, force: true });
}
