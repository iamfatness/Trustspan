import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { createServer as createPortReservation } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { signAdcsInventory } from '../../src/trust-adcs.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { signWindowsStores } from '../../src/trust-windows-store.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-connected-'));
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const coordinator = key();
const observer = key();
const application = key();
const verifier = key();
const grantIssuer = key();
const approver = key();
const access = randomBytes(32).toString('hex');
const adminAccess = randomBytes(32).toString('hex');
const manifest = { schemaVersion: 1, targetId: 'checkout-stage', environment: 'staging', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('live-checkout-policy') };
const selected = target(manifest);
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256,
    evidenceKeys: [observer.publicKey, application.publicKey, verifier.publicKey], approvalKeys: [approver.publicKey],
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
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
  owned_by: reference(name + ' owner'), support_group: reference(group) });
const body = async request => {
  const parts = [];
  for await (const chunk of request) parts.push(chunk);
  return Buffer.concat(parts).toString();
};
const workflowResponse = 'Checkout authorized and settlement queued';
const expectedBodySha256 = createHash('sha256').update(workflowResponse).digest('hex');
const applicationOperations = new Set();
const delegatedAttempts = new Map();
const checkoutGrant = { schemaVersion: 1, kind: 'fixture-grant', action: 'settle-order', actorSha256: hash('checkout-agent'),
  principalSha256: hash('checkout-customer'), issuerSha256: evidenceKeyId(grantIssuer.publicKey), audienceSha256: hash('settlement-audience') };
const retiredGrant = seal({ ...checkoutGrant, credentialSha256: hash('fixture-original-grant') }, grantIssuer.privateKey);
const successorGrant = seal({ ...checkoutGrant, credentialSha256: hash('fixture-successor-grant') }, grantIssuer.privateKey);
const retiredGrantDigest = hash('fixture-original-grant');
let paymentsSupport = 'payments operations';
const receipts = [];
const teamsReceipts = [];
let revokedIssuerCertificate = false;
const fixtureErrors = [];
let fixture;
let outsider;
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
  fixture = createServer({ cert: readFileSync(trusted.cert), key: trusted.key }, async (req, res) => {
    try {
      const url = new URL(req.url, 'https://localhost');
      const send = value => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(value));
      if (url.pathname === '/checkout') {
        if (req.headers['x-trustspan-operation']) applicationOperations.add(req.headers['x-trustspan-operation']);
        return res.end(workflowResponse);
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
          assert.equal(payload.principalSha256, checkoutGrant.principalSha256);
          const revoked = payload.credentialSha256 === retiredGrantDigest;
          const { schemaVersion, kind, ...attributes } = payload;
          return { ...attributes, purpose, result: revoked ? 'denied' : 'accepted', reason: revoked ? 'revoked' : 'authorized',
            observedAt: new Date().toISOString() };
        };
        attempt.observed = [verifyGrant(attempt.presented, 'operation'), verifyGrant(retiredGrant, 'retirement')];
        return res.end(workflowResponse);
      }
      if (['/sso/oauth2/token', '/oauth_token.do'].includes(url.pathname)) {
        assert.equal(req.method, 'POST');
        const input = new URLSearchParams(await body(req));
        assert.equal(input.get('grant_type'), 'client_credentials');
        assert.equal(input.get('client_secret'), 'fixture-only');
        const dynatrace = url.pathname.startsWith('/sso/');
        assert.equal(input.get('client_id'), dynatrace ? 'fixture-dt' : 'fixture-sn');
        return send({ access_token: dynatrace ? 'dt-access' : 'sn-access' });
      }
      if (url.pathname.endsWith('/query:execute')) {
        assert.equal(req.headers.authorization, 'Bearer dt-access');
        const { query } = JSON.parse(await body(req));
        return send({ state: 'SUCCEEDED', requestToken: query });
      }
      if (url.pathname.endsWith('/query:poll')) {
        assert.equal(req.headers.authorization, 'Bearer dt-access');
        const supplied = url.searchParams.get('request-token');
        const query = supplied.startsWith('smartscapeEdges') ? 'topology' : supplied.startsWith('fetch spans') ? 'traces' : supplied;
        const at = new Date().toISOString();
        const tables = {
          topology: [{ from: 'SERVICE-checkout', to: 'SERVICE-payments', fromName: 'Checkout gateway', toName: 'Payments API' }],
          traces: [{ trace: 'request-1', span: 'checkout-span', entity: 'SERVICE-checkout', route: '/checkout', at },
            { trace: 'request-1', span: 'payments-span', parent: 'checkout-span', entity: 'SERVICE-payments', at }],
        };
        assert.ok(Object.hasOwn(tables, query));
        return send({ state: 'SUCCEEDED', result: { records: tables[query] } });
      }
      if (url.pathname.startsWith('/api/now/table/')) {
        assert.equal(req.headers.authorization, 'Bearer sn-access');
        const records = url.pathname.endsWith('/cmdb_rel_ci') ?
          [{ parent: reference('payments'), child: reference('settlement'), type: reference('depends') }] :
          [ci('checkout', 'SERVICE-checkout', 'checkout operations'),
            ci('payments', 'SERVICE-payments', paymentsSupport), ci('settlement', '', 'settlement operations')];
        return send({ result: records });
      }
      if (url.pathname === '/incident') {
        assert.equal(req.method, 'POST');
        assert.equal(req.headers.authorization, 'Bearer fixture-webhook');
        assert.match(req.headers['idempotency-key'], /^[a-f0-9]{64}$/);
        receipts.push(JSON.parse(await body(req)));
        return res.writeHead(204).end();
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
  });
  outsider = createServer({ cert: readFileSync(outsidePolicy.cert), key: outsidePolicy.key }, (_, res) => res.end(workflowResponse));
  const origin = 'https://localhost:' + await listen(fixture, 'localhost');
  const badOrigin = 'https://localhost:' + await listen(outsider, 'localhost');
  const reservation = createPortReservation();
  const port = await listen(reservation, '127.0.0.1');
  await new Promise(resolve => reservation.close(resolve));
  const base = 'http://127.0.0.1:' + port;
  const config = files('coordinator.json', { schemaVersion: 1, targets: [{ verification, argo: null,
    coordinatorKeyPath: files('coordinator.pem', coordinator.privateKey) }],
  principals: [{ id: 'operator', role: 'operator', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(access) },
    { id: 'admin', role: 'admin', targets: [manifest.targetId], approvalKeyId: null, tokenSha256: digest(adminAccess) }] });
  const integrations = files('integrations.json', { schemaVersion: 1, targets: { [manifest.targetId]: {
    entries: [{ id: 'checkout', name: 'Checkout', entity: 'SERVICE-checkout', route: '/checkout' }],
    dynatrace: { origin, topologyQuery: 'topology', traceQuery: 'traces',
      oauth: { origin, clientIdEnv: 'FIXTURE_DT_ID', clientSecretEnv: 'FIXTURE_SECRET' } },
    serviceNow: { origin, ciIds: ['checkout', 'payments', 'settlement'].map(ciId),
      oauth: { clientIdEnv: 'FIXTURE_SN_ID', clientSecretEnv: 'FIXTURE_SECRET' } },
    notifications: { webhook: { url: origin + '/incident', tokenEnv: 'FIXTURE_WEBHOOK_TOKEN' } },
  } } });
  child = spawn(process.execPath, ['src/release-server.mjs', config, files('state.sqlite')], {
    windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, TRUSTSPAN_INTEGRATIONS_CONFIG: integrations, TRUSTSPAN_PORT: String(port),
      TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '', NODE_EXTRA_CA_CERTS: trusted.cert,
      TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: randomBytes(32).toString('hex'), TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS: origin,
      FIXTURE_DT_ID: 'fixture-dt', FIXTURE_SN_ID: 'fixture-sn', FIXTURE_SECRET: 'fixture-only', FIXTURE_WEBHOOK_TOKEN: 'fixture-webhook' },
  });
  childExit = once(child, 'exit');
  child.stderr.on('data', value => { stderr += value; });
  await until('coordinator', async () => (await fetch(base + '/health').catch(() => null))?.ok);
  const root = '/api/v1/trust-workflows/' + manifest.targetId;
  async function api(path, data) {
    const options = { headers: { authorization: 'Bearer ' + access } };
    if (data !== undefined) {
      options.method = 'POST';
      options.body = JSON.stringify(data);
      options.headers['content-type'] = 'application/json';
    }
    const response = await fetch(base + root + path, options);
    const result = await response.json();
    assert.ok(response.ok, result.error ?? String(response.status));
    return result;
  }
  const initial = await until('discovery snapshot', async () => {
    const view = await api('');
    return view.snapshot ? view : null;
  });
  const discovered = initial.snapshot.workflows[0];
  const payments = discovered.edges.find(path => path.to.id === 'SERVICE-payments');
  const settlement = discovered.edges.find(path => path.to.ci?.name === 'settlement');
  assert.ok(payments.sources.includes('trace'));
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

  await postProbe(payments.id);
  const recovered = await until('recovery on the webhook', () => receipts.find(item => item.kind === 'trust-incident-recovered'));
  assert.equal(recovered.id, opened.id);
  assert.equal((await api('')).workflows[0].health.state, 'healthy');

  const policy = hash('candidate-checkout-policy');
  const since = new Date().toISOString();
  for (const path of workflow.paths) await postProbe(path.id, { policy, lane: 'rehearsal' });
  const evidence = await api('/checkout/rehearse', { policy, since });
  const verified = verifyTrustExport(evidence, 'workflow-rehearsal', verificationScope(verification));
  assert.equal(verified.status, 'healthy');

  async function setup(action, role, value) {
    const headers = { authorization: 'Bearer ' + (role === 'admin' ? adminAccess : access) };
    if (value !== undefined) headers['content-type'] = 'application/json';
    return fetch(base + '/api/v1/trust-settings/' + manifest.targetId + '/' + action, { headers,
      ...(value !== undefined && { method: 'POST', body: JSON.stringify(value) }) });
  }
  assert.equal((await setup('integrations', 'operator')).status, 403);
  assert.equal((await setup('access', 'admin', { principal: 'operator', integrations: true, topology: true })).status, 200);
  const activation = await setup('integrations', 'operator', { revision: null, config: {
    entry: { id: 'checkout', name: 'Directly configured checkout', entity: '', route: '/checkout' },
    dynatrace: { origin, authMode: 'bearer', resource: '', topologyQuery: '', traceQuery: '', syntheticQuery: '' },
    serviceNow: { origin, authMode: 'bearer', ciIds: ['checkout', 'payments', 'settlement'].map(ciId),
      relationshipDepth: 0, relationshipTypeIds: [], fields: { owner: 'owned_by', support: 'support_group',
        change: 'change_control', criticality: 'business_criticality' } },
    refreshSeconds: 300, notifications: [{ id: 'operations', type: 'teams', group: ciId(paymentsSupport) }],
  }, credentials: { dynatraceToken: 'dt-access', serviceNowToken: 'sn-access', 'route:operations': origin + '/teams?sig=fixture' } });
  const response = await activation.text();
  assert.equal(activation.status, 200, response);
  assert.doesNotMatch(response, /dt-access|sn-access|sig=fixture/);
  await until('console-configured discovery', async () => (await api('')).snapshot.workflows[0].name === 'Directly configured checkout');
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
  const recoveredOutcomeIncident = await api('/checkout/incident-export?id=' + outcomeIncident);
  assert.equal(verifyTrustExport(recoveredOutcomeIncident, 'trust-incident', verifying).recoveryVerified, true);
  const tampered = openSignedEnvelope(recoveredOutcomeIncident, 'trust-incident', [verifying.coordinator]).payload;
  tampered.checks.at(-1).paths.find(path => path.path.id === payments.id).outcome.evidence = unrelated;
  assert.throws(() => verifyTrustExport(seal(tampered, coordinator.privateKey), 'trust-incident', verifying), /another operation/);

  const current = await api('');
  const delegation = { profile: 'delegated-action', action: checkoutGrant.action, source: 'downstream-settlement-verifier',
    signer: evidenceKeyId(verifier.publicKey), issuerSha256: checkoutGrant.issuerSha256, audienceSha256: checkoutGrant.audienceSha256,
    retiredCredentialSha256: retiredGrantDigest };
  const confirmedDelegation = await api('/checkout/confirm', { snapshot: current.snapshotHash, requiredPaths: workflow.paths.map(path => path.id),
    successCriterion: workflowResponse, maxAgeSeconds: 90, decisions: { [payments.id]: delegation } });
  const observeDelegated = async (path, operationSha256) => api('/checkout/check', await runTrustProbe({ workflow: workflow.id,
    version: confirmedDelegation.version, targetSha256: selected.targetSha256, path, policy: oldPolicy, lane: 'live',
    url: origin + (operationSha256 ? '/checkout-delegated' : '/checkout'), expectedStatus: 200, expectedBodySha256,
    disallowedIdentities: [], caFile: trusted.cert, signingKeyFile, ...(operationSha256 && { dns, operationSha256 }),
  }, { networkLookup }));
  for (const path of workflow.paths.filter(path => path.id !== payments.id)) await observeDelegated(path.id);
  const delegate = async presented => {
    const operation = randomBytes(32).toString('hex');
    const attempt = { presented };
    delegatedAttempts.set(operation, attempt);
    const probe = await observeDelegated(payments.id, operation);
    assert.equal(probe.trust, 'accepted');
    assert.equal(probe.operation, 'passed');
    const shared = { targetSha256: selected.targetSha256, workflow: workflow.id, version: confirmedDelegation.version, path: payments.id,
      policy: oldPolicy, lane: 'live', operationSha256: operation };
    const events = attempt.observed.map(event => ({ ...shared, source: delegation.source, profile: delegation.profile,
      eventSha256: randomBytes(32).toString('hex'), ...event }));
    return { shared, events };
  };
  const deniedAction = await delegate(retiredGrant);
  const beforeDelegationIncident = teamsReceipts.length;
  await api('/checkout/verifier', signDecision(deniedAction.events[0], verifier.privateKey));
  await api('/checkout/verifier', signDecision(deniedAction.events[1], verifier.privateKey));
  const deniedWorkflow = (await api('')).workflows[0];
  assert.equal(deniedWorkflow.health.state, 'broken');
  assert.ok(deniedWorkflow.incident.open);
  await until('Teams receiver got the delegated denial', () => teamsReceipts.slice(beforeDelegationIncident).some(card =>
    card.attachments[0].content.body.some(block => block.text?.includes('Verifier denied · downstream-settlement-verifier · settle-order · revoked'))));
  await delay(5);
  const restoredAction = await delegate(successorGrant);
  const accepted = signDecision(restoredAction.events[0], verifier.privateKey);
  const verifierConfig = files('verifier-config.json', { event: restoredAction.events[0], signingKeyFile: files('verifier.pem', verifier.privateKey) });
  const cliDecision = JSON.parse(execFileSync(process.execPath, ['src/trust-decisions.mjs', verifierConfig], { encoding: 'utf8' }));
  assert.deepEqual(cliDecision, accepted);
  await api('/checkout/verifier', cliDecision);
  await api('/checkout/outcome', signWorkflowOutcome({ ...restoredAction.shared, assertion: outcomeRule.assertion, source: outcomeRule.source,
    provenance: outcomeRule.provenance, eventSha256: randomBytes(32).toString('hex'), observedAt: new Date().toISOString(), result: 'passed',
  }, application.privateKey));
  assert.ok((await api('')).workflows[0].incident.open, 'A passing business outcome cannot waive a required negative control');
  await api('/checkout/verifier', signDecision(restoredAction.events[1], verifier.privateKey));
  await until('Teams receiver got the delegated recovery', () => teamsReceipts.slice(beforeDelegationIncident).some(card =>
    card.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  const delegationIncident = await api('/checkout/incident-export?id=' + deniedWorkflow.incident.id);
  assert.equal(verifyTrustExport(delegationIncident, 'trust-incident', verifying).recoveryVerified, true);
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
  assert.equal(expandedCbom.coverage.verifierRequired, 2);
  assert.equal(expandedCbom.coverage.verifierObserved, 2);
  const credentials = expandedCbom.bom.components.filter(item => item.cryptoProperties?.relatedCryptoMaterialProperties?.type === 'credential');
  assert.equal(credentials.length, 2);
  const observedCredentials = new Set(expandedCbom.bom.dependencies.flatMap(item => item.dependsOn).filter(ref => ref.includes(':credential:')));
  assert.equal(observedCredentials.size, 1, 'A retirement control is evidence without an active credential dependency');
  assert.ok(!JSON.stringify(expandedCbom.bom).includes(retiredGrantDigest));
  if (process.env.TRUSTSPAN_VERIFIER_CBOM) writeFileSync(process.env.TRUSTSPAN_VERIFIER_CBOM, JSON.stringify(expandedCbom.bom, null, 2) + '\n');
  const transitionResponse = await setup('transitions', 'operator', { workflow: workflow.id, purpose: 'delegated-credential',
    lane: 'live', policy: null, from: new Date(Date.now() - 60_000).toISOString(), to: null,
    selections: { legacy: [retiredGrantDigest], successor: [restoredAction.events[0].credentialSha256], hybrid: [] } });
  assert.equal(transitionResponse.status, 200);
  const transition = await transitionResponse.json();
  assert.deepEqual(transition.totals, { attempts: 2, legacy: 1, successor: 1, hybrid: 0, other: 0, unknown: 0,
    succeeded: 1, failed: 1, inconclusive: 0 });
  assert.deepEqual(verifyTrustExport(transition.evidence, 'trust-transition', verifying).totals, transition.totals);
  const modifiedTransition = openSignedEnvelope(transition.evidence, 'trust-transition', [verifying.coordinator]).payload;
  modifiedTransition.totals.successor++;
  assert.throws(() => verifyTrustExport(seal(modifiedTransition, coordinator.privateKey), 'trust-transition', verifying), /totals differ/);

  assert.deepEqual(fixtureErrors, []);
  if (process.env.TRUSTSPAN_CONNECTED_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_CONNECTED_EVIDENCE, JSON.stringify({
      schemaVersion: 1, scenario: 'connected-checkout-fixture', scope: 'Local HTTPS connector fixtures and webhook receiver',
      outcomes: { tracedPaymentPath: true, declaredSettlementPath: true, updatedSupportGroup: true,
        liveTlsFailure: true, incidentDelivered: true, recoveryDelivered: true, candidateRehearsalVerifiedOffline: true,
        signedDirectoryCaCompromiseDelivered: true, dnsFailureClassifiedAndRecoveryDelivered: true,
        transitiveImpactWithCoverageGaps: true, windowsStoreInventoryJoinedAsPotentialImpact: true, independentApplicationRecovery: true,
        delegatedAuthorizationAndRetirement: true, delegatedCredentialTransition: true },
      verification, rehearsal: evidence, impact: observed.evidence, incident: incidentBundle, applicationIncident: recoveredOutcomeIncident,
      delegationIncident, credentialImpact: grantImpact.evidence, graphImpact: graphReport.evidence, transition: transition.evidence,
    }, null, 2) + '\n');
  }
  console.log('Connected checkout verified discovery, inventory, DNS and TLS failures, application and delegated action recovery, notifications, signed reports, and CBOM.');
} finally {
  if (child && child.exitCode === null && child.signalCode === null) child.kill();
  await childExit;
  await Promise.all([fixture, outsider].filter(Boolean).map(server => new Promise(resolve => server.close(resolve))));
  rmSync(dir, { recursive: true, force: true });
}
