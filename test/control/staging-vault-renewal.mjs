import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { readCoordinatorBuild } from '../../src/coordinator-build.mjs';
import { loadConfig } from '../../src/release-config.mjs';
import { hash } from '../../src/release-state.mjs';
import { ReleaseStore } from '../../src/release-store.mjs';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as selectTarget } from '../../src/operator-evidence.mjs';
import { issuerApproval } from '../../src/trust-issuer-actions.mjs';
import { renewalAdvanceReminder } from '../../src/trust-certificate-renewals.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyStagingVaultRenewal } from './verify-staging-vault-renewal.mjs';
import { exerciseRenewalListener } from './staging-renewal-listener.mjs';

const vault = 'https://127.0.0.1:8200';
const target = 'vault-stage';
const provider = 'checkout-vault';
const mount = 'checkout-pki';
const workflowId = 'checkout';
const actionRole = 'checkout-tls';
const native = process.env.TRUSTSPAN_NATIVE_RENEWAL === '1';
const nativeHostname = 'checkout.trustspan.test';
const names = native ? ['localhost', nativeHostname] : ['localhost'];
const sourceRevision = readCoordinatorBuild()?.sourceRevision;
assert.ok(sourceRevision, 'Use a candidate with a recorded source revision');
const [rootTokenFile, output] = process.argv.slice(2);
assert.ok(rootTokenFile && output);
const state = mkdtempSync(join(tmpdir(), 'trustspan-vault-renewal-'));
const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' } });
const [coordinator, approver, eastObserver, westObserver, application, staging, receiver] = Array.from({ length: 7 }, keys);
const clients = [
  { id: 'east-client', address: '127.0.0.1', key: eastObserver, orders: new Set() },
  { id: 'west-client', address: '127.0.0.2', key: westObserver, orders: new Set() },
];
const [east, west] = clients;
const random = () => randomBytes(32).toString('hex');
const integrationStorageKey = random();
const save = (name, value) => {
  const path = join(state, name);
  writeFileSync(path, value, { mode: 0o600 });
  return path;
};
const file = name => readFileSync(join(state, name), 'utf8');
const auth = {};
let server;
let stopped;
let notificationServer;
let integrationFile;
let trustedCAs;

async function vaultRequest(path, { token, body, status = 200 } = {}) {
  const reply = await fetch(vault + '/v1/' + path, { redirect: 'error', signal: AbortSignal.timeout(5000),
    headers: { ...(token && { 'x-vault-token': token }), ...(body && { 'content-type': 'application/json' }) },
    ...(body && { method: 'POST', body: JSON.stringify(body) }) });
  const data = reply.status === 204 ? null : await reply.json();
  assert.equal(reply.status, status, 'Vault request ' + path + ' returned ' + reply.status + ' ' + (data?.errors ?? []).join(', '));
  return data;
}

function csr(name) {
  execFileSync('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=' + names.map(name => 'DNS:' + name).join(','),
    '-keyout', name + '.key', '-out', name + '.csr'], { cwd: state, stdio: 'ignore' });
  return file(name + '.csr');
}

async function enrollVault() {
  const root = readFileSync(rootTokenFile, 'utf8').trim();
  const health = await vaultRequest('sys/health');
  assert.equal(health.sealed, false);
  const post = (path, body, status = 204) => vaultRequest(path, { token: root, body, status });
  await post('sys/mounts/' + mount, { type: 'pki', config: { max_lease_ttl: '240h' } });
  const { data: issuer } = await post(mount + '/root/generate/internal', { common_name: 'Trustspan-owned checkout issuer',
    ttl: '120h', not_before_duration: '48h', key_type: 'ec', key_bits: 256 }, 200);
  const role = { allowed_domains: names, allow_localhost: true, allow_bare_domains: true, allow_ip_sans: false,
    key_type: 'ec', key_bits: 256, server_flag: true, client_flag: false, ttl: '20h', max_ttl: '24h' };
  await post(mount + '/roles/' + actionRole, role, 200);
  await post(mount + '/roles/predecessor', { ...role, not_before_duration: '24h' }, 200);
  const { data: prior } = await post(mount + '/sign/predecessor', { csr: csr('prior'), common_name: 'localhost',
    alt_names: names.join(','), ttl: '2h' }, 200);
  const tokens = {};
  const read = 'path "' + mount + '/cert/*" { capabilities = ["read"] }';
  const list = 'path "' + mount + '/certs" { capabilities = ["list"] }';
  const sign = 'path "' + mount + '/sign/' + actionRole + '" { capabilities = ["update"] }';
  for (const [name, policy] of [['read', list + '\n' + read], ['sign', sign + '\n' + read]]) {
    await post('sys/policies/acl/checkout-' + name, { policy });
    const { auth: issued } = await post('auth/token/create', { policies: ['checkout-' + name], no_default_policy: true, ttl: '1h' }, 200);
    tokens[name] = issued.client_token;
  }
  const successorCsr = csr('successor');
  await vaultRequest(mount + '/sign/' + actionRole, { token: tokens.read, body: { csr: successorCsr }, status: 403 });
  await vaultRequest(mount + '/sign/predecessor', { token: tokens.sign, body: { csr: successorCsr }, status: 403 });
  return { version: health.version, issuer: issuer.certificate, predecessor: prior.certificate, tokens, successorCsr };
}

async function startCoordinator(configuration, database) {
  server = spawn(process.execPath, ['src/release-server.mjs', configuration, database], { stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS: vault, TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: integrationStorageKey,
      TRUSTSPAN_INTEGRATIONS_CONFIG: integrationFile, NODE_EXTRA_CA_CERTS: trustedCAs } });
  stopped = once(server, 'close');
  let logs = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { logs = (logs + chunk).slice(-1500); });
  for (let i = 0; i < 100 && server.exitCode === null; i++) {
    const port = /listening on port (\d+)/.exec(logs)?.[1];
    if (port) return 'http://127.0.0.1:' + port + '/api/v1/';
    await delay(75);
  }
  assert.fail('The staged coordinator did not start');
}

async function stopCoordinator() {
  if (!server) return;
  server.kill();
  await stopped;
  server = null;
}

try {
  const enrolled = await enrollVault();
  const received = [];
  notificationServer = createServer({ key: file('prior.key'), cert: enrolled.predecessor }, async (request, response) => {
    if (request.method !== 'POST' || request.url !== '/renewal-owner') return response.writeHead(404).end();
    try {
      let raw = '';
      for await (const chunk of request) raw += chunk;
      const event = JSON.parse(raw);
      const deliveryId = request.headers['idempotency-key'];
      assert.match(deliveryId, /^[a-f0-9]{64}$/);
      if (event.kind === renewalAdvanceReminder) {
        received.push(seal({ schemaVersion: 1, kind: 'staging-renewal-reminder-acceptance', event, deliveryId,
          at: new Date().toISOString(), eventSha256: hash(event), status: 204 }, receiver.privateKey));
      }
      response.writeHead(204).end();
    } catch {
      response.writeHead(400).end();
    }
  });
  notificationServer.listen(0, '127.0.0.1');
  await once(notificationServer, 'listening');
  const notificationUrl = 'https://localhost:' + notificationServer.address().port + '/renewal-owner';
  integrationFile = save('notifications.json', JSON.stringify({ schemaVersion: 1, targets: {
    [target]: { entries: [{ id: workflowId, name: 'Checkout' }],
      dynatrace: { origin: vault, tokenEnv: 'TRUSTSPAN_STAGE_UNUSED_DYNATRACE_TOKEN' },
      serviceNow: { origin: vault, tokenEnv: 'TRUSTSPAN_STAGE_UNUSED_SERVICENOW_TOKEN' },
      notifications: { routes: [{ id: 'renewal-owner', type: 'webhook', group: 'payments', url: notificationUrl }] } },
  } }));
  trustedCAs = save('staging-trust.pem', readFileSync(process.env.NODE_EXTRA_CA_CERTS, 'utf8').trim() + '\n' + enrolled.issuer + '\n');
  let port = 0;
  for (const client of clients) {
    client.listener = createServer({ key: file('prior.key'), cert: enrolled.predecessor }, (request, response) => {
      const operation = request.headers['x-trustspan-operation'];
      if (request.url !== '/checkout' || !/^[a-f0-9]{64}$/.test(operation)) return response.writeHead(400).end();
      client.orders.add(operation);
      response.end('checkout request accepted');
    });
    client.listener.listen(port, client.address);
    await once(client.listener, 'listening');
    port = client.listener.address().port;
    client.signingKeyFile = save(client.id + '.pem', client.key.privateKey);
  }
  const endpoint = { hostname: 'localhost', port, requestTargetSha256: digest('/checkout') };
  const manifest = { schemaVersion: 1, targetId: target, environment: 'owned-staging', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('staged checkout trust') };
  const targetSha256 = selectTarget(manifest).targetSha256;
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256, maxObservationAgeSeconds: 120,
      maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey],
      evidenceKeys: [...clients.map(client => client.key.publicKey), application.publicKey] } };
  const configuration = save('config.json', JSON.stringify({ schemaVersion: 1, targets: [{ verification,
    coordinatorKeyPath: save('coordinator.pem', coordinator.privateKey), argo: null }],
  principals: ['admin', 'operator', 'approver', 'reviewer'].map(role => {
    auth[role] = random();
    return { id: 'checkout-' + role, role, targets: [target], tokenSha256: digest(auth[role]),
      approvalKeyId: role === 'approver' ? evidenceKeyId(approver.publicKey) : null };
  }) }));
  const database = join(state, 'staging.sqlite');
  const { targets } = loadConfig(configuration);
  const scope = targets.get(target);
  const store = new ReleaseStore(database, targets);
  const operations = new TrustOperations(store.db, targets);
  const owner = { id: 'payments', name: 'Payments support' };
  const entry = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout', owner, support: owner } };
  const from = { id: 'entry:checkout', name: 'Customer' };
  const path = hash({ from: from.id, to: entry.id });
  operations.discover(target, { workflows: [{ id: workflowId, name: 'Checkout', entry,
    edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }], unmatched: [] });
  const rule = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
  const workflow = operations.confirm(target, workflowId, 'checkout-operator', { snapshot: hash(operations.snapshot(target)),
    requiredPaths: [path], successCriterion: 'Record a checkout order', maxAgeSeconds: 120,
    vantages: { [path]: clients.map(client => ({ id: client.id, signer: evidenceKeyId(client.key.publicKey), endpoint })) },
    outcomes: { [path]: { ...rule, signer: evidenceKeyId(application.publicKey) } } });
  const policy = hash('checkout leaf renewal policy');
  operations.monitor(target, workflowId, 'checkout-operator', { version: workflow.version, policy });
  store.close();

  const binding = { workflow: workflowId, version: workflow.version, path, policy, targetSha256, lane: 'live' };
  let origin = await startCoordinator(configuration, database);
  const setting = 'trust-settings/' + target + '/';
  const workflowPath = 'trust-workflows/' + target + '/' + workflowId + '/';
  async function api(path, { role = 'reviewer', body, status } = {}) {
    const reply = await fetch(origin + path, { signal: AbortSignal.timeout(7000),
      headers: { authorization: 'Bearer ' + auth[role], 'content-type': 'application/json' },
      ...(body && { method: 'POST', body: JSON.stringify(body) }) });
    const data = await reply.json();
    if (status) assert.equal(reply.status, status, 'Unexpected response to ' + path + ': ' + data.error);
    else assert.ok(reply.ok, 'Rejected ' + path + ': ' + data.error);
    return data;
  }
  const settings = (name, options) => api(setting + name, options);
  const issuerState = () => settings('issuers');
  const vaultSerials = async () => {
    const { data } = await vaultRequest(mount + '/certs?list=true', { token: enrolled.tokens.read });
    return data.keys.map(serial => serial.replace(/[:-]/g, '').replace(/^0+/, '').toLowerCase()).sort();
  };
  async function inventory(fingerprint) {
    for (let i = 0; i < 100; i++) {
      const result = (await issuerState()).issuers.find(item => item.id === provider);
      if (result?.inventory?.certificates.some(item => item.fingerprint === fingerprint)) return result;
      if (result?.error) assert.fail('Vault inventory refresh failed: ' + JSON.stringify(result.error));
      await delay(80);
    }
    assert.fail('Vault inventory never observed the selected leaf');
  }
  const caFile = save('issuer.pem', enrolled.issuer);
  const post = (role, body) => ({ role, body });
  const fingerprint = digest(new X509Certificate(enrolled.predecessor).raw);
  const probe = async (client, identity, acknowledgeOrder = true) => {
    const operationSha256 = random();
    // Simulate split DNS for the same pinned hostname while exercising both real TLS listeners.
    const observation = await runTrustProbe({ ...binding, vantage: client.id, signingKeyFile: client.signingKeyFile, caFile,
      operationSha256, dns: { zone: 'localhost', requireDnssec: false, expectedAddresses: [client.address] },
      bindEndpoint: true, url: 'https://localhost:' + endpoint.port + '/checkout', expectedStatus: 200,
      expectedBodySha256: digest('checkout request accepted'), disallowedIdentities: [] },
    { networkLookup: async () => [{ address: client.address, family: 4 }] });
    await api(workflowPath + 'check', post('operator', observation));
    const { payload } = openSignedEnvelope(observation, 'workflow-check', scope.trust.evidenceKeys);
    assert.equal(payload.trust, 'accepted', payload.detail);
    assert.equal(payload.operation, 'passed');
    assert.equal(payload.identitySha256, identity);
    if (acknowledgeOrder) await acknowledge(client, operationSha256);
    return operationSha256;
  };
  const acknowledge = async (client, operationSha256) => {
    assert.ok(client.orders.delete(operationSha256), 'Only a checkout order accepted at this location can reach the ledger');
    await api(workflowPath + 'outcome', post('operator', signWorkflowOutcome({ ...binding, ...rule,
      vantage: client.id, operationSha256, eventSha256: hash('ledger:' + operationSha256), observedAt: new Date().toISOString(),
      result: 'passed' }, application.privateKey)));
  };
  await settings('issuers', post('admin', { id: provider, revision: null, token: enrolled.tokens.read,
    provider: { kind: 'vault-pki', label: 'Owned checkout Vault', origin: vault, scope: mount,
      namespace: '', intervalMinutes: 5, renewalDays: 1 } }));
  const source = await inventory(fingerprint);
  await settings('issuer-write-access', post('admin', { provider, providerRevision: source.revision, revision: null, token: enrolled.tokens.sign,
    configuration: { role: actionRole, ttlHours: 20, issuerCertificate: enrolled.issuer, allowRevoke: false } }));
  for (const client of clients) await probe(client, fingerprint);

  const schedule = 'issuer-renewal?operation=schedule';
  const scheduleInput = { lineage: 'checkout-leaf', provider, fingerprint, leadHours: 3, escalationHours: 2,
    maximumReplacementLifetimeHours: 24, revision: null };
  const priorSchedule = await settings(schedule, post('operator', scheduleInput));
  const job = (await issuerState()).renewals.jobs.find(item => item.current);
  assert.equal(job.status, 'awaiting-csr');
  const { proposal } = await settings('issuer-renewal?operation=propose&id=' + job.id, post('operator', { csr: enrolled.successorCsr }));
  assert.deepEqual(proposal.impact.map(item => item.vantage).sort(), clients.map(client => client.id));
  const action = (operation = '') => 'issuer-action?id=' + proposal.id + (operation ? '&operation=' + operation : '');
  await settings(action('approve'), post('approver', seal(issuerApproval(proposal, new Date().toISOString()), approver.privateKey)));
  const beforeIssuance = await vaultSerials();
  const applied = await settings(action('execute'), post('operator', {}));
  assert.equal(applied.status, 'provider-applied', JSON.stringify({ status: applied.status, error: applied.error }));
  const afterIssuance = await vaultSerials();
  const { certificate, fingerprint: replacement } = applied.providerResult;
  const issued = (await settings(action())).evidence;
  await inventory(replacement);
  const successor = { key: file('successor.key'), cert: certificate };
  const progressRoute = 'issuer-renewal?operation=progress&id=' + job.id;
  const advanceRoute = 'issuer-renewal?operation=advance&id=' + job.id;
  const reviewProgress = async () => {
    const { evidence, review } = await settings(progressRoute + '&format=review');
    assert.deepEqual(review, verifyTrustExport(evidence, 'certificate-renewal-progress', scope));
    return evidence;
  };
  east.listener.setSecureContext(successor);
  await probe(east, replacement);
  await probe(west, fingerprint);
  const laggingProgress = await reviewProgress();
  await assert.rejects(settings(advanceRoute, post('operator', { revision: priorSchedule.revision })), /Verify the renewed leaf/);

  west.listener.setSecureContext(successor);
  const pendingOrder = await probe(west, replacement, false);
  const pending = (await settings(action())).evidence;
  const pendingProgress = await reviewProgress();
  await assert.rejects(settings(advanceRoute, post('operator', { revision: priorSchedule.revision })), /Verify the renewed leaf/);
  await stopCoordinator();
  origin = await startCoordinator(configuration, database);
  const restoredJobs = (await issuerState()).renewals.jobs.filter(item => item.current);
  assert.deepEqual(restoredJobs.map(item => [item.id, item.actionId, item.status]), [[job.id, proposal.id, 'issued-awaiting-client']]);
  const retried = await settings(action('execute'), post('operator', {}));
  assert.equal(retried.status, 'provider-applied');
  assert.deepEqual(retried.providerResult, applied.providerResult);
  const afterRetry = await vaultSerials();
  assert.deepEqual(afterRetry, afterIssuance);
  const restartProgress = await reviewProgress();
  await assert.rejects(settings(advanceRoute, post('operator', { revision: priorSchedule.revision })), /Verify the renewed leaf/);
  await delay(10);
  await acknowledge(west, pendingOrder);
  const narrower = await settings(schedule, post('operator', { ...scheduleInput, maximumReplacementLifetimeHours: 12,
    revision: priorSchedule.revision }));
  assert.equal((await issuerState()).renewals.jobs.find(item => item.current).status, 'replacement-lifetime-exceeded');
  const lifetimeProgress = await reviewProgress();
  await assert.rejects(settings(advanceRoute, post('operator', { revision: priorSchedule.revision })), /Renewal policy changed/);
  await assert.rejects(settings(advanceRoute, post('operator', { revision: narrower.revision })), /exceeds the enrolled replacement lifetime limit/);
  const reviewed = await settings(schedule, post('operator', { ...scheduleInput, revision: narrower.revision }));
  const readyProgress = await reviewProgress();
  assert.equal(verifyTrustExport(readyProgress, 'certificate-renewal-progress', scope).escalation, 'advance-due');
  const deadline = Date.now() + 45_000;
  while (!received.length && Date.now() < deadline) await delay(100);
  assert.equal(received.length, 1, 'The verified renewal must reach the enrolled support webhook once');
  const reminder = { receiver: receiver.publicKey, acceptance: received[0] };
  await settings(advanceRoute, { ...post('reviewer', { revision: reviewed.revision }), status: 403 });
  const advanced = await settings(advanceRoute, post('operator', { revision: reviewed.revision }));
  assert.equal(advanced.fingerprint, replacement);
  for (const field of ['lineage', 'provider', 'leadHours', 'escalationHours', 'maximumReplacementLifetimeHours']) {
    assert.equal(advanced[field], reviewed[field]);
  }
  await assert.rejects(settings(advanceRoute, post('operator', { revision: reviewed.revision })), /Choose the current renewal job/);
  const completion = await settings('issuer-renewal?operation=evidence&id=' + job.id);
  const recoveredHealth = await api(workflowPath + 'health-export');
  const progress = { lagging: laggingProgress, pending: pendingProgress, restarted: restartProgress,
    lifetime: lifetimeProgress, ready: readyProgress };
  const rehearse = adapter => exerciseRenewalListener({ adapter, directory: state, issuerReport: issued, hostname: nativeHostname,
    binding: { schemaVersion: 1, verification, provider, workflow: workflowId, version: binding.version, policy, path },
    anchor: enrolled.issuer, prior: { cert: enrolled.predecessor, key: file('prior.key') }, successor, key: keys, clients });
  const nativeDeployment = native ? await rehearse('nginx') : null;
  const apacheDeployment = native ? await rehearse('apache') : null;
  const attestation = seal({ schemaVersion: 1, kind: 'staging-vault-renewal', evidenceClass: 'owned-staging',
    requiredObservers: clients.map(client => client.id),
    vaultInventory: { beforeIssuance, afterIssuance, afterRetry },
    sourceRevision, vaultVersion: enrolled.version, mount, actionRole, limitedSchedule: narrower, issuedSha256: hash(issued),
    pendingSha256: hash(pending), completionSha256: hash(completion), healthSha256: hash(recoveredHealth), progressSha256: hash(progress),
    reminderSha256: hash(reminder), ...(nativeDeployment && { nativeDeploymentSha256: hash(nativeDeployment) }),
    ...(apacheDeployment && { apacheDeploymentSha256: hash(apacheDeployment) }),
    checkedAt: new Date().toISOString() }, staging.privateKey);
  const evidence = { verification, issuer: enrolled.issuer, authority: staging.publicKey, attestation, issued, pending, completion,
    recoveredHealth, progress, reminder, ...(nativeDeployment && { nativeDeployment }), ...(apacheDeployment && { apacheDeployment }) };
  const verified = verifyStagingVaultRenewal(evidence, sourceRevision);
  assert.ok(verified.signedProgressVerified && verified.heldOnOlderLeaf && verified.heldOnMissingObserverOutcome);
  assert.equal(verified.restartReplayVerified, true);
  assert.equal(verified.advanceReminderVerified, true);
  assert.equal(verified.probeReceiptsVerified, true);
  if (native) assert.ok(verified.nativeDeploymentVerified && verified.apacheDeploymentVerified && verified.handoffFixturesVerified);
  console.log(JSON.stringify(verified));
  writeFileSync(output, JSON.stringify(evidence) + '\n', { mode: 0o644 });
} finally {
  await stopCoordinator();
  if (notificationServer) {
    notificationServer.closeAllConnections();
    await new Promise(resolve => notificationServer.close(resolve));
  }
  for (const { listener } of clients) {
    listener?.closeAllConnections();
    listener?.close();
  }
  rmSync(state, { recursive: true, force: true });
}
