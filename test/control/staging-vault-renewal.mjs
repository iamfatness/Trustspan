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
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyStagingVaultRenewal } from './verify-staging-vault-renewal.mjs';

const vault = 'https://127.0.0.1:8200';
const target = 'vault-stage';
const provider = 'checkout-vault';
const mount = 'checkout-pki';
const workflowId = 'checkout';
const actionRole = 'checkout-tls';
const sourceRevision = readCoordinatorBuild()?.sourceRevision;
assert.ok(sourceRevision, 'Use a candidate with a recorded source revision');
const [rootTokenFile, output] = process.argv.slice(2);
assert.ok(rootTokenFile && output);
const state = mkdtempSync(join(tmpdir(), 'trustspan-vault-renewal-'));
const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' } });
const [coordinator, approver, observer, application, staging] = Array.from({ length: 5 }, keys);
const random = () => randomBytes(32).toString('hex');
const save = (name, value) => {
  const path = join(state, name);
  writeFileSync(path, value, { mode: 0o600 });
  return path;
};
const file = name => readFileSync(join(state, name), 'utf8');
const auth = {};
let server;
let checkout;
let stopped;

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
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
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
  const role = { allowed_domains: ['localhost'], allow_localhost: true, allow_bare_domains: true, allow_ip_sans: false,
    key_type: 'ec', key_bits: 256, server_flag: true, client_flag: false, ttl: '20h', max_ttl: '24h' };
  await post(mount + '/roles/' + actionRole, role, 200);
  await post(mount + '/roles/predecessor', { ...role, not_before_duration: '24h' }, 200);
  const { data: prior } = await post(mount + '/sign/predecessor', { csr: csr('prior'), common_name: 'localhost',
    alt_names: 'localhost', ttl: '2h' }, 200);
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
      TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS: vault, TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: random() } });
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

try {
  const enrolled = await enrollVault();
  const manifest = { schemaVersion: 1, targetId: target, environment: 'owned-staging', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('staged checkout trust') };
  const targetSha256 = selectTarget(manifest).targetSha256;
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256, maxObservationAgeSeconds: 120,
      maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey], evidenceKeys: [observer.publicKey, application.publicKey] } };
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
    outcomes: { [path]: { ...rule, signer: evidenceKeyId(application.publicKey) } } });
  const policy = hash('checkout leaf renewal policy');
  operations.monitor(target, workflowId, 'checkout-operator', { version: workflow.version, policy });
  store.close();

  const binding = { workflow: workflowId, version: workflow.version, path, policy, targetSha256, lane: 'live' };
  const acceptedOperations = new Set();
  checkout = createServer({ key: file('prior.key'), cert: enrolled.predecessor }, (request, response) => {
    const operation = request.headers['x-trustspan-operation'];
    if (request.url !== '/checkout' || !/^[a-f0-9]{64}$/.test(operation)) return response.writeHead(400).end();
    acceptedOperations.add(operation);
    response.end('checkout request accepted');
  });
  checkout.listen(0, '127.0.0.1');
  await once(checkout, 'listening');
  const origin = await startCoordinator(configuration, database);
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
  const signingKeyFile = save('observer.pem', observer.privateKey);
  const post = (role, body) => ({ role, body });
  const fingerprint = digest(new X509Certificate(enrolled.predecessor).raw);
  const probe = async operationSha256 => {
    const observation = await runTrustProbe({ ...binding, signingKeyFile, caFile, operationSha256,
      url: 'https://localhost:' + checkout.address().port + '/checkout', expectedStatus: 200,
      expectedBodySha256: digest('checkout request accepted'), disallowedIdentities: [] });
    await api(workflowPath + 'check', post('operator', observation));
    const { payload } = openSignedEnvelope(observation, 'workflow-check', scope.trust.evidenceKeys);
    assert.equal(payload.trust, 'accepted', payload.detail);
    assert.equal(payload.operation, 'passed');
    return payload;
  };
  const acknowledge = async operationSha256 => {
    assert.ok(acceptedOperations.delete(operationSha256), 'Only an accepted checkout order can reach the ledger');
    await api(workflowPath + 'outcome', post('operator', signWorkflowOutcome({ ...binding, ...rule,
      operationSha256, eventSha256: hash('ledger:' + operationSha256), observedAt: new Date().toISOString(),
      result: 'passed' }, application.privateKey)));
  };
  await settings('issuers', post('admin', { id: provider, revision: null, token: enrolled.tokens.read,
    provider: { kind: 'vault-pki', label: 'Owned checkout Vault', origin: vault, scope: mount,
      namespace: '', intervalMinutes: 5, renewalDays: 1 } }));
  const source = await inventory(fingerprint);
  await settings('issuer-write-access', post('admin', { provider, providerRevision: source.revision, revision: null, token: enrolled.tokens.sign,
    configuration: { role: actionRole, ttlHours: 20, issuerCertificate: enrolled.issuer, allowRevoke: false } }));
  const firstOrder = random();
  assert.equal((await probe(firstOrder)).identitySha256, fingerprint);
  await acknowledge(firstOrder);

  const schedule = 'issuer-renewal?operation=schedule';
  const scheduleInput = { lineage: 'checkout-leaf', provider, fingerprint, leadHours: 3, escalationHours: 2,
    maximumReplacementLifetimeHours: 24, revision: null };
  const priorSchedule = await settings(schedule, post('operator', scheduleInput));
  const job = (await issuerState()).renewals.jobs.find(item => item.current);
  assert.equal(job.status, 'awaiting-csr');
  const { proposal } = await settings('issuer-renewal?operation=propose&id=' + job.id, post('operator', { csr: enrolled.successorCsr }));
  const action = (operation = '') => 'issuer-action?id=' + proposal.id + (operation ? '&operation=' + operation : '');
  await settings(action('approve'), post('approver', seal(issuerApproval(proposal, new Date().toISOString()), approver.privateKey)));
  const applied = await settings(action('execute'), post('operator', {}));
  assert.equal(applied.status, 'provider-applied', JSON.stringify({ status: applied.status, error: applied.error }));
  const { certificate, fingerprint: replacement } = applied.providerResult;
  const issued = (await settings(action())).evidence;
  await inventory(replacement);
  checkout.setSecureContext({ key: file('successor.key'), cert: certificate });

  const pendingOrder = random();
  assert.equal((await probe(pendingOrder)).identitySha256, replacement);
  const pending = (await settings(action())).evidence;
  const progressRoute = 'issuer-renewal?operation=progress&id=' + job.id;
  const pendingProgress = await settings(progressRoute);
  const advance = { ...scheduleInput, fingerprint: replacement, revision: priorSchedule.revision };
  await assert.rejects(settings(schedule, post('operator', advance)), /Verify the renewed leaf/);
  await delay(10);
  await acknowledge(pendingOrder);
  const narrower = await settings(schedule, post('operator', { ...scheduleInput, maximumReplacementLifetimeHours: 12,
    revision: priorSchedule.revision }));
  assert.equal((await issuerState()).renewals.jobs.find(item => item.current).status, 'replacement-lifetime-exceeded');
  const lifetimeProgress = await settings(progressRoute);
  await assert.rejects(settings(schedule, post('operator', { ...advance, maximumReplacementLifetimeHours: 12,
    revision: narrower.revision })), /exceeds the enrolled replacement lifetime limit/);
  const reviewed = await settings(schedule, post('operator', { ...scheduleInput, revision: narrower.revision }));
  const readyProgress = await settings(progressRoute);
  await settings(schedule, post('operator', { ...advance, revision: reviewed.revision }));
  const completion = await settings('issuer-renewal?operation=evidence&id=' + job.id);
  const recoveredHealth = await api(workflowPath + 'health-export');
  const progress = { pending: pendingProgress, lifetime: lifetimeProgress, ready: readyProgress };
  const attestation = seal({ schemaVersion: 1, kind: 'staging-vault-renewal', evidenceClass: 'owned-staging',
    sourceRevision, vaultVersion: enrolled.version, mount, actionRole, limitedSchedule: narrower, issuedSha256: hash(issued),
    pendingSha256: hash(pending), completionSha256: hash(completion), healthSha256: hash(recoveredHealth), progressSha256: hash(progress),
    checkedAt: new Date().toISOString() }, staging.privateKey);
  const evidence = { verification, issuer: enrolled.issuer, authority: staging.publicKey, attestation, issued, pending, completion, recoveredHealth, progress };
  const verified = verifyStagingVaultRenewal(evidence, sourceRevision);
  assert.equal(verified.signedProgressVerified, true);
  console.log(JSON.stringify(verified));
  writeFileSync(output, JSON.stringify(evidence) + '\n', { mode: 0o644 });
} finally {
  if (server) {
    server.kill();
    await stopped;
  }
  if (checkout) {
    checkout.closeAllConnections();
    checkout.close();
  }
  rmSync(state, { recursive: true, force: true });
}
