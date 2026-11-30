import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { IssuerLifecycle, readIssuer } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-key-vault-'));
const db = new DatabaseSync(':memory:');
try {
  const leaf = serial => {
    const file = join(dir, serial + '.pem');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
      '-days', '60', '-set_serial', serial, '-subj', '/CN=checkout.fixture', '-addext', 'subjectAltName=DNS:checkout.fixture',
      '-out', file, '-keyout', join(dir, serial + '.key')], { stdio: 'ignore' });
    const cert = new X509Certificate(readFileSync(file));
    return { fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase(), der: cert.raw.toString('base64'),
      thumbprint: Buffer.from(cert.fingerprint.replaceAll(':', ''), 'hex').toString('base64url') };
  };
  const prior = leaf('1234');
  const successor = leaf('1235');
  const origin = 'https://checkout-fixture.vault.azure.net';
  const tenantId = '11111111-2222-3333-4444-555555555555';
  const clientId = '22222222-3333-4444-5555-666666666666';
  const secret = 'fixture-only-entra-secret';
  const bearer = 'fixture.access.token';
  const currentVersion = 'b'.repeat(32);
  const firstVersion = 'a'.repeat(32);
  const config = { id: 'azure-checkout', revision: null, token: secret, provider: { kind: 'azure-key-vault', label: 'Checkout Key Vault',
    origin, scope: '', namespace: '', intervalMinutes: 5, renewalDays: 20, azure: { tenantId, clientId, certificates: [] } } };
  let active = prior;
  let enabled = true;
  let missing = false;
  let invalidContinuation = false;
  let otherLeaf = false;
  let operation = null;
  let operationUnavailable = false;
  let pendingOnly = false;
  let mismatchedOperation = false;
  const calls = [];
  const fetcher = async (url, options) => {
    assert.equal(options.redirect, 'error');
    calls.push(url.pathname + url.search);
    if (url.hostname === 'login.microsoftonline.com') {
      assert.equal(url.pathname, '/' + tenantId + '/oauth2/v2.0/token');
      assert.equal(options.method, 'POST');
      assert.deepEqual(Object.fromEntries(options.body), { client_id: clientId, client_secret: secret, grant_type: 'client_credentials',
        scope: 'https://vault.azure.net/.default' });
      assert.equal(options.headers.authorization, undefined);
      return Response.json({ token_type: 'Bearer', access_token: bearer });
    }
    assert.equal(url.origin, origin);
    assert.equal(options.method, undefined);
    assert.equal(options.headers.authorization, 'Bearer ' + bearer);
    assert.equal(url.searchParams.get('api-version'), '2025-07-01');
    if (url.pathname === '/certificates') {
      if (url.searchParams.has('$skiptoken')) return Response.json({ value: [] });
      const nextLink = (invalidContinuation ? 'https://other.vault.azure.net' : origin) +
        '/certificates?api-version=2025-07-01&includePending=true&$skiptoken=fixture';
      assert.equal(url.searchParams.get('includePending'), 'true');
      return Response.json({ value: [{ id: origin + '/certificates/checkout' },
        ...(pendingOnly ? [{ id: origin + '/certificates/new-checkout/pending' }] : [])], nextLink });
    }
    if (url.pathname === '/certificates/checkout/pending') {
      if (operationUnavailable) return new Response(null, { status: 503 });
      if (!operation) return new Response(null, { status: 404 });
      return Response.json({ id: origin + '/certificates/' + (mismatchedOperation ? 'other' : 'checkout') + '/pending',
        csr: 'fixture-private-csr', status_details: 'fixture-private-error-description', ...operation });
    }
    if (url.pathname === '/certificates/new-checkout/pending' && pendingOnly) {
      return Response.json({ id: origin + '/certificates/new-checkout/pending', status: 'failed', request_id: 'first-issuance' });
    }
    if (url.pathname === '/certificates/new-checkout/' && pendingOnly) return new Response(null, { status: 404 });
    assert.equal(url.pathname, '/certificates/checkout/');
    if (missing) return new Response(null, { status: 404 });
    const version = active === prior ? firstVersion : currentVersion;
    return Response.json({ id: origin + '/certificates/' + (otherLeaf ? 'other' : 'checkout') + '/' + version,
      cer: active.der, x5t: active.thumbprint, attributes: { enabled },
      sid: origin + '/secrets/checkout/' + version, tags: { private: 'fixture-private-tag' } });
  };
  const target = 'azure-stage';
  const [coordinator, observer, approver] = Array.from({ length: 3 }, () => generateKeyPairSync('ed25519',
    { privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }));
  const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('Key Vault fixture') };
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
      maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey] } };
  const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
  const targets = new Map([[target, scope]]);
  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'aa'.repeat(32), allowedOrigins: origin + ',https://not-a-vault.example' });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true);
  topology.issuerInventory = id => issuers.snapshots(id);
  const owner = { id: 'payments', name: 'Payments' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment API', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100 });
  const policy = hash('Key Vault checkout policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const observe = async certificate => {
    await sleep(5);
    const now = Date.now();
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt: new Date(now).toISOString(),
      identitySha256: certificate.fingerprint, trust: 'accepted', operation: 'passed', detail: 'Fixture checkout completed' },
    observer.privateKey), now);
  };
  const source = () => issuers.state(target)[0];
  const refresh = () => issuers.refresh(target, config.id, fetcher);
  const notifications = () => db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  assert.throws(() => issuers.configure(target, 'admin', { ...config, provider: { ...config.provider, origin: 'https://not-a-vault.example' } }),
    /Azure Key Vault HTTPS origin/);
  issuers.configure(target, 'admin', config);
  await observe(prior);
  await refresh();
  assert.equal(source().coverage, 'current');
  assert.equal(source().inventory.certificates[0].fingerprint, prior.fingerprint);
  assert.ok(calls.some(call => call.includes('$skiptoken=fixture')));
  assert.doesNotMatch(JSON.stringify(source()), /fixture-only-entra-secret|fixture.access.token|fixture-private-tag|\/secrets\//);
  const encrypted = issuers.providers(target)[0].secret;
  assert.ok(!encrypted.includes(secret));

  invalidContinuation = true;
  await assert.rejects(readIssuer(config.provider, secret, fetcher), /invalid certificate continuation/);
  invalidContinuation = false;
  otherLeaf = true;
  await assert.rejects(readIssuer(config.provider, secret, fetcher), /different certificate name/);
  otherLeaf = false;

  const failures = () => notifications().filter(message => message.kind === 'issuer-certificate-key-vault-issuance-failed');
  operation = { status: 'InProgress', request_id: 'a'.repeat(32), cancellation_requested: true };
  await refresh();
  assert.equal(source().inventory.operations[0].status, 'in-progress');
  assert.equal(failures().length, 0);
  operation.status = 'failed';
  mismatchedOperation = true;
  await assert.rejects(readIssuer(config.provider, secret, fetcher), /different certificate operation name/);
  mismatchedOperation = false;
  pendingOnly = true;
  await refresh();
  assert.equal(source().coverage, 'current');
  assert.deepEqual(source().inventory.operations.find(row => row.name === 'new-checkout'),
    { name: 'new-checkout', requestId: 'first-issuance', status: 'failed' });
  assert.equal(source().inventory.certificates.length, 1, 'An issuance without a public leaf remains visible as an operation');
  assert.ok(source().inventory.certificates[0].findings.includes('key-vault-issuance-failed'));
  assert.doesNotMatch(JSON.stringify(source()), /fixture-private-csr|fixture-private-error-description/);
  assert.equal(failures().length, 1);
  assert.equal(failures()[0].fingerprint, prior.fingerprint);
  assert.deepEqual(failures()[0].recipients, [owner.id]);
  await refresh();
  assert.equal(failures().length, 1, 'Repeated reads of the operation do not repeat the alert');
  operationUnavailable = true;
  await refresh();
  assert.equal(source().coverage, 'partial');
  assert.equal(source().inventory.certificates[0].fingerprint, prior.fingerprint);
  assert.equal(source().inventory.certificates[0].azureOperation.status, 'unverified');
  assert.ok(!source().inventory.certificates[0].findings.includes('key-vault-issuance-failed'));
  operationUnavailable = false;
  operation = { status: 'failed', request_id: 'b'.repeat(32) };
  await refresh();
  assert.equal(failures().length, 2, 'A distinct request can alert the same workflow owner again');
  operation.status = 'canceled';
  await refresh();
  assert.equal(failures().length, 2);
  assert.equal(source().inventory.certificates[0].azureOperation.status, 'canceled');
  pendingOnly = false;
  operation.status = 'completed';
  active = successor;
  await refresh();
  assert.deepEqual(source().inventory.certificates.map(item => item.azureVersion), [currentVersion, firstVersion]);
  assert.ok(source().inventory.certificates[1].findings.includes('key-vault-prior-leaf-observed'));
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-key-vault-prior-leaf-observed' &&
    message.fingerprint === prior.fingerprint && message.recipients.includes(owner.id)));
  await observe(successor);
  assert.ok(!source().inventory.certificates[1].findings.includes('key-vault-prior-leaf-observed'));
  enabled = false;
  await refresh();
  const disabled = source().inventory.certificates[0];
  assert.deepEqual(disabled.findings, ['key-vault-certificate-disabled']);
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-key-vault-certificate-disabled' &&
    message.fingerprint === successor.fingerprint && message.recipients.includes(owner.id)));

  operation = null;
  missing = true;
  await refresh();
  assert.equal(source().coverage, 'partial');
  assert.equal(source().inventory.certificates[0].azureUnverified, true);
  missing = false;
  const azure = { ...config.provider.azure, certificates: ['CHECKOUT'] };
  assert.throws(() => issuers.configure(target, 'admin', { ...config, revision: source().revision, token: '',
    provider: { ...config.provider, azure: { ...azure, clientId: tenantId } } }), /provider credential/);
  issuers.configure(target, 'admin', { ...config, revision: source().revision, token: '', provider: { ...config.provider, azure } });
  calls.length = 0;
  await refresh();
  assert.equal(source().inventory.certificates[0].fingerprint, successor.fingerprint);
  assert.equal(calls.length, 3, 'Named scope reads only the chosen certificate and its operation');
  console.log('Verified Key Vault discovery, named scope, credential boundaries, predecessor tracking, disabled versions, and owner-routed per-request issuance failures.');
} finally {
  db.close();
  rmSync(dir, { recursive: true, force: true });
}
