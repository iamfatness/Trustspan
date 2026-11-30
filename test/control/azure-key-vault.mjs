import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { IssuerLifecycle, readIssuer } from '../../src/trust-issuers.mjs';
import { IssuerActions, issuerApproval } from '../../src/trust-issuer-actions.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-key-vault-'));
const db = new DatabaseSync(':memory:');
try {
  const ca = join(dir, 'fixture-ca.pem');
  const caKey = join(dir, 'fixture-ca.key');
  const extensions = join(dir, 'fixture-ext.conf');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-days', '120', '-subj', '/CN=Fixture Key Vault CA', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-out', ca, '-keyout', caKey], { stdio: 'ignore' });
  writeFileSync(extensions, 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:checkout.fixture\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n');
  const leaf = (serial, days = '60') => {
    const file = join(dir, serial + '.pem');
    const csr = join(dir, serial + '.csr');
    execFileSync('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
      '-subj', '/CN=checkout.fixture', '-addext', 'subjectAltName=DNS:checkout.fixture', '-out', csr,
      '-keyout', join(dir, serial + '.key')], { stdio: 'ignore' });
    execFileSync('openssl', ['x509', '-req', '-in', csr, '-CA', ca, '-CAkey', caKey, '-extfile', extensions,
      '-days', days, '-set_serial', serial, '-out', file], { stdio: 'ignore' });
    const cert = new X509Certificate(readFileSync(file));
    return { fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase(), der: cert.raw.toString('base64'),
      pem: cert.toString(), csr: readFileSync(csr, 'utf8').replace(/-----[^-]+-----|\s/g, ''),
      thumbprint: Buffer.from(cert.fingerprint.replaceAll(':', ''), 'hex').toString('base64url') };
  };
  const prior = leaf('1234');
  const successor = leaf('1235');
  const origin = 'https://checkout-fixture.vault.azure.net';
  const tenantId = '11111111-2222-3333-4444-555555555555';
  const clientId = '22222222-3333-4444-5555-666666666666';
  const secret = 'fixture-only-entra-secret';
  const bearer = 'fixture.access.token';
  const writeBearer = 'fixture.action.token';
  const writer = '33333333-4444-5555-6666-777777777777';
  const writerSecret = 'fixture-only-action-secret';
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
  let previousEnabled = true;
  let loseReply = false;
  let writes = 0;
  const renewalVersion = 'c'.repeat(32);
  let renewalLeaf;
  let renewalTag;
  let publishedTag;
  let renewalWrites = 0;
  const externalVersion = 'd'.repeat(32);
  let externalLeaf;
  let mergeWrites = 0;
  const tags = { private: 'fixture-private-tag' };
  const issuancePolicy = { issuer: { name: 'integrated-issuer' }, key_props: { kty: 'EC', crv: 'P-256', reuse_key: false },
    x509_props: { subject: 'CN=checkout.fixture', sans: { dns_names: ['checkout.fixture'] }, validity_months: 3 },
    attributes: { enabled: true } };
  const calls = [];
  const fetcher = async (url, options) => {
    assert.equal(options.redirect, 'error');
    calls.push(url.pathname + url.search);
    if (url.hostname === 'login.microsoftonline.com') {
      assert.equal(url.pathname, '/' + tenantId + '/oauth2/v2.0/token');
      assert.equal(options.method, 'POST');
      const writing = options.body.get('client_id') === writer;
      assert.deepEqual(Object.fromEntries(options.body), { client_id: writing ? writer : clientId,
        client_secret: writing ? writerSecret : secret, grant_type: 'client_credentials',
        scope: 'https://vault.azure.net/.default' });
      assert.equal(options.headers.authorization, undefined);
      return Response.json({ token_type: 'Bearer', access_token: writing ? writeBearer : bearer });
    }
    assert.equal(url.origin, origin);
    if (options.method === 'POST') {
      assert.equal(url.searchParams.get('api-version'), '2025-07-01');
      assert.equal(options.headers.authorization, 'Bearer ' + writeBearer);
      const request = JSON.parse(options.body);
      if (url.pathname === '/certificates/checkout/pending/merge') {
        assert.deepEqual(request, { x5c: [externalLeaf.der], tags: { ...tags, 'trustspan-request': renewalTag } });
        mergeWrites += 1;
        active = externalLeaf;
        publishedTag = renewalTag;
        operation = { status: 'completed', request_id: 'external-issuance', target: origin + '/certificates/checkout/' + externalVersion };
        throw new Error('Fixture lost the certificate merge response');
      }
      assert.equal(url.pathname, '/certificates/checkout/create');
      renewalTag = request.tags['trustspan-request'];
      assert.match(renewalTag, /^[a-f0-9]{64}$/);
      assert.deepEqual(request, { policy: issuancePolicy, tags: { ...tags, 'trustspan-request': renewalTag } });
      renewalWrites += 1;
      operation = { status: 'InProgress', request_id: renewalWrites === 1 ? 'approved-issuance' : 'second-issuance' };
      if (issuancePolicy.issuer.name === 'Unknown') operation = { status: 'InProgress', request_id: 'external-issuance', csr: externalLeaf.csr };
      if (loseReply) return Promise.reject(new Error('Fixture lost the renewal response'));
      return Response.json({ id: origin + '/certificates/checkout/pending', ...operation }, { status: 202 });
    }
    if (options.method === 'PATCH') {
      assert.equal(url.pathname, '/certificates/checkout/' + firstVersion);
      assert.equal(options.headers.authorization, 'Bearer ' + writeBearer);
      assert.deepEqual(JSON.parse(options.body), { attributes: { enabled: false } });
      assert.equal(url.searchParams.get('api-version'), '2025-07-01');
      previousEnabled = false;
      writes += 1;
      if (loseReply) throw new Error('Fixture lost the response after the Key Vault write');
      return Response.json({ id: origin + url.pathname, cer: prior.der, attributes: { enabled: false } });
    }
    assert.equal(options.method, undefined);
    assert.equal(options.headers.authorization, 'Bearer ' + bearer);
    assert.equal(url.searchParams.get('api-version'), '2025-07-01');
    if (url.pathname === '/certificates/checkout/policy') {
      return Response.json({ ...issuancePolicy, id: origin + url.pathname, attributes: { ...issuancePolicy.attributes, created: 1 } });
    }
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
    if (url.pathname === '/certificates/checkout/' + firstVersion) {
      return Response.json({ id: origin + url.pathname, cer: prior.der, attributes: { enabled: previousEnabled } });
    }
    assert.equal(url.pathname, '/certificates/checkout/');
    if (missing) return new Response(null, { status: 404 });
    const version = active === prior ? firstVersion : active === externalLeaf ? externalVersion : active === renewalLeaf ? renewalVersion : currentVersion;
    return Response.json({ id: origin + '/certificates/' + (otherLeaf ? 'other' : 'checkout') + '/' + version,
      cer: active.der, x5t: active.thumbprint, attributes: { enabled },
      sid: origin + '/secrets/checkout/' + version, tags: { ...tags, ...(publishedTag && { 'trustspan-request': publishedTag }) } });
  };
  const target = 'azure-stage';
  const [coordinator, observer, west, approver] = Array.from({ length: 4 }, () => generateKeyPairSync('ed25519',
    { privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }));
  const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('Key Vault fixture') };
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
      maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey, west.publicKey],
      approvalKeys: [approver.publicKey] } };
  const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
  const targets = new Map([[target, scope]]);
  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'aa'.repeat(32), allowedOrigins: origin + ',https://not-a-vault.example' });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true);
  const actions = new IssuerActions(trust, issuers, setup, topology, () => true, fetcher);
  topology.issuerInventory = id => issuers.snapshots(id);
  const owner = { id: 'payments', name: 'Payments' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment API', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100, vantages: { [path.id]: [
      { id: 'east', signer: evidenceKeyId(observer.publicKey) }, { id: 'west', signer: evidenceKeyId(west.publicKey) },
    ] } });
  const policy = hash('Key Vault checkout policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const observe = async (certificate, location) => {
    for (const vantage of location ? [location] : ['east', 'west']) {
      await sleep(5);
      const now = Date.now();
      trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
        workflow: 'checkout', version, path: path.id, policy, lane: 'live', vantage, observedAt: new Date(now).toISOString(),
        identitySha256: certificate.fingerprint, trust: 'accepted', operation: 'passed', detail: 'Fixture checkout completed' },
      vantage === 'east' ? observer.privateKey : west.privateKey), now);
    }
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
  const operator = { id: 'key-vault-operator', role: 'operator' };
  const reviewer = { id: 'reviewer', role: 'approver', approvalKeyId: evidenceKeyId(approver.publicKey) };
  const access = { provider: config.id, providerRevision: source().revision, revision: null,
    configuration: { clientId: writer, issuerCertificate: readFileSync(ca, 'utf8') }, token: writerSecret };
  assert.throws(() => actions.configure(target, 'admin', { ...access, configuration: { ...access.configuration, clientId } }), /separate Key Vault/);
  actions.configure(target, 'admin', access);
  const request = { provider: config.id, fingerprint: prior.fingerprint, action: 'disable-version',
    certificateName: 'checkout', certificateVersion: firstVersion, replacementVersion: currentVersion,
    replacementFingerprint: successor.fingerprint, reason: 'Retire the previous checkout certificate' };
  await assert.rejects(actions.propose(target, operator, { ...request, replacementVersion: 'c'.repeat(32) }),
    /differs from the approved version/);
  await observe(successor, 'east');
  await assert.rejects(actions.propose(target, operator, request), /every affected location/);
  await observe(successor, 'west');
  assert.ok(!source().inventory.certificates[1].findings.includes('key-vault-prior-leaf-observed'));
  const { proposal } = await actions.propose(target, operator, request);
  assert.equal(proposal.replacementVersion, currentVersion);
  assert.deepEqual(proposal.impact.map(row => row.vantage).sort(), ['east', 'west']);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
  const signature = seal(issuerApproval(proposal, new Date().toISOString()), approver.privateKey);
  assert.throws(() => actions.approve(target, proposal.id, { ...reviewer, id: operator.id }, signature), /independent/);
  actions.approve(target, proposal.id, reviewer, signature);
  active = prior;
  await assert.rejects(actions.execute(target, proposal.id, operator), /enabled current Key Vault replacement/);
  active = successor;
  await observe(prior, 'west');
  await assert.rejects(actions.execute(target, proposal.id, operator), /every affected location/);
  assert.equal(writes, 0);
  await observe(successor, 'west');
  loseReply = true;
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'provider-applied');
  const providerObserved = actions.report(target, proposal.id);
  const verify = report => verifyTrustExport(report.evidence, 'issuer-action-report', scope);
  assert.equal(verify(providerObserved).client, 'unverified');
  await observe(successor, 'east');
  assert.equal(verify(actions.report(target, proposal.id)).client, 'unverified');
  await observe(successor, 'west');
  const clientVerified = actions.report(target, proposal.id);
  assert.equal(verify(clientVerified).client, 'verified');
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'provider-applied');
  assert.equal(writes, 1);
  assert.doesNotMatch(JSON.stringify(clientVerified), /fixture-only|fixture\.(access|action)|fixture-private|\/secrets\//);
  await refresh();
  assert.equal(source().inventory.certificates.find(row => row.azureVersion === firstVersion).providerStatus, 'disabled');
  if (process.env.TRUSTSPAN_KEY_VAULT_RETIREMENT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_KEY_VAULT_RETIREMENT_EVIDENCE, JSON.stringify({
    source: 'Simulated Azure Key Vault with signed checkout checks at two locations',
    verification, providerObserved: providerObserved.evidence, clientVerified: clientVerified.evidence,
  }, null, 2) + '\n');

  const renewable = { provider: config.id, fingerprint: successor.fingerprint, action: 'renew', certificateName: 'checkout',
    certificateVersion: currentVersion, reason: 'Renew the checkout certificate using its integrated issuer' };
  await assert.rejects(actions.propose(target, operator, { ...renewable, certificateVersion: firstVersion }), /enabled current Key Vault version/);
  operation.status = 'inProgress';
  await assert.rejects(actions.propose(target, operator, renewable), /operation is pending/);
  operation.status = 'completed';
  const { proposal: renewal } = await actions.propose(target, operator, renewable);
  assert.equal(renewal.azureRenewal.issuer, issuancePolicy.issuer.name);
  assert.equal(renewal.azureRenewal.policySha256, hash(issuancePolicy));
  await assert.rejects(actions.execute(target, renewal.id, operator), /Independent approval/);
  actions.approve(target, renewal.id, reviewer, seal(issuerApproval(renewal, new Date().toISOString()), approver.privateKey));
  issuancePolicy.x509_props.validity_months = 4;
  await assert.rejects(actions.execute(target, renewal.id, operator), /policy, tags or operation changed/);
  issuancePolicy.x509_props.validity_months = 3;
  assert.equal(renewalWrites, 0);
  assert.equal((await actions.execute(target, renewal.id, operator)).status, 'uncertain');
  assert.equal(renewalTag, renewal.id);
  await assert.rejects(actions.reconcile(target, renewal.id, operator, null), /Awaiting completion/);
  renewalLeaf = leaf('0x1236', '80');
  active = renewalLeaf;
  operation = { status: 'completed', request_id: 'approved-issuance', target: origin + '/certificates/checkout/' + renewalVersion };
  await assert.rejects(actions.reconcile(target, renewal.id, operator, null), /has not returned the current version/);
  publishedTag = renewalTag;
  assert.equal((await actions.reconcile(target, renewal.id, operator, null)).status, 'provider-applied');
  const renewalIssued = actions.report(target, renewal.id);
  assert.equal(renewalIssued.providerResult.certificateVersion, renewalVersion);
  assert.equal(verify(renewalIssued).client, 'unverified');
  await observe(renewalLeaf, 'east');
  assert.equal(verify(actions.report(target, renewal.id)).client, 'unverified');
  await observe(renewalLeaf, 'west');
  const renewalVerified = actions.report(target, renewal.id);
  assert.equal(verify(renewalVerified).client, 'verified');
  assert.equal((await actions.execute(target, renewal.id, operator)).status, 'provider-applied');
  assert.equal(renewalWrites, 1);
  assert.doesNotMatch(JSON.stringify(renewalVerified), /fixture-only|fixture\.(access|action)|fixture-private|\/secrets\//);
  if (process.env.TRUSTSPAN_KEY_VAULT_RENEWAL_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_KEY_VAULT_RENEWAL_EVIDENCE, JSON.stringify({
    source: 'Simulated Azure Key Vault with signed checkout checks at two locations',
    verification, providerObserved: renewalIssued.evidence, clientVerified: renewalVerified.evidence,
  }, null, 2) + '\n');
  loseReply = false;
  const { proposal: retry } = await actions.propose(target, operator, { ...renewable, certificateVersion: renewalVersion,
    fingerprint: renewalLeaf.fingerprint, reason: 'Check explicit rejection of a new authorized renewal' });
  actions.approve(target, retry.id, reviewer, seal(issuerApproval(retry, new Date().toISOString()), approver.privateKey));
  assert.equal((await actions.execute(target, retry.id, operator)).status, 'provider-pending');
  operation = { status: 'failed', request_id: 'unrelated-issuance' };
  await assert.rejects(actions.reconcile(target, retry.id, operator, null), /Awaiting completion/);
  operation.request_id = 'second-issuance';
  assert.equal((await actions.reconcile(target, retry.id, operator, null)).status, 'provider-rejected');
  assert.equal(verify(actions.report(target, retry.id)).issuer, 'provider-rejected');
  assert.equal(renewalWrites, 2);
  externalLeaf = leaf('0x1237', '100');
  issuancePolicy.issuer.name = 'Unknown';
  issuancePolicy.x509_props.validity_months = 4;
  const externalRequest = { ...renewable, certificateVersion: renewalVersion, fingerprint: renewalLeaf.fingerprint,
    reason: 'Renew checkout through the external certificate authority' };
  issuancePolicy.key_props.reuse_key = true;
  await assert.rejects(actions.propose(target, operator, externalRequest), /Disable reuse/);
  issuancePolicy.key_props.reuse_key = false;
  const { proposal: external } = await actions.propose(target, operator, externalRequest);
  const firstApproval = seal(issuerApproval(external, new Date().toISOString()), approver.privateKey);
  actions.approve(target, external.id, reviewer, firstApproval);
  assert.equal((await actions.execute(target, external.id, operator)).status, 'provider-pending');
  await assert.rejects(actions.azureCsr(target, external.id, reviewer), /Only the requesting operator/);
  assert.equal((await actions.azureCsr(target, external.id, operator)).csr.replace(/-----[^-]+-----|\s/g, ''), externalLeaf.csr);
  assert.ok(!JSON.stringify(actions.list(target)).includes(externalLeaf.csr));
  await assert.rejects(actions.prepareAzureMerge(target, external.id, operator, prior.pem));
  const wrongKey = leaf('0x1238', '100');
  await assert.rejects(actions.prepareAzureMerge(target, external.id, operator, wrongKey.pem), /does not match the pending Key Vault CSR/);
  const prepared = await actions.prepareAzureMerge(target, external.id, operator, externalLeaf.pem);
  assert.equal(prepared.mergeProposal.fingerprint, externalLeaf.fingerprint);
  await assert.rejects(actions.executeAzureMerge(target, external.id, operator), /Independent approval/);
  assert.throws(() => actions.approve(target, external.id, reviewer, firstApproval), /another issuer action/);
  actions.approve(target, external.id, reviewer, seal(issuerApproval(prepared.mergeProposal, new Date().toISOString()), approver.privateKey));
  operation.request_id = 'different-pending-request';
  await assert.rejects(actions.executeAzureMerge(target, external.id, operator), /no longer has the approved pending request/);
  operation.request_id = 'external-issuance';
  assert.equal((await actions.executeAzureMerge(target, external.id, operator)).status, 'uncertain');
  assert.equal((await actions.executeAzureMerge(target, external.id, operator)).status, 'uncertain');
  assert.equal(mergeWrites, 1);
  assert.equal((await actions.reconcile(target, external.id, operator, null)).status, 'provider-applied');
  const externalIssued = actions.report(target, external.id);
  assert.equal(verify(externalIssued).client, 'unverified');
  await observe(externalLeaf, 'east');
  assert.equal(verify(actions.report(target, external.id)).client, 'unverified');
  await observe(externalLeaf, 'west');
  const externalVerified = actions.report(target, external.id);
  assert.equal(verify(externalVerified).client, 'verified');
  const { evidence: _, mergeApproval: omitted, ...unsigned } = externalVerified;
  assert.throws(() => verifyTrustExport(seal(unsigned, coordinator.privateKey), 'issuer-action-report', scope));
  if (process.env.TRUSTSPAN_KEY_VAULT_EXTERNAL_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_KEY_VAULT_EXTERNAL_EVIDENCE, JSON.stringify({
    source: 'Simulated Azure Key Vault and external CA with signed checkout checks at two locations',
    verification, providerObserved: externalIssued.evidence, clientVerified: externalVerified.evidence,
  }, null, 2) + '\n');
  active = successor;
  publishedTag = undefined;
  operation = { status: 'completed', request_id: 'b'.repeat(32) };
  await observe(successor);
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
  console.log('Verified scoped Key Vault version disable, independent approval, read-back without replay, and signed replacement evidence.');
  console.log('Verified Key Vault renewal, policy drift checks, approval, correlated issuance, and two-location signed client evidence.');
  console.log('Verified external CA renewal, scoped CSR retrieval, independent merge approval, exact read-back and signed client recovery.');
} finally {
  db.close();
  rmSync(dir, { recursive: true, force: true });
}
