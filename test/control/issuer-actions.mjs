import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as targetEnrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { IssuerActions, issuerApproval } from '../../src/trust-issuer-actions.mjs';
import { CertificateRenewals, renewalRoutingDigest } from '../../src/trust-certificate-renewals.mjs';
import { digiCrlEvidence } from '../../src/trust-digicert-actions.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-issuer-actions-'));
const path = file => join(directory, file);
const write = (file, body) => { writeFileSync(path(file), body); return path(file); };
const read = file => readFileSync(path(file), 'utf8');
const openssl = (...args) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore' });
const caDate = time => new Date(time).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z').replace('T', '');
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, probeKey, reviewer, otherReviewer] = Array.from({ length: 4 }, key);
const manifest = { schemaVersion: 1, targetId: 'issuer-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('fixture issuer') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: targetEnrollment(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [reviewer.publicKey, otherReviewer.publicKey], evidenceKeys: [probeKey.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, targets);
const origin = 'https://vault.fixture.invalid';
const digiOrigin = 'https://certcentral.fixture.invalid';
const crlOrigin = 'https://crl.fixture.invalid';
const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64), allowedOrigins: [origin, digiOrigin, crlOrigin].join(',') });
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const lifecycle = new IssuerLifecycle(trust, setup, target => topology.map(target), () => true);
topology.issuerInventory = target => lifecycle.snapshots(target);
const operator = { id: 'checkout-operator', role: 'operator' };
const approver = { id: 'checkout-reviewer', role: 'approver', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
const oldSerial = '10:00';
const newSerial = '10:01';
const firstSerial = '10:04';
const issuerId = 'daa15144-a172-4327-8aae-4a8fb496de29';
const records = new Map();
let signCalls = 0;
let initialCalls = 0;
let roleChanged = false;
let rejectInitial = false;
let revokeCalls = 0;
const requests = [];
let primary = 501;
let division = 41;
let crlFile = 'issuer.crl.pem';
let issueCalls = 0;
let retireCalls = 0;
let firstDigiWrites = 0;
let firstDigiStatus = 'needs_approval';
let firstDigiOrder;
let firstDigiLookup = 0;
let firstDigiDuplicates = false;
let firstDigiValidation = true;
const digiLeaves = new Map([[501, 'digi-prior'], [502, 'digi-next']]);
const order = () => ({ id: 73, container: { id: division }, product: { type: 'ssl_certificate' }, status: 'issued',
  certificate: { id: primary, server_platform: { id: 2 } }, order_valid_till: new Date(Date.now() + 2 * 86400000).toISOString().slice(0, 10),
  reissues_count: primary === 501 ? 0 : 1, requests });
const digiFetcher = (url, request) => {
  const token = request.headers['x-dc-devkey'];
  const endpoint = url.pathname.replace(/^\/services\/v2/, '');
  if (endpoint === '/order/certificate/ssl_plus') {
    assert.equal(token, 'fixture-digi-write');
    const body = JSON.parse(request.body);
    const reference = body.alternative_order_id;
    assert.match(reference, /^[a-f0-9]{64}$/);
    assert.deepEqual(body, { certificate: { common_name: 'initial.example.test', csr: read('initial.csr').replace(/[\r\n]+/g, ''),
      signature_hash: 'sha256', cert_validity: { days: 90 } }, organization: { id: 610 }, container: { id: 41 },
    order_validity: { years: 1 }, payment_method: 'balance', skip_approval: false, alternative_order_id: reference,
    comments: 'Trustspan issuer action ' + reference });
    firstDigiWrites++;
    firstDigiOrder = { id: 74, alternative_order_id: reference, date_created: new Date().toISOString(), is_renewal: false,
      order_validity: { years: 1 }, payment_method: 'balance', organization: { id: 610 }, product: { name_id: 'ssl_plus', type: 'ssl_certificate' },
      certificate: { common_name: 'initial.example.test', dns_names: [], id: 512, serial_number: '1004' } };
    throw new Error('CertCentral created the first order but the response was lost');
  }
  if (request.body) {
    assert.equal(token, 'fixture-digi-write');
    const body = JSON.parse(request.body);
    assert.equal(body.skip_approval, false);
    const reissue = request.method === 'POST';
    if (reissue) {
      assert.equal(endpoint, '/order/certificate/73/reissue');
      assert.deepEqual(body.certificate, { common_name: 'localhost', dns_names: [],
        csr: read('digi-next.csr').replace(/[\r\n]+/g, ''), server_platform: { id: 2 } });
      issueCalls++;
    } else {
      assert.equal(request.method, 'PUT');
      assert.equal(endpoint, '/certificate/501/revoke');
      assert.equal(primary, 502);
      retireCalls++;
    }
    const entry = { id: 901 + requests.length, order: { id: 73, container: { id: 41 } }, type: reissue ? 'reissue' : 'revoke',
      status: 'pending', date: new Date().toISOString(), comments: reissue ? body.comments : body.comment, user: { email: 'private@fixture.invalid' } };
    assert.match(entry.comments, /^Trustspan issuer action [a-f0-9]{64}$/);
    requests.push(entry);
    if (!reissue && retireCalls === 2) throw new Error('Fixture drops the revocation request response');
    return Response.json(reissue ? { id: 73, requests: [{ id: entry.id }] } : entry);
  }
  assert.equal(token, 'fixture-digi-read');
  if (endpoint === '/domain/161') {
    assert.equal(url.searchParams.get('include_validation'), 'true');
    return Response.json({ id: 161, name: 'initial.example.test', is_active: true, organization: { id: 610 },
      container: { id: division, is_active: true }, validations: [{ type: 'ov', status: firstDigiValidation ? 'active' : 'pending' }] });
  }
  if (endpoint === '/organization/610/validation') return Response.json({ validations: [
    { type: 'ov', status: 'active', validated_until: new Date(Date.now() + 86400000).toISOString() },
  ] });
  if (endpoint.startsWith('/order/alternate/')) {
    assert.equal(endpoint, '/order/alternate/' + firstDigiOrder.alternative_order_id);
    const match = { order_id: 74, certificate_id: 512, status: firstDigiStatus };
    const orders = firstDigiLookup++ === 0 ? [] : firstDigiDuplicates ? [match, { ...match, order_id: 75 }] : [match];
    return Response.json({ orders, page: { total: orders.length } });
  }
  if (endpoint === '/order/certificate/74') return Response.json({ ...firstDigiOrder, status: firstDigiStatus, container: { id: division } });
  if (endpoint === '/certificate/512/download/format/pem_nointermediate') return new Response(read('initial.pem'));
  if (endpoint === '/order/certificate') return Response.json({ orders: [order()], page: { total: 1 } });
  if (endpoint === '/order/certificate/73') return Response.json(order());
  // CertCentral history contains the reissue. The original is retained by Trustspan's signed action record.
  if (endpoint === '/order/certificate/73/reissue') return Response.json({ certificates: [{ id: 502, status: 'issued' }] });
  if (endpoint.startsWith('/request/')) return Response.json(requests.find(item => item.id === Number(endpoint.split('/').at(-1))));
  const leaf = digiLeaves.get(Number(endpoint.split('/')[2]));
  assert.equal(endpoint, '/certificate/' + (leaf === 'digi-prior' ? 501 : 502) + '/download/format/pem_nointermediate');
  return new Response(read(leaf + '.pem'));
};
const fetcher = async (url, request) => {
  assert.equal(request.redirect, 'error');
  if (url.origin === crlOrigin) {
    assert.deepEqual(request.headers, { accept: 'application/pkix-crl' });
    assert.equal(url.pathname, '/checkout.crl');
    return new Response(readFileSync(path(crlFile)));
  }
  if (url.origin === digiOrigin) return digiFetcher(url, request);
  assert.equal(url.origin, origin);
  const token = request.headers['x-vault-token'];
  const endpoint = decodeURIComponent(url.pathname);
  if (endpoint === '/v1/checkout-pki/certs') {
    assert.equal(token, 'fixture-inventory');
    return Response.json({ data: { keys: [...records.keys()] } });
  }
  if (endpoint.startsWith('/v1/checkout-pki/cert/')) {
    assert.equal(token, 'fixture-inventory');
    const cert = records.get(endpoint.split('/').at(-1));
    return cert ? Response.json({ data: cert }) : new Response(null, { status: 404 });
  }
  if (endpoint === '/v1/checkout-pki/issuer/' + issuerId + '/json') {
    assert.equal(token, 'fixture-inventory');
    return Response.json({ data: { certificate: read('ca.pem'), issuer_id: issuerId } });
  }
  if (endpoint === '/v1/checkout-pki/roles/checkout-tls') {
    assert.equal(token, 'fixture-inventory');
    return Response.json({ data: { no_store: false, server_flag: true, client_flag: false,
      code_signing_flag: false, email_protection_flag: false, ttl: roleChanged ? 3600 : 90000 } });
  }
  assert.equal(token, 'fixture-actions');
  assert.equal(request.method, 'POST');
  const input = JSON.parse(request.body);
  if (endpoint === '/v1/checkout-pki/issuer/' + issuerId + '/sign/checkout-tls') {
    assert.equal(input.csr, read('initial.csr'));
    assert.equal(input.common_name, 'initial.example.test');
    assert.equal(input.alt_names, 'initial.example.test');
    assert.equal(input.ttl, '25h');
    if (rejectInitial) return Response.json({ errors: ['The fixture declined issuance'] }, { status: 400 });
    initialCalls++;
    records.set(firstSerial, { certificate: read('initial.pem'), revocation_time: 0 });
    throw new Error('Fixture drops the response after Vault issues the leaf');
  }
  if (endpoint === '/v1/checkout-pki/sign/checkout-tls') {
    signCalls++;
    assert.equal(input.csr, read('successor.csr'));
    assert.equal(input.common_name, 'localhost');
    assert.equal(input.alt_names, 'localhost');
    assert.equal(input.ttl, '25h');
    records.set(newSerial, { certificate: read('successor.pem'), revocation_time: 0 });
    return Response.json({ data: { serial_number: newSerial, certificate: read('successor.pem') } });
  }
  assert.equal(endpoint, '/v1/checkout-pki/revoke');
  assert.deepEqual(input, { serial_number: oldSerial });
  revokeCalls++;
  records.get(oldSerial).revocation_time = Math.floor(Date.now() / 1000);
  openssl('ca', '-config', 'ca.cnf', '-revoke', 'prior.pem', '-batch');
  openssl('ca', '-config', 'ca.cnf', '-gencrl', '-out', 'issuer.crl.pem', '-batch');
  throw new Error('Fixture drops the response after applying revocation');
};
const actions = new IssuerActions(trust, lifecycle, setup, topology, () => true, fetcher);
const renewals = new CertificateRenewals(trust, lifecycle, actions, setup, () => true);
trust.certificateRenewals = renewals;
const servers = [];

try {
  mkdirSync(path('newcerts'));
  write('serial', '1000\n');
  write('index.txt', '');
  write('ca.cnf', `[ca]
default_ca = fixture
[fixture]
dir = .
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.pem
private_key = $dir/ca.key
serial = $dir/serial
default_md = sha256
default_days = 1
default_crl_days = 2
policy = subject_policy
copy_extensions = copy
x509_extensions = leaf
unique_subject = no
[subject_policy]
commonName = supplied
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
`);
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '3',
    '-subj', '/CN=Fixture Issuer', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', 'ca.key', '-out', 'ca.pem');
  for (const [name, san] of [['prior', 'localhost'], ['successor', 'localhost'], ['broader', 'localhost,DNS:unapproved.example'],
    ['digi-prior', 'localhost'], ['digi-next', 'localhost']]) {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:' + san, '-keyout', name + '.key', '-out', name + '.csr');
    if (name !== 'broader') {
      const now = Date.now();
      const validity = ['prior', 'digi-prior'].includes(name) ?
        ['-startdate', caDate(now - 7 * 86400000), '-enddate', caDate(now + 23 * 3600000)] : [];
      openssl('ca', '-batch', '-config', 'ca.cnf', '-in', name + '.csr', '-out', name + '.pem', '-notext', ...validity);
    }
  }
  const priorFingerprint = digest(new X509Certificate(read('prior.pem')).raw);
  for (const name of ['initial', 'competing']) {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=initial.example.test',
      '-addext', 'subjectAltName=DNS:initial.example.test', '-keyout', name + '.key', '-out', name + '.csr');
    if (name === 'initial') openssl('ca', '-batch', '-config', 'ca.cnf', '-in', name + '.csr', '-out', name + '.pem', '-notext');
  }
  const successorFingerprint = digest(new X509Certificate(read('successor.pem')).raw);
  records.set(oldSerial, { certificate: read('prior.pem'), revocation_time: 0 });
  lifecycle.configure(target, 'admin', { id: 'vault', revision: null, token: 'fixture-inventory', provider: {
    kind: 'vault-pki', label: 'Checkout Vault', origin, scope: 'checkout-pki', namespace: '', intervalMinutes: 5, renewalDays: 10,
  } });
  const provider = lifecycle.snapshots(target)[0];
  const access = { provider: 'vault', providerRevision: provider.revision, revision: null, token: 'fixture-actions',
    configuration: { role: 'checkout-tls', ttlHours: 25, issuerCertificate: read('ca.pem'), allowRevoke: true,
      initialIssue: { issuerId, names: ['initial.example.test'] } } };
  assert.throws(() => actions.configure(target, 'admin', { ...access, token: 'fixture-inventory' }), /separate inventory/);
  actions.configure(target, 'admin', access);
  await lifecycle.refresh(target, 'vault', fetcher);
  const initial = { provider: 'vault', action: 'issue', reason: 'Enroll a new TLS hostname in Vault', csr: read('initial.csr') };
  await assert.rejects(actions.propose(target, operator, { ...initial, csr: read('broader.csr') }), /outside initial Vault enrollment/);
  const approveInitial = row => actions.approve(target, row.proposal.id, approver,
    seal(issuerApproval(row.proposal, new Date().toISOString()), reviewer.privateKey));
  const declined = await actions.propose(target, operator, { ...initial, reason: 'Request a first certificate with rejected inputs' });
  approveInitial(declined);
  rejectInitial = true;
  assert.equal((await actions.execute(target, declined.proposal.id, operator)).status, 'provider-rejected');
  rejectInitial = false;
  const issue = await actions.propose(target, operator, initial);
  const competing = await actions.propose(target, operator, { ...initial, csr: read('competing.csr') });
  await assert.rejects(actions.execute(target, issue.proposal.id, operator), /Independent approval/);
  approveInitial(issue);
  approveInitial(competing);
  roleChanged = true;
  await assert.rejects(actions.execute(target, issue.proposal.id, operator), /role changed after approval/);
  roleChanged = false;
  assert.equal((await actions.execute(target, issue.proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, issue.proposal.id, operator)).status, 'uncertain');
  await assert.rejects(actions.execute(target, competing.proposal.id, operator), /existing initial issuance/);
  await assert.rejects(actions.reconcile(target, issue.proposal.id, operator, oldSerial), /different CSR key/);
  const initiallyIssued = await actions.reconcile(target, issue.proposal.id, operator, firstSerial);
  assert.equal(initiallyIssued.status, 'provider-applied');
  assert.equal(initiallyIssued.providerResult.fingerprint, digest(new X509Certificate(read('initial.pem')).raw));
  assert.equal(initialCalls, 1);
  await assert.rejects(actions.propose(target, operator, { ...initial, csr: read('competing.csr') }), /existing initial issuance/);
  const issueReport = actions.report(target, issue.proposal.id);
  assert.equal(verifyTrustExport(issueReport.evidence, 'issuer-action-report', scope).issuer, 'provider-applied');
  const invalidIssue = { ...issueReport, providerResult: { ...issueReport.providerResult, certificate: read('prior.pem') } };
  delete invalidIssue.evidence;
  assert.throws(() => verifyTrustExport(seal(invalidIssue, coordinator.privateKey), 'issuer-action-report', scope));

  const from = { id: 'entry:checkout', name: 'Customer' };
  const group = { id: 'payments', name: 'Payments support' };
  const to = { id: 'checkout', name: 'Checkout gateway', ci: { id: 'checkout', owner: group, support: group } };
  const edge = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [edge] }], unmatched: [] });
  const workflow = trust.confirm(target, 'checkout', operator.id, { snapshot: hash(trust.snapshot(target)), requiredPaths: [edge.id],
    successCriterion: 'Authorize checkout', maxAgeSeconds: 120 });
  const policy = hash('issuer replacement policy');
  trust.monitor(target, workflow.id, operator.id, { version: workflow.version, policy });
  let successorResponse = 'checkout passed';
  for (const name of ['prior', 'successor', 'digi-prior', 'digi-next']) {
    const server = createServer({ cert: read(name + '.pem'), key: read(name + '.key') },
      (_, res) => res.end(name === 'successor' ? successorResponse : 'checkout passed'));
    servers.push(server);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
  }
  const checkoutProbe = (server, options = {}) => runTrustProbe({
    targetSha256: scope.selected.targetSha256, signingKeyFile: write('probe.pem', probeKey.privateKey), workflow: workflow.id, version: workflow.version,
    path: edge.id, policy, lane: 'live', url: 'https://localhost:' + server.address().port + '/', caFile: path('ca.pem'),
    expectedStatus: 200, expectedBodySha256: digest('checkout passed'), disallowedIdentities: [], ...options,
  });
  const probe = async (server, options) => trust.observe(target, workflow.id, await checkoutProbe(server, options));
  await probe(servers[0]);
  const baseline = trust.view(target).workflows[0].health.paths[0];
  assert.equal(baseline.status, 'healthy', baseline.detail);
  assert.equal(baseline.identitySha256, priorFingerprint);
  const renew = { provider: 'vault', fingerprint: priorFingerprint, action: 'renew', reason: 'Rotate the checkout leaf without exporting the key', csr: read('successor.csr') };
  await assert.rejects(actions.propose(target, operator, { ...renew, csr: read('broader.csr') }), /cannot change the certificate subject or DNS/);
  const scheduled = { lineage: 'checkout-gateway', provider: 'vault', fingerprint: priorFingerprint, leadHours: 2, escalationHours: 1,
    maximumReplacementLifetimeHours: 24, revision: null };
  assert.throws(() => renewals.configure(target, operator, { ...scheduled, maximumReplacementLifetimeHours: 0 }),
    /positive whole-hour replacement lifetime limit/);
  const future = renewals.configure(target, operator, scheduled);
  assert.equal(renewals.view(target).jobs.length, 0);
  const renewalPolicy = renewals.configure(target, operator, { ...scheduled, leadHours: 26, escalationHours: 25, revision: future.revision });
  assert.equal(renewals.view(target).jobs.length, 1);
  const renewalNotices = () => db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.lineage')=?")
    .all(scheduled.lineage).map(row => JSON.parse(row.document));
  const restarted = new CertificateRenewals(trust, lifecycle, actions, setup, () => true);
  new CertificateRenewals(trust, lifecycle, actions, setup, () => false).tick([target]);
  assert.equal(renewalNotices().length, 0);
  restarted.tick([target], Date.now() + 35_000);
  const [job] = restarted.view(target).jobs;
  assert.equal(job.escalation, 'urgent');
  assert.equal(job.status, 'awaiting-csr');
  assert.equal(restarted.view(target).jobs.length, 1);
  renewals.tick([target], Date.now() + 70_000);
  assert.equal(renewalNotices().length, 1);
  const [originalNotice] = renewalNotices();
  const { routingSha256, ...legacyEvent } = originalNotice;
  assert.equal(routingSha256, renewalRoutingDigest(originalNotice.findings));
  const urgentNotice = { ...legacyEvent,
    id: hash({ scope: scope.selected.targetSha256, job: job.id, workflow: workflow.id, kind: originalNotice.kind }),
    findings: originalNotice.findings.map(({ path: unusedPath, ...finding }) => finding) };
  db.prepare('UPDATE trust_notifications SET id=?,document=? WHERE id=?').run(urgentNotice.id, JSON.stringify(urgentNotice), originalNotice.id);
  new CertificateRenewals(trust, lifecycle, actions, setup, () => true).tick([target], Date.now() + 70_001);
  assert.equal(renewalNotices().length, 1, 'An archived notice for the same owners must retain its ID');
  assert.equal(urgentNotice.kind, 'certificate-renewal-urgent');
  assert.equal(urgentNotice.workflow, workflow.id);
  assert.deepEqual(urgentNotice.recipients, [group.id]);
  assert.equal(urgentNotice.findings[0].status, 'awaiting-csr');
  assert.match(urgentNotice.findings[0].detail, /Attach the destination CSR/);
  const delivered = [];
  const incidentDeliveries = [];
  const incidentNoticeId = hash('incident-independent-of-renewal');
  const nextGroup = { id: 'different-team', name: 'Different support' };
  const nextCheckout = { ...to, ci: { ...to.ci, support: nextGroup } };
  const discoverCheckout = next => trust.discover(target, {
    workflows: [{ id: 'checkout', name: 'Checkout', entry: next, edges: [{ ...edge, to: next }] }], unmatched: [],
  });
  const originalOwnerHealth = trust.healthReport(target, workflow.id);
  const routes = { routes: [
    { id: 'payments', type: 'webhook', group: group.id, url: 'https://notifications.fixture.invalid/payments' },
    { id: 'unrelated', type: 'webhook', group: 'different-team', url: 'https://notifications.fixture.invalid/other' },
  ] };
  const notifyFixture = async (url, request) => {
    const event = JSON.parse(request.body);
    const status = event.id === urgentNotice.id ? 503 : 204;
    if (event.renewalJob === job.id) delivered.push({ event, path: url.pathname, deliveryId: request.headers['idempotency-key'], status });
    if (event.id === incidentNoticeId) incidentDeliveries.push(url.pathname);
    return new Response(null, { status });
  };
  const firstAttemptAt = Date.now() + 70_100;
  await trust.deliver(target, routes, notifyFixture, firstAttemptAt);
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].path, '/payments');
  assert.equal(delivered[0].status, 503);
  const incidentAt = firstAttemptAt + 1;
  db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
    .run(incidentNoticeId, scope.selected.targetSha256, incidentAt, JSON.stringify({
      id: incidentNoticeId, kind: 'trust-incident-opened', target, workflow: workflow.id, name: 'Checkout',
      at: new Date(incidentAt).toISOString(), recipients: [group.id], findings: [],
    }));
  await trust.deliver(target, routes, notifyFixture, incidentAt);
  assert.deepEqual(incidentDeliveries, ['/payments'], 'A pending renewal retry must not delay an incident for the same workflow');

  discoverCheckout(nextCheckout);
  const currentOwnerHealth = trust.healthReport(target, workflow.id);
  const retryAt = firstAttemptAt + 31_000;
  await trust.deliver(target, routes, notifyFixture, retryAt);
  assert.equal(delivered.length, 1, 'The old support group must not receive a retry after reassignment');
  const queued = id => db.prepare('SELECT attempts,sent_at,document FROM trust_notifications WHERE id=?').get(id);
  const held = queued(urgentNotice.id);
  assert.equal(held.attempts, 1);
  assert.equal(held.sent_at, null);
  const originalHold = JSON.parse(held.document).deliveryHold;
  assert.equal(originalHold.reason, 'ownership-changed');

  const reassignedScheduler = new CertificateRenewals(trust, lifecycle, actions, setup, () => true);
  reassignedScheduler.tick([target], retryAt);
  const redirected = renewalNotices().find(item => item.recipients.includes(nextGroup.id));
  assert.equal(redirected.kind, urgentNotice.kind);
  assert.deepEqual(redirected.recipients, [nextGroup.id]);
  assert.notEqual(redirected.id, urgentNotice.id);
  await trust.deliver(target, routes, notifyFixture, retryAt);
  assert.equal(delivered.length, 2);
  assert.equal(delivered[1].path, '/other');
  assert.equal(delivered[1].event.id, redirected.id);
  assert.equal(delivered[1].status, 204);
  assert.ok(queued(redirected.id).sent_at);
  reassignedScheduler.tick([target], retryAt + 31_000);
  await trust.deliver(target, routes, notifyFixture, retryAt + 31_000);
  assert.equal(delivered.length, 2, 'A restart or later tick must not send another alert to the same routing');

  // Restore the enrolled owners before the issuer approval and replacement checks.
  discoverCheckout(to);
  assert.equal(signCalls, 0);
  await assert.rejects(restarted.propose(target, { ...operator, id: 'another-operator' }, job.id, { csr: renew.csr }), /enrolled owner/);
  db.exec("CREATE TEMP TRIGGER fail_renewal_link BEFORE UPDATE ON trust_certificate_renewal_jobs " +
    "BEGIN SELECT RAISE(ABORT, 'fixture renewal link write failed'); END");
  try {
    await assert.rejects(restarted.propose(target, operator, job.id, { csr: renew.csr }), /fixture renewal link write failed/);
  } finally {
    db.exec('DROP TRIGGER fail_renewal_link');
  }
  assert.equal(restarted.view(target).jobs[0].actionId, null);
  assert.ok(!actions.list(target).some(row => row.proposal.action === 'renew' && row.proposal.fingerprint === priorFingerprint),
    'A failed job write must roll back its issuer request');
  const requestsForJob = await Promise.allSettled([restarted, renewals].map(scheduler =>
    scheduler.propose(target, operator, job.id, { csr: renew.csr })));
  assert.equal(requestsForJob.filter(result => result.status === 'fulfilled').length, 1);
  assert.match(requestsForJob.find(result => result.status === 'rejected').reason.message, /already has an issuer request/);
  const requested = requestsForJob.find(result => result.status === 'fulfilled').value;
  assert.equal(restarted.view(target).jobs[0].status, 'pending');
  assert.equal(restarted.view(target).jobs[0].actionId, requested.proposal.id);
  await assert.rejects(restarted.propose(target, operator, job.id, { csr: renew.csr }), /already has an issuer request/);
  const signed = record => seal(issuerApproval(record.proposal, new Date().toISOString()), reviewer.privateKey);
  await assert.rejects(actions.execute(target, requested.proposal.id, operator), /Independent approval/);
  assert.throws(() => actions.approve(target, requested.proposal.id, { ...approver, approvalKeyId: evidenceKeyId(otherReviewer.publicKey) },
    signed(requested)), /another approver/);
  const approval = execFileSync(process.execPath, ['src/trust-issuer-approve.mjs',
    write('renewal-proposal.json', JSON.stringify(requested.proposal)), write('reviewer.pem', reviewer.privateKey)], { encoding: 'utf8' });
  actions.approve(target, requested.proposal.id, approver, JSON.parse(approval));
  discoverCheckout(nextCheckout);
  await assert.rejects(actions.execute(target, requested.proposal.id, operator), /impacted workflow scope changed/i);
  assert.equal(signCalls, 0);
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [edge] }], unmatched: [] });
  const outcomes = await Promise.all([actions.execute(target, requested.proposal.id, operator), actions.execute(target, requested.proposal.id, operator)]);
  assert.equal(signCalls, 1);
  assert.ok(outcomes.some(item => item.status === 'provider-applied'));
  const priorDeploy = actions.report(target, requested.proposal.id);
  assert.equal(priorDeploy.client, 'unverified');
  const noProbeReview = verifyTrustExport(renewals.progress(target, job.id), 'certificate-renewal-progress', scope);
  assert.equal(noProbeReview.clientChecks[0].blocker, 'probe-missing');
  assert.equal(noProbeReview.clientChecks[0].observedIdentitySha256, null);
  assert.equal(noProbeReview.clientChecks[0].operationSha256, null);
  assert.equal(renewals.view(target).jobs[0].replacementFingerprint, successorFingerprint);
  assert.equal(renewals.view(target).jobs[0].status, 'issued-awaiting-client');
  assert.equal(renewals.view(target).jobs[0].escalation, 'urgent');
  await lifecycle.refresh(target, 'vault', fetcher);
  const { maximumReplacementLifetimeHours, ...scheduleWithoutLifetime } = scheduled;
  const advance = { ...scheduleWithoutLifetime, fingerprint: successorFingerprint, revision: renewalPolicy.revision };
  assert.throws(() => renewals.configure(target, operator, advance), /Verify the renewed leaf/);
  assert.throws(() => renewals.evidence(target, job.id), /no signed renewal completion record/);
  const revocation = await actions.propose(target, operator, { ...renew, action: 'revoke', reason: 'Revoke the known checkout leaf following the approved replacement', csr: null });
  assert.throws(() => actions.approve(target, revocation.proposal.id, approver, signed(requested)), /another issuer action/);
  actions.approve(target, revocation.proposal.id, approver, signed(revocation));
  assert.equal((await actions.execute(target, revocation.proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, revocation.proposal.id, operator)).status, 'uncertain');
  assert.equal(revokeCalls, 1);
  const applied = await actions.reconcile(target, revocation.proposal.id, operator, null);
  assert.equal(applied.status, 'provider-applied');
  assert.equal(actions.report(target, revocation.proposal.id).client, 'unverified');
  successorResponse = 'checkout rejected';
  const failedCheckout = await probe(servers[1]);
  assert.equal(failedCheckout.identitySha256, successorFingerprint);
  const blockedByApplication = actions.report(target, requested.proposal.id);
  const failedProgress = renewals.progress(target, job.id);
  const failedProgressReview = verifyTrustExport(failedProgress, 'certificate-renewal-progress', scope);
  assert.equal(failedProgressReview.status, 'issued-awaiting-client');
  assert.equal(failedProgressReview.client, 'unverified');
  assert.equal(failedProgressReview.replacementLifetimeLimitMet, true);
  assert.equal(failedProgressReview.clientChecks.length, 1);
  assert.equal(failedProgressReview.clientChecks[0].replacementObserved, true);
  assert.equal(failedProgressReview.clientChecks[0].pathStatus, 'broken');
  assert.equal(failedProgressReview.clientChecks[0].blocker, 'probe-operation-failed');
  assert.equal(failedProgressReview.clientChecks[0].observedIdentitySha256, successorFingerprint);
  assert.equal(failedProgressReview.scheduleRevision, renewalPolicy.revision);
  const staleAt = Date.parse(failedCheckout.observedAt) + workflow.maxAgeSeconds * 1000;
  const staleProgress = renewals.progress(target, job.id, staleAt);
  const staleReview = verifyTrustExport(staleProgress, 'certificate-renewal-progress', scope, new Map(), staleAt);
  assert.equal(staleReview.clientChecks[0].blocker, 'probe-stale');
  assert.equal(staleReview.clientChecks[0].replacementObserved, false);
  assert.equal(staleReview.clientChecks[0].observedIdentitySha256, successorFingerprint);
  assert.equal(renewals.view(target).jobs[0].status, 'issued-awaiting-client');
  assert.throws(() => renewals.configure(target, operator, advance), /Verify the renewed leaf/);
  assert.throws(() => renewals.evidence(target, job.id), /no signed renewal completion record/);
  const pastExpiry = Date.parse(job.expiresAt) + 1_000;
  restarted.tick([target], pastExpiry);
  const expiredNotice = renewalNotices().find(item => item.kind === 'certificate-renewal-expired');
  assert.equal(expiredNotice.actionId, requested.proposal.id);
  assert.deepEqual(expiredNotice.recipients, [group.id]);
  assert.equal(expiredNotice.findings[0].status, 'issued-awaiting-client');
  assert.match(expiredNotice.findings[0].detail, /required client and business checks/);
  assert.equal(renewals.deliveryHold(target, urgentNotice, pastExpiry), 'escalation-changed');
  discoverCheckout(nextCheckout);
  assert.equal(renewals.deliveryHold(target, expiredNotice, pastExpiry), 'ownership-changed');
  discoverCheckout(to);
  successorResponse = 'checkout passed';
  const retirementProbe = { crlFile: path('issuer.crl.pem'),
    retiredChallenge: { url: 'https://localhost:' + servers[0].address().port + '/', identitySha256: priorFingerprint } };
  const migratedDocument = await checkoutProbe(servers[1], retirementProbe);
  const migratedProbe = trust.observe(target, workflow.id, migratedDocument);
  // Reproduce a retained probe from before the coordinator recorded first receipt times.
  assert.equal(db.prepare('UPDATE trust_checks SET received_at=NULL WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?')
    .run(scope.selected.targetSha256, workflow.id, workflow.version, edge.id, migratedProbe.observedAt).changes, 1);
  trust.observe(target, workflow.id, migratedDocument);
  const unknownReceiptProgress = renewals.progress(target, job.id);
  const unknownReceipt = verifyTrustExport(unknownReceiptProgress, 'certificate-renewal-progress', scope);
  assert.equal(unknownReceipt.status, 'issued-awaiting-client');
  assert.equal(unknownReceipt.clientChecks[0].replacementObserved, true);
  assert.equal(unknownReceipt.clientChecks[0].pathStatus, 'healthy');
  assert.equal(unknownReceipt.clientChecks[0].probeReceivedAt, null);
  assert.equal(unknownReceipt.clientChecks[0].blocker, 'probe-receipt-time-unknown');
  const { payload: heldReport } = openSignedEnvelope(actions.report(target, requested.proposal.id).evidence,
    'issuer-action-report', [scope.coordinator]);
  assert.throws(() => verifyTrustExport(seal({ ...heldReport, client: 'verified' }, coordinator.privateKey),
    'issuer-action-report', scope), /Issuer client status differs from the signed workflow evidence/);
  assert.equal(renewals.view(target).jobs[0].status, 'issued-awaiting-client');
  assert.throws(() => renewals.configure(target, operator, advance), /Verify the renewed leaf/);
  assert.throws(() => renewals.evidence(target, job.id), /no signed renewal completion record/);
  await delay(20);
  const servingDocument = await checkoutProbe(servers[1], retirementProbe);
  await delay(20);
  const serving = trust.observe(target, workflow.id, servingDocument);
  assert.equal(serving.identitySha256, successorFingerprint);
  assert.deepEqual(serving.retirement, { identitySha256: priorFingerprint, outcome: 'rejected', reason: 'certificate-revoked' });
  const renewed = actions.report(target, requested.proposal.id);
  const revoked = actions.report(target, revocation.proposal.id);
  assert.equal(renewals.view(target).jobs[0].status, 'client-verified');
  assert.equal(renewals.view(target).jobs[0].escalation, 'advance-due');
  for (const report of [renewed, revoked]) {
    assert.equal(report.client, 'verified');
    assert.equal(verifyTrustExport(report.evidence, 'issuer-action-report', scope).client, 'verified');
  }
  const checkReminder = new CertificateRenewals(trust, lifecycle, actions, setup, () => true);
  checkReminder.tick([target]);
  const reminders = () => renewalNotices().filter(item => item.kind === 'certificate-renewal-advance-due');
  assert.equal(reminders().length, 1);
  const [advanceReminder] = reminders();
  assert.deepEqual(advanceReminder.recipients, [group.id]);
  assert.equal(advanceReminder.replacementFingerprint, successorFingerprint);
  assert.equal(advanceReminder.actionId, requested.proposal.id);
  assert.match(advanceReminder.findings[0].detail, /Advance the renewal schedule/);
  assert.equal(renewals.canSendAdvanceReminder(target, advanceReminder, Date.now()), true);
  if (process.env.TRUSTSPAN_SCHEDULED_RENEWAL_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_SCHEDULED_RENEWAL_EVIDENCE,
    JSON.stringify({ evidenceClass: 'provider-response-fixture', verification,
      schedule: seal({ schemaVersion: 1, kind: 'certificate-renewal-fixture', policy: renewalPolicy, queued: job,
        completed: renewals.view(target).jobs[0] }, coordinator.privateKey), evidence: renewed.evidence }, null, 2) + '\n');
  const shorterPolicy = renewals.configure(target, operator, {
    ...renewalPolicyConfig(renewalPolicy), maximumReplacementLifetimeHours: 12,
  });
  function renewalPolicyConfig(policy) {
    return { ...scheduled, leadHours: policy.leadHours, escalationHours: policy.escalationHours, revision: policy.revision };
  }
  assert.equal(renewals.view(target).jobs[0].status, 'replacement-lifetime-exceeded');
  assert.equal(renewals.view(target).jobs[0].escalation, 'urgent');
  assert.equal(renewals.canSendAdvanceReminder(target, advanceReminder, Date.now()), false);
  const readyNotices = [];
  const deliveryTime = Date.now();
  const delivery = async (url, options) => {
    const message = JSON.parse(options.body);
    if (message.id === advanceReminder.id) readyNotices.push([url.pathname, message.id]);
    return new Response(null, { status: 204 });
  };
  await trust.deliver(target, routes, delivery, deliveryTime);
  assert.deepEqual(readyNotices, []);
  const limitedProgress = renewals.progress(target, job.id);
  const limitedProgressReview = verifyTrustExport(limitedProgress, 'certificate-renewal-progress', scope);
  assert.equal(limitedProgressReview.status, 'replacement-lifetime-exceeded');
  assert.equal(limitedProgressReview.escalation, 'urgent');
  assert.equal(limitedProgressReview.client, 'verified');
  assert.equal(limitedProgressReview.maximumReplacementLifetimeHours, 12);
  assert.equal(limitedProgressReview.replacementLifetimeLimitMet, false);
  assert.equal(limitedProgressReview.clientChecks[0].blocker, null);
  const { payload: progress } = openSignedEnvelope(limitedProgress, 'certificate-renewal-progress', [scope.coordinator]);
  assert.throws(() => verifyTrustExport(seal({ ...progress, issuerEvidence: failedProgress }, coordinator.privateKey),
    'certificate-renewal-progress', scope), /issuer-action-report/);
  assert.throws(() => verifyTrustExport(seal({ ...progress, schedule: { ...progress.schedule, fingerprint: hash('unrelated leaf') } },
    coordinator.privateKey), 'certificate-renewal-progress', scope), /belongs to another predecessor/);
  assert.throws(() => renewals.configure(target, operator, { ...advance, revision: shorterPolicy.revision }),
    /issued leaf exceeds the enrolled replacement lifetime limit/);
  assert.throws(() => renewals.configure(target, operator, { ...advance, maximumReplacementLifetimeHours: null, revision: shorterPolicy.revision }),
    /Save a lifetime limit change before advancing/);
  assert.throws(() => renewals.evidence(target, job.id), /no signed renewal completion record/);
  const reviewedPolicy = renewals.configure(target, operator, renewalPolicyConfig(shorterPolicy));
  const readyProgress = renewals.progress(target, job.id);
  const readyProgressReview = verifyTrustExport(readyProgress, 'certificate-renewal-progress', scope);
  assert.equal(readyProgressReview.status, 'client-verified');
  assert.equal(readyProgressReview.escalation, 'advance-due');
  assert.equal(readyProgressReview.replacementLifetimeLimitMet, true);
  assert.equal(readyProgressReview.clientChecks[0].blocker, null);
  checkReminder.tick([target], deliveryTime + 31_000);
  await trust.deliver(target, routes, delivery, deliveryTime + 31_000);
  assert.deepEqual(readyNotices, [['/payments', advanceReminder.id]]);
  assert.equal(reminders().length, 1);
  const nextSchedule = renewals.configure(target, operator, { ...advance, revision: reviewedPolicy.revision });
  const completion = renewals.evidence(target, job.id);
  assert.throws(() => renewals.progress(target, job.id), /awaiting schedule advancement/);
  const verifiedCompletion = JSON.parse(execFileSync(process.execPath, ['src/trust-verify.mjs', 'certificate-renewal-completion',
    write('renewal-completion.json', JSON.stringify(completion)), write('verification.json', JSON.stringify(verification)),
  ], { encoding: 'utf8' }));
  assert.equal(verifiedCompletion.lineage, scheduled.lineage);
  assert.equal(verifiedCompletion.predecessorFingerprint, priorFingerprint);
  assert.equal(verifiedCompletion.replacementFingerprint, successorFingerprint);
  assert.equal(verifiedCompletion.issuerActionId, requested.proposal.id);
  assert.equal(verifiedCompletion.nextScheduleRevision, nextSchedule.revision);
  assert.equal(verifiedCompletion.predecessorExpiresAt, new X509Certificate(read('prior.pem')).validToDate.toISOString());
  assert.equal(verifiedCompletion.deadlineMet, true);
  assert.equal(verifiedCompletion.maximumReplacementLifetimeHours, maximumReplacementLifetimeHours);
  assert.equal(verifiedCompletion.replacementLifetimeLimitMet, true);
  assert.equal(nextSchedule.maximumReplacementLifetimeHours, maximumReplacementLifetimeHours);
  assert.ok(verifiedCompletion.replacementValiditySeconds < verifiedCompletion.predecessorValiditySeconds);
  assert.ok(verifiedCompletion.replacementExpiresAt > verifiedCompletion.predecessorExpiresAt);
  const timing = verifiedCompletion.timing;
  assert.equal(timing.requiredClientChecks, 1);
  assert.equal(timing.requiredApplicationReceipts, 0);
  assert.equal(timing.requiredVerifierReceipts, 0);
  assert.equal(timing.lastRequiredApplicationReceiptAt, null);
  assert.equal(timing.firstRetainedProbeAt, serving.observedAt);
  assert.ok(timing.firstRequiredProbeReceiptAt > timing.firstRetainedProbeAt);
  assert.equal(timing.lastRequiredProbeReceiptAt, timing.firstRequiredProbeReceiptAt);
  assert.equal(timing.lastRequiredProbeReceiptAt, timing.latestRequiredEvidenceAt);
  assert.ok(timing.approvalToIssuerConfirmationMs >= 0 && timing.issuerToFirstRetainedProbeMs > 0 &&
    timing.issuerToScheduleAdvancementMs >= timing.issuerToLatestRequiredEvidenceMs);
  const restartedAfterCompletion = new CertificateRenewals(trust, lifecycle, actions, setup, () => true);
  restartedAfterCompletion.tick([target], pastExpiry + 35_000);
  assert.equal(renewalNotices().filter(item => item.renewalJob === job.id).length, 4);
  assert.equal(queued(expiredNotice.id).sent_at, null);
  assert.equal(JSON.parse(queued(expiredNotice.id).document).supersededBy, hash(completion));
  assert.equal(renewals.canSendAdvanceReminder(target, advanceReminder, Date.now()), false);
  const afterProbeExpiry = Date.parse(verifiedCompletion.completedAt) + 5 * 60_000;
  assert.equal(actions.report(target, requested.proposal.id, afterProbeExpiry).client, 'unverified');
  assert.deepEqual(restartedAfterCompletion.evidence(target, job.id), completion);
  assert.deepEqual(verifyTrustExport(completion, 'certificate-renewal-completion', scope, new Map(), afterProbeExpiry), verifiedCompletion);
  const completedJob = restartedAfterCompletion.view(target, afterProbeExpiry).jobs.find(row => row.id === job.id);
  assert.equal(completedJob.current, false);
  assert.equal(completedJob.completedAt, verifiedCompletion.completedAt);
  assert.equal(completedJob.status, 'client-verified');
  assert.equal(Object.hasOwn(completedJob, 'completion'), false);
  assert.throws(() => renewals.configure(target, operator, advance), /Renewal policy changed/);
  const { payload: completedPayload } = openSignedEnvelope(completion, 'certificate-renewal-completion', [scope.coordinator]);
  const { payload: aheadClock } = openSignedEnvelope(completedPayload.issuerEvidence, 'issuer-action-report', [scope.coordinator]);
  const check = aheadClock.observations[0].paths[0];
  const { payload: aheadProbe } = openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
  aheadProbe.observedAt = new Date(Date.parse(completedPayload.at) + 1000).toISOString();
  check.observedAt = aheadProbe.observedAt;
  check.evidence = seal(aheadProbe, probeKey.privateKey);
  const clockSkewed = () => seal({ ...completedPayload, issuerEvidence: seal(aheadClock, coordinator.privateKey) }, coordinator.privateKey);
  assert.throws(() => verifyTrustExport(clockSkewed(), 'certificate-renewal-completion', scope),
    /Probe observation is after the workflow evidence cutoff/);
  // Legacy issuer proofs could carry clock skew without recording receipt timing.
  delete aheadClock.requireClientReceiptTiming;
  delete aheadClock.observations[0].probeReceiptCutoff;
  delete check.probeReceivedAt;
  const skewedTiming = verifyTrustExport(clockSkewed(), 'certificate-renewal-completion', scope).timing;
  assert.equal(skewedTiming.issuerToFirstRetainedProbeMs, null);
  assert.equal(skewedTiming.issuerToLatestRequiredEvidenceMs, null);
  assert.equal(skewedTiming.issuerToScheduleAdvancementMs, timing.issuerToScheduleAdvancementMs);
  const { revision: ignoredRevision, ...wrongSchedule } = completedPayload.nextSchedule;
  wrongSchedule.fingerprint = hash('unverified replacement');
  const wrongReplacement = seal({ ...completedPayload,
    nextSchedule: { ...wrongSchedule, revision: hash({ value: wrongSchedule, prior: reviewedPolicy.revision }) },
  }, coordinator.privateKey);
  assert.throws(() => verifyTrustExport(wrongReplacement, 'certificate-renewal-completion', scope), /issued a different replacement/);
  const { revision: discardedRevision, ...wrongDates } = completedPayload.nextSchedule;
  wrongDates.expiresAt = new Date(Date.parse(wrongDates.expiresAt) + 3_600_000).toISOString();
  assert.throws(() => verifyTrustExport(seal({ ...completedPayload,
    nextSchedule: { ...wrongDates, revision: hash({ value: wrongDates, prior: reviewedPolicy.revision }) },
  }, coordinator.privateKey), 'certificate-renewal-completion', scope), /Replacement schedule expiry differs from the signed certificate/);
  const impossibleWindow = { ...completedPayload.priorSchedule, escalationAt: completedPayload.priorSchedule.dueAt };
  assert.throws(() => verifyTrustExport(seal({ ...completedPayload, priorSchedule: impossibleWindow }, coordinator.privateKey),
    'certificate-renewal-completion', scope), /Renewal escalation differs from the scheduled window/);
  const { revision: unused, ...overLimitSchedule } = { ...completedPayload.nextSchedule, maximumReplacementLifetimeHours: 12 };
  assert.throws(() => verifyTrustExport(seal({ ...completedPayload,
    priorSchedule: { ...completedPayload.priorSchedule, maximumReplacementLifetimeHours: 12 },
    nextSchedule: { ...overLimitSchedule, revision: hash({ value: overLimitSchedule, prior: reviewedPolicy.revision }) },
  }, coordinator.privateKey), 'certificate-renewal-completion', scope), /Signed replacement exceeds the enrolled replacement lifetime limit/);
  if (process.env.TRUSTSPAN_SHORT_RENEWAL_EVIDENCE) {
    const sourceRevision = process.env.GITHUB_SHA ?? execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const receipt = seal({ schemaVersion: 1, kind: 'certificate-renewal-routing-fixture', evidenceClass: 'fixture',
      sourceRevision, jobId: job.id, targetSha256: scope.selected.targetSha256,
      beforeSha256: hash(originalOwnerHealth), afterSha256: hash(currentOwnerHealth),
      rejected: delivered[0], hold: originalHold, accepted: delivered[1],
    }, coordinator.privateKey);
    writeFileSync(process.env.TRUSTSPAN_SHORT_RENEWAL_EVIDENCE, JSON.stringify({
      schemaVersion: 1, scenario: 'short-certificate-renewal', evidenceClass: 'fixture', sourceRevision,
      verification, manifest: { workflow: workflow.id, version: workflow.version, path: edge.id, policy, target },
      providerOnly: priorDeploy.evidence, applicationFailed: blockedByApplication.evidence, completion,
      progress: { application: failedProgress, unknownReceipt: unknownReceiptProgress, lifetime: limitedProgress, ready: readyProgress },
      routing: { before: originalOwnerHealth, after: currentOwnerHealth, receipt },
    }, null, 2) + '\n');
  }
  assert.doesNotMatch(JSON.stringify([renewed, revoked]), /fixture-actions|fixture-inventory|PRIVATE KEY|BEGIN CERTIFICATE REQUEST/);
  if (process.env.TRUSTSPAN_ISSUER_ACTION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ISSUER_ACTION_EVIDENCE, JSON.stringify({
    scope: 'Local Vault response fixture, disposable CA, real HTTPS and CRL validation',
    verification, issuedBeforeClientUse: priorDeploy.evidence, renewed: renewed.evidence, revoked: revoked.evidence,
  }, null, 2) + '\n');
  console.log('Verified scoped replacement, independent approval, one dispatch, uncertain revocation reconciliation, and real client CRL enforcement.');

  lifecycle.configure(target, 'admin', { id: 'certcentral', revision: null, token: 'fixture-digi-read', provider: {
    kind: 'digicert', label: 'Checkout CertCentral', origin: digiOrigin, scope: '41', namespace: '', intervalMinutes: 5, renewalDays: 10,
  } });
  const digiProvider = lifecycle.snapshots(target).find(item => item.id === 'certcentral');
  const digiAccess = { provider: 'certcentral', providerRevision: digiProvider.revision, revision: null, token: 'fixture-digi-write',
    configuration: { role: null, ttlHours: null, issuerCertificate: read('ca.pem'), allowReissue: true, allowRevoke: true,
      crlUrl: crlOrigin + '/checkout.crl',
      initialOrder: { domainId: '161', organizationId: '610', hostname: 'initial.example.test', validityDays: 90, budgetReference: 'PO-1234' } } };
  assert.throws(() => actions.configure(target, 'admin', { ...digiAccess, token: 'fixture-digi-read' }), /separate inventory/);
  assert.throws(() => actions.configure(target, 'admin', { ...digiAccess, configuration: { ...digiAccess.configuration,
    crlUrl: 'https://external.fixture.invalid/checkout.crl' } }), /allowed HTTPS CRL/);
  actions.configure(target, 'admin', digiAccess);
  await lifecycle.refresh(target, 'certcentral', fetcher);
  const initialDigi = { provider: 'certcentral', action: 'issue', csr: read('initial.csr'), reason: 'Request the first Standard SSL certificate' };
  await assert.rejects(actions.propose(target, operator, { ...initialDigi, csr: read('broader.csr') }), /exact enrolled/);
  firstDigiValidation = false;
  await assert.rejects(actions.propose(target, operator, initialDigi), /active OV validation/);
  firstDigiValidation = true;
  const firstDigi = await actions.propose(target, operator, initialDigi);
  const firstId = firstDigi.proposal.id;
  await assert.rejects(actions.execute(target, firstId, operator), /Independent approval/);
  actions.approve(target, firstId, approver, signed(firstDigi));
  division = 42;
  await assert.rejects(actions.execute(target, firstId, operator), /outside scope/);
  division = 41;
  const firstDigiAttempts = await Promise.all([actions.execute(target, firstId, operator), actions.execute(target, firstId, operator)]);
  assert.ok(firstDigiAttempts.some(item => item.status === 'uncertain'));
  assert.ok(firstDigiAttempts.every(item => ['dispatching', 'uncertain'].includes(item.status)));
  assert.equal(firstDigiWrites, 1);
  firstDigiDuplicates = true;
  await assert.rejects(actions.reconcile(target, firstId, operator, null), /exactly one order/);
  firstDigiDuplicates = false;
  assert.equal((await actions.reconcile(target, firstId, operator, null)).status, 'provider-pending');
  firstDigiStatus = 'issued';
  assert.equal((await actions.reconcile(target, firstId, operator, null)).status, 'provider-applied');
  assert.equal((await actions.execute(target, firstId, operator)).status, 'provider-applied');
  assert.equal(firstDigiWrites, 1);
  const firstDigiReport = actions.report(target, firstId);
  assert.equal(verifyTrustExport(firstDigiReport.evidence, 'issuer-action-report', scope).issuer, 'provider-applied');
  if (process.env.TRUSTSPAN_DIGI_INITIAL_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_DIGI_INITIAL_EVIDENCE,
    JSON.stringify({ evidenceClass: 'provider-response-fixture', verification, evidence: firstDigiReport.evidence }, null, 2) + '\n');
  const mismatchedOrder = { ...firstDigiReport, order: { ...firstDigiReport.order, product: 'ssl_wildcard' } };
  delete mismatchedOrder.evidence;
  assert.throws(() => verifyTrustExport(seal(mismatchedOrder, coordinator.privateKey), 'issuer-action-report', scope));
  await probe(servers[2]);
  const digiFingerprint = digest(new X509Certificate(read('digi-prior.pem')).raw);
  const ask = { provider: 'certcentral', action: 'renew', fingerprint: digiFingerprint, csr: read('digi-next.csr'),
    reason: 'Reissue the checkout leaf using the existing certificate order' };
  const digiSchedule = renewals.configure(target, operator, { lineage: 'checkout-certcentral', provider: 'certcentral',
    fingerprint: digiFingerprint, leadHours: 26, escalationHours: 25, revision: null });
  const digiJob = renewals.view(target).jobs.find(item => item.lineage === digiSchedule.lineage);
  const reissue = await renewals.propose(target, operator, digiJob.id, { csr: ask.csr });
  const requestId = reissue.proposal.id;
  actions.approve(target, requestId, approver, signed(reissue));
  division = 42;
  await assert.rejects(actions.execute(target, requestId, operator), /outside the enrolled division/);
  division = 41;
  assert.equal(issueCalls, 0);
  const sent = await actions.execute(target, requestId, operator);
  assert.equal(sent.status, 'provider-pending');
  assert.equal(sent.providerRequest.status, 'pending');
  const beforeIssue = actions.report(target, requestId);
  assert.equal((await actions.execute(target, requestId, operator)).status, 'provider-pending');
  assert.equal(issueCalls, 1);
  requests[0].status = 'approved';
  assert.equal((await actions.reconcile(target, requestId, operator, null)).status, 'provider-pending');
  primary = 502;
  const issued = await actions.reconcile(target, requestId, operator, null);
  assert.equal(issued.status, 'provider-applied', issued.diagnostic);
  assert.equal(actions.report(target, requestId).client, 'unverified');
  await lifecycle.refresh(target, 'certcentral', fetcher);
  assert.ok(!lifecycle.snapshots(target).find(item => item.id === 'certcentral').inventory.certificates.some(item => item.externalId === '501'));

  const revoke = { ...ask, action: 'revoke', csr: null, reason: 'Retire the predecessor after the checkout key rotation' };
  await assert.rejects(actions.propose(target, operator, revoke), /Verify the exact CertCentral replacement/);
  await probe(servers[3]);
  const rejected = await actions.propose(target, operator, revoke);
  actions.approve(target, rejected.proposal.id, approver, signed(rejected));
  await probe(servers[2]);
  await assert.rejects(actions.execute(target, rejected.proposal.id, operator), /Verify the exact CertCentral replacement/);
  assert.equal(retireCalls, 0);
  await probe(servers[3]);
  assert.equal((await actions.execute(target, rejected.proposal.id, operator)).status, 'provider-pending');
  requests[1].status = 'rejected';
  assert.equal((await actions.reconcile(target, rejected.proposal.id, operator, null)).status, 'provider-rejected');
  const retirement = await actions.propose(target, operator, { ...revoke, reason: 'Retry retirement after separate CertCentral approval review' });
  const retirementId = retirement.proposal.id;
  actions.approve(target, retirementId, approver, signed(retirement));
  assert.equal((await actions.execute(target, retirementId, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, retirementId, operator)).status, 'uncertain');
  assert.equal(retireCalls, 2);
  requests[2].status = 'approved';
  requests[2].order.id = 74;
  await assert.rejects(actions.reconcile(target, retirementId, operator, null), /another order/);
  requests[2].order.id = 73;
  actions.tick(targets.keys());
  let awaitingCrl = actions.read(target, retirementId);
  for (let attempt = 0; attempt < 60 && awaitingCrl.status === 'uncertain'; attempt++) {
    await delay(10);
    awaitingCrl = actions.read(target, retirementId);
  }
  assert.equal(awaitingCrl.status, 'provider-pending');
  assert.equal(awaitingCrl.providerRequest.status, 'approved');
  assert.match(awaitingCrl.diagnostic, /Waiting for the issuer CRL/);
  const waitingForCrl = actions.report(target, retirementId);
  assert.equal(waitingForCrl.client, 'unverified');
  openssl('ca', '-config', 'ca.cnf', '-revoke', 'digi-prior.pem', '-crl_reason', 'keyCompromise', '-batch');
  openssl('ca', '-config', 'ca.cnf', '-gencrl', '-out', 'digi-crl.pem', '-batch');
  openssl('crl', '-in', 'digi-crl.pem', '-outform', 'DER', '-out', 'digi.crl');
  crlFile = 'digi.crl';
  const corrupt = readFileSync(path(crlFile));
  corrupt[corrupt.length - 1] ^= 1;
  assert.throws(() => digiCrlEvidence(corrupt, new X509Certificate(read('ca.pem')), new X509Certificate(read('digi-prior.pem')), Date.now()),
    /signature verification failed/);
  const retired = await actions.reconcile(target, retirementId, operator, null);
  assert.equal(retired.status, 'provider-applied', retired.diagnostic);
  const managed = lifecycle.state(target).find(item => item.id === 'certcentral').inventory.certificates.find(item => item.fingerprint === digiFingerprint);
  assert.deepEqual(managed.findings.slice(0, 2), ['compromise-reported', 'revoked']);
  const notices = db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  assert.ok(notices.some(item => item.fingerprint === digiFingerprint && item.kind === 'issuer-certificate-compromise-reported' &&
    item.recipients.includes(group.id)));
  assert.equal(actions.report(target, retirementId).client, 'unverified');
  const service = await probe(servers[3], { crlFile: path('digi-crl.pem'),
    retiredChallenge: { url: 'https://localhost:' + servers[2].address().port + '/', identitySha256: digiFingerprint } });
  assert.equal(service.identitySha256, digest(new X509Certificate(read('digi-next.pem')).raw));
  assert.deepEqual(service.retirement, { identitySha256: digiFingerprint, outcome: 'rejected', reason: 'certificate-revoked' });
  const digiRenewed = actions.report(target, requestId);
  const digiRevoked = actions.report(target, retirementId);
  for (const report of [beforeIssue, waitingForCrl]) {
    assert.equal(verifyTrustExport(report.evidence, 'issuer-action-report', scope).client, 'unverified');
  }
  for (const report of [digiRenewed, digiRevoked]) {
    assert.equal(report.client, 'verified');
    assert.equal(verifyTrustExport(report.evidence, 'issuer-action-report', scope).client, 'verified');
  }
  renewals.configure(target, operator, { lineage: digiSchedule.lineage, provider: digiSchedule.provider,
    fingerprint: service.identitySha256, leadHours: digiSchedule.leadHours, escalationHours: digiSchedule.escalationHours,
    revision: digiSchedule.revision });
  const digiCompletion = verifyTrustExport(renewals.evidence(target, digiJob.id), 'certificate-renewal-completion', scope);
  assert.equal(digiCompletion.issuerActionId, requestId);
  assert.equal(digiCompletion.deadlineMet, true);
  assert.doesNotMatch(JSON.stringify([digiRenewed, digiRevoked]), /fixture-digi-write|fixture-digi-read|private@fixture.invalid|PRIVATE KEY|BEGIN CERTIFICATE REQUEST/);
  if (process.env.TRUSTSPAN_DIGICERT_ACTION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_DIGICERT_ACTION_EVIDENCE, JSON.stringify({
    scope: 'Local CertCentral response fixture, disposable CA, real HTTPS and signed CRL validation', verification,
    pendingProviderApproval: beforeIssue.evidence, approvedAwaitingCrl: waitingForCrl.evidence,
    reissued: digiRenewed.evidence, revoked: digiRevoked.evidence,
  }, null, 2) + '\n');
  console.log('Verified CertCentral reissue, rejected and uncertain requests, exact-leaf signed CRL evidence, and independent HTTPS verification.');
} finally {
  for (const server of servers) if (server.listening) await new Promise(resolve => server.close(resolve));
  db.close();
  rmSync(directory, { recursive: true, force: true });
}
