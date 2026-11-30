import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { digest, evidenceKeyId, seal, target as targetEnrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { IssuerActions, issuerApproval } from '../../src/trust-issuer-actions.mjs';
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
const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64), allowedOrigins: origin });
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const lifecycle = new IssuerLifecycle(trust, setup, target => topology.map(target), () => true);
topology.issuerInventory = target => lifecycle.snapshots(target);
const operator = { id: 'checkout-operator', role: 'operator' };
const approver = { id: 'checkout-reviewer', role: 'approver', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
const oldSerial = '10:00';
const newSerial = '10:01';
const records = new Map();
let signCalls = 0;
let revokeCalls = 0;
const fetcher = async (url, request) => {
  assert.equal(url.origin, origin);
  assert.equal(request.redirect, 'error');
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
  assert.equal(token, 'fixture-actions');
  assert.equal(request.method, 'POST');
  const input = JSON.parse(request.body);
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
  for (const [name, san] of [['prior', 'localhost'], ['successor', 'localhost'], ['broader', 'localhost,DNS:unapproved.example']]) {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:' + san, '-keyout', name + '.key', '-out', name + '.csr');
    if (name !== 'broader') openssl('ca', '-batch', '-config', 'ca.cnf', '-in', name + '.csr', '-out', name + '.pem', '-notext');
  }
  const priorFingerprint = digest(new X509Certificate(read('prior.pem')).raw);
  const successorFingerprint = digest(new X509Certificate(read('successor.pem')).raw);
  records.set(oldSerial, { certificate: read('prior.pem'), revocation_time: 0 });
  lifecycle.configure(target, 'admin', { id: 'vault', revision: null, token: 'fixture-inventory', provider: {
    kind: 'vault-pki', label: 'Checkout Vault', origin, scope: 'checkout-pki', namespace: '', intervalMinutes: 5, renewalDays: 10,
  } });
  const provider = lifecycle.snapshots(target)[0];
  const access = { provider: 'vault', providerRevision: provider.revision, revision: null, token: 'fixture-actions',
    configuration: { role: 'checkout-tls', ttlHours: 25, issuerCertificate: read('ca.pem'), allowRevoke: true } };
  assert.throws(() => actions.configure(target, 'admin', { ...access, token: 'fixture-inventory' }), /separate inventory/);
  actions.configure(target, 'admin', access);
  await lifecycle.refresh(target, 'vault', fetcher);

  const from = { id: 'entry:checkout', name: 'Customer' };
  const group = { id: 'payments', name: 'Payments support' };
  const to = { id: 'checkout', name: 'Checkout gateway', ci: { id: 'checkout', owner: group, support: group } };
  const edge = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [edge] }], unmatched: [] });
  const workflow = trust.confirm(target, 'checkout', operator.id, { snapshot: hash(trust.snapshot(target)), requiredPaths: [edge.id],
    successCriterion: 'Authorize checkout', maxAgeSeconds: 120 });
  const policy = hash('issuer replacement policy');
  trust.monitor(target, workflow.id, operator.id, { version: workflow.version, policy });
  for (const name of ['prior', 'successor']) {
    const server = createServer({ cert: read(name + '.pem'), key: read(name + '.key') }, (_, res) => res.end('checkout passed'));
    servers.push(server);
    server.listen(0, 'localhost');
    await once(server, 'listening');
  }
  const probe = async (server, options = {}) => trust.observe(target, workflow.id, await runTrustProbe({
    targetSha256: scope.selected.targetSha256, signingKeyFile: write('probe.pem', probeKey.privateKey), workflow: workflow.id, version: workflow.version,
    path: edge.id, policy, lane: 'live', url: 'https://localhost:' + server.address().port + '/', caFile: path('ca.pem'),
    expectedStatus: 200, expectedBodySha256: digest('checkout passed'), disallowedIdentities: [], ...options,
  }));
  await probe(servers[0]);
  const renew = { provider: 'vault', fingerprint: priorFingerprint, action: 'renew', reason: 'Rotate the checkout leaf without exporting the key', csr: read('successor.csr') };
  await assert.rejects(actions.propose(target, operator, { ...renew, csr: read('broader.csr') }), /cannot change the certificate subject or DNS/);
  const requested = await actions.propose(target, operator, renew);
  const signed = record => seal(issuerApproval(record.proposal, new Date().toISOString()), reviewer.privateKey);
  await assert.rejects(actions.execute(target, requested.proposal.id, operator), /Independent approval/);
  assert.throws(() => actions.approve(target, requested.proposal.id, { ...approver, approvalKeyId: evidenceKeyId(otherReviewer.publicKey) },
    signed(requested)), /another approver/);
  const approval = execFileSync(process.execPath, ['src/trust-issuer-approve.mjs',
    write('renewal-proposal.json', JSON.stringify(requested.proposal)), write('reviewer.pem', reviewer.privateKey)], { encoding: 'utf8' });
  actions.approve(target, requested.proposal.id, approver, JSON.parse(approval));
  const moved = { ...to, ci: { ...to.ci, support: { id: 'different-team', name: 'Different support' } } };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: moved, edges: [{ ...edge, to: moved }] }], unmatched: [] });
  await assert.rejects(actions.execute(target, requested.proposal.id, operator), /impacted workflow scope changed/i);
  assert.equal(signCalls, 0);
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [edge] }], unmatched: [] });
  const outcomes = await Promise.all([actions.execute(target, requested.proposal.id, operator), actions.execute(target, requested.proposal.id, operator)]);
  assert.equal(signCalls, 1);
  assert.ok(outcomes.some(item => item.status === 'provider-applied'));
  const priorDeploy = actions.report(target, requested.proposal.id);
  assert.equal(priorDeploy.client, 'unverified');
  const revocation = await actions.propose(target, operator, { ...renew, action: 'revoke', reason: 'Revoke the known checkout leaf following the approved replacement', csr: null });
  assert.throws(() => actions.approve(target, revocation.proposal.id, approver, signed(requested)), /another issuer action/);
  actions.approve(target, revocation.proposal.id, approver, signed(revocation));
  assert.equal((await actions.execute(target, revocation.proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, revocation.proposal.id, operator)).status, 'uncertain');
  assert.equal(revokeCalls, 1);
  const applied = await actions.reconcile(target, revocation.proposal.id, operator, null);
  assert.equal(applied.status, 'provider-applied');
  assert.equal(actions.report(target, revocation.proposal.id).client, 'unverified');
  const serving = await probe(servers[1], { crlFile: path('issuer.crl.pem'),
    retiredChallenge: { url: 'https://localhost:' + servers[0].address().port + '/', identitySha256: priorFingerprint } });
  assert.equal(serving.identitySha256, successorFingerprint);
  assert.deepEqual(serving.retirement, { identitySha256: priorFingerprint, outcome: 'rejected', reason: 'certificate-revoked' });
  const renewed = actions.report(target, requested.proposal.id);
  const revoked = actions.report(target, revocation.proposal.id);
  for (const report of [renewed, revoked]) {
    assert.equal(report.client, 'verified');
    assert.equal(verifyTrustExport(report.evidence, 'issuer-action-report', scope).client, 'verified');
  }
  assert.doesNotMatch(JSON.stringify([renewed, revoked]), /fixture-actions|fixture-inventory|PRIVATE KEY|BEGIN CERTIFICATE REQUEST/);
  if (process.env.TRUSTSPAN_ISSUER_ACTION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ISSUER_ACTION_EVIDENCE, JSON.stringify({
    scope: 'Local Vault response fixture, disposable CA, real HTTPS and CRL validation',
    verification, issuedBeforeClientUse: priorDeploy.evidence, renewed: renewed.evidence, revoked: revoked.evidence,
  }, null, 2) + '\n');
  console.log('Verified scoped replacement, independent approval, one dispatch, uncertain revocation reconciliation, and real client CRL enforcement.');
} finally {
  for (const server of servers) if (server.listening) await new Promise(resolve => server.close(resolve));
  db.close();
  rmSync(directory, { recursive: true, force: true });
}
