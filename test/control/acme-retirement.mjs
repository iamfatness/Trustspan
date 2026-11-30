import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, get } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as wait } from 'node:timers/promises';
import { digest, evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { IssuerActions, issuerApproval } from '../../src/trust-issuer-actions.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const root = mkdtempSync(join(tmpdir(), 'trustspan-acme-retirement-'));
const db = new DatabaseSync(':memory:');
const target = 'acme-stage';
const origin = 'https://acme.example.com';
const crlUrl = 'https://crl.example.com/acme.crl';
const hostname = 'checkout.example.com';
const date = () => new Date().toISOString();
const openssl = (...args) => execFileSync('openssl', args, { cwd: root, stdio: 'ignore' });
const read = name => readFileSync(join(root, name), 'utf8');
const write = (name, text) => writeFileSync(join(root, name), text);
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, east, west, reviewer] = Array.from({ length: 4 }, key);
const accountKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const accountPem = accountKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
const [oldUrl, nextUrl] = ['old', 'next'].map(name => origin + '/cert/' + name);
const acme = { directory: origin + '/directory', account: origin + '/acct/42',
  keySha256: digest(accountKey.publicKey.export({ type: 'spki', format: 'der' })), certificateUrls: [oldUrl, nextUrl] };
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('ACME checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [east.publicKey, west.publicKey],
    approvalKeys: [reviewer.publicKey] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const leaf = (name, serial) => {
  openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + hostname,
    '-addext', 'subjectAltName=DNS:' + hostname, '-addext', 'crlDistributionPoints=URI:http://crl.example.com/acme.crl',
    '-keyout', name + '.key', '-out', name + '.csr');
  openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-copy_extensions', 'copy',
    '-set_serial', serial, '-days', '30', '-out', name + '.pem');
  const pem = read(name + '.pem');
  const certificate = new X509Certificate(pem);
  return { pem, fingerprint: digest(certificate.raw), der: certificate.raw };
};

async function checkout(name, crl) {
  const ca = read('ca.pem');
  const server = createServer({ key: read(name + '.key'), cert: read(name + '.pem') }, (_, response) => response.end('Payment completed'));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve, reject) => {
      get({ hostname: '127.0.0.1', port: server.address().port, servername: hostname, ca, crl, agent: false }, response => {
        let body = '';
        response.setEncoding('utf8').on('data', chunk => { body += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, body }));
        response.on('error', reject);
      }).on('error', reject);
    });
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

try {
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '90', '-subj', '/CN=ACME Fixture CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', 'ca.key', '-out', 'ca.pem');
  write('index.txt', '');
  write('serial', '1000\n');
  write('fixture.cnf', '[ca]\ndefault_ca=fixture\n[fixture]\ndatabase=index.txt\ncertificate=ca.pem\nprivate_key=ca.key\nnew_certs_dir=.\nserial=serial\ndefault_md=sha256\ndefault_crl_days=1\ndefault_days=30\npolicy=policy\n[policy]\ncommonName=supplied\n');
  openssl('ca', '-batch', '-config', 'fixture.cnf', '-gencrl', '-out', 'before.crl');
  const old = leaf('old', '0x1234');
  const next = leaf('next', '0x1235');
  let oldResponse = old.pem;
  let crl = read('before.crl');
  let nonce = 0;
  let revocations = 0;
  const used = new Set();
  const fetcher = async (url, options) => {
    assert.equal(options.redirect, 'error');
    if (url.href === crlUrl) return new Response(crl);
    assert.equal(url.origin, origin);
    if (url.pathname === '/directory') return Response.json({ newNonce: origin + '/nonce', revokeCert: origin + '/revoke' });
    if (url.pathname === '/nonce') return new Response(null, { status: 204, headers: { 'replay-nonce': 'fixture-' + ++nonce } });
    const jws = JSON.parse(options.body);
    const header = JSON.parse(Buffer.from(jws.protected, 'base64url'));
    assert.equal(header.kid, acme.account);
    assert.equal(header.url, url.href);
    assert.equal(header.alg, 'ES256');
    assert.ok(!used.has(header.nonce));
    used.add(header.nonce);
    assert.ok(verify('sha256', Buffer.from(jws.protected + '.' + jws.payload), { key: accountKey.publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(jws.signature, 'base64url')));
    if (url.href === oldUrl || url.href === nextUrl) {
      assert.equal(jws.payload, '');
      return new Response(url.href === oldUrl ? oldResponse : next.pem);
    }
    assert.equal(url.href, origin + '/revoke');
    assert.deepEqual(JSON.parse(Buffer.from(jws.payload, 'base64url')), { certificate: old.der.toString('base64url'), reason: 1 });
    revocations++;
    throw new Error('Fixture lost the revocation receipt');
  };

  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), { allowedOrigins: origin + ',' + new URL(crlUrl).origin, storageKey: 'a'.repeat(64) });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true);
  topology.issuerInventory = id => issuers.snapshots(id);
  const actions = new IssuerActions(trust, issuers, setup, topology, () => true, fetcher);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payments', name: 'Payments', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const observers = { east, west };
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete checkout', maxAgeSeconds: 120, vantages: { [path.id]: Object.entries(observers)
      .map(([id, signer]) => ({ id, signer: evidenceKeyId(signer.publicKey) })) } });
  const policy = hash('ACME checkout policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const observe = async (vantage, certificate, retired = null) => {
    await wait(4);
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', vantage, observedAt: date(), identitySha256: certificate.fingerprint,
      trust: 'accepted', operation: 'passed', detail: 'Checkout completed',
      ...(retired && { retirement: { identitySha256: retired.fingerprint, outcome: 'rejected', reason: 'certificate-revoked' } }) },
    observers[vantage].privateKey), Date.now());
  };
  const source = 'checkout-acme';
  issuers.configure(target, 'admin', { id: source, revision: null, token: accountPem, provider: {
    kind: 'acme', label: 'Checkout ACME', origin: '', scope: '', namespace: '', intervalMinutes: 5, renewalDays: 30, acme,
  } });
  await issuers.refresh(target, source, fetcher);
  const state = () => issuers.state(target)[0];
  assert.equal(state().coverage, 'current');
  assert.doesNotMatch(JSON.stringify(state()), /PRIVATE KEY/);
  const operator = { role: 'operator', id: 'operator' };
  const approver = { role: 'approver', id: 'reviewer', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
  const request = { provider: source, action: 'revoke', reason: 'Retire the exact ACME checkout predecessor', certificateId: oldUrl,
    replacementUrl: nextUrl, fingerprint: old.fingerprint, replacementFingerprint: next.fingerprint, revocationReason: 'KEY_COMPROMISE', crlUrl };
  await assert.rejects(actions.propose(target, operator, request), /Enroll action access/);
  actions.configure(target, 'admin', { provider: source, providerRevision: state().revision, revision: null, token: '',
    configuration: { issuerCertificate: read('ca.pem') } });
  await observe('east', old);
  await observe('west', old);
  await observe('east', next);
  await assert.rejects(actions.propose(target, operator, request), /Verify the exact ACME replacement/);
  await observe('west', next);
  const { proposal } = await actions.propose(target, operator, request);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
  actions.approve(target, proposal.id, approver, seal(issuerApproval(proposal, date()), reviewer.privateKey));
  oldResponse = next.pem;
  await assert.rejects(actions.execute(target, proposal.id, operator), /predecessor leaf changed/);
  oldResponse = old.pem;
  await observe('west', old);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Verify the exact ACME replacement/);
  assert.equal(revocations, 0);
  await observe('west', next);
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'uncertain');
  openssl('ca', '-batch', '-config', 'fixture.cnf', '-revoke', 'old.pem', '-crl_reason', 'keyCompromise');
  openssl('ca', '-batch', '-config', 'fixture.cnf', '-gencrl', '-out', 'after.crl');
  crl = read('after.crl');
  assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'provider-applied');
  const report = () => actions.report(target, proposal.id).evidence;
  const check = evidence => verifyTrustExport(evidence, 'issuer-action-report', scope);
  const pendingClient = report();
  assert.equal(check(pendingClient).client, 'unverified');
  await assert.rejects(checkout('old', crl), { code: 'CERT_REVOKED' });
  assert.deepEqual(await checkout('next', crl), { status: 200, body: 'Payment completed' });
  await observe('east', next, old);
  assert.equal(check(report()).client, 'unverified');
  await observe('west', next, old);
  const verified = report();
  assert.equal(check(verified).client, 'verified');
  assert.equal(state().inventory.certificates.find(row => row.fingerprint === old.fingerprint).providerStatus, 'revoked');
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'provider-applied');
  assert.equal(revocations, 1);
  if (process.env.TRUSTSPAN_ACME_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ACME_EVIDENCE, JSON.stringify({
    source: 'ACME protocol transport fixture with signed issuer CRL and loopback HTTPS client checks', verification, pendingClient, report: verified,
  }, null, 2) + '\n');
  console.log('Verified enrolled ACME inventory, two-location retirement gates, lost write reconciliation, and real TLS recovery.');
} finally {
  db.close();
  rmSync(root, { recursive: true, force: true });
}
