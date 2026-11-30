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
import { googleCaOrigin, googleCaParent, googleTokenUrl } from '../../src/trust-google-ca.mjs';

const google = process.argv.includes('--google-ca');
const issuance = google && process.argv.includes('--issue');
const providerName = google ? 'Google CA' : 'ACME';
const root = mkdtempSync(join(tmpdir(), 'trustspan-leaf-retirement-'));
const db = new DatabaseSync(':memory:');
const target = 'acme-stage';
const origin = 'https://acme.example.com';
const crlUrl = 'https://crl.example.com/acme.crl';
const hostname = 'checkout.example.com';
const date = () => new Date().toISOString();
const openssl = (...args) => execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', args, { cwd: root, stdio: 'ignore' });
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
const gcp = { project: 'trustspan-fixture', location: 'us-central1', pool: 'checkout-ca',
  serviceAccount: 'read-ca@trustspan-fixture.iam.gserviceaccount.com' };
const writer = 'write-ca@trustspan-fixture.iam.gserviceaccount.com';
const googleParent = googleCaParent(gcp);
const oldResource = googleParent + '/certificates/old';
let newResource = googleParent + '/certificates/next';
const template = 'projects/' + gcp.project + '/locations/' + gcp.location + '/certificateTemplates/checkout-web';
function googleIdentity(email, kid) {
  const signing = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { email, signing, secret: JSON.stringify({ type: 'service_account', client_email: email, token_uri: googleTokenUrl,
    private_key_id: kid.repeat(40), private_key: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }) }) };
}
const identities = google ? [googleIdentity(gcp.serviceAccount, '1'), googleIdentity(writer, '2')] : [];
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash(providerName + ' checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [east.publicKey, west.publicKey],
    approvalKeys: [reviewer.publicKey] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const leaf = (name, serial) => {
  openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + hostname,
    '-addext', 'subjectAltName=DNS:' + hostname,
    ...(issuance && name === 'next' ? [] : ['-addext', 'crlDistributionPoints=URI:http://crl.example.com/acme.crl']),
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
  const wrong = issuance ? leaf('wrong', '0x1236') : null;
  let oldResponse = old.pem;
  let crl = read('before.crl');
  let nonce = 0;
  let revocations = 0;
  let revokedAt;
  let googleReadback = false;
  let googleRequestId;
  let issuanceTime;
  let issuanceProposal;
  let issueRequests = 0;
  let poolVersion = 1;
  let templateVersion = 1;
  let exposeIssued = false;
  let wrongIssuedLeaf = false;
  const used = new Set();
  const fetcher = async (url, options) => {
    assert.equal(options.redirect, 'error');
    if (url.href === crlUrl) return new Response(crl);
    if (google) {
      if (url.href === googleTokenUrl) {
        const [header, claims, signature] = options.body.get('assertion').split('.');
        const { iss } = JSON.parse(Buffer.from(claims, 'base64url'));
        const identity = identities.find(item => item.email === iss);
        assert.ok(identity && verify('RSA-SHA256', Buffer.from(header + '.' + claims), identity.signing.publicKey, Buffer.from(signature, 'base64url')));
        return Response.json({ token_type: 'Bearer', access_token: iss === writer ? 'writer-fixture' : 'inventory-fixture' });
      }
      assert.equal(url.origin, googleCaOrigin);
      const resource = (name, pem, includeRevocation) => ({ name, pemCertificate: pem,
        issuerCertificateAuthority: googleParent + '/certificateAuthorities/checkout-issuer',
        ...(issuance && { certificateTemplate: template }), ...(issuance && issuanceTime && name === newResource && { createTime: issuanceTime }),
        ...(includeRevocation && { revocationDetails: { revocationState: 'KEY_COMPROMISE', revocationTime: revokedAt } }) });
      const oldCertificate = resource(oldResource, oldResponse, googleReadback);
      const successor = resource(newResource, wrongIssuedLeaf ? wrong.pem : next.pem, false);
      switch (url.pathname) {
        case '/v1/' + googleParent: {
          assert.equal(options.headers.authorization, 'Bearer inventory-fixture');
          return Response.json({ name: googleParent, tier: 'ENTERPRISE', issuancePolicy: { maximumLifetime: String(poolVersion * 2592000) + 's' } });
        }
        case '/v1/' + template: {
          assert.equal(options.headers.authorization, 'Bearer inventory-fixture');
          return Response.json({ name: template, updateTime: 'fixture-v' + templateVersion });
        }
        case '/v1/' + oldResource + ':revoke': {
          assert.equal(options.headers.authorization, 'Bearer writer-fixture');
          assert.equal(options.method, 'POST');
          const body = JSON.parse(options.body);
          assert.equal(body.reason, 'KEY_COMPROMISE');
          assert.match(body.requestId, /^[a-f0-9-]{36}$/);
          googleRequestId = body.requestId;
          revocations++;
          revokedAt = date();
          throw new Error('Fixture lost the Google CA revocation receipt');
        }
        case '/v1/' + oldResource: {
          assert.equal(options.headers.authorization, 'Bearer inventory-fixture');
          return Response.json(oldCertificate);
        }
        case '/v1/' + newResource: {
          assert.equal(options.headers.authorization, 'Bearer inventory-fixture');
          if (issuance && !exposeIssued) return new Response(null, { status: 404 });
          return Response.json(successor);
        }
        default: {
          assert.equal(url.pathname, '/v1/' + googleParent + '/certificates');
          if (options.method === 'POST') {
            assert.ok(issuance && issuanceProposal);
            assert.equal(options.headers.authorization, 'Bearer writer-fixture');
            assert.equal(url.searchParams.get('certificateId'), newResource.split('/').at(-1));
            assert.equal(url.searchParams.get('requestId'), issuanceProposal.requestId);
            assert.equal(url.searchParams.get('issuingCertificateAuthorityId'), 'checkout-issuer');
            assert.deepEqual(JSON.parse(options.body), { pemCsr: read('next.csr'), lifetime: '2592000s', certificateTemplate: template });
            issuanceTime = date();
            issueRequests++;
            throw new Error('Fixture lost the Google CA issuance receipt');
          }
          assert.equal(options.headers.authorization, 'Bearer inventory-fixture');
          return Response.json({ certificates: issuance && !exposeIssued ? [oldCertificate] : [oldCertificate, successor] });
        }
      }
    }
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
  const source = google ? 'checkout-google-ca' : 'checkout-acme';
  issuers.configure(target, 'admin', { id: source, revision: null, token: google ? identities[0].secret : accountPem, provider: {
    kind: google ? 'google-ca' : 'acme', label: 'Checkout ' + providerName, origin: '', scope: '', namespace: '', intervalMinutes: 5,
    renewalDays: 30, ...(google ? { gcp } : { acme }),
  } });
  await issuers.refresh(target, source, fetcher);
  const state = () => issuers.state(target)[0];
  assert.equal(state().coverage, 'current');
  assert.doesNotMatch(JSON.stringify(state()), /PRIVATE KEY/);
  const operator = { role: 'operator', id: 'operator' };
  const approver = { role: 'approver', id: 'reviewer', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
  const retirement = () => ({ provider: source, action: 'revoke', reason: 'Retire the exact ' + providerName + ' checkout predecessor',
    certificateId: google ? oldResource : oldUrl, ...(google ? { replacementId: newResource } : { replacementUrl: nextUrl }),
    fingerprint: old.fingerprint, replacementFingerprint: next.fingerprint, revocationReason: 'KEY_COMPROMISE', crlUrl });
  await assert.rejects(actions.propose(target, operator, retirement()), /Enroll action access/);
  if (google) assert.throws(() => actions.configure(target, 'admin', { provider: source, providerRevision: state().revision,
    revision: null, token: identities[0].secret, configuration: { serviceAccount: gcp.serviceAccount, issuerCertificate: read('ca.pem') } }),
  /separate Google CA action service account/);
  if (google) assert.throws(() => actions.configure(target, 'admin', { provider: source, providerRevision: state().revision,
    revision: null, token: JSON.stringify({ ...JSON.parse(identities[1].secret), private_key: JSON.parse(identities[0].secret).private_key }),
    configuration: { serviceAccount: writer, issuerCertificate: read('ca.pem') } }), /separate Google CA action and inventory keys/);
  actions.configure(target, 'admin', { provider: source, providerRevision: state().revision, revision: null, token: google ? identities[1].secret : '',
    configuration: { issuerCertificate: read('ca.pem'), ...(google && { serviceAccount: writer }) } });
  await observe('east', old);
  await observe('west', old);
  if (issuance) {
    const issue = { provider: source, action: 'renew', reason: 'Replace the Checkout certificate',
      certificateId: oldResource, fingerprint: old.fingerprint, csr: read('next.csr'), ttlHours: 720 };
    await assert.rejects(actions.propose(target, operator, issue), /Enable Google CA replacement issuance/);
    const { revision } = actions.access(target, source);
    actions.configure(target, 'admin', { provider: source, providerRevision: state().revision, revision, token: '',
      configuration: { issuerCertificate: read('ca.pem'), serviceAccount: writer, allowIssue: true } });
    const { proposal } = await actions.propose(target, operator, issue);
    issuanceProposal = proposal;
    newResource = proposal.replacementId;
    await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
    actions.approve(target, proposal.id, approver, seal(issuerApproval(proposal, date()), reviewer.privateKey));
    poolVersion++;
    await assert.rejects(actions.execute(target, proposal.id, operator), /pool policy changed/);
    poolVersion--;
    templateVersion++;
    await assert.rejects(actions.execute(target, proposal.id, operator), /template changed/);
    templateVersion--;
    assert.equal(issueRequests, 0);
    assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
    assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'uncertain');
    exposeIssued = true;
    wrongIssuedLeaf = true;
    await assert.rejects(actions.reconcile(target, proposal.id, operator, null), /public key differs from the approved CSR/);
    wrongIssuedLeaf = false;
    assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'provider-applied');
    const report = () => actions.report(target, proposal.id).evidence;
    const check = evidence => verifyTrustExport(evidence, 'issuer-action-report', scope);
    const pendingClient = report();
    assert.equal(check(pendingClient).client, 'unverified');
    assert.deepEqual(await checkout('next', crl), { status: 200, body: 'Payment completed' });
    await observe('east', next);
    assert.equal(check(report()).client, 'unverified');
    await observe('west', next);
    const verified = report();
    assert.equal(check(verified).client, 'verified');
    assert.ok(state().inventory.certificates.some(row => row.externalId === newResource && row.fingerprint === next.fingerprint));
    assert.equal(issueRequests, 1);
    assert.equal(revocations, 0, 'Issuance does not retire the existing certificate');
    if (process.env.TRUSTSPAN_GOOGLE_ISSUANCE_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_GOOGLE_ISSUANCE_EVIDENCE, JSON.stringify({
      scope: 'Isolated Google CA issuance API fixture with real loopback TLS and two signed checkout observations',
      verification, pendingClient, report: verified,
    }, null, 2) + '\n');
    await observe('east', old);
    await observe('west', old);
  }
  const request = retirement();
  await observe('east', next);
  await assert.rejects(actions.propose(target, operator, request), /Verify the exact (ACME|Google CA) replacement/);
  await observe('west', next);
  const { proposal } = await actions.propose(target, operator, request);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
  actions.approve(target, proposal.id, approver, seal(issuerApproval(proposal, date()), reviewer.privateKey));
  oldResponse = next.pem;
  await assert.rejects(actions.execute(target, proposal.id, operator), /predecessor leaf changed/);
  oldResponse = old.pem;
  await observe('west', old);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Verify the exact (ACME|Google CA) replacement/);
  assert.equal(revocations, 0);
  await observe('west', next);
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
  if (google) googleReadback = true;
  assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'uncertain');
  if (google) googleReadback = false;
  openssl('ca', '-batch', '-config', 'fixture.cnf', '-revoke', 'old.pem', '-crl_reason', 'keyCompromise');
  openssl('ca', '-batch', '-config', 'fixture.cnf', '-gencrl', '-out', 'after.crl');
  crl = read('after.crl');
  if (google) {
    assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'uncertain');
    googleReadback = true;
  }
  const confirmed = await actions.reconcile(target, proposal.id, operator, null);
  assert.equal(confirmed.status, 'provider-applied');
  if (google) assert.equal(confirmed.requestId, googleRequestId);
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
  const filename = google ? process.env.TRUSTSPAN_GOOGLE_RETIREMENT_EVIDENCE : process.env.TRUSTSPAN_ACME_EVIDENCE;
  if (filename) writeFileSync(filename, JSON.stringify({
    source: providerName + ' transport fixture with signed issuer CRL and loopback HTTPS client checks', verification, pendingClient, report: verified,
  }, null, 2) + '\n');
  console.log('Verified ' + providerName + ' inventory, two-location retirement gates, lost write reconciliation, and real TLS recovery.');
} finally {
  db.close();
  rmSync(root, { recursive: true, force: true });
}
