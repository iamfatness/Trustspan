import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openSignedEnvelope, seal, target as enrolledTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { googleCaOrigin, googleCaParent, googleTokenUrl } from '../../src/trust-google-ca.mjs';
import { IssuerLifecycle, readIssuer } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-google-ca-'));
const db = new DatabaseSync(':memory:');
const target = 'google-checkout';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Google CA Service checkout fixture') };
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, observer, approver] = Array.from({ length: 3 }, key);
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: 'stage', targetSha256: enrolledTarget(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey], evidenceKeys: [observer.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const account = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const gcp = { project: 'trustspan-fixture', location: 'us-central1', pool: 'payments-pki',
  serviceAccount: 'payments-auditor@trustspan-fixture.iam.gserviceaccount.com' };
const parent = googleCaParent(gcp);
const secret = JSON.stringify({ type: 'service_account', client_email: gcp.serviceAccount, private_key_id: '1'.repeat(40),
  private_key: account.privateKey, token_uri: googleTokenUrl });
const token = 'fixture-google-short-lived-token';
const provider = { kind: 'google-ca', label: 'Google Payments PKI', origin: '', scope: '', namespace: '', gcp,
  intervalMinutes: 5, renewalDays: 7 };
const makeLeaf = name => {
  const cert = join(dir, name + '.pem');
  execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-days', '30', '-subj', '/CN=' + name + '.fixture', '-out', cert, '-keyout', join(dir, name + '.key')], { stdio: 'ignore' });
  const pem = readFileSync(cert, 'utf8');
  return { name: parent + '/certificates/' + name, issuerCertificateAuthority: parent + '/certificateAuthorities/payments-ca',
    pemCertificate: pem };
};

try {
  const checkout = makeLeaf('checkout');
  const unrelated = makeLeaf('order-admin');
  const leaf = new X509Certificate(checkout.pemCertificate).fingerprint256.replaceAll(':', '').toLowerCase();
  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'c'.repeat(64) });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true);
  topology.issuerInventory = id => issuers.snapshots(id);
  const owner = { id: 'payments-support', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Storefront' };
  const to = { id: 'payments', name: 'Payment service', ci: { id: 'payments-ci', support: owner, owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete checkout', maxAgeSeconds: 120 });
  const policy = hash('Google CA fixture policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
    workflow: 'checkout', path: path.id, policy, version, lane: 'live', observedAt: new Date().toISOString(),
    identitySha256: leaf, trust: 'accepted', operation: 'passed', detail: 'Checkout fixture accepted' }, observer.privateKey));
  const config = { id: 'google-payments', revision: null, token: secret, provider };
  assert.throws(() => issuers.configure(target, 'admin', { ...config, token: secret.replace(googleTokenUrl, 'https://fixture.invalid') }),
    /Google token endpoint/);
  issuers.configure(target, 'admin', config);
  const state = () => issuers.state(target)[0];
  const report = () => issuers.googleCaReport(target, config.id).evidence;
  const verified = evidence => verifyTrustExport(evidence, 'google-ca-report', scope);
  const notifications = () => db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  let mode = 'baseline';
  const requests = [];
  const fetcher = async (url, request) => {
    assert.equal(request.redirect, 'error');
    if (url.href === googleTokenUrl) {
      if (mode === 'unavailable') return new Response(null, { status: 503 });
      assert.equal(request.method, 'POST');
      assert.equal(request.body.get('grant_type'), 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      const [header, claims, signature] = request.body.get('assertion').split('.');
      assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + claims), account.publicKey, Buffer.from(signature, 'base64url')));
      const json = JSON.parse(Buffer.from(claims, 'base64url'));
      assert.equal(json.aud, googleTokenUrl);
      assert.equal(json.iss, gcp.serviceAccount);
      assert.equal(json.exp - json.iat, 300);
      return Response.json({ token_type: 'Bearer', access_token: token });
    }
    assert.equal(url.origin, googleCaOrigin);
    assert.equal(url.pathname, '/v1/' + parent + '/certificates');
    assert.equal(request.headers.authorization, 'Bearer ' + token);
    const cursor = url.searchParams.get('pageToken');
    requests.push(cursor);
    if (mode === 'wrong-pool') return Response.json({ certificates: [{ ...checkout, name: checkout.name.replace(gcp.pool, 'other') }] });
    const revocationDetails = { revocationState: 'KEY_COMPROMISE', revocationTime: new Date(Date.now() - 1000).toISOString() };
    if (cursor) {
      assert.equal(cursor, 'fixture-cursor-2');
      return Response.json({ certificates: [{ ...unrelated, revocationDetails }], ...(mode === 'partial' && { unreachable: [gcp.location] }) });
    }
    return Response.json({ certificates: [mode === 'baseline' ? checkout : { ...checkout, revocationDetails }], nextPageToken: 'fixture-cursor-2' });
  };
  await issuers.refresh(target, config.id, fetcher);
  const baseline = report();
  assert.equal(verified(baseline).coverage, 'current');
  assert.equal(notifications().length, 0, 'Unrelated revocation does not alert Checkout');
  assert.deepEqual(requests, [null, 'fixture-cursor-2']);
  mode = 'partial';
  await issuers.refresh(target, config.id, fetcher);
  const compromised = report();
  assert.equal(verified(compromised).coverage, 'partial');
  assert.equal(verified(compromised).revoked, 2);
  assert.deepEqual(notifications().map(row => [row.kind, row.recipients, row.fingerprint]),
    [['issuer-certificate-compromise-reported', [owner.id], leaf]]);
  const signed = openSignedEnvelope(compromised, 'google-ca-report', [scope.coordinator]).payload;
  assert.equal(signed.certificates.find(row => row.fingerprint === leaf).paths[0].owner, owner.id);
  assert.doesNotMatch(JSON.stringify(state()) + JSON.stringify(signed), /PRIVATE KEY|short-lived-token/);
  assert.equal(trust.view(target).workflows[0].health.state, 'healthy', 'Provider-reported revocation does not invent transport or application failure');
  await issuers.refresh(target, config.id, fetcher);
  assert.equal(notifications().length, 1);
  mode = 'wrong-pool';
  await assert.rejects(() => readIssuer(provider, secret, fetcher), /outside the enrolled CA pool/);
  await issuers.refresh(target, config.id, fetcher);
  assert.equal(verified(report()).coverage, 'stale');
  mode = 'unavailable';
  await issuers.refresh(target, config.id, fetcher);
  assert.equal(verified(report()).coverage, 'stale');
  if (process.env.TRUSTSPAN_GOOGLE_CA_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_GOOGLE_CA_EVIDENCE, JSON.stringify({
    scope: 'Isolated Google CA Service API and OAuth fixture, with a signed checkout observation and local owner routing',
    verification, baseline, compromised, unavailable: report(),
  }, null, 2) + '\n');
  console.log('Verified Google service account signing, pool isolation, scoped compromise alerts, and stale or partial issuer coverage.');
} finally {
  db.close();
  rmSync(dir, { recursive: true, force: true });
}
