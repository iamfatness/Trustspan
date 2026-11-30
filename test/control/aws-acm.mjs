import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { ACMClient } from '@aws-sdk/client-acm';
import { seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { AwsAcmInventory } from '../../src/trust-aws-acm.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';

const target = 'acm-stage';
const region = 'us-east-1';
const roleArn = 'arn:aws:iam::123456789012:role/acm-inventory';
const arn = suffix => 'arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-00000000000' + suffix;
const watched = arn('1');
const pending = arn('2');
const hostname = 'checkout.acm.example';
const root = mkdtempSync(join(tmpdir(), 'trustspan-acm-'));
const db = new DatabaseSync(':memory:');
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, observer, reviewer] = [key(), key(), key()];
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('ACM fixture') };
const scope = { ...verificationScope({ manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [reviewer.publicKey] } }),
  privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);

const date = time => new Date(time).toISOString();
const leaf = id => {
  const file = join(root, id + '.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '60',
    '-set_serial', '0x' + id, '-subj', '/CN=' + hostname, '-keyout', join(root, id + '.key'), '-out', file], { stdio: 'ignore' });
  const pem = readFileSync(file, 'utf8');
  const cert = new X509Certificate(pem);
  return { pem, cert, fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase() };
};

try {
  const first = leaf('1234');
  const next = leaf('1235');
  let current = first;
  let wrongLeaf = false;
  let unreadable = false;
  let foreign = false;
  let status = 'ISSUED';
  let renewalStatus = 'FAILED';
  const calls = [];
  const makeClient = context => {
    assert.deepEqual(context, { roleArn, region, externalId: 'fixture-acm' });
    return new ACMClient({ region, endpoint: 'https://acm.us-east-1.amazonaws.com', maxAttempts: 1,
      credentials: { accessKeyId: 'ACMFIXTURE', secretAccessKey: 'placeholder' }, requestHandler: { async handle(request) {
        assert.equal(request.hostname, 'acm.us-east-1.amazonaws.com');
        assert.match(request.headers.authorization, /Credential=ACMFIXTURE\//);
        const operation = request.headers['x-amz-target'].split('.').at(-1);
        const input = JSON.parse(Buffer.from(request.body).toString());
        calls.push({ operation, input });
        const reply = (value, statusCode = 200) => ({ response: { statusCode, headers: { 'content-type': 'application/x-amz-json-1.1' },
          body: Buffer.from(JSON.stringify(value)) } });
        if (operation === 'ListCertificates') {
          assert.ok(input.Includes.keyTypes.includes('EC_prime256v1') && input.CertificateKeyPairOrigins.includes('ACME'));
          if (input.NextToken) {
            assert.equal(input.NextToken, 'opaque / +');
            return reply({ CertificateSummaryList: [{ CertificateArn: pending, DomainName: 'pending.acm.example', Status: 'PENDING_VALIDATION' }] });
          }
          return reply({ CertificateSummaryList: [{ CertificateArn: foreign ? watched.replace('123456789012', '000000000000') : watched,
            DomainName: hostname, Status: status }], NextToken: 'opaque / +' });
        }
        if (operation === 'DescribeCertificate') {
          if (input.CertificateArn === pending) {
            return reply({ Certificate: { CertificateArn: pending, DomainName: 'pending.acm.example', Status: 'PENDING_VALIDATION',
              DomainValidationOptions: [{ ResourceRecord: { Value: 'fixture-private-dns-validation' } }] } });
          }
          assert.equal(input.CertificateArn, watched);
          return reply({ Certificate: { CertificateArn: watched, DomainName: hostname, Status: status,
            Serial: current.cert.serialNumber.match(/../g).join(':'), NotBefore: current.cert.validFromDate.getTime() / 1000,
            NotAfter: current.cert.validToDate.getTime() / 1000, InUseBy: ['fixture-private-attachment'], RenewalEligibility: 'ELIGIBLE',
            RenewalSummary: { RenewalStatus: renewalStatus, UpdatedAt: Date.now() / 1000 },
            ...(status === 'REVOKED' && { RevocationReason: 'KEY_COMPROMISE', RevokedAt: Date.now() / 1000 }) } });
        }
        assert.equal(operation, 'GetCertificate');
        assert.equal(input.CertificateArn, watched);
        if (unreadable) return reply({ __type: 'ResourceNotFoundException' }, 400);
        return reply({ Certificate: wrongLeaf ? first.pem : current.pem });
      } } });
  };
  const acm = new AwsAcmInventory(JSON.stringify({ [target]: [{ roleArn, externalId: 'fixture-acm' }] }), makeClient);
  await assert.rejects(acm.discover('other-target', { roleArn, region }), /approved for this Trustspan target/);
  assert.deepEqual((await acm.discover(target, { roleArn, region })).certificates.map(row => row.arn), [watched, pending]);
  foreign = true;
  await assert.rejects(acm.discover(target, { roleArn, region }), /enrolled AWS account and Region/);
  foreign = false;

  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), {});
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true, acm);
  topology.issuerInventory = id => issuers.snapshots(id);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Customer' };
  const to = { id: 'payment-service', name: 'Payment', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100 });
  const policy = hash('ACM observed workflow policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const observe = async (certificate, accepted = true) => {
    await sleep(5);
    const now = Date.now();
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt: date(now), identitySha256: certificate.fingerprint,
      trust: accepted ? 'accepted' : 'rejected', operation: accepted ? 'passed' : 'unverified', detail: 'Signed fixture client result' },
    observer.privateKey), now);
  };

  const source = { id: 'acm-payments', revision: null, token: '', provider: { kind: 'aws-acm', label: 'Checkout ACM', origin: '', scope: '',
    namespace: '', intervalMinutes: 5, renewalDays: 30, aws: { roleArn, region, certificates: [watched, pending] } } };
  assert.throws(() => issuers.configure(target, 'admin', { ...source, token: 'fixture-secret' }), /scoped AWS role/);
  assert.throws(() => acm.validate(target, { ...source.provider.aws, certificates: [watched.replace(region, 'us-west-2')] }), /enrolled AWS account and Region/);
  issuers.configure(target, 'admin', source);
  const refresh = () => issuers.refresh(target, source.id);
  const state = () => issuers.state(target)[0];
  const notifications = () => db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  await observe(first);
  await refresh();
  assert.equal(state().coverage, 'current');
  assert.ok(state().inventory.resources.some(resource => resource.state === 'PENDING_VALIDATION'));
  assert.ok(!calls.some(call => call.operation === 'GetCertificate' && call.input.CertificateArn === pending));
  assert.ok(state().inventory.certificates[0].findings.includes('acm-renewal-failed'));
  assert.doesNotMatch(JSON.stringify(state()), /placeholder|private-dns-validation|private-attachment|BEGIN CERTIFICATE/);
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-acm-renewal-failed' && message.recipients.includes(owner.id)));

  current = next;
  renewalStatus = 'SUCCESS';
  wrongLeaf = true;
  await refresh();
  assert.equal(state().coverage, 'partial');
  assert.equal(state().inventory.certificates[0].acmUnverified, true);
  wrongLeaf = false;
  await refresh();
  assert.ok(state().inventory.certificates.find(row => row.fingerprint === first.fingerprint).findings.includes('acm-replaced-leaf-observed'));
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-acm-replaced-leaf-observed' && message.recipients.includes(owner.id)));
  await observe(next);
  assert.ok(!state().inventory.certificates.find(row => row.fingerprint === first.fingerprint).findings.includes('acm-replaced-leaf-observed'));

  status = 'REVOKED';
  unreadable = true;
  await refresh();
  const revoked = state().inventory.certificates.find(row => row.fingerprint === next.fingerprint);
  assert.deepEqual(revoked.findings.slice(0, 2), ['compromise-reported', 'revoked']);
  assert.ok(!state().inventory.certificates.find(row => row.fingerprint === first.fingerprint).findings.includes('revoked'));
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-compromise-reported' && message.fingerprint === next.fingerprint &&
    message.recipients.includes(owner.id)));
  await observe(next, false);
  assert.ok(state().inventory.certificates.find(row => row.fingerprint === next.fingerprint).findings.includes('client-rejected'));
  console.log('Verified scope-bound ACM discovery, managed renewal signals, exact leaf transitions and compromise, and owner routing.');
} finally {
  db.close();
  rmSync(root, { recursive: true, force: true });
}
