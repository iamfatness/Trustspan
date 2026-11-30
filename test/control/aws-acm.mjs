import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { ACMClient } from '@aws-sdk/client-acm';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { AwsAcmInventory } from '../../src/trust-aws-acm.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { IssuerActions, issuerApproval } from '../../src/trust-issuer-actions.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const target = 'acm-stage';
const region = 'us-east-1';
const roleArn = 'arn:aws:iam::123456789012:role/acm-inventory';
const writeRoleArn = 'arn:aws:iam::123456789012:role/acm-renewal';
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
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [reviewer.publicKey] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);

const date = time => new Date(time).toISOString();
const issuerFile = join(root, 'issuer.pem');
const issuerKey = join(root, 'issuer.key');
const openssl = args => execFileSync('openssl', args, { stdio: 'ignore' });
const leaf = id => {
  const file = join(root, id + '.pem');
  const csr = join(root, id + '.csr');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + hostname,
    '-addext', 'subjectAltName=DNS:' + hostname, '-keyout', join(root, id + '.key'), '-out', csr]);
  openssl(['x509', '-req', '-in', csr, '-CA', issuerFile, '-CAkey', issuerKey, '-copy_extensions', 'copy',
    '-days', '60', '-set_serial', '0x' + id, '-out', file]);
  const pem = readFileSync(file, 'utf8');
  const cert = new X509Certificate(pem);
  return { pem, cert, fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase() };
};

try {
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '365', '-subj', '/CN=ACM Fixture CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', issuerKey, '-out', issuerFile]);
  const first = leaf('1234');
  const next = leaf('1235');
  let current = first;
  let wrongLeaf = false;
  let unreadable = false;
  let foreign = false;
  let status = 'ISSUED';
  let renewalStatus = 'FAILED';
  let type = 'AMAZON_ISSUED';
  let losesRenewalResponse = false;
  let renewalSubmissions = 0;
  const calls = [];
  const makeClient = context => {
    assert.deepEqual(context, context.write ? { roleArn: writeRoleArn, region, externalId: 'fixture-acm-renewal', write: true } :
      { roleArn, region, externalId: 'fixture-acm' });
    return new ACMClient({ region, endpoint: 'https://acm.us-east-1.amazonaws.com', maxAttempts: 1,
      credentials: { accessKeyId: 'ACMFIXTURE', secretAccessKey: 'placeholder' }, requestHandler: { async handle(request) {
        assert.equal(request.hostname, 'acm.us-east-1.amazonaws.com');
        assert.match(request.headers.authorization, /Credential=ACMFIXTURE\//);
        const operation = request.headers['x-amz-target'].split('.').at(-1);
        const input = JSON.parse(Buffer.from(request.body).toString());
        calls.push({ operation, input });
        const reply = (value, statusCode = 200) => ({ response: { statusCode, headers: { 'content-type': 'application/x-amz-json-1.1' },
          body: Buffer.from(JSON.stringify(value)) } });
        if (operation === 'RenewCertificate') {
          assert.equal(context.write, true);
          assert.deepEqual(input, { CertificateArn: watched });
          renewalSubmissions++;
          renewalStatus = 'PENDING_AUTO_RENEWAL';
          if (losesRenewalResponse) throw new Error('Fixture loses the ACM acknowledgement after submission');
          return reply({});
        }
        assert.ok(!context.write, 'ACM read calls use the inventory role');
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
            Type: type, CertificateKeyPairOrigin: 'AWS_MANAGED', Options: { Export: 'ENABLED' },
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
  const acm = new AwsAcmInventory(JSON.stringify({ [target]: [{ roleArn, externalId: 'fixture-acm' }] }), makeClient,
    JSON.stringify({ [target]: [{ roleArn: writeRoleArn, externalId: 'fixture-acm-renewal' }] }));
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
  const actions = new IssuerActions(trust, issuers, setup, topology, () => true);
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

  const operator = { id: 'renewal-operator', role: 'operator' };
  const approver = { id: 'renewal-approver', role: 'approver', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
  const caPem = readFileSync(issuerFile, 'utf8');
  const actionAccess = { provider: source.id, providerRevision: state().revision, revision: null, token: '',
    configuration: { awsRole: writeRoleArn, issuerCertificate: caPem } };
  assert.throws(() => actions.configure(target, 'admin', { ...actionAccess,
    configuration: { ...actionAccess.configuration, awsRole: roleArn } }), /separate approved ACM renewal role/);
  actions.configure(target, 'admin', actionAccess);
  const renewal = { provider: source.id, certificateArn: watched, fingerprint: next.fingerprint, action: 'renew',
    reason: 'Renew checkout before the change window', csr: null };
  type = 'IMPORTED';
  await assert.rejects(actions.propose(target, operator, renewal), /eligible ACM-issued certificate/);
  type = 'AMAZON_ISSUED';
  const { proposal } = await actions.propose(target, operator, renewal);
  assert.equal(proposal.certificateArn, watched);
  assert.deepEqual(proposal.replacement.dns, [hostname]);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
  const approval = seal(issuerApproval(proposal, date(Date.now())), reviewer.privateKey);
  assert.throws(() => actions.approve(target, proposal.id, { ...approver, id: operator.id }, approval), /independent/);
  actions.approve(target, proposal.id, approver, approval);
  type = 'IMPORTED';
  await assert.rejects(actions.execute(target, proposal.id, operator), /eligibility or action role changed/);
  assert.equal(renewalSubmissions, 0);
  type = 'AMAZON_ISSUED';
  losesRenewalResponse = true;
  const uncertain = await actions.execute(target, proposal.id, operator);
  assert.equal(uncertain.status, 'uncertain');
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.reconcile(target, proposal.id, operator, null)).status, 'uncertain');
  assert.equal(renewalSubmissions, 1);
  await sleep(1000);
  const renewed = leaf('1236');
  current = renewed;
  renewalStatus = 'SUCCESS';
  const reconciled = await actions.reconcile(target, proposal.id, operator, null);
  assert.equal(reconciled.status, 'provider-applied');
  assert.equal(reconciled.acknowledged, false);
  assert.equal(reconciled.providerResult.fingerprint, renewed.fingerprint);
  const verified = () => verifyTrustExport(actions.report(target, proposal.id).evidence, 'issuer-action-report', scope);
  assert.equal(verified().client, 'unverified');
  await observe(next);
  assert.equal(verified().client, 'unverified');
  await observe(renewed);
  assert.equal(verified().client, 'verified');
  if (process.env.TRUSTSPAN_ACM_RENEWAL_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ACM_RENEWAL_EVIDENCE,
    JSON.stringify({ source: 'ACM SDK transport fixture with signed workflow checks', verification,
      report: actions.report(target, proposal.id).evidence }, null, 2) + '\n');
  await refresh();
  losesRenewalResponse = false;
  const retry = (await actions.propose(target, operator, { ...renewal, fingerprint: renewed.fingerprint, reason: 'Prepare the next renewal window' })).proposal;
  actions.approve(target, retry.id, approver, seal(issuerApproval(retry, date(Date.now())), reviewer.privateKey));
  const submitted = await actions.execute(target, retry.id, operator);
  assert.equal(submitted.status, 'provider-pending');
  assert.equal(submitted.acknowledged, true);
  await sleep(5);
  renewalStatus = 'FAILED';
  assert.equal((await actions.reconcile(target, retry.id, operator, null)).status, 'provider-rejected');
  assert.equal(verifyTrustExport(actions.report(target, retry.id).evidence, 'issuer-action-report', scope).issuer, 'provider-rejected');
  assert.equal(renewalSubmissions, 2);

  status = 'REVOKED';
  unreadable = true;
  await refresh();
  const revoked = state().inventory.certificates.find(row => row.fingerprint === renewed.fingerprint);
  assert.deepEqual(revoked.findings.slice(0, 2), ['compromise-reported', 'revoked']);
  assert.ok(!state().inventory.certificates.find(row => row.fingerprint === first.fingerprint).findings.includes('revoked'));
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-compromise-reported' && message.fingerprint === renewed.fingerprint &&
    message.recipients.includes(owner.id)));
  await observe(renewed, false);
  assert.ok(state().inventory.certificates.find(row => row.fingerprint === renewed.fingerprint).findings.includes('client-rejected'));
  console.log('Verified scoped ACM discovery, approval, single-dispatch renewal, lost acknowledgement recovery, compromise, and signed client verification.');
} finally {
  db.close();
  rmSync(root, { recursive: true, force: true });
}
