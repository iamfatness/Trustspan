import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, get } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { ACMClient } from '@aws-sdk/client-acm';
import { ACMPCAClient } from '@aws-sdk/client-acm-pca';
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
const publicArn = arn('4');
const publicReplacementArn = arn('5');
const hostname = 'checkout.acm.example';
const authority = 'arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/12345678-1234-1234-1234-000000000003';
const crlOrigin = 'https://crl.acm.example';
const crlUrl = crlOrigin + '/checkout.crl';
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
const openssl = args => execFileSync('openssl', args, { cwd: root, stdio: ['ignore', 'ignore', 'pipe'] });
const leaf = id => {
  const file = join(root, id + '.pem');
  const csr = join(root, id + '.csr');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + hostname,
    '-addext', 'subjectAltName=DNS:' + hostname, '-addext', 'crlDistributionPoints=URI:http://crl.acm.example/checkout.crl', '-keyout', join(root, id + '.key'), '-out', csr]);
  openssl(['x509', '-req', '-in', csr, '-CA', issuerFile, '-CAkey', issuerKey, '-copy_extensions', 'copy',
    '-days', '60', '-set_serial', '0x' + id, '-out', file]);
  const pem = readFileSync(file, 'utf8');
  const cert = new X509Certificate(pem);
  return { pem, cert, fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase() };
};

async function checkoutWithCrl(leafId, crlPath) {
  const ca = readFileSync(issuerFile);
  const server = createServer({ key: readFileSync(join(root, leafId + '.key')), cert: readFileSync(join(root, leafId + '.pem')) },
    (_, response) => response.end('Payment completed'));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve, reject) => {
      get({ hostname: '127.0.0.1', port: server.address().port, servername: hostname, ca,
        crl: readFileSync(join(root, crlPath)), agent: false }, response => {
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
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '365', '-subj', '/CN=ACM Fixture CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', issuerKey, '-out', issuerFile]);
  writeFileSync(join(root, 'index.txt'), '');
  writeFileSync(join(root, 'serial'), '1000\n');
  writeFileSync(join(root, 'fixture.cnf'), `[ca]
default_ca=fixture
[fixture]
database=index.txt
certificate=issuer.pem
private_key=issuer.key
new_certs_dir=.
serial=serial
default_md=sha256
default_crl_days=1
default_days=60
policy=policy
[policy]
commonName=supplied
[valid_partition]
issuingDistributionPoint=critical,@valid_idp
[valid_idp]
fullname=URI:http://crl.acm.example/checkout.crl
[other_partition]
issuingDistributionPoint=critical,@other_idp
[other_idp]
fullname=URI:http://crl.acm.example/other.crl
`);
  const makeCrl = (name, ...extensions) => openssl(['ca', '-batch', '-config', 'fixture.cnf', '-gencrl', '-out', name, ...extensions]);
  let servedCrl = 'empty.crl';
  makeCrl(servedCrl);
  const first = leaf('1234');
  const next = leaf('1235');
  const publicCertificate = leaf('1237');
  const publicReplacement = leaf('1238');
  let current = first;
  let wrongLeaf = false;
  let unreadable = false;
  let foreign = false;
  let status = 'ISSUED';
  let renewalStatus = 'FAILED';
  let type = 'PRIVATE';
  let losesRenewalResponse = false;
  let renewalSubmissions = 0;
  let revocationSubmissions = 0;
  let publicRevocationSubmissions = 0;
  let publicInUse = false;
  let publicExported = false;
  let publicRevokedAt;
  let publicCurrent = publicCertificate;
  const calls = [];
  const makeClient = context => {
    assert.deepEqual(context, context.write ? { roleArn: writeRoleArn, region, externalId: 'fixture-acm-renewal', write: true, ...(context.privateCa && { privateCa: true }) } :
      { roleArn, region, externalId: 'fixture-acm' });
    const Client = context.privateCa ? ACMPCAClient : ACMClient;
    const endpoint = context.privateCa ? 'acm-pca.us-east-1.amazonaws.com' : 'acm.us-east-1.amazonaws.com';
    return new Client({ region, endpoint: 'https://' + endpoint, maxAttempts: 1,
      credentials: { accessKeyId: 'ACMFIXTURE', secretAccessKey: 'placeholder' }, requestHandler: { async handle(request) {
        assert.equal(request.hostname, endpoint);
        assert.match(request.headers.authorization, /Credential=ACMFIXTURE\//);
        const operation = request.headers['x-amz-target'].split('.').at(-1);
        const input = JSON.parse(Buffer.from(request.body).toString());
        calls.push({ operation, input });
        const reply = (value, statusCode = 200) => ({ response: { statusCode, headers: { 'content-type': 'application/x-amz-json-1.1' },
          body: Buffer.from(JSON.stringify(value)) } });
        if (operation === 'RevokeCertificate') {
          if (!context.privateCa) {
            assert.equal(context.write, true);
            assert.deepEqual(input, { CertificateArn: publicArn, RevocationReason: 'KEY_COMPROMISE' });
            publicRevocationSubmissions++;
            publicRevokedAt = Date.now();
            throw new Error('Fixture loses the public ACM acknowledgement after submission');
          }
          assert.equal(context.privateCa, true);
          assert.deepEqual(input, { CertificateAuthorityArn: authority, CertificateSerial: next.cert.serialNumber, RevocationReason: 'SUPERSEDED' });
          revocationSubmissions++;
          throw new Error('Fixture loses the PCA acknowledgement after submission');
        }
        if (operation === 'RenewCertificate') {
          assert.equal(context.write, true);
          assert.deepEqual(input, { CertificateArn: watched });
          renewalSubmissions++;
          renewalStatus = 'PENDING_AUTO_RENEWAL';
          if (losesRenewalResponse) throw new Error('Fixture loses the ACM acknowledgement after submission');
          return reply({});
        }
        assert.ok(!context.write, 'ACM read calls use the inventory role');
        if (operation === 'SearchCertificates') {
          assert.deepEqual(input, { FilterStatement: { Filter: { CertificateArn: publicArn } }, MaxResults: 2 });
          return reply({ Results: [{ CertificateArn: publicArn, X509Attributes: { SerialNumber: publicCurrent.cert.serialNumber },
            CertificateMetadata: { AcmCertificateMetadata: { Exported: publicExported, InUse: publicInUse } } }] });
        }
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
          if ([publicArn, publicReplacementArn].includes(input.CertificateArn)) {
            const original = input.CertificateArn === publicArn;
            const selected = original ? publicCurrent : publicReplacement;
            const revoked = original && publicRevokedAt;
            return reply({ Certificate: { CertificateArn: input.CertificateArn, DomainName: hostname, Status: revoked ? 'REVOKED' : 'ISSUED',
              Type: 'AMAZON_ISSUED', CertificateKeyPairOrigin: 'AWS_MANAGED', Options: { Export: 'ENABLED' },
              Serial: selected.cert.serialNumber, NotBefore: selected.cert.validFromDate.getTime() / 1000,
              NotAfter: selected.cert.validToDate.getTime() / 1000, InUseBy: original && publicInUse ? ['fixture-aws-attachment'] : [],
              ...(revoked && { RevocationReason: 'KEY_COMPROMISE', RevokedAt: publicRevokedAt / 1000 }) } });
          }
          if (input.CertificateArn === pending) {
            return reply({ Certificate: { CertificateArn: pending, DomainName: 'pending.acm.example', Status: 'PENDING_VALIDATION',
              DomainValidationOptions: [{ ResourceRecord: { Value: 'fixture-private-dns-validation' } }] } });
          }
          assert.equal(input.CertificateArn, watched);
          return reply({ Certificate: { CertificateArn: watched, DomainName: hostname, Status: status,
            Type: type, CertificateAuthorityArn: authority, CertificateKeyPairOrigin: 'AWS_MANAGED', Options: { Export: 'ENABLED' },
            Serial: current.cert.serialNumber.match(/../g).join(':'), NotBefore: current.cert.validFromDate.getTime() / 1000,
            NotAfter: current.cert.validToDate.getTime() / 1000, InUseBy: ['fixture-private-attachment'], RenewalEligibility: 'ELIGIBLE',
            RenewalSummary: { RenewalStatus: renewalStatus, UpdatedAt: Date.now() / 1000 },
            ...(status === 'REVOKED' && { RevocationReason: 'KEY_COMPROMISE', RevokedAt: Date.now() / 1000 }) } });
        }
        assert.equal(operation, 'GetCertificate');
        if (input.CertificateArn === publicArn) return publicRevokedAt ? reply({ __type: 'ResourceNotFoundException' }, 400) :
          reply({ Certificate: publicCurrent.pem });
        if (input.CertificateArn === publicReplacementArn) return reply({ Certificate: publicReplacement.pem });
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
  const setup = new TrustSetup(db, targets, new Map(), { allowedOrigins: crlOrigin });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true, acm);
  topology.issuerInventory = id => issuers.snapshots(id);
  const actions = new IssuerActions(trust, issuers, setup, topology, () => true, async (url, options) => {
    assert.equal(String(url), crlUrl);
    assert.equal(options.redirect, 'error');
    return new Response(readFileSync(join(root, servedCrl)));
  });
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Customer' };
  const to = { id: 'payment-service', name: 'Payment', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100 });
  const policy = hash('ACM observed workflow policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const observe = async (certificate, accepted = true, retired = null) => {
    await sleep(5);
    const now = Date.now();
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt: date(now), identitySha256: certificate.fingerprint,
      trust: accepted ? 'accepted' : 'rejected', operation: accepted ? 'passed' : 'unverified', detail: 'Signed fixture client result',
      ...(retired && { retirement: { identitySha256: retired.fingerprint, outcome: 'rejected', reason: 'certificate-revoked' } }) },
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
    configuration: { awsRole: writeRoleArn, issuerCertificate: caPem, privateCa: { authority, crlUrl } } };
  assert.throws(() => actions.configure(target, 'admin', { ...actionAccess,
    configuration: { ...actionAccess.configuration, awsRole: roleArn } }), /separate approved ACM renewal role/);
  actions.configure(target, 'admin', actionAccess);
  const renewal = { provider: source.id, certificateArn: watched, fingerprint: next.fingerprint, action: 'renew',
    reason: 'Renew checkout before the change window', csr: null };
  type = 'IMPORTED';
  await assert.rejects(actions.propose(target, operator, renewal), /eligible ACM-issued certificate/);
  type = 'PRIVATE';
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
  type = 'PRIVATE';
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
  const revocation = { provider: source.id, certificateArn: watched, fingerprint: next.fingerprint, action: 'revoke',
    renewal: proposal.id, reason: 'Retire the verified checkout predecessor', revocationReason: 'SUPERSEDED', csr: null };
  await observe(next);
  await assert.rejects(actions.propose(target, operator, revocation), /Verify the replacement/);
  await observe(renewed);
  const retirement = (await actions.propose(target, operator, revocation)).proposal;
  assert.equal(retirement.serial, next.cert.serialNumber);
  await assert.rejects(actions.execute(target, retirement.id, operator), /Independent approval/);
  actions.approve(target, retirement.id, approver, seal(issuerApproval(retirement, date(Date.now())), reviewer.privateKey));
  assert.equal((await actions.execute(target, retirement.id, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, retirement.id, operator)).status, 'uncertain');
  assert.equal(revocationSubmissions, 1);
  openssl(['ca', '-batch', '-config', 'fixture.cnf', '-revoke', '1235.pem', '-crl_reason', 'superseded']);
  makeCrl('wrong.crl', '-crlexts', 'other_partition');
  makeCrl('right.crl', '-crlexts', 'valid_partition');
  servedCrl = 'wrong.crl';
  await assert.rejects(actions.reconcile(target, retirement.id, operator, null), /distribution point/);
  servedCrl = 'right.crl';
  assert.equal((await actions.reconcile(target, retirement.id, operator, null)).status, 'provider-applied');
  const report = () => actions.report(target, retirement.id).evidence;
  assert.equal(verifyTrustExport(report(), 'issuer-action-report', scope).client, 'unverified');
  await observe(renewed, true, next);
  assert.equal(verifyTrustExport(report(), 'issuer-action-report', scope).client, 'verified');
  if (process.env.TRUSTSPAN_PCA_REVOCATION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_PCA_REVOCATION_EVIDENCE,
    JSON.stringify({ source: 'AWS SDK and client fixtures with issuer-signed partitioned CRL', verification, report: report() }, null, 2) + '\n');
  await refresh();
  assert.ok(state().inventory.certificates.find(row => row.fingerprint === next.fingerprint).findings.includes('revoked'));
  assert.ok(notifications().some(message => message.kind === 'issuer-certificate-revoked' && message.fingerprint === next.fingerprint &&
    message.recipients.includes(owner.id)));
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

  const publicSource = { ...source, id: 'public-acm', provider: { ...source.provider, label: 'Public ACM checkout',
    aws: { ...source.provider.aws, certificates: [publicArn, publicReplacementArn] } } };
  issuers.configure(target, 'admin', publicSource);
  await issuers.refresh(target, publicSource.id);
  const publicProvider = issuers.state(target).find(item => item.id === publicSource.id);
  actions.configure(target, 'admin', { provider: publicSource.id, providerRevision: publicProvider.revision,
    revision: null, token: '', configuration: { awsRole: writeRoleArn, issuerCertificate: readFileSync(issuerFile, 'utf8'), publicAcm: true } });
  const publicRequest = { provider: publicSource.id, action: 'revoke', certificateArn: publicArn, fingerprint: publicCertificate.fingerprint,
    replacementArn: publicReplacementArn, replacementFingerprint: publicReplacement.fingerprint, csr: null,
    reason: 'Revoke the public checkout leaf after replacement', revocationReason: 'KEY_COMPROMISE', crlUrl };
  await observe(publicCertificate);
  await assert.rejects(actions.propose(target, operator, { ...publicRequest, replacementArn: publicArn }), /separate ACM ARN/);
  await assert.rejects(actions.propose(target, operator, publicRequest), /exported and is detached/);
  publicExported = true;
  publicInUse = true;
  await assert.rejects(actions.propose(target, operator, publicRequest), /no AWS service associations/);
  publicInUse = false;
  await assert.rejects(actions.propose(target, operator, publicRequest), /Verify the exact ACM replacement/);
  await observe(publicReplacement);
  const approvedPublic = (await actions.propose(target, operator, publicRequest)).proposal;
  await assert.rejects(actions.execute(target, approvedPublic.id, operator), /Independent approval/);
  actions.approve(target, approvedPublic.id, approver, seal(issuerApproval(approvedPublic, date(Date.now())), reviewer.privateKey));
  publicCurrent = first;
  await assert.rejects(actions.execute(target, approvedPublic.id, operator), /predecessor leaf changed/);
  publicCurrent = publicCertificate;
  await observe(publicCertificate);
  await assert.rejects(actions.execute(target, approvedPublic.id, operator), /Verify the exact ACM replacement/);
  assert.equal(publicRevocationSubmissions, 0);
  await observe(publicReplacement);
  assert.equal((await actions.execute(target, approvedPublic.id, operator)).status, 'uncertain');
  assert.equal((await actions.reconcile(target, approvedPublic.id, operator, null)).status, 'uncertain');
  openssl(['ca', '-batch', '-config', 'fixture.cnf', '-revoke', '1237.pem', '-crl_reason', 'keyCompromise']);
  makeCrl('public.crl');
  servedCrl = 'public.crl';
  assert.equal((await actions.reconcile(target, approvedPublic.id, operator, null)).status, 'provider-applied');
  const publicReport = () => actions.report(target, approvedPublic.id).evidence;
  const pendingClient = publicReport();
  assert.equal(verifyTrustExport(pendingClient, 'issuer-action-report', scope).client, 'unverified');
  await assert.rejects(checkoutWithCrl('1237', servedCrl), { code: 'CERT_REVOKED' });
  assert.deepEqual(await checkoutWithCrl('1238', servedCrl), { status: 200, body: 'Payment completed' });
  await observe(publicReplacement, true, publicCertificate);
  const finalPublic = publicReport();
  assert.equal(verifyTrustExport(finalPublic, 'issuer-action-report', scope).client, 'verified');
  assert.equal((await actions.execute(target, approvedPublic.id, operator)).status, 'provider-applied');
  assert.equal(publicRevocationSubmissions, 1);
  if (process.env.TRUSTSPAN_PUBLIC_ACM_REVOCATION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_PUBLIC_ACM_REVOCATION_EVIDENCE,
    JSON.stringify({ source: 'Simulated AWS ACM transport with issuer-signed CRL and loopback HTTPS client checks', verification,
      pendingClient, report: finalPublic }, null, 2) + '\n');
  console.log('Verified scoped ACM discovery, approval, single-dispatch renewal, lost acknowledgement recovery, compromise, and signed client verification.');
} finally {
  db.close();
  rmSync(root, { recursive: true, force: true });
}
