import assert from 'node:assert/strict';
import { X509Certificate, createPublicKey, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import { digest, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { assessImpact, impactSubjects } from './trust-impact.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { acmRenewable, azureCertificateName, azureCertificateVersion, azureVaultCertificate, azureVaultOperation, azureVaultOrigin,
  azureVaultPolicy, azureVaultToken, certificateMetadata, digiCertRequest, digiId, disableAzureVaultCertificate,
  createGoogleCaCertificate, googleCaCertificate, googleCaTemplateDigest, googleCaToken, mergeAzureVaultCertificate,
  renewAzureVaultCertificate, requireGoogleEnterprise, vaultRequest } from './trust-issuers.mjs';
import { azureGuid } from './trust-azure-auth.mjs';
import { digiCrlEvidence, eligibleDigiOrder, fetchDigiCrl, issuerCrlEvidence, readDigiOrder, readDigiRequest, sendDigiAction, validateCrlUrl } from './trust-digicert-actions.mjs';
import { assertInitialOrderScope, checkDigiInitialEnrollment, digiInitialPolicy, initialDigiKind,
  readDigiInitial, sendDigiInitial } from './trust-digicert-orders.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { restoreSchema } from './restore-guard.mjs';
import { acmeInventoryPolicy, readEnrolledAcmeLeaf, revokeAcmeLeaf } from './trust-acme.mjs';
import { googleCaAuthorityName, googleCaCertificateName, googleCaKey, googleCaParent, googleCaPolicy, googleCaTemplateName } from './trust-google-ca.mjs';

const serialPattern = /^(?:[0-9a-f]{2}[:-]){1,31}[0-9a-f]{2}$/i;
const domain = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const rolePattern = /^[a-zA-Z0-9_-]{1,100}$/;
const revocationWindow = 60 * 60 * 1000;
const date = time => new Date(time).toISOString();
export const fingerprint = cert => digest(cert.raw);
export const keyHash = cert => digest(cert.publicKey.export({ type: 'spki', format: 'der' }));
const rawSerial = serial => serial.replaceAll(/[:-]/g, '').toLowerCase().replace(/^0+(?=[0-9a-f])/, '');
const pem = (text, label) => typeof text === 'string' && text.length <= 16384 &&
  new RegExp('^-----BEGIN ' + label + '-----\\r?\\n(?:[A-Za-z0-9+/=]+\\r?\\n)+-----END ' + label + '-----(?:\\r?\\n)?$').test(text);
const reads = ['pending', 'approved', 'dispatching', 'uncertain', 'provider-pending', 'provider-applied'];
const privateCaReasons = ['KEY_COMPROMISE', 'SUPERSEDED', 'CESSATION_OF_OPERATION'];
const leafRetirementProviders = ['aws-acm-public', 'acme', 'google-ca'];
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const acmCertificateArn = /^arn:(aws|aws-cn|aws-us-gov):acm:[a-z0-9-]+:[0-9]{12}:certificate\/[0-9a-f-]{36}$/;
const require = createRequire(import.meta.url);

function x509() {
  require('reflect-metadata');
  return require('@peculiar/x509');
}

export function certificate(text) {
  assert.ok(pem(text, 'CERTIFICATE'), 'Supply one PEM certificate');
  return new X509Certificate(text);
}

function names(value, wildcards = false) {
  const { DNS } = x509();
  const extension = value.getExtensions('2.5.29.17');
  assert.equal(extension.length, 1, 'A renewal requires a single DNS SAN extension');
  assert.ok(extension[0].names.items.every(item => {
    if (item.type !== DNS || typeof item.value !== 'string') return false;
    const hostname = wildcards ? item.value.replace(/^\*\./, '') : item.value;
    return domain.test(hostname) && !isIP(hostname);
  }),
    'Renewal supports DNS-only certificate names');
  const dns = [...new Set(extension[0].names.items.map(item => item.value.toLowerCase()))].sort();
  const cn = value.subjectName.getField('CN');
  assert.ok(dns.length && dns.length <= 25 && cn.length === 1 && dns.includes(cn[0].toLowerCase()), 'Use a DNS common name within the approved SANs');
  return { commonName: cn[0], dns, subject: value.subject };
}

export function leafNames(cert, wildcards = false) {
  const { X509Certificate: CertificateDetails } = x509();
  return names(new CertificateDetails(cert.raw), wildcards);
}

export async function requestedLeaf(csrPem, previous, azure = false) {
  const { Pkcs10CertificateRequest } = x509();
  assert.ok(pem(csrPem, 'CERTIFICATE REQUEST'), 'Supply one PEM certificate signing request');
  let csr;
  try {
    csr = new Pkcs10CertificateRequest(csrPem);
    assert.ok(await csr.verify(), 'Invalid CSR signature');
  } catch {
    assert.fail('The CSR could not be parsed and verified');
  }
  assert.ok(csr.attributes.length === 1 && csr.attributes[0].type === '1.2.840.113549.1.9.14' && csr.attributes[0].values.length === 1,
    'Use one certificate extension request in the CSR');
  if (azure) {
    const allowed = ['2.5.29.17', '2.5.29.15', '2.5.29.37', '2.5.29.19'];
    const types = csr.extensions.map(extension => extension.type);
    assert.ok(new Set(types).size === types.length && types.every(type => allowed.includes(type)) &&
      !csr.getExtension('2.5.29.19')?.ca, 'The Key Vault CSR may only request approved leaf extensions');
    const previousUsage = usage(previous);
    if (types.includes('2.5.29.15')) assert.equal(csr.getExtension('2.5.29.15').usages, previousUsage.key);
    if (types.includes('2.5.29.37')) assert.deepEqual([...csr.getExtension('2.5.29.37').usages].sort(), previousUsage.extended);
  } else assert.ok(csr.extensions.length === 1 && csr.extensions[0].type === '2.5.29.17', 'The renewal CSR may only request DNS SANs');
  const details = names(csr, azure);
  if (previous) assert.deepEqual(details, leafNames(previous, azure), 'Renewal cannot change the certificate subject or DNS names');
  const key = createPublicKey({ key: Buffer.from(csr.publicKey.rawData), type: 'spki', format: 'der' });
  assert.ok((key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048) ||
    (key.asymmetricKeyType === 'ec' && ['prime256v1', 'secp384r1', 'secp521r1'].includes(key.asymmetricKeyDetails.namedCurve)) ||
    key.asymmetricKeyType === 'ed25519', 'Use RSA 2048 or stronger, a supported NIST curve, or Ed25519');
  const publicKeySha256 = digest(Buffer.from(csr.publicKey.rawData));
  if (previous) assert.notEqual(publicKeySha256, keyHash(previous), 'Renewal requires a new key held by the requester');
  return { ...details, publicKeySha256, csrSha256: digest(Buffer.from(csr.rawData)) };
}

export function usage(cert) {
  const { X509Certificate: CertificateDetails } = x509();
  const extensions = new CertificateDetails(cert.raw);
  return {
    key: extensions.getExtension('2.5.29.15')?.usages ?? null,
    extended: [...(extensions.getExtension('2.5.29.37')?.usages ?? [])].sort(),
  };
}

export function expectedLeaf(cert, issuer) {
  assert.ok(!cert.ca && cert.checkIssued(issuer) && cert.verify(issuer.publicKey), 'Certificate is outside the pinned leaf issuer');
}

function checkRetirementPair(original, successor, issuer, at) {
  expectedLeaf(original, issuer);
  expectedLeaf(successor, issuer);
  assert.notEqual(rawSerial(original.serialNumber), rawSerial(successor.serialNumber), 'Choose a separately issued replacement leaf');
  assert.notEqual(keyHash(original), keyHash(successor), 'The replacement must use a separate key');
  assert.deepEqual(leafNames(original, true), leafNames(successor, true), 'The replacement must cover the approved subject and DNS names');
  assert.ok(successor.validFromDate.getTime() <= at && successor.validToDate.getTime() > at, 'The replacement is outside its validity period');
}

function checkProviderCrlReadback(proposal, proof, revokedAt, dispatchedAt, at, provider) {
  const from = Date.parse(dispatchedAt) - 1000;
  const until = Date.parse(at) + 5000;
  assert.ok(proof?.revocationCode === proposal.revocationReason &&
    [proof.revokedAt, revokedAt].every(value => typeof value === 'string' && Date.parse(value) >= from && Date.parse(value) <= until),
  provider + ' and the signed issuer CRL must confirm the approved revocation');
}

function checkReplacement(cert, previous, issuer, proposal, now) {
  const { X509Certificate: CertificateDetails } = x509();
  expectedLeaf(cert, issuer);
  assert.notEqual(fingerprint(cert), proposal.fingerprint, 'The issuer returned the original certificate');
  assert.equal(keyHash(cert), proposal.replacement.publicKeySha256, 'Replacement public key differs from the approved CSR');
  const { commonName, dns, subject } = proposal.replacement;
  assert.deepEqual(names(new CertificateDetails(cert.raw)), { commonName, dns, subject }, 'Replacement names differ from the approved CSR');
  assert.deepEqual(usage(cert), usage(previous), 'Replacement key usage differs from the enrolled leaf');
  const limit = proposal.providerKind === 'digicert' ? Date.parse(proposal.orderValidThrough + 'T23:59:59.999Z') :
    now + proposal.ttlHours * 3600000 + 5000;
  assert.ok(Date.parse(cert.validFromDate) <= now + 5000 && Date.parse(cert.validToDate) > now &&
    Date.parse(cert.validToDate) <= limit, 'Replacement validity is outside the approved window');
}

function checkGoogleIssuedLeaf(cert, original, issuer, proposal, result, dispatchedAt, now) {
  assert.equal(result.replacementId, proposal.replacementId);
  assert.equal(result.issuerResource, proposal.issuerResource);
  assert.equal(result.template, proposal.template);
  assert.ok(Date.parse(result.createdAt) >= Date.parse(dispatchedAt) - 1000 && Date.parse(result.createdAt) <= now + 5000,
    'Google CA creation time is outside the approved dispatch');
  assert.notEqual(rawSerial(cert.serialNumber), rawSerial(original.serialNumber), 'The Google CA replacement must have a separate serial');
  assert.ok(cert.validToDate.getTime() - cert.validFromDate.getTime() <= proposal.ttlHours * 3600000 + 1000,
    'Google CA replacement duration exceeds the approved lifetime');
  checkReplacement(cert, original, issuer, proposal, now);
}

function vaultIssuancePolicy(policy) {
  requireShape(policy, ['issuerId', 'names']);
  assert.match(policy.issuerId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/, 'Use a fixed Vault issuer ID');
  assert.ok(Array.isArray(policy.names) && policy.names.length > 0 && policy.names.length <= 25);
  const names = policy.names.map(name => {
    assert.ok(typeof name === 'string' && name.includes('.') && domain.test(name) && !isIP(name), 'Enroll exact DNS names');
    return name.toLowerCase();
  });
  assert.equal(new Set(names).size, names.length);
  return { issuerId: policy.issuerId, names: names.sort() };
}

function checkVaultInitialLeaf(cert, issuer, proposal, dispatchedAt, now) {
  expectedLeaf(cert, issuer);
  assert.equal(keyHash(cert), proposal.replacement.publicKeySha256, 'Vault returned a different CSR key');
  const { commonName, dns, subject } = proposal.replacement;
  assert.deepEqual(leafNames(cert), { commonName, dns, subject }, 'Vault returned a different subject or DNS names');
  assert.deepEqual(usage(cert).extended, ['1.3.6.1.5.5.7.3.1'], 'Use a TLS server-only Vault role');
  const start = cert.validFromDate.getTime();
  const end = cert.validToDate.getTime();
  const dispatched = Date.parse(dispatchedAt);
  assert.ok(start >= dispatched - 120_000 && start <= now && end > now &&
    end <= dispatched + proposal.ttlHours * 3600000 + 5000, 'Vault certificate is outside the approved issuance window');
}

function checkDigiInitialLeaf(leaf, issuer, proposal, order, at) {
  assertInitialOrderScope(order, proposal);
  assert.equal(order.status, 'issued');
  expectedLeaf(leaf, issuer);
  assert.equal(keyHash(leaf), proposal.replacement.publicKeySha256, 'CertCentral returned a different CSR key');
  assert.deepEqual(leafNames(leaf).dns, [proposal.digiInitial.hostname], 'The issued CertCentral DNS name changed');
  assert.deepEqual(usage(leaf).extended, ['1.3.6.1.5.5.7.3.1'], 'The issued CertCentral leaf must be TLS server-only');
  assert.equal(fingerprint(leaf), order.leafSha256);
  assert.ok(leaf.validFromDate.getTime() <= at && leaf.validToDate.getTime() > at &&
    leaf.validToDate - leaf.validFromDate <= proposal.digiInitial.validityDays * 86400000 + 1000,
  'The CertCentral certificate exceeds the approved validity');
}

function checkAcmReplacement(cert, original, issuer, proposal, dispatchedAt, now) {
  expectedLeaf(cert, issuer);
  assert.notEqual(fingerprint(cert), proposal.fingerprint, 'Waiting for a new ACM certificate on the approved ARN');
  assert.notEqual(rawSerial(cert.serialNumber), rawSerial(original.serialNumber), 'The ACM replacement must have a new serial');
  assert.deepEqual(leafNames(cert, true), proposal.replacement, 'ACM replacement names differ from the approved names');
  assert.deepEqual(usage(cert), usage(original), 'ACM replacement key usages differ from the approved leaf');
  assert.ok(cert.validFromDate > original.validFromDate && cert.validToDate > original.validToDate &&
    Date.parse(cert.validFromDate) >= Date.parse(dispatchedAt) - revocationWindow && Date.parse(cert.validFromDate) <= now + 5000 &&
    cert.validToDate.getTime() > now, 'ACM replacement validity does not match this renewal');
}

function checkAzureCertificatePair(original, replacement, issuer, now) {
  expectedLeaf(original, issuer);
  expectedLeaf(replacement, issuer);
  assert.notEqual(fingerprint(original), fingerprint(replacement), 'The Key Vault replacement must be a different certificate');
  assert.ok(replacement.validFromDate.getTime() <= now && replacement.validToDate.getTime() > now,
    'Use a currently valid Key Vault replacement certificate');
}

function checkAzureRenewalPair(original, replacement, issuer, dispatchedAt, now) {
  checkAzureCertificatePair(original, replacement, issuer, now);
  assert.notEqual(rawSerial(replacement.serialNumber), rawSerial(original.serialNumber), 'Key Vault must issue a new serial');
  assert.equal(replacement.subject, original.subject, 'The Key Vault replacement subject changed');
  assert.equal(replacement.subjectAltName, original.subjectAltName, 'The Key Vault replacement alternative names changed');
  assert.ok(replacement.validFromDate.getTime() >= Date.parse(dispatchedAt) - revocationWindow &&
    replacement.validToDate > original.validToDate, 'The Key Vault replacement validity does not match this renewal');
}

function checkAzureExternalValidity(leaf, months) {
  const limit = leaf.validFromDate;
  const day = limit.getUTCDate();
  limit.setUTCMonth(limit.getUTCMonth() + months + 1, 0);
  limit.setUTCDate(Math.min(day, limit.getUTCDate()));
  assert.ok(leaf.validToDate <= limit, 'The signed certificate exceeds the approved Key Vault validity period');
}

export function issuerApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'The issuer proposal digest does not match');
  assert.match(body.targetSha256, sha256);
  assert.ok(['renew', 'revoke'].includes(body.action) || body.action === 'disable-version' && body.providerKind === 'azure-key-vault' ||
    body.action === 'issue' && ['vault-pki', initialDigiKind].includes(body.providerKind));
  return { schemaVersion: 1, kind: 'issuer-action-approval', action: body.action, actionId: id, targetSha256: body.targetSha256,
    proposalSha256: hash(proposal), at };
}

function validatedApproval(document, proposal, scope, now) {
  const { payload, signer } = openSignedEnvelope(document, 'issuer-action-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  assert.deepEqual(payload, issuerApproval(proposal, payload.at), 'Approval is for another issuer action');
  assert.ok(payload.at >= proposal.at, 'Approval predates the issuer proposal');
  return signer;
}

export class IssuerActions {
  constructor(trust, issuers, setup, topology, writable, fetcher = fetch) {
    this.trust = trust;
    this.issuers = issuers;
    this.setup = setup;
    this.topology = topology;
    this.writable = writable;
    this.fetcher = fetcher;
    this.polling = new Set();
    this.nextPollAt = 0;
    this.pollCursor = 0;
    this.db = trust.db;
    this.db.exec(restoreSchema);
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_issuer_writes (scope TEXT NOT NULL,provider TEXT NOT NULL,document TEXT NOT NULL,' +
      ' secret TEXT NOT NULL,PRIMARY KEY(scope,provider));' +
      'CREATE TABLE IF NOT EXISTS trust_issuer_actions (scope TEXT NOT NULL,id TEXT PRIMARY KEY,provider TEXT NOT NULL,' +
      ' fingerprint TEXT NOT NULL,action TEXT NOT NULL,status TEXT NOT NULL,document TEXT NOT NULL,csr TEXT);' +
      'CREATE INDEX IF NOT EXISTS trust_issuer_actions_scope ON trust_issuer_actions(scope,provider,fingerprint,action,status);');
    issuers.managedHistory = (target, provider, revision) => this.#managedHistory(target, provider, revision);
  }

  access(target, provider) {
    const row = this.db.prepare('SELECT document,secret FROM trust_issuer_writes WHERE scope=? AND provider=?')
      .get(this.setup.scope(target), provider);
    return row ? { ...JSON.parse(row.document), secret: row.secret } : null;
  }

  provider(target, id) {
    const item = this.issuers.providers(target).find(source => source.id === id);
    assert.ok(['vault-pki', 'digicert', 'aws-acm', 'azure-key-vault', 'acme', 'google-ca'].includes(item?.config.kind),
      'Managed actions require an enrolled issuer that supports changes');
    return item;
  }

  #connection(target, id) {
    const provider = this.provider(target, id);
    const access = this.access(target, id);
    assert.ok(access && access.providerRevision === provider.revision, 'Enroll action access for this issuer revision');
    if (provider.config.kind === 'aws-acm') assert.ok(this.issuers.acm.actionRoles(target, provider.config.aws).includes(access.awsRole),
      'The ACM renewal role is no longer approved');
    return { provider, access };
  }

  #saveAccess(scope, provider, settings, secret, existing) {
    const revision = hash({ settings, secret, prior: existing?.revision ?? null });
    this.db.prepare('INSERT INTO trust_issuer_writes VALUES (?,?,?,?) ON CONFLICT(scope,provider) DO UPDATE SET document=excluded.document,secret=excluded.secret')
      .run(scope, provider.id, JSON.stringify({ ...settings, revision }), secret);
  }

  configure(target, actor, input) {
    requireShape(input, ['provider', 'providerRevision', 'revision', 'configuration', 'token']);
    assert.match(input.provider, identifier);
    return this.trust.transaction(() => {
      const provider = this.provider(target, input.provider);
      const existing = this.access(target, provider.id);
      assert.equal(input.providerRevision, provider.revision, 'The issuer connection changed');
      assert.equal(existing?.revision ?? null, input.revision, 'Issuer action settings changed');
      const scope = this.setup.scope(target);
      if (input.configuration === null) {
        this.db.prepare('DELETE FROM trust_issuer_writes WHERE scope=? AND provider=?').run(scope, provider.id);
      } else if (provider.config.kind === 'google-ca') {
        requireShape(input.configuration, ['serviceAccount', 'issuerCertificate',
          ...(Object.hasOwn(input.configuration, 'allowIssue') ? ['allowIssue'] : [])]);
        const { allowIssue = false } = input.configuration;
        assert.equal(typeof allowIssue, 'boolean', 'Choose whether to authorize Google CA replacement issuance');
        const { serviceAccount } = googleCaPolicy({ ...provider.config.gcp, serviceAccount: input.configuration.serviceAccount });
        assert.notEqual(serviceAccount, provider.config.gcp.serviceAccount, 'Use a separate Google CA action service account');
        assert.equal(typeof input.token, 'string', 'Upload the Google CA action service account key');
        assert.ok(input.token || existing?.providerRevision === provider.revision && existing.serviceAccount === serviceAccount,
          'Upload the key for this Google CA action service account');
        const credential = input.token || this.setup.open(target, existing.secret).token;
        const writerKey = googleCaKey(serviceAccount, credential).key;
        const inventoryKey = googleCaKey(provider.config.gcp.serviceAccount, this.setup.open(target, provider.secret).token);
        assert.notEqual(digest(createPublicKey(writerKey).export({ type: 'spki', format: 'der' })),
          digest(createPublicKey(inventoryKey.key).export({ type: 'spki', format: 'der' })), 'Use separate Google CA action and inventory keys');
        const issuer = certificate(input.configuration.issuerCertificate);
        assert.ok(issuer.ca, 'Pin the Google issuing CA certificate');
        const secret = input.token ? this.setup.secretBox(target, { token: credential }) : existing.secret;
        this.#saveAccess(scope, provider, { providerRevision: provider.revision, serviceAccount, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer), ...(allowIssue && { allowIssue }) }, secret, existing);
      } else if (provider.config.kind === 'acme') {
        requireShape(input.configuration, ['issuerCertificate']);
        assert.equal(input.token, '', 'Use the existing enrolled ACME account');
        const issuer = certificate(input.configuration.issuerCertificate);
        assert.ok(issuer.ca, 'Pin the ACME issuing CA certificate');
        this.#saveAccess(scope, provider, { providerRevision: provider.revision, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer) }, '', existing);
      } else if (provider.config.kind === 'azure-key-vault') {
        requireShape(input.configuration, ['clientId', 'issuerCertificate']);
        assert.match(input.configuration.clientId, azureGuid, 'Enter the Key Vault action application ID');
        const clientId = input.configuration.clientId.toLowerCase();
        assert.notEqual(clientId, provider.config.azure.clientId, 'Use a separate Key Vault action application');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token), 'Enter the Key Vault action application secret');
        assert.ok(input.token || existing?.providerRevision === provider.revision && existing.clientId === clientId,
          'Enter the secret for this Key Vault action application');
        const currentToken = input.token || this.setup.open(target, existing.secret).token;
        assert.notEqual(currentToken, this.setup.open(target, provider.secret).token, 'Use separate inventory and action credentials');
        const secret = input.token ? this.setup.secretBox(target, { token: currentToken }) : existing.secret;
        const issuer = certificate(input.configuration.issuerCertificate);
        assert.ok(issuer.ca, 'Pin the issuing CA certificate');
        this.#saveAccess(scope, provider, { providerRevision: provider.revision, clientId, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer) }, secret, existing);
      } else if (provider.config.kind === 'aws-acm') {
        requireShape(input.configuration, ['awsRole', 'issuerCertificate', ...(Object.hasOwn(input.configuration, 'privateCa') ? ['privateCa'] : []),
          ...(Object.hasOwn(input.configuration, 'publicAcm') ? ['publicAcm'] : [])]);
        const { awsRole, issuerCertificate, privateCa, publicAcm } = input.configuration;
        assert.ok(publicAcm === undefined || typeof publicAcm === 'boolean', 'Select whether to enable public ACM revocation');
        assert.equal(input.token, '', 'ACM action access uses the registered AWS role');
        assert.ok(this.issuers.acm.actionRoles(target, provider.config.aws).includes(awsRole), 'Choose a separate approved ACM renewal role');
        const issuer = certificate(issuerCertificate);
        assert.ok(issuer.ca, 'Pin the ACM issuing CA certificate');
        let revocation;
        if (privateCa) {
          requireShape(privateCa, ['authority', 'crlUrl']);
          this.issuers.acm.validatePrivateCa(target, provider.config.aws, awsRole, privateCa.authority);
          revocation = { authority: privateCa.authority, crlUrl: validateCrlUrl(privateCa.crlUrl, this.setup.allowed, []) };
        }
        this.#saveAccess(scope, provider, { providerRevision: provider.revision, awsRole, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer), ...(revocation && { privateCa: revocation }), ...(publicAcm && { publicAcm }) }, '', existing);
      } else {
        const digi = provider.config.kind === 'digicert';
        const initialField = digi ? 'initialOrder' : 'initialIssue';
        requireShape(input.configuration, ['role', 'ttlHours', 'issuerCertificate', 'allowRevoke',
          ...(digi ? ['allowReissue', 'crlUrl'] : []), ...(Object.hasOwn(input.configuration, initialField) ? [initialField] : [])]);
        const { role, ttlHours, issuerCertificate, allowRevoke } = input.configuration;
        let digiAccess;
        if (digi) {
          const { allowReissue, crlUrl } = input.configuration;
          const initialOrder = Object.hasOwn(input.configuration, 'initialOrder') ? input.configuration.initialOrder :
            (existing?.providerRevision === provider.revision ? existing.initialOrder : null);
          assert.ok(role === null && ttlHours === null && typeof allowReissue === 'boolean' && (allowReissue || allowRevoke || initialOrder),
            'Enable CertCentral initial ordering, same-order reissue or leaf revocation');
          assert.ok(allowRevoke ? typeof crlUrl === 'string' : crlUrl === null, 'Configure issuer CRL read-back for DigiCert revocation');
          digiAccess = { allowReissue, crlUrl: allowRevoke ? validateCrlUrl(crlUrl, this.setup.allowed) : null,
            ...(initialOrder && { initialOrder: digiInitialPolicy(initialOrder) }) };
        } else {
          assert.ok(role === null || typeof role === 'string' && rolePattern.test(role), 'Choose a restricted Vault signing role');
          assert.ok(Number.isSafeInteger(ttlHours) && ttlHours >= 1 && ttlHours <= 2160, 'Choose a renewal lifetime of 1–2160 hours');
          assert.ok(allowRevoke || role, 'Enable at least one issuer action');
        }
        assert.equal(typeof allowRevoke, 'boolean');
        const issuer = certificate(issuerCertificate);
        assert.ok(issuer.ca, 'Pin the issuing CA certificate');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token), 'Enter the scoped action credential');
        assert.ok(input.token || existing?.providerRevision === provider.revision, 'Enter a separate issuer action credential');
        const currentToken = input.token || this.setup.open(target, existing.secret).token;
        assert.notEqual(currentToken, this.setup.open(target, provider.secret).token, 'Use separate inventory and action credentials');
        const secret = input.token ? this.setup.secretBox(target, { token: currentToken }) : existing.secret;
        const initialIssue = Object.hasOwn(input.configuration, 'initialIssue') ?
          (input.configuration.initialIssue === null ? null : vaultIssuancePolicy(input.configuration.initialIssue)) :
          (existing?.providerRevision === provider.revision ? existing.initialIssue : null);
        assert.ok(!initialIssue || role, 'Enroll a restricted Vault signing role for initial issuance');
        const settings = { providerRevision: provider.revision, role, ttlHours, allowRevoke, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer), ...digiAccess, ...(initialIssue && { initialIssue }) };
        this.#saveAccess(scope, provider, settings, secret, existing);
      }
      this.setup.audit(target, actor, 'configure-issuer-actions', provider.id);
    });
  }

  async #read(target, provider, serial) {
    if (provider.config.kind === 'aws-acm') {
      const result = await this.issuers.acm.inspect(target, provider.config.aws, serial);
      assert.ok(result.leaf && result.resource.coverage === 'current', 'ACM did not return a coherent public leaf');
      return { ...result, revokedAt: result.resource.revokedAt };
    }
    const token = this.setup.open(target, provider.secret).token;
    if (provider.config.kind === 'digicert') {
      assert.match(serial, digiId);
      const value = await digiCertRequest(provider.config, token, '/certificate/' + serial + '/download/format/pem_nointermediate', this.fetcher, { pem: true });
      return { leaf: certificate(value), revokedAt: null };
    }
    assert.match(serial, serialPattern, 'Use the Vault certificate serial');
    const { data } = await vaultRequest(provider.config, token, '/cert/' + encodeURIComponent(serial), this.fetcher);
    const leaf = certificate(data?.certificate);
    assert.equal(rawSerial(leaf.serialNumber), rawSerial(serial), 'Vault returned a different serial');
    assert.ok(Number.isSafeInteger(data.revocation_time) && data.revocation_time >= 0, 'Vault did not return a usable revocation state');
    const revokedAt = data.revocation_time > 0 ? date(Number(data.revocation_time) * 1000) : null;
    return { leaf, revokedAt };
  }

  #digiOrder(target, provider, orderId) {
    return readDigiOrder(provider.config, this.setup.open(target, provider.secret).token, orderId, this.fetcher);
  }

  #digiPredecessor(target, provider, fingerprint) {
    const row = this.db.prepare("SELECT document FROM trust_issuer_actions WHERE scope=? AND provider=? AND fingerprint=? AND action='renew'" +
      " AND status='provider-applied' AND json_extract(document,'$.proposal.providerRevision')=? ORDER BY rowid DESC LIMIT 1")
      .get(this.setup.scope(target), provider.id, fingerprint, provider.revision);
    return row ? JSON.parse(row.document) : null;
  }

  #managedHistory(target, provider, revision) {
    const rows = this.db.prepare("SELECT document FROM trust_issuer_actions WHERE scope=? AND provider=? AND status='provider-applied'" +
      " AND json_extract(document,'$.proposal.providerKind') IN ('digicert','aws-pca','aws-acm-public','acme','google-ca','google-ca-issue') AND json_extract(document,'$.proposal.providerRevision')=?" +
      ' ORDER BY rowid DESC LIMIT 500').all(this.setup.scope(target), provider, revision);
    const leaves = new Map();
    for (const row of rows) {
      const { proposal, providerResult } = JSON.parse(row.document);
      if (proposal.providerKind === 'google-ca-issue') {
        if (!leaves.has(providerResult.fingerprint)) leaves.set(providerResult.fingerprint, certificateMetadata(providerResult.certificate, {
          externalId: proposal.replacementId, issuerResource: proposal.issuerResource, providerStatus: 'issued', reason: null, revokedAt: null,
        }));
        continue;
      }
      if (leaves.has(proposal.fingerprint)) continue;
      leaves.set(proposal.fingerprint, certificateMetadata(providerResult.originalCertificate, {
        externalId: proposal.certificateArn ?? proposal.certificateId, ...(proposal.orderId && { orderId: proposal.orderId }),
        ...(proposal.issuerResource && { issuerResource: proposal.issuerResource }),
        historical: true, renewed: proposal.action === 'renew',
        providerStatus: proposal.action === 'revoke' ? 'revoked' : 'issued', revokedAt: providerResult.revokedAt,
        reason: providerResult.revocationReason ?? null,
      }));
    }
    return [...leaves.values()];
  }

  #checkDigiOrder(target, provider, order, proposal, now) {
    const predecessor = proposal.replacement ? null : this.#digiPredecessor(target, provider, proposal.fingerprint);
    const known = predecessor?.proposal.orderId === proposal.orderId && predecessor.proposal.certificateId === proposal.certificateId &&
      predecessor.providerResult.certificateId === String(order.certificate?.id);
    return eligibleDigiOrder(provider.config, this.setup.open(target, provider.secret).token, order, proposal, now, this.fetcher, known);
  }

  #impact(target, fingerprint, now, allowHistorical = false) {
    const confirmed = this.trust.view(target, now).workflows;
    const map = this.topology.map(target);
    if (allowHistorical && !impactSubjects(map, confirmed).some(item => item.kind === 'certificate' && item.id === fingerprint)) return [];
    const report = assessImpact(map, confirmed, { kind: 'certificate', id: fingerprint }, now);
    return report.workflows.flatMap(item => item.matches.map(match => {
      const enrolled = confirmed.find(workflow => workflow.id === item.workflow);
      const path = enrolled?.health.paths.find(path => path.path.id === match.path.id);
      return { workflow: item.workflow, version: item.version, path: match.path.id, vantage: match.vantage ?? null,
        owner: match.owner?.id ?? null, monitored: Boolean(enrolled?.policy && path && pathChecks(path).some(check => check.vantage === match.vantage)) };
    })).sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  #generation() {
    return this.db.prepare('SELECT hold_id FROM restore_guard WHERE singleton=1').get()?.hold_id ?? null;
  }

  #retirementImpact(target, previous, now, allowHistorical = false) {
    const previousIdentity = fingerprint(previous);
    const affected = new Set(this.#impact(target, previousIdentity, now, allowHistorical).map(row => row.workflow + ':' + row.path));
    const scope = this.trust.scope(target);
    const history = this.db.prepare('SELECT document FROM trust_checks WHERE scope=? AND observed_at>=? AND observed_at<=?');
    for (const row of history.iterate(scope.selected.targetSha256, previous.validFromDate.toISOString(), date(now))) {
      const document = JSON.parse(row.document);
      const recorded = JSON.parse(Buffer.from(document.payload, 'base64url'));
      if (recorded.lane !== 'live' || recorded.identitySha256 !== previousIdentity) continue;
      if (affected.has(recorded.workflow + ':' + recorded.path)) continue;
      const { payload } = openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys);
      affected.add(payload.workflow + ':' + payload.path);
    }
    const impact = this.trust.view(target, now).workflows.flatMap(workflow => workflow.health.paths
      .filter(path => affected.has(workflow.id + ':' + path.path.id))
      .flatMap(path => pathChecks(path).map(check => ({ workflow: workflow.id, version: workflow.version,
        policy: workflow.policy, path: path.path.id, vantage: check.vantage ?? null, owner: path.owner?.id ?? null,
        monitored: Boolean(workflow.policy) }))));
    assert.ok(impact.length && impact.length <= 64 && impact.every(row => row.owner && row.monitored),
      'Link the selected certificate to an owned and monitored workflow');
    return impact.sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  #azurePreparation(target, proposal, now) {
    const observations = this.#workflowProof(target, proposal, now);
    assert.ok(!observations.unresolved.length && azureVersionClients(proposal, observations.proofs, date(now)),
      'Verify the exact Key Vault replacement at every affected location before disabling the predecessor');
    return observations.proofs;
  }

  async #checkAzureVersions(target, provider, access, proposal, enabled) {
    const token = await azureVaultToken(provider.config, this.setup.open(target, provider.secret).token, this.fetcher);
    const [original, replacement] = await Promise.all([
      azureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName, proposal.certificateVersion),
      azureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName),
    ]);
    assert.equal(original.enabled, enabled, enabled ? 'The selected Key Vault certificate version is already disabled' :
      'Key Vault has not confirmed the exact version was disabled');
    assert.ok(replacement.enabled && replacement.version !== original.version, 'Keep an enabled current Key Vault replacement');
    checkAzureCertificatePair(original.leaf, replacement.leaf, certificate(access.issuerCertificate), Date.now());
    assert.deepEqual(leafNames(replacement.leaf, true), leafNames(original.leaf, true), 'The Key Vault replacement certificate names changed');
    assert.deepEqual(usage(replacement.leaf), usage(original.leaf), 'The Key Vault replacement key usages changed');
    if (proposal.fingerprint) assert.equal(fingerprint(original.leaf), proposal.fingerprint, 'Key Vault predecessor identity changed');
    if (proposal.replacementFingerprint) {
      assert.ok(replacement.version === proposal.replacementVersion && fingerprint(replacement.leaf) === proposal.replacementFingerprint,
        'The current Key Vault replacement differs from the approved version');
    }
    return { original, replacement };
  }

  async #proposeAzureVersion(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'certificateName', 'certificateVersion',
      'replacementVersion', 'replacementFingerprint']);
    assert.equal(input.action, 'disable-version', 'Choose a Key Vault certificate version to disable');
    assert.match(input.certificateName, azureCertificateName);
    assert.match(input.certificateVersion, azureCertificateVersion);
    assert.match(input.replacementVersion, azureCertificateVersion);
    assert.match(input.replacementFingerprint, sha256);
    const { original, replacement } = await this.#checkAzureVersions(target, provider, access, input, true);
    return this.trust.transaction(() => {
      const now = Date.now();
      const current = this.#connection(target, provider.id);
      assert.equal(current.provider.revision, provider.revision, 'Issuer connection changed');
      assert.equal(current.access.revision, access.revision, 'Issuer action settings changed');
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision,
        accessRevision: access.revision, issuerFingerprint: access.issuerFingerprint, action: input.action,
        providerKind: 'azure-key-vault', certificateName: input.certificateName, certificateVersion: original.version,
        vaultOrigin: provider.config.origin, fingerprint: input.fingerprint, serial: original.leaf.serialNumber,
        replacementVersion: replacement.version, replacementFingerprint: fingerprint(replacement.leaf),
        operator: principal.id, reason: input.reason.trim(), at: date(now), generation: this.#generation(),
        impact: this.#retirementImpact(target, original.leaf, now) };
      this.#azurePreparation(target, body, now);
      return this.#insertAction(target, body, null);
    });
  }

  async #checkAzureRenewal(target, provider, access, request, pending = false) {
    const token = await azureVaultToken(provider.config, this.setup.open(target, provider.secret).token, this.fetcher);
    const name = request.certificateName;
    const [original, policy, operation] = await Promise.all([
      azureVaultCertificate(provider.config, token, this.fetcher, name),
      azureVaultPolicy(provider.config, token, this.fetcher, name),
      azureVaultOperation(provider.config, token, this.fetcher, name, pending),
    ]);
    assert.ok(original.enabled && original.version === request.certificateVersion && fingerprint(original.leaf) === request.fingerprint,
      'The selected certificate is no longer the enabled current Key Vault version');
    expectedLeaf(original.leaf, certificate(access.issuerCertificate));
    if (!pending) assert.ok(!operation || operation.requestId && ['completed', 'failed', 'canceled'].includes(operation.status),
      'A Key Vault issuance operation is pending or its status could not be verified');
    const external = /^unknown$/i.test(policy.issuer.name);
    const validityMonths = policy.x509_props?.validity_months;
    if (external) {
      assert.equal(policy.key_props?.reuse_key, false, 'Disable reuse of the original key before requesting external CA renewal');
      assert.ok(Number.isSafeInteger(validityMonths) && validityMonths >= 1 && validityMonths <= 120,
        'Set a validity period in the Key Vault certificate policy');
    }
    const review = { issuer: policy.issuer.name, policySha256: hash(policy), tagsSha256: hash(original.tags),
      previousRequestId: pending ? request.azureRenewal.previousRequestId : operation?.requestId ?? null,
      ...(external && { validityMonths }) };
    return { original, policy, review, operation };
  }

  async #proposeAzureRenewal(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'certificateName', 'certificateVersion']);
    assert.match(input.certificateName, azureCertificateName);
    assert.match(input.certificateVersion, azureCertificateVersion);
    const { original, review } = await this.#checkAzureRenewal(target, provider, access, input);
    return this.trust.transaction(() => {
      const now = Date.now();
      const current = this.#connection(target, provider.id);
      assert.equal(current.provider.revision, provider.revision, 'Issuer connection changed');
      assert.equal(current.access.revision, access.revision, 'Issuer action settings changed');
      return this.#insertAction(target, { targetSha256: this.setup.scope(target), provider: provider.id,
        providerRevision: provider.revision, accessRevision: access.revision, issuerFingerprint: access.issuerFingerprint,
        action: 'renew', providerKind: 'azure-key-vault', certificateName: input.certificateName, certificateVersion: original.version,
        vaultOrigin: provider.config.origin, fingerprint: input.fingerprint, serial: original.leaf.serialNumber,
        azureRenewal: review, operator: principal.id, reason: input.reason.trim(), at: date(now), generation: this.#generation(),
        impact: this.#retirementImpact(target, original.leaf, now) }, null);
    });
  }

  #insertAction(target, body, csr) {
    const proposal = { ...body, id: hash(body) };
    const current = this.db.prepare('SELECT id FROM trust_issuer_actions WHERE scope=? AND provider=? AND fingerprint=? AND action=?' +
      ' AND status IN (' + reads.map(() => '?').join(',') + ') ORDER BY rowid DESC LIMIT 1')
      .get(body.targetSha256, body.provider, body.fingerprint, body.action, ...reads);
    if (current) {
      const row = this.read(target, current.id);
      assert.deepEqual(row.proposal, { ...proposal, at: row.proposal.at, id: row.proposal.id }, 'An issuer request already covers this certificate and action');
      return row;
    }
    const document = { proposal, status: 'pending' };
    this.db.prepare('INSERT INTO trust_issuer_actions VALUES (?,?,?,?,?,?,?,?)')
      .run(body.targetSha256, proposal.id, body.provider, body.fingerprint, body.action, document.status, JSON.stringify(document), csr);
    return document;
  }

  #pcaRenewal(target, id, provider) {
    const renewal = this.read(target, id);
    assert.ok(renewal.status === 'provider-applied' && renewal.proposal.providerKind === 'aws-acm' && renewal.proposal.certificateType === 'PRIVATE' &&
      renewal.proposal.provider === provider.id && renewal.proposal.providerRevision === provider.revision,
    'Choose an observed private ACM renewal from the current issuer enrollment');
    return renewal;
  }

  #replacementProof(target, renewal, now) {
    const report = this.report(target, renewal.proposal.id, now);
    assert.ok(report.client === 'verified' && renewal.proposal.impact.every(row =>
      report.observations.find(proof => proof.workflow === row.workflow)?.paths.find(path => path.path.id === row.path)?.owner?.id === row.owner),
    'Verify the replacement at every approved location and confirm current ownership before revoking the predecessor');
    return report.evidence;
  }

  async #checkPca(target, provider, access, renewal) {
    assert.ok(access.privateCa, 'Configure AWS Private CA revocation access');
    const { certificateArn } = renewal.proposal;
    const current = await this.issuers.acm.inspect(target, provider.config.aws, certificateArn);
    const issuer = certificate(access.issuerCertificate);
    const original = certificate(renewal.providerResult.originalCertificate);
    expectedLeaf(original, issuer);
    assert.ok(current.leaf && fingerprint(current.leaf) === renewal.providerResult.fingerprint && current.resource.state === 'ISSUED' &&
      current.resource.type === 'PRIVATE' && current.resource.privateCaArn === access.privateCa.authority,
    'ACM no longer reports the verified replacement under the enrolled Private CA');
    expectedLeaf(current.leaf, issuer);
    const crl = await fetchDigiCrl(access.privateCa.crlUrl, this.fetcher);
    assert.equal(issuerCrlEvidence(crl, issuer, original, Date.now(), access.privateCa.crlUrl), null, 'The predecessor already appears in the issuer CRL');
    return original;
  }

  async #proposePca(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'csr', 'certificateArn', 'renewal', 'revocationReason']);
    assert.ok(input.csr === null && privateCaReasons.includes(input.revocationReason), 'Choose a supported Private CA revocation reason');
    const renewal = this.#pcaRenewal(target, input.renewal, provider);
    assert.equal(input.fingerprint, renewal.proposal.fingerprint, 'Choose the approved predecessor leaf');
    assert.equal(input.certificateArn, renewal.proposal.certificateArn, 'Choose the approved ACM certificate ARN');
    const original = await this.#checkPca(target, provider, access, renewal);
    return this.trust.transaction(() => {
      const now = Date.now();
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      this.#replacementProof(target, renewal, now);
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: 'revoke', fingerprint: input.fingerprint, serial: original.serialNumber,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement: null, ttlHours: null, signingRole: null,
        impact: renewal.proposal.impact, providerKind: 'aws-pca', certificateArn: input.certificateArn, renewal: input.renewal,
        replacementFingerprint: renewal.providerResult.fingerprint, revocationReason: input.revocationReason,
        privateCa: access.privateCa, awsRole: access.awsRole, generation: this.#generation() };
      return this.#insertAction(target, body, null);
    });
  }

  async #checkPublicAcm(target, provider, access, request, crlUrl) {
    assert.ok(access.publicAcm, 'Enable public ACM revocation on this source');
    assert.notEqual(request.certificateArn, request.replacementArn, 'Choose a replacement on a separate ACM ARN');
    const acm = this.issuers.acm;
    const [original, successor] = await Promise.all([
      acm.revocablePublic(target, provider.config.aws, request.certificateArn),
      acm.inspect(target, provider.config.aws, request.replacementArn),
    ]);
    assert.equal(fingerprint(original.leaf), request.fingerprint, 'The approved predecessor leaf changed on its ACM ARN');
    assert.ok(successor.leaf && successor.resource.state === 'ISSUED' && successor.resource.type === 'AMAZON_ISSUED' &&
      fingerprint(successor.leaf) === request.replacementFingerprint, 'The replacement ACM leaf is no longer issued on its enrolled ARN');
    const issuer = certificate(access.issuerCertificate);
    checkRetirementPair(original.leaf, successor.leaf, issuer, Date.now());
    const crl = await fetchDigiCrl(crlUrl, this.fetcher);
    assert.equal(issuerCrlEvidence(crl, issuer, original.leaf, Date.now(), crlUrl), null, 'The predecessor already appears in the issuer CRL');
    return { original: original.leaf, successor: successor.leaf };
  }

  #leafRetirementPreparation(target, proposal, now) {
    const cutoff = proposal.replacementIssuedAt ?? '';
    const observations = this.#workflowProof(target, proposal, now, cutoff);
    assert.ok(!observations.unresolved.length && azureVersionClients(proposal, observations.proofs, date(now), cutoff),
      'Verify the exact ' + ({ acme: 'ACME', 'google-ca': 'Google CA', digicert: 'CertCentral' }[proposal.providerKind] ?? 'ACM') +
        ' replacement at every affected location before revoking the predecessor');
    return observations.proofs;
  }

  async #proposePublicAcm(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'csr', 'certificateArn',
      'replacementArn', 'replacementFingerprint', 'revocationReason', 'crlUrl']);
    assert.ok(input.csr === null && privateCaReasons.includes(input.revocationReason), 'Choose a supported public ACM revocation reason');
    assert.match(input.replacementFingerprint, sha256);
    const crlUrl = validateCrlUrl(input.crlUrl, this.setup.allowed, []);
    const { original } = await this.#checkPublicAcm(target, provider, access, input, crlUrl);
    return this.trust.transaction(() => {
      const now = Date.now();
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: 'revoke', fingerprint: input.fingerprint, serial: original.serialNumber,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement: null, ttlHours: null, signingRole: null,
        impact: this.#retirementImpact(target, original, now), providerKind: 'aws-acm-public', certificateArn: input.certificateArn,
        replacementArn: input.replacementArn, replacementFingerprint: input.replacementFingerprint, revocationReason: input.revocationReason,
        crlUrl, awsRole: access.awsRole, generation: this.#generation() };
      this.#leafRetirementPreparation(target, body, now);
      return this.#insertAction(target, body, null);
    });
  }

  async #checkAcme(target, provider, access, request, crlUrl) {
    assert.notEqual(request.certificateId, request.replacementUrl, 'Choose a separate enrolled ACME replacement URL');
    const { acme } = provider.config;
    const key = this.setup.open(target, provider.secret).token;
    const [original, successor] = await Promise.all([request.certificateId, request.replacementUrl].map(url =>
      readEnrolledAcmeLeaf(acme, key, url, this.setup.allowed, this.fetcher)));
    assert.equal(fingerprint(original), request.fingerprint, 'The approved ACME predecessor leaf changed');
    assert.equal(fingerprint(successor), request.replacementFingerprint, 'The approved ACME replacement leaf changed');
    const issuer = certificate(access.issuerCertificate);
    checkRetirementPair(original, successor, issuer, Date.now());
    const crl = await fetchDigiCrl(crlUrl, this.fetcher);
    const now = Date.now();
    assert.equal(issuerCrlEvidence(crl, issuer, original, now, crlUrl), null, 'The predecessor already appears in the issuer CRL');
    return { original, successor };
  }

  async #proposeAcme(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'certificateId',
      'replacementUrl', 'replacementFingerprint', 'revocationReason', 'crlUrl']);
    assert.ok(input.action === 'revoke' && privateCaReasons.includes(input.revocationReason), 'Choose a supported ACME revocation reason');
    assert.match(input.replacementFingerprint, sha256);
    const crlUrl = validateCrlUrl(input.crlUrl, this.setup.allowed, []);
    const { original } = await this.#checkAcme(target, provider, access, input, crlUrl);
    return this.trust.transaction(() => {
      const now = Date.now();
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: 'revoke', fingerprint: input.fingerprint, serial: original.serialNumber,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement: null, ttlHours: null, signingRole: null,
        impact: this.#retirementImpact(target, original, now), providerKind: 'acme', certificateId: input.certificateId,
        acme: provider.config.acme, replacementUrl: input.replacementUrl, replacementFingerprint: input.replacementFingerprint,
        revocationReason: input.revocationReason, crlUrl, generation: this.#generation() };
      this.#leafRetirementPreparation(target, body, now);
      return this.#insertAction(target, body, null);
    });
  }

  async #checkGoogleCa(target, provider, access, request, crlUrl) {
    assert.notEqual(request.certificateId, request.replacementId, 'Choose a separate Google CA replacement certificate');
    const config = provider.config.gcp;
    const token = await googleCaToken(config.serviceAccount, this.setup.open(target, provider.secret).token, this.fetcher);
    const [original, successor] = await Promise.all([request.certificateId, request.replacementId]
      .map(name => googleCaCertificate(config, token, name, this.fetcher)));
    assert.ok(original.providerStatus === 'issued' && successor.providerStatus === 'issued', 'Both Google CA certificates must be unrevoked');
    assert.equal(original.issuerResource, successor.issuerResource, 'Choose a replacement from the same Google issuing CA');
    if (request.issuerResource) assert.equal(original.issuerResource, request.issuerResource, 'The approved Google issuing CA changed');
    assert.equal(fingerprint(original.leaf), request.fingerprint, 'The approved Google CA predecessor leaf changed');
    assert.equal(fingerprint(successor.leaf), request.replacementFingerprint, 'The approved Google CA replacement leaf changed');
    const issuer = certificate(access.issuerCertificate);
    checkRetirementPair(original.leaf, successor.leaf, issuer, Date.now());
    assert.equal(issuerCrlEvidence(await fetchDigiCrl(crlUrl, this.fetcher), issuer, original.leaf, Date.now(), crlUrl), null,
      'The predecessor already appears in the issuer CRL');
    return { original: original.leaf, successor: successor.leaf, issuerResource: original.issuerResource };
  }

  async #proposeGoogleCa(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'certificateId',
      'replacementId', 'replacementFingerprint', 'revocationReason', 'crlUrl']);
    assert.ok(input.action === 'revoke' && privateCaReasons.includes(input.revocationReason), 'Choose a supported Google CA revocation reason');
    assert.match(input.replacementFingerprint, sha256);
    const crlUrl = validateCrlUrl(input.crlUrl, this.setup.allowed, []);
    const { original, issuerResource } = await this.#checkGoogleCa(target, provider, access, input, crlUrl);
    return this.trust.transaction(() => {
      const now = Date.now();
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: 'revoke', fingerprint: input.fingerprint, serial: original.serialNumber,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement: null, ttlHours: null, signingRole: null,
        impact: this.#retirementImpact(target, original, now), providerKind: 'google-ca', certificateId: input.certificateId,
        gcp: provider.config.gcp, writerServiceAccount: access.serviceAccount, issuerResource, replacementId: input.replacementId,
        replacementFingerprint: input.replacementFingerprint, revocationReason: input.revocationReason, crlUrl, generation: this.#generation() };
      this.#leafRetirementPreparation(target, body, now);
      return this.#insertAction(target, body, null);
    });
  }

  async #googleIssuanceContext(target, provider, access, request) {
    const config = provider.config.gcp;
    const token = await googleCaToken(config.serviceAccount, this.setup.open(target, provider.secret).token, this.fetcher);
    const [previous, poolPolicy] = await Promise.all([
      googleCaCertificate(config, token, request.certificateId, this.fetcher),
      requireGoogleEnterprise(config, token, this.fetcher),
    ]);
    assert.equal(fingerprint(previous.leaf), request.fingerprint, 'The approved Google CA predecessor leaf changed');
    expectedLeaf(previous.leaf, certificate(access.issuerCertificate));
    const templatePolicy = await googleCaTemplateDigest(config, token, previous.template, this.fetcher);
    return { previous, poolPolicy, templatePolicy };
  }

  async #proposeGoogleIssuance(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'certificateId', 'csr', 'ttlHours']);
    assert.ok(access.allowIssue, 'Enable Google CA replacement issuance for this connection');
    assert.ok(Number.isSafeInteger(input.ttlHours) && input.ttlHours >= 24 && input.ttlHours <= 2160, 'Choose a 24–2160 hour replacement lifetime');
    const { previous, poolPolicy, templatePolicy } = await this.#googleIssuanceContext(target, provider, access, input);
    const replacement = await requestedLeaf(input.csr, previous.leaf);
    return this.trust.transaction(() => {
      const now = Date.now();
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const requestId = randomUUID();
      const body = { targetSha256: this.setup.scope(target), provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: 'renew', fingerprint: input.fingerprint, serial: previous.leaf.serialNumber,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement, ttlHours: input.ttlHours, signingRole: null,
        impact: this.#retirementImpact(target, previous.leaf, now), providerKind: 'google-ca-issue', certificateId: input.certificateId,
        gcp: provider.config.gcp, writerServiceAccount: access.serviceAccount, issuerResource: previous.issuerResource,
        replacementId: googleCaParent(provider.config.gcp) + '/certificates/trustspan-' + requestId,
        template: previous.template, poolPolicy, templatePolicy, requestId, generation: this.#generation() };
      return this.#insertAction(target, body, input.csr);
    });
  }

  async #vaultIssuanceContext(target, provider, access) {
    assert.ok(access.initialIssue && access.role, 'Enable scoped initial Vault issuance');
    const token = this.setup.open(target, provider.secret).token;
    const { data: ca } = await vaultRequest(provider.config, token, '/issuer/' + access.initialIssue.issuerId + '/json', this.fetcher);
    assert.equal(fingerprint(certificate(ca?.certificate)), access.issuerFingerprint, 'Vault issuing CA changed');
    assert.equal(ca.issuer_id, access.initialIssue.issuerId, 'Vault issuing CA identity changed');
    assert.ok(ca.revocation_time === undefined || ca.revocation_time === 0, 'The Vault issuing CA is revoked');
    const { data: role } = await vaultRequest(provider.config, token, '/roles/' + access.role, this.fetcher);
    assert.ok(role && role.no_store === false && role.server_flag === true && role.client_flag === false &&
      role.code_signing_flag === false && role.email_protection_flag === false, 'Enroll a stored, TLS server-only Vault signing role');
    return hash(role);
  }

  #assertInitialNamesAvailable(scope, provider, replacement, id) {
    const overlapping = this.db.prepare("SELECT DISTINCT actions.id, actions.fingerprint FROM trust_issuer_actions AS actions," +
      " json_each(actions.document,'$.proposal.replacement.dns') AS dns WHERE scope=? AND provider=? AND action='issue'" +
      " AND status IN ('dispatching','uncertain','provider-pending','provider-applied') AND dns.value IN (" +
      replacement.dns.map(() => '?').join(',') + ')').all(scope, provider, ...replacement.dns);
    assert.ok(overlapping.every(row => id ? row.id === id : row.fingerprint === replacement.publicKeySha256),
      'Resolve the existing initial issuance for these names');
  }

  async #proposeVaultIssuance(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'action', 'reason', 'csr']);
    const replacement = await requestedLeaf(input.csr);
    assert.ok(access.initialIssue && replacement.dns.every(name => access.initialIssue.names.includes(name)),
      'The CSR includes a DNS name outside initial Vault enrollment');
    const rolePolicy = await this.#vaultIssuanceContext(target, provider, access);
    return this.trust.transaction(() => {
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const scope = this.setup.scope(target);
      this.#assertInitialNamesAvailable(scope, provider.id, replacement);
      return this.#insertAction(target, { targetSha256: scope, provider: provider.id, providerRevision: provider.revision,
        accessRevision: access.revision, providerKind: 'vault-pki', action: 'issue', operator: principal.id, reason: input.reason.trim(),
        at: date(Date.now()), fingerprint: replacement.publicKeySha256, serial: null, impact: [], replacement, ttlHours: access.ttlHours,
        signingRole: access.role, rolePolicy, initialIssue: access.initialIssue, issuerFingerprint: access.issuerFingerprint,
        vaultMount: provider.config.scope, vaultNamespace: provider.config.namespace, generation: this.#generation() }, input.csr);
    });
  }

  async #proposeDigiInitial(target, principal, input, provider, access) {
    requireShape(input, ['provider', 'action', 'reason', 'csr']);
    assert.ok(access.initialOrder, 'Enroll initial ordering for this CertCentral division');
    const replacement = await requestedLeaf(input.csr);
    assert.deepEqual(replacement.dns, [access.initialOrder.hostname], 'The CSR must use the exact enrolled CertCentral hostname');
    await checkDigiInitialEnrollment(provider.config, this.setup.open(target, provider.secret).token, access.initialOrder, this.fetcher);
    return this.trust.transaction(() => {
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const scope = this.setup.scope(target);
      this.#assertInitialNamesAvailable(scope, provider.id, replacement);
      return this.#insertAction(target, { targetSha256: scope, provider: provider.id, providerRevision: provider.revision,
        accessRevision: access.revision, providerKind: initialDigiKind, action: 'issue', operator: principal.id, reason: input.reason.trim(),
        at: date(Date.now()), fingerprint: replacement.publicKeySha256, serial: null, impact: [], replacement,
        issuerFingerprint: access.issuerFingerprint, digiInitial: access.initialOrder, division: provider.config.scope, generation: this.#generation() }, input.csr);
    });
  }

  async propose(target, principal, input, now = Date.now(), onPersist) {
    assert.equal(principal.role, 'operator', 'Operator access is required');
    assert.ok(input && typeof input === 'object', 'Enter an issuer action request');
    assert.match(input.provider, identifier);
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the certificate change reason');
    const { provider, access } = this.#connection(target, input.provider);
    if (onPersist) assert.ok(input.action === 'renew' && ['vault-pki', 'digicert'].includes(provider.config.kind),
      'Scheduled renewal requires an enrolled Vault or CertCentral issuer');
    if (provider.config.kind === 'vault-pki' && input.action === 'issue') return this.#proposeVaultIssuance(target, principal, input, provider, access);
    if (provider.config.kind === 'digicert' && input.action === 'issue') return this.#proposeDigiInitial(target, principal, input, provider, access);
    assert.match(input.fingerprint, sha256);
    if (provider.config.kind === 'google-ca') return input.action === 'renew' ?
      this.#proposeGoogleIssuance(target, principal, input, provider, access) : this.#proposeGoogleCa(target, principal, input, provider, access);
    if (provider.config.kind === 'acme') return this.#proposeAcme(target, principal, input, provider, access);
    if (provider.config.kind === 'azure-key-vault') return input.action === 'renew' ?
      this.#proposeAzureRenewal(target, principal, input, provider, access) : this.#proposeAzureVersion(target, principal, input, provider, access);
    const acm = provider.config.kind === 'aws-acm';
    if (acm && input.action === 'revoke') return Object.hasOwn(input, 'replacementArn') ?
      this.#proposePublicAcm(target, principal, input, provider, access) : this.#proposePca(target, principal, input, provider, access);
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'csr', ...(acm ? ['certificateArn'] : [])]);
    assert.ok(input.action === 'renew' && (access.role || access.allowReissue || acm) || input.action === 'revoke' && access.allowRevoke,
      'This issuer action is not enabled');
    const snapshot = this.issuers.snapshots(target).find(item => item.id === provider.id);
    assert.ok(snapshot?.inventory && !snapshot.error && Date.parse(snapshot.inventory.observedAt) + snapshot.intervalMinutes * 120000 > now,
      'Refresh the issuer inventory before requesting a change');
    const predecessor = provider.config.kind === 'digicert' && input.action === 'revoke' ?
      this.#digiPredecessor(target, provider, input.fingerprint) : null;
    const record = snapshot.inventory.certificates.find(item => item.fingerprint === input.fingerprint &&
      (!acm || item.externalId === input.certificateArn)) ??
      (predecessor && { providerStatus: 'issued', externalId: predecessor.proposal.certificateId, orderId: predecessor.proposal.orderId });
    assert.ok(record?.providerStatus === 'issued' && (!acm || !record.historical && !record.acmUnverified) ||
      !acm && input.action === 'renew' && record?.providerStatus === 'revoked',
      'Choose a current issuer record');
    const old = await this.#read(target, provider, record.externalId);
    assert.equal(fingerprint(old.leaf), input.fingerprint, 'The inventory fingerprint no longer matches the provider serial');
    if (input.action === 'revoke') assert.equal(old.revokedAt, null, 'The selected certificate is already revoked');
    expectedLeaf(old.leaf, certificate(access.issuerCertificate));
    const replacement = acm ? leafNames(old.leaf, true) : input.action === 'renew' ? await requestedLeaf(input.csr, old.leaf) : null;
    if (acm || input.action === 'revoke') assert.equal(input.csr, null, 'This issuer action does not use a CSR');
    let providerIntent;
    if (acm) {
      assert.ok(acmRenewable(old.resource), 'Choose an eligible ACM-issued certificate that supports forced renewal');
      providerIntent = { providerKind: 'aws-acm', certificateArn: record.externalId, certificateType: old.resource.type,
        awsRole: access.awsRole, generation: this.#generation() };
    } else if (provider.config.kind === 'digicert') {
      const order = await this.#digiOrder(target, provider, record.orderId);
      providerIntent = { providerKind: 'digicert', orderId: record.orderId, certificateId: record.externalId,
        orderValidThrough: replacement ? order.order_valid_till : null,
        serverPlatformId: replacement ? String(order.certificate?.server_platform?.id ?? '') : null };
      await this.#checkDigiOrder(target, provider, order, { ...providerIntent, replacement, fingerprint: input.fingerprint }, now);
      if (input.action === 'revoke') {
        const crl = await fetchDigiCrl(access.crlUrl, this.fetcher);
        assert.equal(digiCrlEvidence(crl, certificate(access.issuerCertificate), old.leaf, now), null, 'The selected certificate is already revoked');
        if (predecessor) {
          assert.equal(String(order.certificate?.id), predecessor.providerResult.certificateId, 'The replacement is no longer the current certificate on this order');
          providerIntent.replacementFingerprint = predecessor.providerResult.fingerprint;
          providerIntent.replacementIssuedAt = predecessor.providerResult.at;
          providerIntent.generation = this.#generation();
        }
      }
    }
    return this.trust.transaction(() => {
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const targetSha256 = this.setup.scope(target);
      const impact = predecessor ? this.#retirementImpact(target, old.leaf, now, true) : this.#impact(target, input.fingerprint, now);
      if (predecessor) {
        assert.ok(predecessor.proposal.impact.every(prior => impact.some(row =>
          row.workflow === prior.workflow && row.path === prior.path && row.vantage === prior.vantage)),
        'An affected CertCentral workflow path is no longer monitored');
        this.#leafRetirementPreparation(target, { ...providerIntent, impact }, now);
      }
      if (acm) assert.ok(impact.length && impact.every(row => row.owner && row.monitored),
        'Link the ACM certificate to monitored workflow paths and owners before requesting renewal');
      const body = { targetSha256, provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: input.action, fingerprint: input.fingerprint,
        serial: providerIntent ? old.leaf.serialNumber : record.externalId,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement, ttlHours: replacement ? access.ttlHours ?? null : null,
        signingRole: replacement ? access.role ?? null : null, impact, ...providerIntent };
      const request = this.#insertAction(target, body, input.csr);
      if (onPersist) onPersist(request);
      return request;
    });
  }

  read(target, id, full = false) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document,csr FROM trust_issuer_actions WHERE scope=? AND id=?').get(this.setup.scope(target), id);
    assert.ok(row, 'Unknown issuer action for this target');
    return { ...JSON.parse(row.document), ...(full && { csr: row.csr }) };
  }

  #save(record) {
    const { csr, ...document } = record;
    this.db.prepare('UPDATE trust_issuer_actions SET status=?,document=? WHERE scope=? AND id=?')
      .run(document.status, JSON.stringify(document), document.proposal.targetSha256, document.proposal.id);
    return document;
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.read(target, id);
      assert.ok(principal.role === 'approver' && principal.id !== record.proposal.operator, 'Use an independent issuer action approver');
      if (record.mergeProposal && !record.mergeDispatchedAt) {
        assert.equal(record.status, 'provider-pending', 'The certificate merge is no longer pending approval');
        const signer = validatedApproval(document, record.mergeProposal, this.trust.scope(target), now);
        assert.equal(signer, principal.approvalKeyId, 'Issuer action was signed by another approver');
        return this.#save({ ...record, mergeApproval: { actor: principal.id, at: date(now), document } });
      }
      const signer = validatedApproval(document, record.proposal, this.trust.scope(target), now);
      assert.equal(signer, principal.approvalKeyId, 'Issuer action was signed by another approver');
      assert.ok(['pending', 'approved'].includes(record.status), 'Issuer action is no longer pending approval');
      return this.#save({ ...record, status: 'approved', approval: { actor: principal.id, at: date(now), document } });
    });
  }

  #checkedConnection(target, proposal) {
    const { access, provider } = this.#connection(target, proposal.provider);
    assert.equal(access.revision, proposal.accessRevision, 'Issuer action settings changed after approval');
    assert.equal(provider.revision, proposal.providerRevision, 'Issuer connection changed after approval');
    return { access, provider };
  }

  async execute(target, id, principal, now = Date.now()) {
    const record = this.read(target, id, true);
    const { proposal } = record;
    assert.ok(principal.role === 'operator' && principal.id === proposal.operator, 'Only the requesting operator can run this issuer action');
    if (['dispatching', 'uncertain', 'provider-pending', 'provider-rejected', 'provider-applied'].includes(record.status)) return this.read(target, id);
    assert.equal(record.status, 'approved', 'Independent approval is required');
    const { access, provider } = this.#checkedConnection(target, proposal);
    if (proposal.providerKind === initialDigiKind) return this.#executeDigiInitial(target, record, provider, access);
    if (proposal.action === 'issue') return this.#executeVaultIssuance(target, record, provider, access);
    if (proposal.providerKind === 'google-ca-issue') return this.#executeGoogleIssuance(target, record, provider, access);
    if (proposal.providerKind === 'aws-pca') return this.#executePca(target, record, provider, access);
    if (leafRetirementProviders.includes(proposal.providerKind)) return this.#executeLeafRetirement(target, record, provider, access);
    if (proposal.providerKind === 'azure-key-vault') return proposal.action === 'renew' ?
      this.#executeAzureRenewal(target, record, provider, access) : this.#executeAzureVersion(target, record, provider, access);
    const acm = proposal.providerKind === 'aws-acm';
    const previous = await this.#read(target, provider, proposal.certificateArn ?? proposal.certificateId ?? proposal.serial);
    assert.equal(fingerprint(previous.leaf), proposal.fingerprint, 'The target serial no longer matches the approved leaf');
    if (proposal.action === 'revoke') assert.equal(previous.revokedAt, null, 'The selected certificate is already revoked');
    expectedLeaf(previous.leaf, certificate(access.issuerCertificate));
    if (acm) {
      assert.ok(acmRenewable(previous.resource) && previous.resource.type === proposal.certificateType && proposal.awsRole === access.awsRole,
        'ACM renewal eligibility or action role changed after approval');
    } else if (proposal.replacement) assert.deepEqual(await requestedLeaf(record.csr, previous.leaf), proposal.replacement, 'The stored CSR differs from the approved request');
    if (proposal.providerKind === 'digicert') {
      const order = await this.#digiOrder(target, provider, proposal.orderId);
      await this.#checkDigiOrder(target, provider, order, proposal, now);
      if (proposal.action === 'revoke') {
        const renewal = this.#digiPredecessor(target, provider, proposal.fingerprint);
        if (renewal || proposal.replacementFingerprint) {
          assert.ok(renewal && renewal.providerResult.fingerprint === proposal.replacementFingerprint &&
            renewal.providerResult.at === proposal.replacementIssuedAt && String(order.certificate?.id) === renewal.providerResult.certificateId,
          'Request new approval for the current CertCentral replacement');
        }
        const crl = await fetchDigiCrl(access.crlUrl, this.fetcher);
        assert.equal(digiCrlEvidence(crl, certificate(access.issuerCertificate), previous.leaf, Date.now()), null, 'The selected certificate is already revoked');
      }
    }
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, id);
      if (current.status !== 'approved') return false;
      const at = Math.max(now, Date.now());
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), at);
      const trackedReissue = proposal.providerKind === 'digicert' && proposal.action === 'revoke' && proposal.replacementFingerprint;
      const impact = trackedReissue ? this.#retirementImpact(target, previous.leaf, at, true) : this.#impact(target, proposal.fingerprint, at);
      assert.deepEqual(impact, proposal.impact, 'The impacted workflow scope changed; review a new request');
      if (trackedReissue) assert.equal(proposal.generation, this.#generation(), 'Request new approval after coordinator restoration');
      const preparation = trackedReissue ? this.#leafRetirementPreparation(target, proposal, at) : null;
      if (proposal.providerKind === 'digicert') {
        const busy = this.db.prepare("SELECT 1 FROM trust_issuer_actions WHERE scope=? AND provider=? AND id!=? AND" +
          " status IN ('dispatching','uncertain','provider-pending') AND json_extract(document,'$.proposal.orderId')=?")
          .get(proposal.targetSha256, proposal.provider, id, proposal.orderId);
        assert.ok(!busy, 'Another Trustspan change on this CertCentral order is awaiting provider confirmation');
      }
      if (acm) {
        assert.equal(proposal.generation, this.#generation(), 'Request new approval after coordinator restoration');
        this.#assertAcmAvailable(proposal);
      }
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(at),
        ...(preparation && { preparation }),
        ...((proposal.providerKind === 'digicert' || acm) && { dispatchedCertificate: previous.leaf.toString() }) });
      return true;
    });
    if (!claimed) return this.read(target, id);
    if (acm) return this.#submitAcm(target, id, provider, access);
    const token = this.setup.open(target, access.secret).token;
    try {
      if (proposal.providerKind === 'digicert') {
        const requestId = await sendDigiAction(provider.config, token, proposal, record.csr, this.fetcher);
        this.trust.transaction(() => {
          const current = this.read(target, id);
          if (['dispatching', 'uncertain'].includes(current.status)) {
            this.#save({ ...current, status: 'provider-pending', providerRequest: { id: requestId, status: 'submitted' } });
          } else {
            assert.equal(current.providerRequest?.id, requestId, 'The provider returned a different request after reconciliation');
          }
        });
        return await this.#reconcileDigi(target, id);
      }
      if (proposal.action === 'renew') {
        const { commonName, dns } = proposal.replacement;
        const { data } = await vaultRequest(provider.config, token, '/sign/' + access.role, this.fetcher, {
          csr: record.csr, common_name: commonName, alt_names: dns.join(','),
          ttl: proposal.ttlHours + 'h', format: 'pem',
        });
        const leaf = certificate(data?.certificate);
        checkReplacement(leaf, previous.leaf, certificate(access.issuerCertificate), proposal, Date.now());
        return await this.#reconcile(target, id, provider, data.serial_number, leaf);
      }
      await vaultRequest(provider.config, token, '/revoke', this.fetcher, { serial_number: proposal.serial });
      return await this.#reconcile(target, id, provider, proposal.serial);
    } catch {
      return this.trust.transaction(() => {
        const current = this.read(target, id);
        if (['provider-pending', 'provider-applied', 'provider-rejected'].includes(current.status)) return current;
        return this.#save({ ...current, status: 'uncertain', diagnostic: 'Issuer outcome is not confirmed. Reconcile the provider record before continuing.' });
      });
    }
  }

  async reconcile(target, id, principal, serial) {
    const record = this.read(target, id);
    assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Only the requesting operator can reconcile this issuer action');
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    assert.ok(['dispatching', 'uncertain', 'provider-pending'].includes(record.status), 'No issuer call is awaiting reconciliation');
    if (record.proposal.providerKind === initialDigiKind) {
      assert.equal(serial, null, 'CertCentral initial issuance is reconciled using the order reference');
      return this.#reconcileDigiInitial(target, id);
    }
    if (record.proposal.providerKind === 'google-ca-issue') {
      assert.equal(serial, null, 'Google CA issuance uses the approved replacement resource');
      return this.#reconcileGoogleIssuance(target, id);
    }
    if (record.proposal.providerKind === 'digicert') return this.#reconcileDigi(target, id);
    if (record.proposal.providerKind === 'aws-pca') {
      assert.equal(serial, null, 'AWS Private CA revocation is reconciled against the approved serial');
      return this.#reconcilePca(target, id);
    }
    if (record.proposal.providerKind === 'aws-acm-public') {
      assert.equal(serial, null, 'Public ACM revocation is reconciled on the approved certificate ARN');
      return this.#reconcileLeafRetirement(target, id);
    }
    if (['acme', 'google-ca'].includes(record.proposal.providerKind)) {
      assert.equal(serial, null, 'Issuer revocation is reconciled against the approved certificate');
      return this.#reconcileLeafRetirement(target, id);
    }
    if (record.proposal.providerKind === 'aws-acm') {
      assert.equal(serial, null, 'ACM renewal is reconciled on the approved certificate ARN');
      return this.#reconcileAcm(target, id);
    }
    if (record.proposal.providerKind === 'azure-key-vault') {
      assert.equal(serial, null, 'Key Vault read-back uses the approved certificate version');
      return this.#reconcileAzure(target, id);
    }
    const { provider } = this.#checkedConnection(target, record.proposal);
    if (record.proposal.action === 'issue') return this.#reconcileVaultIssuance(target, id, provider, serial);
    return this.#reconcile(target, id, provider, record.proposal.action === 'revoke' ? record.proposal.serial : serial);
  }

  async #executeVaultIssuance(target, record, provider, access) {
    const { proposal } = record;
    assert.deepEqual(await requestedLeaf(record.csr), proposal.replacement, 'The stored CSR differs from the approved request');
    assert.equal(await this.#vaultIssuanceContext(target, provider, access), proposal.rolePolicy, 'Vault signing role changed after approval');
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      this.#assertInitialNamesAvailable(proposal.targetSha256, provider.id, proposal.replacement, proposal.id);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now) });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    let signing = true;
    try {
      const { commonName, dns } = proposal.replacement;
      const token = this.setup.open(target, access.secret).token;
      const { data } = await vaultRequest(provider.config, token,
        '/issuer/' + access.initialIssue.issuerId + '/sign/' + access.role, this.fetcher,
        { csr: record.csr, common_name: commonName, alt_names: dns.join(','), ttl: proposal.ttlHours + 'h', format: 'pem' });
      signing = false;
      const serial = data?.serial_number;
      assert.match(serial, serialPattern);
      const response = certificate(data.certificate);
      const current = this.trust.transaction(() => {
        const latest = this.read(target, proposal.id);
        if (latest.status === 'provider-applied') return latest;
        return this.#save({ ...latest, issuedSerial: serial, issuedFingerprint: fingerprint(response) });
      });
      if (current.status === 'provider-applied') return current;
      return await this.#reconcileVaultIssuance(target, proposal.id, provider, serial);
    } catch (error) {
      return this.trust.transaction(() => {
        const current = this.read(target, proposal.id);
        if (current.status === 'provider-applied') return current;
        if (signing && [400, 401, 403, 404, 422].includes(error.status)) {
          return this.#save({ ...current, status: 'provider-rejected', diagnostic: 'Vault declined the initial certificate signing request.' });
        }
        return this.#save({ ...current, status: 'uncertain', diagnostic: 'Recover the issued serial from Vault audit records and reconcile by read-back.' });
      });
    }
  }

  async #executeDigiInitial(target, record, provider, access) {
    const { proposal } = record;
    assert.deepEqual(await requestedLeaf(record.csr), proposal.replacement, 'The stored CSR changed after approval');
    await checkDigiInitialEnrollment(provider.config, this.setup.open(target, provider.secret).token, access.initialOrder, this.fetcher);
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      this.#assertInitialNamesAvailable(proposal.targetSha256, provider.id, proposal.replacement, proposal.id);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now) });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    try {
      const orderId = await sendDigiInitial(provider.config, this.setup.open(target, access.secret).token, proposal, record.csr, this.fetcher);
      this.trust.transaction(() => {
        const current = this.read(target, proposal.id);
        if (current.order) assert.equal(current.order.id, orderId);
        if (['dispatching', 'uncertain'].includes(current.status)) this.#save({ ...current, submittedOrder: orderId, status: 'provider-pending' });
      });
    } catch {
      this.trust.transaction(() => {
        const current = this.read(target, proposal.id);
        if (current.status === 'dispatching') this.#save({ ...current, status: 'uncertain',
          diagnostic: 'CertCentral order creation is unconfirmed. Reconcile the alternative order ID before continuing.' });
      });
    }
    try { return await this.#reconcileDigiInitial(target, proposal.id); }
    catch { return this.read(target, proposal.id); }
  }

  async #reconcileDigiInitial(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const found = await readDigiInitial(provider.config, this.setup.open(target, provider.secret).token,
      proposal, record.submittedOrder ?? record.order?.id, this.fetcher);
    if (!found) return this.read(target, id);
    const order = found.record;
    assert.ok(Date.parse(order.createdAt) >= Date.parse(record.dispatchedAt) - 1000 && Date.parse(order.createdAt) <= Date.now() + 5000);
    let providerResult;
    if (order.status === 'issued') {
      const { leaf } = await this.#read(target, provider, order.certificateId);
      assert.match(found.providerSerial, /^[a-f0-9]{2,64}$/i);
      assert.equal(rawSerial(found.providerSerial), rawSerial(leaf.serialNumber), 'The CertCentral serial changed');
      const issuer = certificate(access.issuerCertificate);
      const now = Date.now();
      const key = fingerprint(leaf);
      if (order.leafSha256) assert.equal(order.leafSha256, key);
      order.leafSha256 = key;
      checkDigiInitialLeaf(leaf, issuer, proposal, order, now);
      providerResult = { at: date(now), serial: leaf.serialNumber, fingerprint: key, issuerCertificate: issuer.toString(), certificate: leaf.toString() };
    } else assertInitialOrderScope(order, proposal);
    return this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (['provider-applied', 'provider-rejected'].includes(latest.status)) return latest;
      this.#checkedConnection(target, proposal);
      if (latest.submittedOrder) assert.equal(latest.submittedOrder, order.id);
      if (latest.order) assert.equal(latest.order.id, order.id);
      const status = providerResult ? 'provider-applied' : found.rejected ? 'provider-rejected' : 'provider-pending';
      return this.#save({ proposal, approval: latest.approval, dispatchedAt: latest.dispatchedAt, status, order,
        ...(providerResult && { providerResult }) });
    });
  }

  async #reconcileVaultIssuance(target, id, provider, serial) {
    const record = this.read(target, id);
    const { proposal } = record;
    const { access } = this.#checkedConnection(target, proposal);
    assert.ok(record.status !== 'dispatching' || record.issuedSerial || Date.now() - Date.parse(record.dispatchedAt) >= 60_000,
      'Wait for the Vault signing response before reconciling by serial');
    const selected = serial ?? record.issuedSerial;
    assert.match(selected, serialPattern, 'Enter the exact Vault serial from the signing operation');
    if (record.issuedSerial) assert.equal(rawSerial(selected), rawSerial(record.issuedSerial), 'Use the serial returned by Vault');
    const result = await this.#read(target, provider, selected);
    const issuer = certificate(access.issuerCertificate);
    const now = Date.now();
    assert.equal(result.revokedAt, null, 'The first-issued certificate has been revoked');
    if (record.issuedFingerprint) assert.equal(fingerprint(result.leaf), record.issuedFingerprint, 'Read-back differs from Vault signing response');
    checkVaultInitialLeaf(result.leaf, issuer, proposal, record.dispatchedAt, now);
    return this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (latest.status === 'provider-applied') {
        assert.equal(rawSerial(latest.providerResult.serial), rawSerial(selected));
        return latest;
      }
      if (latest.issuedSerial) assert.equal(rawSerial(latest.issuedSerial), rawSerial(selected));
      if (latest.issuedFingerprint) assert.equal(latest.issuedFingerprint, fingerprint(result.leaf));
      this.#checkedConnection(target, proposal);
      const providerResult = { at: date(now), serial: selected, fingerprint: fingerprint(result.leaf), revokedAt: null,
        issuerCertificate: issuer.toString(), certificate: result.leaf.toString() };
      return this.#save({ proposal, approval: latest.approval, dispatchedAt: latest.dispatchedAt, providerResult, status: 'provider-applied' });
    });
  }

  async #executeGoogleIssuance(target, record, provider, access) {
    const { proposal } = record;
    assert.ok(access.allowIssue, 'Google CA replacement issuance is disabled');
    const { previous, poolPolicy, templatePolicy } = await this.#googleIssuanceContext(target, provider, access, proposal);
    assert.equal(previous.issuerResource, proposal.issuerResource, 'The Google issuing CA changed');
    assert.equal(previous.template, proposal.template, 'The predecessor template changed');
    assert.equal(poolPolicy, proposal.poolPolicy, 'The Google CA pool policy changed after approval');
    assert.equal(templatePolicy, proposal.templatePolicy, 'The Google CA template changed after approval');
    assert.deepEqual(await requestedLeaf(record.csr, previous.leaf), proposal.replacement, 'The stored CSR differs from the approved request');
    const token = await googleCaToken(access.serviceAccount, this.setup.open(target, access.secret).token, this.fetcher);
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      assert.deepEqual(this.#retirementImpact(target, previous.leaf, now), proposal.impact, 'The affected workflow scope changed');
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), dispatchedCertificate: previous.leaf.toString() });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    return this.#submitProviderAction(target, proposal.id, () =>
      createGoogleCaCertificate(provider.config.gcp, token, proposal, record.csr, this.fetcher),
    () => this.#reconcileGoogleIssuance(target, proposal.id), 'Google CA replacement issuance',
    error => [400, 401, 403, 404].includes(error.status));
  }

  async #reconcileGoogleIssuance(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal, dispatchedAt } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const config = provider.config.gcp;
    const token = await googleCaToken(config.serviceAccount, this.setup.open(target, provider.secret).token, this.fetcher);
    let issued;
    try {
      issued = await googleCaCertificate(config, token, proposal.replacementId, this.fetcher);
    } catch (error) {
      if (error.status === 404) return this.read(target, id);
      throw error;
    }
    assert.equal(issued.providerStatus, 'issued', 'The Google CA replacement is revoked');
    const now = Date.now();
    const original = certificate(record.dispatchedCertificate);
    const issuer = certificate(access.issuerCertificate);
    const result = { at: date(now), serial: issued.leaf.serialNumber, fingerprint: fingerprint(issued.leaf),
      replacementId: issued.externalId, createdAt: issued.createdAt, issuerResource: issued.issuerResource, template: issued.template,
      issuerCertificate: issuer.toString(), originalCertificate: original.toString(), certificate: issued.leaf.toString(), revokedAt: null };
    checkGoogleIssuedLeaf(issued.leaf, original, issuer, proposal, result, dispatchedAt, now);
    return this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (!['dispatching', 'uncertain', 'provider-pending'].includes(latest.status)) return latest;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const { dispatchedCertificate, diagnostic, ...evidence } = latest;
      return this.#save({ ...evidence, status: 'provider-applied', providerResult: result });
    });
  }

  async #executePca(target, record, provider, access) {
    const { proposal } = record;
    const renewal = this.#pcaRenewal(target, proposal.renewal, provider);
    const original = await this.#checkPca(target, provider, access, renewal);
    assert.equal(fingerprint(original), proposal.fingerprint);
    assert.deepEqual(access.privateCa, proposal.privateCa);
    assert.equal(access.awsRole, proposal.awsRole);
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      const replacementProof = this.#replacementProof(target, renewal, now);
      this.#assertAcmAvailable(proposal);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), replacementProof,
        dispatchedCertificate: original.toString() });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    return this.#submitProviderAction(target, proposal.id, () => this.issuers.acm.revoke(target, provider.config.aws,
      access.awsRole, proposal.certificateArn, proposal.privateCa.authority, proposal.serial, proposal.revocationReason),
    () => this.#reconcilePca(target, proposal.id), 'AWS Private CA revocation');
  }

  async #executeLeafRetirement(target, record, provider, access) {
    const { proposal } = record;
    const acme = proposal.providerKind === 'acme';
    const google = proposal.providerKind === 'google-ca';
    const { original, successor } = await (google ? this.#checkGoogleCa(target, provider, access, proposal, proposal.crlUrl) :
      acme ? this.#checkAcme(target, provider, access, proposal, proposal.crlUrl) :
      this.#checkPublicAcm(target, provider, access, proposal, proposal.crlUrl));
    const requestId = google ? randomUUID() : null;
    const googleToken = google ? await googleCaToken(access.serviceAccount, this.setup.open(target, access.secret).token, this.fetcher) : null;
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      assert.deepEqual(this.#retirementImpact(target, original, now), proposal.impact, 'The affected workflow scope changed');
      const preparation = this.#leafRetirementPreparation(target, proposal, now);
      if (acme || google) {
        const active = this.db.prepare("SELECT 1 FROM trust_issuer_actions WHERE id!=? AND status IN ('dispatching','uncertain','provider-pending')" +
          " AND json_extract(document,'$.proposal.providerKind')=? AND (fingerprint IN (?,?) OR json_extract(document,'$.proposal.replacementFingerprint')=?)")
          .get(proposal.id, proposal.providerKind, proposal.fingerprint, proposal.replacementFingerprint, proposal.fingerprint);
        assert.ok(!active, 'An action involving this leaf is awaiting issuer confirmation');
      } else this.#assertAcmAvailable(proposal);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), preparation,
        dispatchedCertificate: original.toString(), dispatchedReplacement: successor.toString(), dispatchedIssuer: access.issuerCertificate,
        ...(requestId && { requestId }) });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    if (google) return this.#submitProviderAction(target, proposal.id, async () => {
      const readback = await googleCaCertificate(provider.config.gcp, googleToken, proposal.certificateId, this.fetcher,
        { reason: proposal.revocationReason, requestId });
      assert.equal(fingerprint(readback.leaf), proposal.fingerprint, 'Google CA Service returned a different certificate after dispatch');
    }, () => this.#reconcileLeafRetirement(target, proposal.id), 'Google CA revocation', error => [400, 401, 403, 404].includes(error.status));
    if (acme) {
      const { certificateUrls, ...account } = provider.config.acme;
      return this.#submitProviderAction(target, proposal.id, async () => {
        const key = this.setup.open(target, provider.secret).token;
        const result = await revokeAcmeLeaf(account, key, original.toString(), proposal.fingerprint, proposal.revocationReason,
          this.setup.allowed, this.fetcher);
        assert.notEqual(result.status, 'already-revoked', 'ACME reports prior revocation');
      }, () => this.#reconcileLeafRetirement(target, proposal.id), 'ACME revocation', error => error.code === 'ACME_REJECTED');
    }
    return this.#submitProviderAction(target, proposal.id, () => this.issuers.acm.revokePublic(target, provider.config.aws,
      access.awsRole, proposal.certificateArn, proposal.revocationReason), () => this.#reconcileLeafRetirement(target, proposal.id),
    'Public ACM revocation', error => ['AccessDeniedException', 'InvalidArnException', 'ResourceNotFoundException',
      'ValidationException', 'ResourceInUseException'].includes(error.name));
  }

  async #executeAzureVersion(target, record, provider, access) {
    const { proposal } = record;
    const token = await azureVaultToken(provider.config, this.setup.open(target, access.secret).token, this.fetcher, access.clientId);
    const { original, replacement } = await this.#checkAzureVersions(target, provider, access, proposal, true);
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      assert.deepEqual(this.#retirementImpact(target, original.leaf, Date.now()), proposal.impact,
        'The affected Key Vault workflow scope changed; review a new request');
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      const preparation = this.#azurePreparation(target, proposal, now);
      this.#assertAzureAvailable(proposal);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), preparation,
        dispatchedReplacement: replacement.leaf.toString() });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    return this.#submitProviderAction(target, proposal.id, async () => {
      const disabled = await disableAzureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName, proposal.certificateVersion);
      assert.equal(fingerprint(disabled.leaf), proposal.fingerprint, 'Key Vault returned a different certificate after dispatch');
    }, () => this.#reconcileAzureVersion(target, proposal.id), 'Key Vault version disable', error => [400, 401, 403, 404].includes(error.status));
  }

  #assertAzureAvailable(proposal) {
    const busy = this.db.prepare("SELECT 1 FROM trust_issuer_actions WHERE id!=? AND status IN ('dispatching','uncertain','provider-pending') AND" +
      " json_extract(document,'$.proposal.vaultOrigin')=? AND json_extract(document,'$.proposal.certificateName')=?")
      .get(proposal.id, proposal.vaultOrigin, proposal.certificateName);
    assert.ok(!busy, 'Another action on this Key Vault certificate is awaiting provider confirmation');
  }

  async #executeAzureRenewal(target, record, provider, access) {
    const { proposal } = record;
    const token = await azureVaultToken(provider.config, this.setup.open(target, access.secret).token, this.fetcher, access.clientId);
    const { original, policy, review } = await this.#checkAzureRenewal(target, provider, access, proposal);
    assert.deepEqual(review, proposal.azureRenewal, 'Key Vault policy, tags or operation changed after approval');
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, proposal.id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), now);
      assert.deepEqual(this.#retirementImpact(target, original.leaf, now), proposal.impact, 'The affected Key Vault workflow scope changed');
      this.#assertAzureAvailable(proposal);
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), dispatchedCertificate: original.leaf.toString() });
      return true;
    });
    if (!claimed) return this.read(target, proposal.id);
    return this.#submitProviderAction(target, proposal.id, async () => {
      const request = await renewAzureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName, policy, original.tags, proposal.id);
      assert.ok(request.requestId && request.requestId !== review.previousRequestId, 'Key Vault did not return a new issuance request');
      this.trust.transaction(() => {
        const current = this.read(target, proposal.id);
        if (current.status === 'dispatching') this.#save({ ...current, providerRequestId: request.requestId });
      });
    }, () => this.#reconcileAzureRenewal(target, proposal.id), 'Key Vault renewal', error => [400, 401, 403, 404].includes(error.status));
  }

  #reconcileAzure(target, id) {
    return this.read(target, id).proposal.action === 'renew' ? this.#reconcileAzureRenewal(target, id) : this.#reconcileAzureVersion(target, id);
  }

  async #azureExternalPending(target, record, principal) {
    const { proposal } = record;
    assert.ok(principal.role === 'operator' && principal.id === proposal.operator, 'Only the requesting operator can manage this renewal');
    assert.ok(proposal.providerKind === 'azure-key-vault' && proposal.action === 'renew' && /^unknown$/i.test(proposal.azureRenewal.issuer) &&
      record.status === 'provider-pending' && record.providerRequestId && !record.mergeDispatchedAt, 'No confirmed Key Vault CSR is awaiting a certificate');
    const { provider, access } = this.#checkedConnection(target, proposal);
    const { original, review, operation } = await this.#checkAzureRenewal(target, provider, access, proposal, true);
    assert.deepEqual(review, proposal.azureRenewal, 'Key Vault policy or tags changed after approval');
    assert.ok(operation?.status === 'in-progress' && operation.requestId === record.providerRequestId && operation.csr,
      'Key Vault no longer has the approved pending request');
    const csr = await requestedLeaf(operation.csr, original.leaf, true);
    return { provider, access, original, operation, csr };
  }

  async azureCsr(target, id, principal) {
    const { operation } = await this.#azureExternalPending(target, this.read(target, id), principal);
    return { csr: operation.csr };
  }

  async prepareAzureMerge(target, id, principal, pem) {
    const record = this.read(target, id);
    const leaf = certificate(pem);
    const { access, original, csr } = await this.#azureExternalPending(target, record, principal);
    checkAzureRenewalPair(original.leaf, leaf, certificate(access.issuerCertificate), record.dispatchedAt, Date.now());
    assert.equal(keyHash(leaf), csr.publicKeySha256, 'The signed certificate does not match the pending Key Vault CSR');
    assert.deepEqual(usage(leaf), usage(original.leaf), 'The signed certificate has different key usages');
    checkAzureExternalValidity(leaf, record.proposal.azureRenewal.validityMonths);
    return this.trust.transaction(() => {
      const current = this.read(target, id);
      assert.ok(current.status === 'provider-pending' && current.providerRequestId === record.providerRequestId && !current.mergeDispatchedAt,
        'The pending Key Vault request changed');
      this.#checkedConnection(target, current.proposal);
      const { mergeApproval, ...rest } = current;
      const body = { targetSha256: current.proposal.targetSha256, action: 'renew', providerKind: 'azure-key-vault', parent: id,
        certificateName: current.proposal.certificateName, providerRequestId: current.providerRequestId, csrSha256: csr.csrSha256,
        publicKeySha256: csr.publicKeySha256, fingerprint: fingerprint(leaf), expiresAt: leaf.validToDate.toISOString(), at: date(Date.now()) };
      return this.#save({ ...rest, mergeProposal: { ...body, id: hash(body) }, mergeCertificate: leaf.toString() });
    });
  }

  async executeAzureMerge(target, id, principal) {
    const record = this.read(target, id);
    assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Only the requesting operator can run this issuer action');
    if (record.mergeDispatchedAt) return record;
    assert.ok(record.mergeApproval, 'Independent approval of the signed certificate is required');
    const { proposal, mergeProposal } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const token = await azureVaultToken(provider.config, this.setup.open(target, access.secret).token, this.fetcher, access.clientId);
    const { original, csr } = await this.#azureExternalPending(target, record, principal);
    const issuer = certificate(access.issuerCertificate);
    const leaf = certificate(record.mergeCertificate);
    assert.equal(fingerprint(leaf), mergeProposal.fingerprint);
    assert.equal(csr.csrSha256, mergeProposal.csrSha256, 'The pending Key Vault CSR changed after approval');
    checkAzureRenewalPair(original.leaf, leaf, issuer, record.dispatchedAt, Date.now());
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, id);
      if (current.mergeDispatchedAt) return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(this.#generation(), proposal.generation, 'Request new approval after coordinator restoration');
      assert.equal(current.status, 'provider-pending');
      assert.equal(current.mergeProposal?.id, mergeProposal.id, 'The signed certificate changed after approval');
      this.#checkedConnection(target, proposal);
      const now = Date.now();
      validatedApproval(current.mergeApproval.document, mergeProposal, this.trust.scope(target), now);
      assert.deepEqual(this.#retirementImpact(target, original.leaf, now), proposal.impact, 'The affected Key Vault workflow scope changed');
      this.#assertAzureAvailable(proposal);
      this.#save({ ...current, status: 'dispatching', mergeDispatchedAt: date(now) });
      return true;
    });
    if (!claimed) return this.read(target, id);
    return this.#submitProviderAction(target, id, async () => {
      const chain = issuer.checkIssued(issuer) && issuer.verify(issuer.publicKey) ? [leaf] : [leaf, issuer];
      const merged = await mergeAzureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName, chain, original.tags, id);
      assert.equal(fingerprint(merged.leaf), mergeProposal.fingerprint, 'Key Vault returned a different certificate after merge');
    }, () => this.#reconcileAzureRenewal(target, id), 'Key Vault certificate merge', error => [400, 401, 403, 404].includes(error.status));
  }

  async #reconcileAzureRenewal(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    assert.ok(this.writable() && ['dispatching', 'provider-pending', 'uncertain'].includes(record.status),
      'No Key Vault issuance is awaiting read-back');
    const { proposal } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const token = await azureVaultToken(provider.config, this.setup.open(target, provider.secret).token, this.fetcher);
    const operation = await azureVaultOperation(provider.config, token, this.fetcher, proposal.certificateName);
    const known = operation?.requestId && operation.requestId === record.providerRequestId;
    const external = /^unknown$/i.test(proposal.azureRenewal.issuer);
    if (external && known && operation.status === 'in-progress' && !record.mergeDispatchedAt) return record;
    let result;
    if (!(known && ['failed', 'canceled'].includes(operation.status))) {
      assert.ok(!operation || operation.status === 'completed', 'Awaiting completion of Key Vault issuance');
      const latest = await azureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName);
      assert.ok(latest.enabled && latest.version !== proposal.certificateVersion && latest.requestTag === id &&
        (!operation?.targetVersion || operation.targetVersion === latest.version) && (!record.providerRequestId || !operation || known),
      'Key Vault has not returned the current version created by this request');
      if (external) assert.ok(record.mergeDispatchedAt && record.mergeApproval && fingerprint(latest.leaf) === record.mergeProposal.fingerprint,
        'Key Vault did not issue the independently approved external certificate');
      const original = certificate(record.dispatchedCertificate);
      const issuer = certificate(access.issuerCertificate);
      const now = Date.now();
      checkAzureRenewalPair(original, latest.leaf, issuer, record.dispatchedAt, now);
      assert.deepEqual(usage(latest.leaf), usage(original), 'Key Vault replacement key usages changed');
      result = { at: date(now), serial: latest.leaf.serialNumber, fingerprint: fingerprint(latest.leaf), certificateVersion: latest.version,
        requestTag: latest.requestTag, issuerCertificate: issuer.toString(), originalCertificate: original.toString(),
        certificate: latest.leaf.toString(), revokedAt: null };
    }
    return this.trust.transaction(() => {
      const current = this.read(target, id);
      if (['provider-applied', 'provider-rejected'].includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const { diagnostic, dispatchedCertificate, mergeCertificate, ...evidence } = current;
      if (!result) return this.#save({ ...evidence, status: 'provider-rejected', diagnostic: 'Key Vault reported that the approved issuance did not complete.',
        providerOperation: operation });
      return this.#save({ ...evidence, status: 'provider-applied', providerResult: result });
    });
  }

  async #reconcileAzureVersion(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    assert.ok(this.writable() && ['dispatching', 'provider-pending', 'uncertain'].includes(record.status),
      'No Key Vault write is awaiting read-back');
    const { proposal } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const token = await azureVaultToken(provider.config, this.setup.open(target, provider.secret).token, this.fetcher);
    const previous = await azureVaultCertificate(provider.config, token, this.fetcher, proposal.certificateName, proposal.certificateVersion);
    assert.ok(!previous.enabled && fingerprint(previous.leaf) === proposal.fingerprint,
      'Key Vault has not confirmed the approved version is disabled');
    const issuer = certificate(access.issuerCertificate);
    expectedLeaf(previous.leaf, issuer);
    const now = Date.now();
    return this.trust.transaction(() => {
      const current = this.read(target, id);
      if (['provider-applied', 'provider-rejected'].includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const { dispatchedReplacement, diagnostic, ...evidence } = current;
      return this.#save({ ...evidence, status: 'provider-applied', providerResult: { at: date(now), enabled: false,
        certificateVersion: previous.version, serial: previous.leaf.serialNumber, fingerprint: fingerprint(previous.leaf),
        issuerCertificate: issuer.toString(), originalCertificate: previous.leaf.toString(), replacementCertificate: dispatchedReplacement } });
    });
  }

  #assertAcmAvailable(proposal) {
    const busy = this.db.prepare("SELECT 1 FROM trust_issuer_actions WHERE id!=? AND status IN ('dispatching','uncertain','provider-pending') AND" +
      " (json_extract(document,'$.proposal.certificateArn') IN (?,?) OR json_extract(document,'$.proposal.replacementArn')=?)")
      .get(proposal.id, proposal.certificateArn, proposal.replacementArn ?? null, proposal.certificateArn);
    assert.ok(!busy, 'Another ACM or Private CA action on this certificate is awaiting provider confirmation');
  }

  async #reconcilePca(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal } = record;
    const { access } = this.#checkedConnection(target, proposal);
    const original = certificate(record.dispatchedCertificate);
    const issuer = certificate(access.issuerCertificate);
    assert.equal(fingerprint(original), proposal.fingerprint);
    assert.deepEqual(access.privateCa, proposal.privateCa);
    expectedLeaf(original, issuer);
    const encoded = await fetchDigiCrl(proposal.privateCa.crlUrl, this.fetcher);
    const now = Date.now();
    const proof = issuerCrlEvidence(encoded, issuer, original, now, proposal.privateCa.crlUrl);
    if (!proof) return this.read(target, id);
    assert.ok(proof.revocationCode === proposal.revocationReason && Date.parse(proof.revokedAt) >= Date.parse(record.dispatchedAt) - 1000,
      'The signed Private CA CRL entry differs from the approved revocation');
    const saved = this.trust.transaction(() => {
      const current = this.read(target, id);
      if (!['dispatching', 'uncertain', 'provider-pending'].includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const { dispatchedCertificate, diagnostic, ...evidence } = current;
      return this.#save({ ...evidence, status: 'provider-applied', providerResult: { at: date(now), serial: proposal.serial,
        fingerprint: proposal.fingerprint, issuerCertificate: issuer.toString(), originalCertificate: original.toString(), ...proof } });
    });
    this.issuers.notify(target, proposal.provider, now, proposal);
    return saved;
  }

  async #reconcileLeafRetirement(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal } = record;
    const { access, provider } = this.#checkedConnection(target, proposal);
    const original = certificate(record.dispatchedCertificate);
    const issuer = certificate(access.issuerCertificate);
    const acme = proposal.providerKind === 'acme';
    const google = proposal.providerKind === 'google-ca';
    const current = acme || google ? null : await this.issuers.acm.inspect(target, provider.config.aws, proposal.certificateArn);
    let googleRecord;
    if (google) {
      const config = provider.config.gcp;
      const token = await googleCaToken(config.serviceAccount, this.setup.open(target, provider.secret).token, this.fetcher);
      googleRecord = await googleCaCertificate(config, token, proposal.certificateId, this.fetcher);
      if (googleRecord.providerStatus !== 'revoked') return this.read(target, id);
      assert.ok(googleRecord.issuerResource === proposal.issuerResource && fingerprint(googleRecord.leaf) === proposal.fingerprint &&
        googleRecord.revocationCode === proposal.revocationReason, 'Google CA read-back differs from the approved revocation');
    }
    if (current) {
      if (current.resource.state !== 'REVOKED') return this.read(target, id);
      assert.ok(current.resource.serial === rawSerial(proposal.serial) && current.resource.validFrom === date(original.validFromDate) &&
        current.resource.expiresAt === date(original.validToDate) && (!current.leaf || fingerprint(current.leaf) === proposal.fingerprint) &&
        current.resource.revocationCode === proposal.revocationReason, 'ACM read-back differs from the approved revocation');
    }
    const encoded = await fetchDigiCrl(proposal.crlUrl, this.fetcher);
    const now = Date.now();
    const proof = issuerCrlEvidence(encoded, issuer, original, now, proposal.crlUrl);
    if (!proof) return this.read(target, id);
    if (current) checkProviderCrlReadback(proposal, proof, current.resource.revokedAt, record.dispatchedAt, date(now), 'ACM');
    else if (googleRecord) checkProviderCrlReadback(proposal, proof, googleRecord.revokedAt, record.dispatchedAt, date(now), 'Google CA');
    else assert.ok(proof.revocationCode === proposal.revocationReason && Date.parse(proof.revokedAt) >= Date.parse(record.dispatchedAt) - 1000,
      'The signed ACME issuer CRL differs from the approved revocation');
    const saved = this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (!['dispatching', 'uncertain', 'provider-pending'].includes(latest.status)) return latest;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const { dispatchedCertificate, dispatchedReplacement, dispatchedIssuer, diagnostic, ...evidence } = latest;
      return this.#save({ ...evidence, status: 'provider-applied', providerResult: { at: date(now), serial: proposal.serial,
        fingerprint: proposal.fingerprint, issuerCertificate: issuer.toString(), originalCertificate: original.toString(),
        replacementCertificate: dispatchedReplacement,
        ...(current ? { certificateArn: proposal.certificateArn, acmRevokedAt: current.resource.revokedAt,
          acmRevocationCode: current.resource.revocationCode } : googleRecord ?
          { certificateId: proposal.certificateId, googleRevokedAt: googleRecord.revokedAt, googleRevocationCode: googleRecord.revocationCode } :
          { certificateUrl: proposal.certificateId }), ...proof } });
    });
    this.issuers.notify(target, proposal.provider, now, proposal);
    return saved;
  }

  async #submitAcm(target, id, provider, access) {
    const { proposal } = this.read(target, id);
    return this.#submitProviderAction(target, id, () => this.issuers.acm.renew(target, provider.config.aws, access.awsRole, proposal.certificateArn),
      () => this.#reconcileAcm(target, id), 'ACM renewal');
  }

  async #submitProviderAction(target, id, dispatch, reconcile, operation,
    wasRejected = error => ['AccessDeniedException', 'InvalidArnException', 'ResourceNotFoundException', 'ValidationException'].includes(error.name)) {
    try {
      await dispatch();
    } catch (error) {
      const rejected = wasRejected(error);
      return this.trust.transaction(() => {
        const current = this.read(target, id);
        if (current.status !== 'dispatching') return current;
        return this.#save({ ...current, status: rejected ? 'provider-rejected' : 'uncertain', acknowledged: false,
          diagnostic: rejected ? operation + ' was declined by the provider.' : operation + ' submission is unconfirmed. Check provider evidence before continuing.' });
      });
    }
    this.trust.transaction(() => {
      const current = this.read(target, id);
      if (!['dispatching', 'uncertain'].includes(current.status)) return;
      this.#save({ ...current, status: 'provider-pending', acknowledged: true });
    });
    return reconcile().catch(() => this.read(target, id));
  }

  async #reconcileAcm(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal, dispatchedAt } = record;
    const { provider, access } = this.#checkedConnection(target, proposal);
    const { resource, leaf } = await this.issuers.acm.inspect(target, provider.config.aws, proposal.certificateArn);
    const issuer = certificate(access.issuerCertificate);
    const original = certificate(record.dispatchedCertificate);
    assert.equal(fingerprint(original), proposal.fingerprint);
    expectedLeaf(original, issuer);
    const now = Date.now();
    const at = date(now);
    const failed = record.acknowledged === true && resource.renewalStatus === 'FAILED' &&
      resource.renewalUpdatedAt >= dispatchedAt && resource.renewalUpdatedAt <= at && (!leaf || fingerprint(leaf) === proposal.fingerprint);
    let result;
    let diagnostic;
    if (!failed && leaf && fingerprint(leaf) !== proposal.fingerprint && resource.state === 'ISSUED' && resource.type === proposal.certificateType) {
      try {
        checkAcmReplacement(leaf, original, issuer, proposal, dispatchedAt, now);
        result = { at, certificateArn: resource.arn, serial: leaf.serialNumber, fingerprint: fingerprint(leaf), revokedAt: null,
          originalCertificate: original.toString(), issuerCertificate: issuer.toString(), certificate: leaf.toString() };
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        diagnostic = error.message.split('\n')[0];
      }
    }
    if (!result && !failed && !diagnostic) return record;
    const saved = this.trust.transaction(() => {
      const current = this.read(target, id);
      if (!['dispatching', 'uncertain', 'provider-pending'].includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      if (result) {
        const { dispatchedCertificate, diagnostic, ...evidence } = current;
        return this.#save({ ...evidence, status: 'provider-applied', providerResult: result });
      }
      if (failed) return this.#save({ ...current, status: 'provider-rejected', diagnostic: 'ACM reports that renewal failed.',
        providerFailureAt: resource.renewalUpdatedAt });
      return this.#save({ ...current, diagnostic });
    });
    if (saved.status === 'provider-applied') void this.issuers.refresh(target, proposal.provider).catch(() => {});
    return saved;
  }

  async #reconcileDigi(target, id) {
    const record = this.read(target, id);
    if (['provider-applied', 'provider-rejected'].includes(record.status)) return record;
    const { proposal } = record;
    const { access, provider } = this.#checkedConnection(target, proposal);
    const token = this.setup.open(target, provider.secret).token;
    const order = await readDigiOrder(provider.config, token, proposal.orderId, this.fetcher);
    const providerRequest = await readDigiRequest(provider.config, token, order, record, this.fetcher);
    if (!providerRequest) return record;
    let providerResult;
    let status = providerRequest.status === 'rejected' ? 'provider-rejected' : 'provider-pending';
    let diagnostic = null;
    if (providerRequest.status === 'approved') {
      const issuer = certificate(access.issuerCertificate);
      const original = certificate(record.dispatchedCertificate);
      assert.equal(fingerprint(original), proposal.fingerprint);
      expectedLeaf(original, issuer);
      try {
        if (proposal.action === 'revoke') {
          const crl = await fetchDigiCrl(access.crlUrl, this.fetcher);
          const at = Date.now();
          const proof = digiCrlEvidence(crl, issuer, original, at);
          assert.ok(proof && Date.parse(proof.revokedAt) >= Date.parse(record.dispatchedAt) - 1000,
            'Waiting for the issuer CRL to contain the approved leaf');
          providerResult = { at: date(at), serial: proposal.serial, fingerprint: proposal.fingerprint,
            originalCertificate: original.toString(), issuerCertificate: issuer.toString(), ...proof };
        } else {
          const candidate = String(order.certificate?.id ?? '');
          assert.ok(digiId.test(candidate) && candidate !== proposal.certificateId && order.status === 'issued',
            'Waiting for the replacement certificate on the approved order');
          const result = await this.#read(target, provider, candidate);
          const at = Date.now();
          assert.ok(Date.parse(result.leaf.validFromDate) >= Date.parse(record.dispatchedAt) - revocationWindow, 'Replacement predates this operation');
          checkReplacement(result.leaf, original, issuer, proposal, at);
          providerResult = { at: date(at), serial: result.leaf.serialNumber, certificateId: candidate, fingerprint: fingerprint(result.leaf),
            revokedAt: null, originalCertificate: original.toString(), issuerCertificate: issuer.toString(), certificate: result.leaf.toString() };
        }
        status = 'provider-applied';
      } catch (error) {
        diagnostic = error.code === 'ERR_ASSERTION' ? error.message.split('\n')[0] : 'Approved by CertCentral. Provider read-back is pending.';
      }
    }
    const saved = this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (['provider-applied', 'provider-rejected'].includes(latest.status)) return latest;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      const prior = latest.providerRequest;
      if (prior) assert.equal(prior.id, providerRequest.id);
      if (prior?.status === 'approved' && providerRequest.status !== 'approved') return latest;
      return this.#save({ proposal, approval: latest.approval, dispatchedAt: latest.dispatchedAt, status, providerRequest,
        ...(latest.preparation && { preparation: latest.preparation }),
        ...(providerResult ? { providerResult } : { dispatchedCertificate: latest.dispatchedCertificate }), ...(diagnostic && { diagnostic }) });
    });
    if (saved.status === 'provider-applied' && proposal.action === 'revoke') this.issuers.notify(target, proposal.provider, Date.now(), proposal);
    return saved;
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextPollAt || this.polling.size >= 4) return;
    this.nextPollAt = now + 60_000;
    const configured = new Map([...targets].map(target => [this.setup.scope(target), target]));
    const query = this.db.prepare("SELECT id,scope,rowid AS sequence,json_extract(document,'$.proposal.providerKind') AS kind FROM trust_issuer_actions WHERE rowid>? AND" +
      " ((status IN ('provider-pending','uncertain') AND json_extract(document,'$.proposal.providerKind') IN ('digicert','aws-acm','aws-pca','aws-acm-public','azure-key-vault','acme','google-ca','google-ca-issue')) OR" +
      " (status='dispatching' AND json_extract(document,'$.proposal.providerKind') IN ('aws-acm','aws-pca','aws-acm-public','azure-key-vault','acme','google-ca','google-ca-issue') AND json_extract(document,'$.dispatchedAt')<=?))" +
      ' ORDER BY rowid LIMIT 16');
    const candidates = query.all(this.pollCursor, date(now - 60_000));
    if (!candidates.length) this.pollCursor = 0;
    for (const { id, scope, sequence, kind } of candidates) {
      if (this.polling.size >= 4) break;
      this.pollCursor = sequence;
      if (this.polling.has(id) || !configured.has(scope)) continue;
      this.polling.add(id);
      const target = configured.get(scope);
      const result = kind === 'google-ca-issue' ? this.#reconcileGoogleIssuance(target, id) :
        kind === 'aws-pca' ? this.#reconcilePca(target, id) : leafRetirementProviders.includes(kind) ?
        this.#reconcileLeafRetirement(target, id) : kind === 'aws-acm' ?
        this.#reconcileAcm(target, id) : kind === 'azure-key-vault' ? this.#reconcileAzure(target, id) : this.#reconcileDigi(target, id);
      void result.catch(() => {}).finally(() => this.polling.delete(id));
    }
  }

  async #reconcile(target, id, provider, serial, responseLeaf) {
    const record = this.read(target, id);
    const { proposal } = record;
    const { access } = this.#checkedConnection(target, proposal);
    const result = await this.#read(target, provider, serial);
    const now = Date.now();
    const issuer = certificate(access.issuerCertificate);
    let original = result.leaf;
    if (proposal.action === 'revoke') {
      expectedLeaf(original, issuer);
      assert.equal(fingerprint(result.leaf), proposal.fingerprint);
      assert.ok(result.revokedAt && Date.parse(result.revokedAt) >= Date.parse(record.dispatchedAt) - 1000 &&
        Date.parse(result.revokedAt) <= now + 5000, 'Read-back does not confirm revocation after dispatch');
    } else {
      const previous = await this.#read(target, provider, proposal.serial);
      assert.equal(fingerprint(previous.leaf), proposal.fingerprint);
      original = previous.leaf;
      expectedLeaf(original, issuer);
      assert.equal(result.revokedAt, null, 'The replacement certificate was revoked');
      if (responseLeaf) assert.equal(fingerprint(result.leaf), fingerprint(responseLeaf), 'Provider read-back differs from its signing response');
      assert.ok(Date.parse(result.leaf.validFromDate) >= Date.parse(record.dispatchedAt) - revocationWindow, 'Replacement predates this operation');
      checkReplacement(result.leaf, original, issuer, proposal, now);
    }
    return this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (latest.status === 'provider-applied') return latest;
      this.#checkedConnection(target, proposal);
      const providerResult = { at: date(now), serial, fingerprint: fingerprint(result.leaf), revokedAt: result.revokedAt,
        originalCertificate: original.toString(), issuerCertificate: issuer.toString(),
        ...(proposal.action === 'renew' && { certificate: result.leaf.toString() }) };
      return this.#save({ proposal, status: 'provider-applied', approval: latest.approval, dispatchedAt: latest.dispatchedAt, providerResult });
    });
  }

  cancel(target, id, principal) {
    return this.trust.transaction(() => {
      const record = this.read(target, id);
      assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Only the requester can withdraw this issuer action');
      assert.ok(['pending', 'approved'].includes(record.status), 'An issuer call has already been attempted');
      return this.#save({ ...record, status: 'cancelled' });
    });
  }

  list(target) {
    const scope = this.setup.scope(target);
    return this.db.prepare('SELECT document FROM trust_issuer_actions WHERE scope=? ORDER BY rowid DESC LIMIT 30').all(scope)
      .map(row => {
        const { dispatchedCertificate, dispatchedReplacement, dispatchedIssuer, replacementProof, preparation, mergeCertificate, ...record } = JSON.parse(row.document);
        if (record.providerResult?.crlPem) {
          const { crlPem, ...providerResult } = record.providerResult;
          return { ...record, providerResult };
        }
        return record;
      });
  }

  #workflowProof(target, proposal, now, cutoff = '') {
    const proofs = [];
    const unresolved = [];
    const ids = [...new Set(proposal.impact.map(item => item.workflow))];
    const enrolled = new Map(this.trust.list(target).map(workflow => [workflow.id, workflow]));
    for (const id of ids) {
      const checks = proposal.impact.filter(item => item.workflow === id);
      const workflow = enrolled.get(id);
      if (!workflow?.policy || checks.some(item => !item.monitored || item.version !== workflow.version ||
          item.policy && item.policy !== workflow.policy)) {
        unresolved.push(...checks);
        continue;
      }
      const since = [workflow.monitoringSince, cutoff].sort().at(-1);
      proofs.push({ workflow: id, version: workflow.version, policy: workflow.policy, maxAgeSeconds: workflow.maxAgeSeconds,
        lane: 'live', since, at: date(now), ...this.trust.evaluate(target, workflow, workflow.policy, now, since) });
    }
    return { proofs, unresolved };
  }

  report(target, id, now = Date.now()) {
    const record = this.read(target, id);
    const scope = this.trust.scope(target);
    const { proofs: observations, unresolved } = record.status === 'provider-applied' ?
      this.#workflowProof(target, record.proposal, now, record.providerResult.at) : { proofs: [], unresolved: [] };
    const report = { schemaVersion: 1, kind: 'issuer-action-report', at: date(now), ...record, observations, unresolved,
      ...(record.proposal.action === 'renew' && { requireClientReceiptTiming: true }) };
    report.client = issuerClientState(report, observations, unresolved);
    return { ...report, evidence: seal(report, scope.privateKey) };
  }
}

export function azureVersionClients(proposal, observations, at, cutoff = '') {
  return proposal.impact.length > 0 && proposal.impact.every(item => {
    const proof = observations.find(row => row.workflow === item.workflow && row.version === item.version && row.policy === item.policy);
    const path = proof?.paths.find(row => row.path.id === item.path);
    const check = path && pathChecks(path).find(row => (row.vantage ?? null) === item.vantage);
    return proof?.at === at && path?.owner?.id === item.owner && check?.evidence && check.status === 'healthy' &&
      check.identitySha256 === proposal.replacementFingerprint && check.observedAt > cutoff && check.observedAt <= at &&
      check.expiresAt > at && (!check.outcome || check.outcome.observedAt > cutoff) &&
      !check.decisions?.some(decision => decision.observedAt <= cutoff);
  });
}

export function issuerImpactCheck(item, observations) {
  const matching = observations.find(proof => proof.workflow === item.workflow && proof.version === item.version &&
    (!item.policy || proof.policy === item.policy));
  const path = matching?.paths.find(row => row.path.id === item.path);
  return path && pathChecks(path).find(row => (row.vantage ?? null) === item.vantage);
}

function provedIssuerClientUse(check, issuance) {
  const { proposal, providerResult } = issuance;
  return check?.status === 'healthy' && !(check.observedAt <= providerResult.at) && Boolean(check.identitySha256) &&
    check.identitySha256 !== proposal.fingerprint && !(check.outcome && check.outcome.observedAt <= providerResult.at) &&
    !check.decisions?.some(decision => decision.observedAt <= providerResult.at);
}

export function issuerRenewalReceiptBlocker(check, issuance) {
  if (!issuance.requireClientReceiptTiming) return null;
  const inWindow = time => Boolean(time && time >= issuance.providerResult.at && time <= issuance.at);
  if (!check.probeReceivedAt) return 'probe-receipt-time-unknown';
  if (!inWindow(check.probeReceivedAt)) return 'probe-receipt-outside-issuance-window';
  if (check.outcome?.evidence && !inWindow(check.outcome.receivedAt)) return 'application-outcome-receipt-outside-issuance-window';
  if (check.decisions?.some(decision => decision.evidence && !inWindow(decision.receivedAt))) {
    return 'verifier-decision-receipt-outside-issuance-window';
  }
  return null;
}

export function verifiedIssuerRenewalCheck(check, issuance) {
  return provedIssuerClientUse(check, issuance) && check.identitySha256 === issuance.providerResult.fingerprint &&
    !issuerRenewalReceiptBlocker(check, issuance);
}

export function issuerClientState(record, observations, unresolved) {
  if (record.status !== 'provider-applied' || unresolved.length || !record.proposal.impact.length) return 'unverified';
  if (record.proposal.action === 'disable-version') {
    return azureVersionClients(record.proposal, observations, record.at ?? observations[0]?.at, record.providerResult.at) ? 'verified' : 'unverified';
  }
  return record.proposal.impact.every(item => {
    const check = issuerImpactCheck(item, observations);
    if (record.proposal.action === 'renew') return verifiedIssuerRenewalCheck(check, record);
    if (!provedIssuerClientUse(check, record)) return false;
    const retired = check.retirement?.identitySha256 === record.proposal.fingerprint && check.retirement.outcome === 'rejected';
    return retired && (!['aws-pca', ...leafRetirementProviders].includes(record.proposal.providerKind) && !record.proposal.replacementIssuedAt ||
      check.identitySha256 === record.proposal.replacementFingerprint);
  }) ? 'verified' : 'unverified';
}

export function verifyIssuerApproval(record, scope) {
  const { proposal, approval, dispatchedAt } = record;
  issuerApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  if (proposal.action === 'issue') {
    assert.match(proposal.replacement.csrSha256, sha256);
    assert.match(proposal.replacement.publicKeySha256, sha256);
    assert.equal(proposal.fingerprint, proposal.replacement.publicKeySha256);
    assert.equal(proposal.serial, null);
    assert.deepEqual(proposal.impact, []);
    if (proposal.providerKind === initialDigiKind) {
      digiInitialPolicy(proposal.digiInitial);
      assert.match(proposal.division, digiId);
      assert.deepEqual(proposal.replacement.dns, [proposal.digiInitial.hostname]);
      if (record.order) {
        assertInitialOrderScope(record.order, proposal);
        assert.ok(dispatchedAt && Date.parse(record.order.createdAt) >= Date.parse(dispatchedAt) - 1000);
        assert.equal(record.status === 'provider-applied', record.order.status === 'issued');
        assert.equal(record.status === 'provider-rejected', ['rejected', 'canceled', 'cancelled'].includes(record.order.status));
      }
    } else {
      assert.equal(proposal.providerKind, 'vault-pki');
      assert.deepEqual(vaultIssuancePolicy(proposal.initialIssue), proposal.initialIssue);
      assert.match(proposal.rolePolicy, sha256);
      assert.match(proposal.signingRole, rolePattern);
      assert.ok(Number.isSafeInteger(proposal.ttlHours) && proposal.ttlHours >= 1 && proposal.ttlHours <= 2160);
      assert.ok(proposal.replacement.dns.length && proposal.replacement.dns.every(name => proposal.initialIssue.names.includes(name)));
    }
  }
  if (proposal.providerKind === 'google-ca-issue') {
    const config = googleCaPolicy(proposal.gcp);
    const parent = googleCaParent(config);
    googleCaPolicy({ ...config, serviceAccount: proposal.writerServiceAccount });
    assert.notEqual(proposal.writerServiceAccount, config.serviceAccount);
    assert.match(proposal.requestId, uuid);
    assert.ok(proposal.action === 'renew' && googleCaCertificateName(parent, proposal.certificateId) &&
      googleCaAuthorityName(parent, proposal.issuerResource) && proposal.replacementId === parent + '/certificates/trustspan-' + proposal.requestId &&
      proposal.certificateId !== proposal.replacementId && Number.isSafeInteger(proposal.ttlHours) &&
      proposal.ttlHours >= 24 && proposal.ttlHours <= 2160 && proposal.impact.length &&
      proposal.impact.every(row => row.monitored && row.owner && row.policy));
    assert.match(proposal.poolPolicy, sha256);
    assert.match(proposal.replacement.csrSha256, sha256);
    assert.match(proposal.replacement.publicKeySha256, sha256);
    if (proposal.template === null) assert.equal(proposal.templatePolicy, null);
    else {
      assert.ok(googleCaTemplateName(config, proposal.template));
      assert.match(proposal.templatePolicy, sha256);
    }
  }
  if (proposal.providerKind === 'azure-key-vault') {
    assert.ok(['renew', 'disable-version'].includes(proposal.action));
    assert.match(proposal.vaultOrigin, azureVaultOrigin);
    assert.match(proposal.certificateName, azureCertificateName);
    assert.match(proposal.certificateVersion, azureCertificateVersion);
    if (proposal.action === 'disable-version') {
      assert.match(proposal.replacementVersion, azureCertificateVersion);
      assert.match(proposal.replacementFingerprint, sha256);
      assert.notEqual(proposal.certificateVersion, proposal.replacementVersion);
      assert.notEqual(proposal.fingerprint, proposal.replacementFingerprint);
    } else {
      assert.match(proposal.azureRenewal.policySha256, sha256);
      assert.match(proposal.azureRenewal.tagsSha256, sha256);
      assert.match(proposal.azureRenewal.issuer, /^[a-z0-9-]{1,127}$/i);
      if (record.providerOperation) assert.ok(record.status === 'provider-rejected' && record.dispatchedAt && record.providerRequestId &&
        record.providerOperation.requestId === record.providerRequestId && ['failed', 'canceled'].includes(record.providerOperation.status));
      if (record.mergeProposal) {
        const merge = record.mergeProposal;
        assert.match(proposal.azureRenewal.issuer, /^unknown$/i);
        assert.ok(Number.isSafeInteger(proposal.azureRenewal.validityMonths) && proposal.azureRenewal.validityMonths >= 1 &&
          proposal.azureRenewal.validityMonths <= 120);
        assert.ok(merge.parent === proposal.id && merge.targetSha256 === proposal.targetSha256 && merge.action === 'renew' &&
          merge.providerKind === proposal.providerKind && merge.certificateName === proposal.certificateName &&
          merge.providerRequestId === record.providerRequestId && merge.at >= dispatchedAt && merge.at <= record.at);
        for (const digest of [merge.csrSha256, merge.publicKeySha256, merge.fingerprint]) assert.match(digest, sha256);
        issuerApproval(merge, merge.at);
        if (record.mergeApproval) {
          assert.notEqual(record.mergeApproval.actor, proposal.operator);
          const approvedAt = record.mergeDispatchedAt ?? record.mergeApproval.at;
          assert.ok(record.mergeApproval.at >= merge.at && record.mergeApproval.at <= approvedAt && approvedAt <= record.at);
          validatedApproval(record.mergeApproval.document, merge, scope, Date.parse(approvedAt));
        }
      }
      if (record.mergeDispatchedAt) assert.ok(record.mergeApproval && record.mergeProposal);
    }
    assert.ok(proposal.impact.length && proposal.impact.every(row => row.monitored && row.owner && sha256.test(row.policy)));
  }
  if (proposal.providerKind === 'aws-acm') {
    assert.ok(proposal.action === 'renew' && ['PRIVATE', 'AMAZON_ISSUED'].includes(proposal.certificateType) &&
      proposal.replacement && proposal.signingRole === null && proposal.ttlHours === null && proposal.impact.length &&
      proposal.impact.every(row => row.monitored && row.owner), 'Invalid ACM renewal scope');
    assert.match(proposal.certificateArn, /^arn:(aws|aws-cn|aws-us-gov):acm:[a-z0-9-]+:[0-9]{12}:certificate\/[0-9a-f-]{36}$/);
    if (record.providerFailureAt) assert.ok(record.status === 'provider-rejected' && record.acknowledged === true && dispatchedAt &&
      record.providerFailureAt >= dispatchedAt && record.providerFailureAt <= record.at, 'ACM failure predates the submitted renewal');
  }
  if (proposal.providerKind === 'aws-pca') {
    assert.ok(proposal.action === 'revoke' && proposal.replacement === null && proposal.impact.length && privateCaReasons.includes(proposal.revocationReason));
    assert.match(proposal.privateCa.authority, /^arn:(aws|aws-cn|aws-us-gov):acm-pca:[a-z0-9-]+:[0-9]{12}:certificate-authority\/[0-9a-f-]{36}$/);
    assert.match(proposal.replacementFingerprint, sha256);
    assert.notEqual(proposal.replacementFingerprint, proposal.fingerprint);
    if (dispatchedAt) {
      const { payload: renewal } = openSignedEnvelope(record.replacementProof, 'issuer-action-report', [scope.coordinator]);
      assert.ok(renewal.proposal.providerKind === 'aws-acm' && renewal.proposal.certificateType === 'PRIVATE' && renewal.proposal.id === proposal.renewal &&
        renewal.at === dispatchedAt && renewal.status === 'provider-applied' && renewal.client === 'verified');
      verifyIssuerApproval(renewal, scope);
      assert.equal(renewal.proposal.certificateArn, proposal.certificateArn);
      assert.equal(renewal.proposal.issuerFingerprint, proposal.issuerFingerprint);
      assert.equal(renewal.proposal.fingerprint, proposal.fingerprint);
      assert.equal(renewal.providerResult.fingerprint, proposal.replacementFingerprint);
      assert.deepEqual(renewal.proposal.impact, proposal.impact);
    }
  }
  if (leafRetirementProviders.includes(proposal.providerKind)) {
    assert.ok(proposal.action === 'revoke' && proposal.replacement === null && proposal.impact.length &&
      proposal.impact.every(row => row.monitored && row.owner && row.policy) && privateCaReasons.includes(proposal.revocationReason));
    if (proposal.providerKind === 'google-ca') {
      const config = googleCaPolicy(proposal.gcp);
      const parent = googleCaParent(config);
      googleCaPolicy({ ...config, serviceAccount: proposal.writerServiceAccount });
      assert.notEqual(proposal.writerServiceAccount, config.serviceAccount);
      assert.ok(googleCaCertificateName(parent, proposal.certificateId) && googleCaCertificateName(parent, proposal.replacementId) &&
        googleCaAuthorityName(parent, proposal.issuerResource) && proposal.certificateId !== proposal.replacementId);
      if (dispatchedAt) assert.match(record.requestId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
    } else if (proposal.providerKind === 'acme') {
      const config = acmeInventoryPolicy(proposal.acme, new Set([new URL(proposal.acme.directory).origin]));
      assert.deepEqual(config, proposal.acme);
      assert.ok(proposal.certificateId !== proposal.replacementUrl && config.certificateUrls.includes(proposal.certificateId) &&
        config.certificateUrls.includes(proposal.replacementUrl), 'The ACME action is outside enrolled certificate URLs');
    } else {
      assert.match(proposal.certificateArn, acmCertificateArn);
      assert.match(proposal.replacementArn, acmCertificateArn);
      assert.equal(proposal.replacementArn.split(':certificate/')[0], proposal.certificateArn.split(':certificate/')[0]);
      assert.notEqual(proposal.replacementArn, proposal.certificateArn);
    }
    assert.match(proposal.replacementFingerprint, sha256);
    assert.notEqual(proposal.replacementFingerprint, proposal.fingerprint);
    if (dispatchedAt) {
      const result = record.providerResult;
      const original = certificate(result?.originalCertificate ?? record.dispatchedCertificate);
      const successor = certificate(result?.replacementCertificate ?? record.dispatchedReplacement);
      const issuer = certificate(result?.issuerCertificate ?? record.dispatchedIssuer);
      assert.equal(fingerprint(issuer), proposal.issuerFingerprint);
      assert.equal(fingerprint(original), proposal.fingerprint);
      assert.equal(fingerprint(successor), proposal.replacementFingerprint);
      checkRetirementPair(original, successor, issuer, Date.parse(dispatchedAt));
    }
  }
  if (dispatchedAt) {
    assert.ok(approval && approval.actor !== proposal.operator && approval.at <= dispatchedAt, 'Issuer dispatch lacks independent approval');
    validatedApproval(approval.document, proposal, scope, Date.parse(dispatchedAt));
  } else if (approval) {
    assert.notEqual(approval.actor, proposal.operator);
    validatedApproval(approval.document, proposal, scope, Date.parse(approval.at));
  }
  if (record.status === 'provider-applied') {
    assert.ok(dispatchedAt && record.providerResult.at >= dispatchedAt && record.providerResult.at <= record.at);
    const issuer = certificate(record.providerResult.issuerCertificate);
    if (proposal.action === 'issue') {
      const result = record.providerResult;
      const leaf = certificate(result.certificate);
      assert.ok(issuer.ca);
      assert.equal(fingerprint(issuer), proposal.issuerFingerprint);
      assert.equal(fingerprint(leaf), result.fingerprint);
      assert.equal(rawSerial(leaf.serialNumber), rawSerial(result.serial));
      if (proposal.providerKind === initialDigiKind) {
        assert.equal(record.order?.leafSha256, result.fingerprint);
        checkDigiInitialLeaf(leaf, issuer, proposal, record.order, Date.parse(result.at));
      } else {
        assert.match(result.serial, serialPattern);
        assert.equal(result.revokedAt, null);
        checkVaultInitialLeaf(leaf, issuer, proposal, dispatchedAt, Date.parse(result.at));
      }
      return;
    }
    const original = certificate(record.providerResult.originalCertificate);
    assert.ok(issuer.ca);
    expectedLeaf(original, issuer);
    assert.equal(fingerprint(issuer), proposal.issuerFingerprint);
    assert.equal(fingerprint(original), proposal.fingerprint);
    assert.equal(rawSerial(original.serialNumber), rawSerial(proposal.serial));
    if (proposal.action === 'disable-version') {
      const result = record.providerResult;
      assert.equal(result.enabled, false);
      assert.equal(result.certificateVersion, proposal.certificateVersion);
      assert.equal(result.fingerprint, proposal.fingerprint);
      assert.equal(rawSerial(result.serial), rawSerial(proposal.serial));
      const replacement = certificate(result.replacementCertificate);
      assert.equal(fingerprint(replacement), proposal.replacementFingerprint);
      checkAzureCertificatePair(original, replacement, issuer, Date.parse(dispatchedAt));
    } else if (proposal.action === 'renew') {
      const cert = certificate(record.providerResult.certificate);
      assert.equal(fingerprint(cert), record.providerResult.fingerprint);
      assert.equal(rawSerial(cert.serialNumber), rawSerial(record.providerResult.serial));
      if (proposal.providerKind === 'aws-acm') {
        assert.equal(record.providerResult.certificateArn, proposal.certificateArn);
        assert.deepEqual(leafNames(original, true), proposal.replacement);
        checkAcmReplacement(cert, original, issuer, proposal, dispatchedAt, Date.parse(record.providerResult.at));
      } else if (proposal.providerKind === 'azure-key-vault') {
        assert.match(record.providerResult.certificateVersion, azureCertificateVersion);
        assert.notEqual(record.providerResult.certificateVersion, proposal.certificateVersion);
        assert.equal(record.providerResult.requestTag, proposal.id);
        checkAzureRenewalPair(original, cert, issuer, dispatchedAt, Date.parse(record.providerResult.at));
        if (/^unknown$/i.test(proposal.azureRenewal.issuer)) {
          assert.ok(record.mergeDispatchedAt && record.mergeDispatchedAt <= record.providerResult.at);
          assert.equal(fingerprint(cert), record.mergeProposal.fingerprint);
          assert.equal(keyHash(cert), record.mergeProposal.publicKeySha256);
          assert.equal(cert.validToDate.toISOString(), record.mergeProposal.expiresAt);
          checkAzureExternalValidity(cert, proposal.azureRenewal.validityMonths);
        }
      } else if (proposal.providerKind === 'google-ca-issue') {
        checkGoogleIssuedLeaf(cert, original, issuer, proposal, record.providerResult, dispatchedAt, Date.parse(record.providerResult.at));
      } else checkReplacement(cert, original, issuer, proposal, Date.parse(record.providerResult.at));
      assert.equal(record.providerResult.revokedAt, null);
    } else {
      assert.equal(record.providerResult.fingerprint, proposal.fingerprint);
      assert.equal(rawSerial(record.providerResult.serial), rawSerial(proposal.serial));
      assert.ok(Date.parse(record.providerResult.revokedAt) >= Date.parse(dispatchedAt) - 1000);
      if (proposal.providerKind === 'digicert') {
        const proof = digiCrlEvidence(Buffer.from(record.providerResult.crlPem), issuer, original, Date.parse(record.providerResult.at));
        assert.equal(proof?.crlSha256, record.providerResult.crlSha256);
        assert.equal(proof?.revokedAt, record.providerResult.revokedAt);
        assert.equal(proof?.revocationReason, record.providerResult.revocationReason);
      } else if (['aws-pca', ...leafRetirementProviders].includes(proposal.providerKind)) {
        const proof = issuerCrlEvidence(Buffer.from(record.providerResult.crlPem), issuer, original, Date.parse(record.providerResult.at),
          proposal.privateCa?.crlUrl ?? proposal.crlUrl);
        assert.equal(proof?.crlSha256, record.providerResult.crlSha256);
        assert.equal(proof?.revokedAt, record.providerResult.revokedAt);
        assert.equal(proof?.revocationCode, proposal.revocationReason);
        assert.equal(proof?.revocationReason, record.providerResult.revocationReason);
        if (proposal.providerKind === 'aws-acm-public') {
          assert.equal(record.providerResult.certificateArn, proposal.certificateArn);
          assert.equal(record.providerResult.acmRevocationCode, proposal.revocationReason);
          checkProviderCrlReadback(proposal, proof, record.providerResult.acmRevokedAt, dispatchedAt, record.providerResult.at, 'ACM');
        }
        if (proposal.providerKind === 'acme') assert.equal(record.providerResult.certificateUrl, proposal.certificateId);
        if (proposal.providerKind === 'google-ca') {
          assert.equal(record.providerResult.certificateId, proposal.certificateId);
          assert.equal(record.providerResult.googleRevocationCode, proposal.revocationReason);
          checkProviderCrlReadback(proposal, proof, record.providerResult.googleRevokedAt, dispatchedAt, record.providerResult.at, 'Google CA');
        }
      }
    }
  }
  if (proposal.providerKind === 'digicert' && Object.hasOwn(proposal, 'replacementIssuedAt')) {
    assert.equal(proposal.action, 'revoke');
    assert.match(proposal.replacementFingerprint, sha256);
    assert.notEqual(proposal.replacementFingerprint, proposal.fingerprint);
    assert.ok(Number.isFinite(Date.parse(proposal.replacementIssuedAt)) && proposal.replacementIssuedAt <= proposal.at &&
      proposal.impact.length && proposal.impact.every(row => row.monitored && row.owner && sha256.test(row.policy)));
  }
  if (proposal.providerKind === 'digicert' && record.providerRequest) {
    const { providerRequest } = record;
    assert.match(providerRequest.id, digiId);
    assert.ok(dispatchedAt && ['submitted', 'pending', 'approved', 'rejected'].includes(providerRequest.status));
    if (record.status === 'provider-applied' || record.status === 'provider-rejected') {
      assert.equal(providerRequest.status, record.status === 'provider-applied' ? 'approved' : 'rejected');
      assert.equal(providerRequest.orderId, proposal.orderId);
      assert.equal(providerRequest.type, proposal.action === 'renew' ? 'reissue' : 'revoke');
      assert.ok(Date.parse(providerRequest.at) >= Date.parse(dispatchedAt) - 1000 && providerRequest.at <= record.at);
    }
  } else if (proposal.providerKind === 'digicert' && record.status === 'provider-applied') assert.fail('Missing CertCentral request evidence');
}
