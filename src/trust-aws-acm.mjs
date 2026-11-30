import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { ACMClient, DescribeCertificateCommand, GetCertificateCommand, paginateListCertificates, RenewCertificateCommand,
  RevokeCertificateCommand as RevokeAcmCertificateCommand, SearchCertificatesCommand } from '@aws-sdk/client-acm';
import { ACMPCAClient, RevokeCertificateCommand } from '@aws-sdk/client-acm-pca';
import { fromTemporaryCredentials } from '@aws-sdk/credential-providers';
import { awsRoleContext, clientConfig, configuredRoles, partition } from './trust-aws-access.mjs';
import { requireShape } from './release-state.mjs';

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const statuses = ['PENDING_VALIDATION', 'ISSUED', 'INACTIVE', 'EXPIRED', 'VALIDATION_TIMED_OUT', 'REVOKED', 'FAILED'];
const leafStatuses = ['ISSUED', 'INACTIVE', 'EXPIRED', 'REVOKED'];
const keyTypes = ['RSA_1024', 'RSA_2048', 'RSA_3072', 'RSA_4096', 'EC_prime256v1', 'EC_secp384r1', 'EC_secp521r1'];
const renewalStatuses = ['PENDING_AUTO_RENEWAL', 'PENDING_VALIDATION', 'SUCCESS', 'FAILED'];
const known = (values, value) => values.includes(value) ? value : null;
const date = value => value instanceof Date && Number.isFinite(value.getTime()) ? value.toISOString() : null;
const serial = value => typeof value === 'string' && /^[a-f0-9:]{2,128}$/i.test(value) ? value.replaceAll(':', '').toLowerCase().replace(/^0+(?=.)/, '') : null;
const domain = value => typeof value === 'string' && /^(?=.{1,253}$)(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i.test(value) ? value : null;
const limit = 200;
const acmRetirementReasons = ['KEY_COMPROMISE', 'SUPERSEDED', 'CESSATION_OF_OPERATION'];

function sdkClient({ region, roleArn, externalId, write, privateCa }) {
  const credentials = fromTemporaryCredentials({
    params: { RoleArn: roleArn, RoleSessionName: privateCa ? 'TrustspanPcaRevocation' : write ? 'TrustspanAcmAction' : 'TrustspanAcmInventory',
      DurationSeconds: 900, ...(externalId && { ExternalId: externalId }) },
    clientConfig: clientConfig('sts', region),
  });
  if (privateCa) return new ACMPCAClient({ ...clientConfig('acm-pca', region), maxAttempts: 1, credentials });
  return new ACMClient({ ...clientConfig('acm', region), ...(write && { maxAttempts: 1 }), credentials });
}

function checkArn(arn, prefix) {
  assert.ok(typeof arn === 'string' && arn.startsWith(prefix) && uuid.test(arn.slice(prefix.length)),
    'Use a certificate ARN in the enrolled AWS account and Region');
}

async function readCertificate(client, arn, abortSignal) {
  const { Certificate: details } = await client.send(new DescribeCertificateCommand({ CertificateArn: arn }), { abortSignal });
  assert.ok(details?.CertificateArn === arn && statuses.includes(details.Status), 'ACM returned a different certificate or unknown status');
  const resource = { arn, domain: domain(details.DomainName), state: details.Status, serial: serial(details.Serial),
    validFrom: date(details.NotBefore), expiresAt: date(details.NotAfter),
    type: known(['PRIVATE', 'AMAZON_ISSUED', 'IMPORTED'], details.Type),
    privateCaArn: typeof details.CertificateAuthorityArn === 'string' ? details.CertificateAuthorityArn : null,
    keyOrigin: known(['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED'], details.CertificateKeyPairOrigin),
    exportEnabled: details.Options?.Export === 'ENABLED',
    renewalEligibility: known(['ELIGIBLE', 'INELIGIBLE'], details.RenewalEligibility),
    renewalStatus: known(renewalStatuses, details.RenewalSummary?.RenewalStatus),
    renewalUpdatedAt: date(details.RenewalSummary?.UpdatedAt), inUse: Array.isArray(details.InUseBy) ? details.InUseBy.length : null,
    reason: details.Status === 'REVOKED' ? known(['KEY_COMPROMISE', 'CA_COMPROMISE', 'A_A_COMPROMISE'], details.RevocationReason) : null,
    revocationCode: details.Status === 'REVOKED' ? known(acmRetirementReasons, details.RevocationReason) : null,
    revokedAt: details.Status === 'REVOKED' ? date(details.RevokedAt) : null, coverage: 'current' };
  if (!leafStatuses.includes(details.Status)) return { resource };
  try {
    const { Certificate: pem } = await client.send(new GetCertificateCommand({ CertificateArn: arn }), { abortSignal });
    assert.ok(typeof pem === 'string' && pem.length <= 32768, 'ACM returned an invalid certificate');
    const leaf = new X509Certificate(pem);
    assert.ok(resource.serial && resource.serial === serial(leaf.serialNumber) && resource.validFrom === date(leaf.validFromDate) &&
      resource.expiresAt === date(leaf.validToDate), 'ACM metadata and leaf differ. Retry after the certificate update settles');
    return { resource, leaf };
  } catch {
    return { resource: { ...resource, coverage: 'leaf-unverified' } };
  }
}

export class AwsAcmInventory {
  constructor(encoded, makeClient = sdkClient, writeRoles) {
    this.makeClient = makeClient;
    this.clients = new Map();
    this.targets = configuredRoles(encoded, 'AWS ACM');
    this.writers = configuredRoles(writeRoles, 'AWS ACM action');
    const readers = new Set([...this.targets.values()].flatMap(roles => [...roles.keys()]));
    for (const roles of this.writers.values()) {
      for (const role of roles.keys()) assert.ok(!readers.has(role), 'Use separate ACM inventory and action roles');
    }
  }

  roles(target) {
    return [...(this.targets.get(target)?.keys() ?? [])];
  }

  #context(target, { roleArn, region }, write = false) {
    const { account, externalId } = awsRoleContext((write ? this.writers : this.targets).get(target), roleArn, region);
    return { prefix: 'arn:' + partition(region) + ':acm:' + region + ':' + account + ':certificate/', externalId };
  }

  validate(target, input) {
    requireShape(input, ['roleArn', 'region', 'certificates']);
    const { prefix } = this.#context(target, input);
    assert.ok(Array.isArray(input.certificates) && input.certificates.length > 0 && input.certificates.length <= 16 &&
      new Set(input.certificates).size === input.certificates.length, 'Enroll up to sixteen distinct ACM certificates');
    for (const arn of input.certificates) checkArn(arn, prefix);
    return { roleArn: input.roleArn, region: input.region, certificates: [...input.certificates].sort() };
  }

  #client(target, input, write = false, privateCa = false) {
    const { prefix, externalId } = this.#context(target, input, write);
    const { roleArn, region } = input;
    const key = JSON.stringify([target, roleArn, region, write, privateCa]);
    let client = this.clients.get(key);
    if (!client) {
      client = this.makeClient({ region, roleArn, externalId, ...(write && { write }), ...(privateCa && { privateCa }) });
      if (this.clients.size >= 64) this.clients.delete(this.clients.keys().next().value);
      this.clients.set(key, client);
    }
    return { client, prefix };
  }

  async discover(target, input) {
    requireShape(input, ['roleArn', 'region']);
    const { client, prefix } = this.#client(target, input);
    const certificates = new Map();
    const tokens = new Set();
    const abortSignal = AbortSignal.timeout(25_000);
    let partial = false;
    for await (const page of paginateListCertificates({ client, pageSize: 50, stopOnSameToken: true }, {
      CertificateStatuses: statuses, CertificateKeyPairOrigins: ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED'], Includes: { keyTypes },
    }, { abortSignal })) {
      assert.ok(Array.isArray(page.CertificateSummaryList) && page.CertificateSummaryList.length <= 50, 'ACM returned an invalid page');
      for (const item of page.CertificateSummaryList) {
        checkArn(item.CertificateArn, prefix);
        assert.ok(!certificates.has(item.CertificateArn), 'ACM returned overlapping certificate pages');
        if (certificates.size === limit) { partial = true; break; }
        certificates.set(item.CertificateArn, { arn: item.CertificateArn, domain: domain(item.DomainName), state: known(statuses, item.Status) });
      }
      if (!page.NextToken) break;
      assert.ok(!tokens.has(page.NextToken), 'ACM repeated a pagination token');
      tokens.add(page.NextToken);
      if (certificates.size === limit || tokens.size === 8) { partial = true; break; }
    }
    return { certificates: [...certificates.values()], partial };
  }

  async read(target, input) {
    const { certificates } = this.validate(target, input);
    const { client } = this.#client(target, input);
    const abortSignal = AbortSignal.timeout(40_000);
    const records = [];
    for (let start = 0; start < certificates.length; start += 4) {
      records.push(...await Promise.all(certificates.slice(start, start + 4).map(arn => readCertificate(client, arn, abortSignal)
        .catch(() => ({ resource: { arn, coverage: 'unverified' } })))));
    }
    return records;
  }

  actionRoles(target, input) {
    const { prefix } = this.#context(target, input);
    const writers = this.writers.get(target);
    return [...(writers?.keys() ?? [])].filter(role => role.split(':')[1] === partition(input.region) &&
      this.#context(target, { region: input.region, roleArn: role }, true).prefix === prefix);
  }

  #selected(target, input, arn) {
    const config = this.validate(target, input);
    assert.ok(config.certificates.includes(arn), 'Choose an ACM certificate enrolled in this source');
    return config;
  }

  async inspect(target, input, arn) {
    const { client } = this.#client(target, this.#selected(target, input, arn));
    return readCertificate(client, arn, AbortSignal.timeout(25_000));
  }

  async revocablePublic(target, input, arn) {
    const { client } = this.#client(target, this.#selected(target, input, arn));
    const abortSignal = AbortSignal.timeout(25_000);
    const current = await readCertificate(client, arn, abortSignal);
    assert.ok(current.leaf && current.resource.state === 'ISSUED' && current.resource.type === 'AMAZON_ISSUED' &&
      current.resource.keyOrigin === 'AWS_MANAGED' && current.resource.exportEnabled && current.resource.inUse === 0,
    'Choose an issued exportable public ACM certificate with no AWS service associations');
    const { Results, NextToken } = await client.send(new SearchCertificatesCommand({
      FilterStatement: { Filter: { CertificateArn: arn } }, MaxResults: 2,
    }), { abortSignal });
    const metadata = Results?.[0]?.CertificateMetadata?.AcmCertificateMetadata;
    assert.ok(!NextToken && Results?.length === 1 && Results[0].CertificateArn === arn &&
      metadata?.Exported === true && metadata.InUse === false &&
      serial(Results[0].X509Attributes?.SerialNumber) === current.resource.serial,
    'ACM must confirm the exact public certificate was exported and is detached');
    return current;
  }

  async revokePublic(target, input, roleArn, arn, reason) {
    const { region } = this.#selected(target, input, arn);
    assert.ok(this.actionRoles(target, input).includes(roleArn), 'Choose a separate ACM action role in the enrolled AWS account');
    assert.ok(acmRetirementReasons.includes(reason), 'Choose an end-entity revocation reason');
    const { client } = this.#client(target, { region, roleArn }, true);
    const result = await client.send(new RevokeAcmCertificateCommand({ CertificateArn: arn, RevocationReason: reason }),
      { abortSignal: AbortSignal.timeout(20_000) });
    assert.equal(result.CertificateArn, arn, 'ACM did not acknowledge the approved certificate ARN');
  }

  async renew(target, input, roleArn, arn) {
    const { region } = this.#selected(target, input, arn);
    assert.ok(this.actionRoles(target, input).includes(roleArn), 'Choose a separate ACM action role in the enrolled AWS account');
    const { client } = this.#client(target, { region, roleArn }, true);
    await client.send(new RenewCertificateCommand({ CertificateArn: arn }), { abortSignal: AbortSignal.timeout(20_000) });
  }

  validatePrivateCa(target, input, roleArn, authority) {
    assert.ok(this.actionRoles(target, input).includes(roleArn), 'Choose a separate ACM action role in the enrolled AWS account');
    const { account } = awsRoleContext(this.writers.get(target), roleArn, input.region);
    const prefix = 'arn:' + partition(input.region) + ':acm-pca:' + input.region + ':' + account + ':certificate-authority/';
    assert.ok(typeof authority === 'string' && authority.startsWith(prefix) && uuid.test(authority.slice(prefix.length)),
      'Choose an AWS Private CA in the enrolled AWS account and Region');
  }

  async revoke(target, input, roleArn, arn, authority, serial, reason) {
    const { region } = this.#selected(target, input, arn);
    this.validatePrivateCa(target, input, roleArn, authority);
    assert.match(serial, /^(?:[0-9a-f]{2}){1,32}$/i, 'Use the exact hexadecimal certificate serial');
    assert.ok(['KEY_COMPROMISE', 'SUPERSEDED', 'CESSATION_OF_OPERATION'].includes(reason), 'Choose an end-entity revocation reason');
    const { client } = this.#client(target, { region, roleArn }, true, true);
    await client.send(new RevokeCertificateCommand({ CertificateAuthorityArn: authority, CertificateSerial: serial, RevocationReason: reason }),
      { abortSignal: AbortSignal.timeout(20_000) });
  }
}
