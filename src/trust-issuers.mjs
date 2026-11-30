import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { hash, identifier, requireShape } from './release-state.mjs';
import { caConfigName, validateAdcsInventory } from './trust-adcs.mjs';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { azureBearer, azureGuid } from './trust-azure-auth.mjs';
import { ctFinding, ctOrigin, ctPolicy, isPublicCtHostname, readCertificateTransparency } from './trust-certificate-transparency.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { acmeAccountKey, acmeInventoryPolicy, readEnrolledAcmeLeaf } from './trust-acme.mjs';
import { googleCaCertificateName, googleCaCreateRequest, googleCaKey, googleCaOrigin, googleCaParent, googleCaPolicy, googleCaRecord, googleCaTemplateName,
  googleTokenRequest, googleTokenUrl } from './trust-google-ca.mjs';

const certSerial = /^[a-f0-9]{2}(?:[:-][a-f0-9]{2}){1,63}$/i;
export const digiId = /^[1-9][0-9]{0,14}$/;
const maxRecords = 500;
const knownProviders = ['vault-pki', 'digicert', 'adcs', 'aws-acm', 'azure-key-vault', 'certificate-transparency', 'acme', 'google-ca'];
const day = 86400000;
const azureApiVersion = '2025-07-01';
const azureVaultOrigin = /^https:\/\/[a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net$/;
export const azureCertificateName = /^[a-z0-9-]{1,127}$/;
export const azureCertificateVersion = /^[0-9a-f]{32}$/;
export { azureVaultOrigin };

async function get(fetcher, origin, path, headers, pem = false, body, method = 'POST') {
  const response = await fetcher(new URL(path, origin), { headers, redirect: 'error', signal: AbortSignal.timeout(15000),
    ...(body !== undefined && { method, body: JSON.stringify(body) }) });
  return issuerResponse(response, pem);
}

async function issuerResponse(response, pem = false) {
  if (!response.ok) {
    const error = new Error('Provider returned HTTP ' + response.status);
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return null;
  let size = 0;
  const parts = [];
  for await (const part of response.body) {
    size += part.length;
    assert.ok(size <= 2 * 1024 * 1024, 'Provider response is too large');
    parts.push(part);
  }
  const text = Buffer.concat(parts).toString('utf8');
  return pem ? text : JSON.parse(text);
}

export function digiCertRequest(provider, token, path, fetcher, { pem = false, body, method } = {}) {
  assert.equal(provider.kind, 'digicert');
  const headers = { 'x-dc-devkey': token, accept: pem ? 'application/x-pem-file' : 'application/json',
    ...(body !== undefined && { 'content-type': 'application/json' }) };
  return get(fetcher, provider.origin, '/services/v2' + path, headers, pem, body, method);
}

export async function listDigiReissues(provider, token, orderId, fetcher) {
  assert.match(orderId, digiId);
  const result = await digiCertRequest(provider, token, '/order/certificate/' + orderId + '/reissue', fetcher);
  assert.ok(Array.isArray(result?.certificates), 'CertCentral returned no reissue history');
  return result.certificates.filter(item => item.status === 'issued' && digiId.test(String(item.id)));
}

export function vaultRequest(provider, token, path, fetcher, body) {
  assert.equal(provider.kind, 'vault-pki');
  return vaultMountRequest(provider, token, path, fetcher, body);
}

export function vaultMountRequest(provider, token, path, fetcher, body) {
  const headers = { 'x-vault-token': token, accept: 'application/json',
    ...(provider.namespace && { 'x-vault-namespace': provider.namespace }),
    ...(body !== undefined && { 'content-type': 'application/json' }) };
  return get(fetcher, provider.origin, '/v1/' + provider.scope + path, headers, false, body);
}

export function certificateMetadata(encoded, fields) {
  const cert = encoded instanceof X509Certificate ? encoded : new X509Certificate(encoded);
  return {
    fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase(),
    serial: cert.serialNumber.toLowerCase(),
    subject: cert.subject.replaceAll('\n', ', ').slice(0, 360),
    issuer: cert.issuer.replaceAll('\n', ', ').slice(0, 360),
    names: cert.subjectAltName?.slice(0, 1200) ?? '',
    validFrom: cert.validFromDate.toISOString(), expiresAt: cert.validToDate.toISOString(),
    ...fields,
  };
}

async function inBatches(values, read) {
  const result = [];
  for (let start = 0; start < values.length; start += 8) {
    result.push(...await Promise.allSettled(values.slice(start, start + 8).map(read)));
  }
  const unavailable = result.filter(item => item.status === 'rejected');
  const fatal = unavailable.find(item => ![404, 410].includes(item.reason?.status));
  if (fatal) throw fatal.reason;
  return { certificates: result.filter(item => item.status === 'fulfilled').map(item => item.value),
    skipped: unavailable.length };
}

function azureCertificateId(value, origin, kind) {
  assert.equal(typeof value, 'string', 'Key Vault returned an invalid certificate identifier');
  const url = new URL(value);
  const fields = url.pathname.toLowerCase().split('/');
  assert.ok(url.origin === origin && !url.username && !url.password && !url.search && !url.hash && fields[1] === 'certificates' &&
    azureCertificateName.test(fields[2]) && (kind === 'catalog' ? fields.length === 3 || fields.length === 4 && fields[3] === 'pending' :
      fields.length === 4 && (kind === 'pending' ? fields[3] === 'pending' : azureCertificateVersion.test(fields[3]))),
  'Key Vault returned a certificate outside the enrolled vault or invalid version');
  return { name: fields[2], version: fields[3] };
}

export function azureVaultToken(provider, secret, fetcher, clientId = provider.azure.clientId) {
  return azureBearer({ tenantId: provider.azure.tenantId, clientId }, secret, 'https://vault.azure.net/.default', fetcher);
}

function azureVaultLeaf(provider, payload, name, version = null) {
  const identity = azureCertificateId(payload?.id, provider.origin, 'version');
  assert.ok(identity.name === name && (!version || identity.version === version),
    'Key Vault returned a different certificate name or version');
  assert.ok(typeof payload.cer === 'string' && /^[a-z0-9+/_-]+={0,2}$/i.test(payload.cer) &&
    typeof payload.attributes?.enabled === 'boolean', 'Key Vault did not return a public certificate and enabled status');
  const leaf = new X509Certificate(Buffer.from(payload.cer, 'base64'));
  if (payload.x5t !== undefined) assert.equal(Buffer.from(payload.x5t, 'base64url').toString('hex'),
    leaf.fingerprint.replaceAll(':', '').toLowerCase(), 'Key Vault certificate thumbprint differs from the public leaf');
  const requestTag = payload.tags?.['trustspan-request'];
  return { leaf, version: identity.version, enabled: payload.attributes.enabled,
    tags: payload.tags ?? {}, ...(/^[a-f0-9]{64}$/.test(requestTag) && { requestTag }) };
}

export async function azureVaultCertificate(provider, token, fetcher, name, version = null) {
  assert.ok(provider.kind === 'azure-key-vault' && azureVaultOrigin.test(provider.origin));
  assert.match(name, azureCertificateName);
  if (version !== null) assert.match(version, azureCertificateVersion);
  assert.ok(!provider.azure.certificates.length || provider.azure.certificates.includes(name),
    'Choose a certificate in the enrolled Key Vault scope');
  const headers = { authorization: 'Bearer ' + token, accept: 'application/json' };
  const payload = await get(fetcher, provider.origin, '/certificates/' + name + '/' + (version ?? '') + '?api-version=' + azureApiVersion, headers);
  return azureVaultLeaf(provider, payload, name, version);
}

export async function disableAzureVaultCertificate(provider, token, fetcher, name, version) {
  assert.ok(provider.kind === 'azure-key-vault' && azureVaultOrigin.test(provider.origin));
  assert.match(name, azureCertificateName);
  assert.match(version, azureCertificateVersion);
  assert.ok(!provider.azure.certificates.length || provider.azure.certificates.includes(name),
    'Choose a certificate in the enrolled Key Vault scope');
  const headers = { authorization: 'Bearer ' + token, accept: 'application/json', 'content-type': 'application/json' };
  const payload = await get(fetcher, provider.origin, '/certificates/' + name + '/' + version + '?api-version=' + azureApiVersion,
    headers, false, { attributes: { enabled: false } }, 'PATCH');
  const result = azureVaultLeaf(provider, payload, name, version);
  assert.equal(result.enabled, false, 'Key Vault has not confirmed the version was disabled');
  return result;
}

function azureOperationResult(provider, name, payload) {
  assert.equal(azureCertificateId(payload?.id, provider.origin, 'pending').name, name,
    'Key Vault returned a different certificate operation name');
  const status = typeof payload.status === 'string' ? payload.status.toLowerCase() : '';
  if (!['inprogress', 'completed', 'failed', 'canceled'].includes(status)) return { name, status: 'unverified' };
  const requestId = typeof payload.request_id === 'string' && /^[a-z0-9-]{1,96}$/i.test(payload.request_id) ? payload.request_id : null;
  const target = payload.target ? azureCertificateId(payload.target, provider.origin, 'version') : null;
  if (target) assert.equal(target.name, name, 'Key Vault returned a different issuance target');
  return { name, status: status === 'inprogress' ? 'in-progress' : status, requestId,
    ...(target && { targetVersion: target.version }) };
}

async function azureOperation(provider, fetcher, headers, name, includeCsr = false) {
  let payload;
  try {
    payload = await get(fetcher, provider.origin, '/certificates/' + name + '/pending?api-version=' + azureApiVersion, headers);
  } catch (error) {
    return error.status === 404 ? null : { name, status: 'unverified' };
  }
  const operation = azureOperationResult(provider, name, payload);
  if (includeCsr && operation.status === 'in-progress') {
    assert.ok(typeof payload.csr === 'string' && payload.csr.length <= 20_000 && /^[a-z0-9+/]+={0,2}$/i.test(payload.csr),
      'Key Vault did not return a valid CSR');
    return { ...operation, csr: '-----BEGIN CERTIFICATE REQUEST-----\n' + payload.csr.match(/.{1,64}/g).join('\n') +
      '\n-----END CERTIFICATE REQUEST-----\n' };
  }
  return operation;
}

function azureRenewalHeaders(provider, token, name) {
  assert.ok(provider.kind === 'azure-key-vault' && azureVaultOrigin.test(provider.origin));
  assert.match(name, azureCertificateName);
  assert.ok(!provider.azure.certificates.length || provider.azure.certificates.includes(name),
    'Choose a certificate in the enrolled Key Vault scope');
  return { authorization: 'Bearer ' + token, accept: 'application/json', 'content-type': 'application/json' };
}

export function azureVaultOperation(provider, token, fetcher, name, includeCsr = false) {
  return azureOperation(provider, fetcher, azureRenewalHeaders(provider, token, name), name, includeCsr);
}

export async function azureVaultPolicy(provider, token, fetcher, name) {
  const path = '/certificates/' + name + '/policy';
  const { id, attributes, ...policy } = await get(fetcher, provider.origin, path + '?api-version=' + azureApiVersion,
    azureRenewalHeaders(provider, token, name));
  const url = new URL(id);
  assert.ok(url.origin === provider.origin && url.pathname.toLowerCase() === path && !url.username && !url.password && !url.search && !url.hash,
    'Key Vault returned a policy outside the approved certificate');
  assert.ok(typeof policy.issuer?.name === 'string' && /^[a-z0-9-]{1,127}$/i.test(policy.issuer.name) &&
    !/^self$/i.test(policy.issuer.name), 'Configure an integrated or external Key Vault certificate issuer before requesting renewal');
  assert.notEqual(attributes?.enabled, false, 'The Key Vault issuance policy is disabled');
  return { ...policy, ...(attributes?.enabled === true && { attributes: { enabled: true } }) };
}

export async function renewAzureVaultCertificate(provider, token, fetcher, name, policy, tags, requestTag) {
  assert.match(requestTag, /^[a-f0-9]{64}$/);
  const path = '/certificates/' + name + '/create?api-version=' + azureApiVersion;
  const payload = await get(fetcher, provider.origin, path, azureRenewalHeaders(provider, token, name), false,
    { policy, tags: { ...tags, 'trustspan-request': requestTag } }, 'POST');
  return azureOperationResult(provider, name, payload);
}

export async function mergeAzureVaultCertificate(provider, token, fetcher, name, certificates, tags, requestTag) {
  assert.match(requestTag, /^[a-f0-9]{64}$/);
  const path = '/certificates/' + name + '/pending/merge?api-version=' + azureApiVersion;
  const payload = await get(fetcher, provider.origin, path, azureRenewalHeaders(provider, token, name), false,
    { x5c: certificates.map(cert => cert.raw.toString('base64')), tags: { ...tags, 'trustspan-request': requestTag } }, 'POST');
  return azureVaultLeaf(provider, payload, name);
}

async function readAzureVault(provider, secret, fetcher, previous) {
  const { certificates: enrolled } = provider.azure;
  const token = await azureVaultToken(provider, secret, fetcher);
  const headers = { authorization: 'Bearer ' + token, accept: 'application/json' };
  const names = new Set(enrolled);
  const pages = new Set();
  let next = enrolled.length ? null : '/certificates?api-version=' + azureApiVersion + '&maxresults=25&includePending=true';
  while (next && pages.size < 20 && names.size < maxRecords) {
    const url = new URL(next, provider.origin);
    assert.ok(url.origin === provider.origin && url.pathname === '/certificates' && !url.username && !url.password &&
      !url.hash && !pages.has(url.href), 'Key Vault returned an invalid certificate continuation');
    pages.add(url.href);
    const result = await get(fetcher, provider.origin, url.href, headers);
    assert.ok(Array.isArray(result?.value) && result.value.length <= 25, 'Key Vault returned an invalid certificate list');
    for (const item of result.value) names.add(azureCertificateId(item.id, provider.origin, 'catalog').name);
    assert.ok(result.nextLink == null || typeof result.nextLink === 'string', 'Key Vault returned an invalid certificate continuation');
    next = result.nextLink || null;
  }
  const { certificates: rows } = await inBatches([...names].slice(0, maxRecords), async name => {
    const [payload, operation] = await Promise.all([
      azureVaultCertificate(provider, token, fetcher, name)
        .catch(error => { if ([404, 410].includes(error.status)) return null; throw error; }),
      azureOperation(provider, fetcher, headers, name),
    ]);
    if (!payload) {
      return { operation, leaf: null, missing: !operation || ['completed', 'unverified'].includes(operation.status) };
    }
    return { operation, leaf: certificateMetadata(payload.leaf, { externalId: name, azureVersion: payload.version,
      providerStatus: payload.enabled ? 'issued' : 'disabled', reason: null, revokedAt: null }) };
  });
  const leaves = rows.flatMap(row => row.leaf ? [row.leaf] : []);
  const operations = rows.flatMap(row => row.operation ? [row.operation] : []);
  const skipped = rows.filter(row => row.missing).length;
  const current = new Map(leaves.map(certificate => [certificate.externalId, certificate]));
  const history = new Map();
  for (const certificate of previous?.certificates ?? []) {
    const latest = current.get(certificate.externalId);
    if ((!latest && !names.has(certificate.externalId)) || latest?.fingerprint === certificate.fingerprint) continue;
    const records = history.get(certificate.externalId) ?? [];
    if (records.length < 3) records.push({ ...certificate, historical: Boolean(latest) || certificate.historical,
      azureUnverified: !latest, ...(latest && { azureSuperseded: true }) });
    history.set(certificate.externalId, records);
  }
  const { certificates: historical } = await inBatches([...history.values()].flat(), async row => {
    if (row.azureUnverified || !row.azureVersion) return row;
    try {
      const { leaf, enabled } = await azureVaultCertificate(provider, token, fetcher, row.externalId, row.azureVersion);
      if (leaf.fingerprint256.replaceAll(':', '').toLowerCase() !== row.fingerprint) return { ...row, azureUnverified: true };
      return { ...row, providerStatus: enabled ? 'issued' : 'disabled' };
    } catch {
      return { ...row, azureUnverified: true };
    }
  });
  return { certificates: [...leaves, ...historical], operations, skipped, total: names.size,
    complete: !next && names.size <= maxRecords && !skipped && !historical.some(row => row.azureUnverified) &&
      operations.every(operation => operation.status !== 'unverified') };
}

export async function googleCaToken(account, secret, fetcher) {
  const auth = await issuerResponse(await fetcher(new URL(googleTokenUrl), { method: 'POST', redirect: 'error',
    signal: AbortSignal.timeout(15000), headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: googleTokenRequest(account, secret) }));
  assert.ok(auth?.token_type?.toLowerCase() === 'bearer' && typeof auth.access_token === 'string' &&
    auth.access_token.length <= 8192 && /^[A-Za-z0-9._~+/-]+=*$/.test(auth.access_token), 'Google OAuth did not return a usable bearer token');
  return auth.access_token;
}

async function readGoogleCa(provider, secret, fetcher) {
  const config = googleCaPolicy(provider.gcp);
  const headers = { authorization: 'Bearer ' + await googleCaToken(config.serviceAccount, secret, fetcher), accept: 'application/json' };
  const parent = googleCaParent(config);
  const certificates = new Map();
  const visited = new Set();
  let pageToken = '';
  let unreachable = false;
  for (let page = 0; page < 12; page++) {
    const params = new URLSearchParams({ pageSize: '50' });
    if (pageToken) params.set('pageToken', pageToken);
    const data = await get(fetcher, googleCaOrigin, '/v1/' + parent + '/certificates?' + params, headers);
    const items = data.certificates ?? [];
    assert.ok(Array.isArray(items) && items.length <= 50 && Array.isArray(data.unreachable ?? []), 'Google CA Service returned an invalid page');
    unreachable ||= Boolean(data.unreachable?.length);
    for (const item of items) {
      const metadata = certificateMetadata(item.pemCertificate, googleCaRecord(parent, item));
      const existing = certificates.get(metadata.externalId);
      if (existing) {
        assert.equal(existing.fingerprint, metadata.fingerprint, 'Google CA Service reused a certificate resource name');
        if (existing.providerStatus === 'revoked') continue;
      }
      certificates.set(metadata.externalId, metadata);
    }
    pageToken = data.nextPageToken ?? '';
    assert.ok(typeof pageToken === 'string' && pageToken.length <= 2048 && !/[\r\n\0]/.test(pageToken) && !visited.has(pageToken),
      'Google CA Service returned invalid pagination');
    if (!pageToken || certificates.size >= maxRecords) break;
    visited.add(pageToken);
  }
  const complete = !unreachable && !pageToken && certificates.size <= maxRecords;
  return { certificates: [...certificates.values()].slice(0, maxRecords), total: certificates.size, complete };
}

export async function googleCaCertificate(config, token, name, fetcher, revocation) {
  const parent = googleCaParent(config);
  assert.ok(googleCaCertificateName(parent, name), 'Choose a certificate in the enrolled Google CA pool');
  const result = await get(fetcher, googleCaOrigin, '/v1/' + name + (revocation ? ':revoke' : ''), {
    accept: 'application/json', authorization: 'Bearer ' + token, ...(revocation && { 'content-type': 'application/json' }),
  }, false, revocation);
  const metadata = googleCaRecord(parent, result);
  assert.equal(metadata.externalId, name, 'Google CA Service returned a different certificate resource');
  return { ...metadata, leaf: new X509Certificate(result.pemCertificate), template: result.certificateTemplate || null,
    createdAt: typeof result.createTime === 'string' && Number.isFinite(Date.parse(result.createTime)) ? new Date(result.createTime).toISOString() : null };
}

export async function requireGoogleEnterprise(config, token, fetcher) {
  const name = googleCaParent(config);
  const pool = await get(fetcher, googleCaOrigin, '/v1/' + name, { accept: 'application/json', authorization: 'Bearer ' + token });
  assert.ok(pool?.name === name && pool.tier === 'ENTERPRISE', 'Use an enrolled Enterprise Google CA pool for replacement issuance');
  assert.notEqual(pool.issuancePolicy?.allowedIssuanceModes?.allowCsrBasedIssuance, false, 'The Google CA pool does not allow CSR issuance');
  return hash(pool.issuancePolicy ?? {});
}

export async function googleCaTemplateDigest(config, token, name, fetcher) {
  if (name === null) return null;
  assert.ok(googleCaTemplateName(config, name), 'Use a template in the enrolled project and location');
  const result = await get(fetcher, googleCaOrigin, '/v1/' + name, { accept: 'application/json', authorization: 'Bearer ' + token });
  assert.equal(result?.name, name, 'Google CA Service returned another certificate template');
  return hash(result);
}

export async function createGoogleCaCertificate(config, token, proposal, csr, fetcher) {
  const { path, body } = googleCaCreateRequest(config, proposal, csr);
  const result = await get(fetcher, googleCaOrigin, path, {
    accept: 'application/json', authorization: 'Bearer ' + token, 'content-type': 'application/json',
  }, false, body);
  const metadata = googleCaRecord(googleCaParent(config), result);
  assert.equal(metadata.externalId, proposal.replacementId, 'Google CA Service returned another replacement resource');
}

export async function readIssuer(provider, token, fetcher = fetch, previous = null) {
  if (provider.kind === 'google-ca') return readGoogleCa(provider, token, fetcher);
  if (provider.kind === 'azure-key-vault') return readAzureVault(provider, token, fetcher, previous);
  if (provider.kind === 'vault-pki') {
    const headers = { 'x-vault-token': token, accept: 'application/json',
      ...(provider.namespace && { 'x-vault-namespace': provider.namespace }) };
    const base = '/v1/' + provider.scope;
    const result = await get(fetcher, provider.origin, base + '/certs?list=true', headers);
    assert.ok(Array.isArray(result.data?.keys), 'Vault PKI returned no certificate list');
    const all = [...new Set(result.data.keys)];
    assert.ok(all.every(serial => typeof serial === 'string' && certSerial.test(serial)), 'Vault PKI returned an invalid serial');
    const inventory = await inBatches(all.slice(0, maxRecords), async serial => {
      const { data } = await get(fetcher, provider.origin, base + '/cert/' + encodeURIComponent(serial), headers);
      assert.ok(data?.certificate, 'Vault PKI did not return a certificate');
      const revoked = Number(data.revocation_time) > 0;
      const reason = revoked && [1, 2].includes(Number(data.revocation_reason)) ?
        (Number(data.revocation_reason) === 1 ? 'key-compromise' : 'ca-compromise') : null;
      const revokedAt = revoked ? new Date(Number(data.revocation_time) * 1000).toISOString() : null;
      return certificateMetadata(data.certificate, { externalId: serial, providerStatus: revoked ? 'revoked' : 'issued', reason, revokedAt });
    });
    return { ...inventory, total: all.length, complete: all.length <= maxRecords && !inventory.skipped };
  }

  assert.equal(provider.kind, 'digicert', 'Unsupported issuer provider');
  const headers = { 'x-dc-devkey': token, accept: 'application/json' };
  let total = null;
  const orders = new Map();
  const limit = 100;
  for (let offset = 0; offset < maxRecords; offset += limit) {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset), 'filters[container_id]': provider.scope });
    const result = await get(fetcher, provider.origin, '/services/v2/order/certificate?' + params, headers);
    assert.ok(Array.isArray(result.orders), 'DigiCert returned no orders');
    if (Number.isSafeInteger(result.page?.total)) total = result.page.total;
    for (const order of result.orders) {
      assert.equal(String(order.container?.id), provider.scope, 'DigiCert returned an order outside the selected division');
      const id = String(order.certificate?.id ?? '');
      if (digiId.test(id) && ['issued', 'revoked', 'expired'].includes(order.status)) {
        const previous = orders.get(id);
        if (!previous || order.status === 'revoked') orders.set(id, order);
      }
    }
    if (result.orders.length < limit || (total !== null && offset + limit >= total)) break;
    if (offset + limit >= maxRecords && total === null) total = maxRecords + 1;
  }
  const reissued = [...orders.values()].filter(order => Number(order.reissues_count) > 0 && digiId.test(String(order.id)));
  for (let offset = 0; offset < reissued.length; offset += 8) {
    const histories = await Promise.all(reissued.slice(offset, offset + 8).map(async order => ({
      order, leaves: await listDigiReissues(provider, token, String(order.id), fetcher),
    })));
    for (const { order, leaves } of histories) {
      for (const leaf of leaves) {
        const id = String(leaf.id);
        if (!orders.has(id)) orders.set(id, { id: order.id, status: 'issued', historical: true });
      }
    }
    if (orders.size > maxRecords) break;
  }
  const inventory = await inBatches([...orders].slice(0, maxRecords), async ([id, order]) => {
    const cert = await get(fetcher, provider.origin, '/services/v2/certificate/' + id + '/download/format/pem_nointermediate',
      { ...headers, accept: 'application/x-pem-file' }, true);
    return certificateMetadata(cert, { externalId: id, providerStatus: order.status, reason: null, revokedAt: null,
      orderId: digiId.test(String(order.id)) ? String(order.id) : null,
      renewed: order.is_renewed === true, ...(order.historical && { historical: true }) });
  });
  const available = Math.max(total ?? 0, orders.size);
  return { ...inventory, total: available, complete: available <= maxRecords && !inventory.skipped };
}

export function acmRenewable(resource) {
  return resource.coverage === 'current' && resource.state === 'ISSUED' && resource.renewalEligibility === 'ELIGIBLE' &&
    resource.keyOrigin !== 'ACME' && (resource.type === 'PRIVATE' || resource.type === 'AMAZON_ISSUED' && resource.exportEnabled);
}

function acmInventory(records, previous) {
  const certificates = records.flatMap(({ resource, leaf }) => {
    const matches = (previous?.certificates ?? []).filter(row => row.externalId === resource.arn);
    const status = resource.state?.toLowerCase();
    const fields = { externalId: resource.arn, providerStatus: status, reason: resource.reason, revokedAt: resource.revokedAt,
      renewalStatus: resource.renewalStatus, acmRenewable: Boolean(leaf && acmRenewable(resource)), acmCertificateType: resource.type,
      acmPublicRevocationCandidate: Boolean(leaf && resource.state === 'ISSUED' && resource.type === 'AMAZON_ISSUED' &&
        resource.keyOrigin === 'AWS_MANAGED' && resource.exportEnabled && resource.inUse === 0) };
    const current = leaf ? certificateMetadata(leaf, fields) : null;
    const old = matches.filter(row => row.fingerprint !== current?.fingerprint).slice(0, 4).map(row => {
      if (!current && resource.state === 'REVOKED' && resource.serial && row.serial.replace(/^0+(?=.)/, '') === resource.serial &&
        row.validFrom === resource.validFrom && row.expiresAt === resource.expiresAt) {
        return { ...row, ...fields, acmUnverified: false };
      }
      return { ...row, ...(current && { historical: true, acmSuperseded: true }), acmUnverified: !current,
        acmRenewable: false, acmPublicRevocationCandidate: false };
    });
    return current ? [current, ...old] : old;
  });
  const resources = records.map(record => record.resource);
  const skipped = resources.filter(resource => resource.coverage !== 'current').length;
  return { certificates, resources, total: resources.length, skipped, complete: skipped === 0 };
}

export class IssuerLifecycle {
  constructor(trust, setup, readTopology, writable, acm) {
    this.trust = trust;
    this.setup = setup;
    this.db = trust.db;
    this.readTopology = readTopology;
    this.writable = writable;
    this.acm = acm;
    this.running = new Map();
    this.nextTickAt = 0;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_issuers (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      ' config TEXT NOT NULL, secret TEXT NOT NULL, PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_issuer_snapshots (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      ' checked_at INTEGER NOT NULL, error TEXT, document TEXT, PRIMARY KEY(scope,id));');
  }

  scope(target) {
    return this.setup.scope(target);
  }

  providers(target) {
    return this.db.prepare('SELECT id,revision,config,secret FROM trust_issuers WHERE scope=? ORDER BY id').all(this.scope(target))
      .map(row => ({ ...row, config: JSON.parse(row.config) }));
  }

  snapshots(target) {
    return this.providers(target).map(({ id, revision, config }) => {
      const row = this.db.prepare('SELECT checked_at,error,document FROM trust_issuer_snapshots WHERE scope=? AND id=? AND revision=?')
        .get(this.scope(target), id, revision);
      return { id, revision, ...config, refreshing: this.running.has(this.scope(target) + ':' + id),
        checkedAt: row ? new Date(row.checked_at).toISOString() : null,
        error: row?.error ?? null, inventory: row?.document ? JSON.parse(row.document) : null };
    });
  }

  ctBindings(target, now = Date.now()) {
    const enrollment = new Map(this.readTopology(target).corrections?.filter(row => row.kind === 'dns')
      .map(({ value }) => [value.workflow + ':' + value.path, value.config.name]) ?? []);
    return this.trust.view(target, now).workflows.flatMap(workflow => workflow.health.paths.flatMap(path => {
      const domain = enrollment.get(workflow.id + ':' + path.path.id);
      if (!workflow.policy || !path.owner?.id || !isPublicCtHostname(domain)) return [];
      return [{ domain, workflow: workflow.id, version: workflow.version, path: path.path.id, owner: path.owner,
        name: workflow.name, from: path.path.from.name, to: path.path.to.name,
        knownFingerprints: [...new Set(pathChecks(path).filter(check => check.evidence && check.status === 'healthy' && !check.ssh &&
          check.identitySha256 && Date.parse(check.expiresAt) > now).map(check => check.identitySha256))].sort() }];
    }));
  }

  configure(target, actor, input) {
    requireShape(input, ['id', 'revision', 'provider', 'token']);
    assert.match(input.id, identifier);
    return this.trust.transaction(() => {
      const prior = this.providers(target).find(row => row.id === input.id);
      assert.equal(input.revision, prior?.revision ?? null, 'Provider settings changed. Reload and try again.');
      if (input.provider === null) {
        assert.ok(prior, 'Unknown issuer connection');
        this.db.prepare('DELETE FROM trust_issuers WHERE scope=? AND id=?').run(this.scope(target), input.id);
        this.db.prepare('DELETE FROM trust_issuer_snapshots WHERE scope=? AND id=?').run(this.scope(target), input.id);
        this.setup.audit(target, actor, 'remove-issuer', input.id);
        return;
      }
      const isAcm = input.provider.kind === 'aws-acm';
      const isAzure = input.provider.kind === 'azure-key-vault';
      const isCt = input.provider.kind === 'certificate-transparency';
      const isAcme = input.provider.kind === 'acme';
      const isGoogle = input.provider.kind === 'google-ca';
      requireShape(input.provider, ['kind', 'label', 'origin', 'scope', 'namespace', 'intervalMinutes', 'renewalDays',
        ...(isAcm ? ['aws'] : []), ...(isAzure ? ['azure'] : []), ...(isCt ? ['ct'] : []), ...(isAcme ? ['acme'] : []),
        ...(isGoogle ? ['gcp'] : [])]);
      const { kind, label, scope, namespace, intervalMinutes, renewalDays } = input.provider;
      assert.ok(knownProviders.includes(kind), 'Choose a supported provider');
      assert.ok(typeof label === 'string' && label.trim() && label.length <= 160, 'Enter a provider label');
      assert.ok(Number.isSafeInteger(intervalMinutes) && intervalMinutes >= 5 && intervalMinutes <= 1440, 'Use a refresh interval of 5–1440 minutes');
      assert.ok(Number.isSafeInteger(renewalDays) && renewalDays >= 1 && renewalDays <= 90, 'Use a renewal warning of 1–90 days');
      let origin = '';
      let secret = '';
      let aws;
      let azure;
      let ct;
      let acme;
      let gcp;
      if (isAcm) {
        assert.ok(this.acm && !input.provider.origin && !input.token && !namespace && !scope, 'ACM uses a scoped AWS role and Region');
        aws = this.acm.validate(target, input.provider.aws);
      } else if (kind === 'adcs') {
        assert.match(scope, caConfigName, 'Enter the AD CS machine\\CA name');
        assert.ok(!input.provider.origin && !input.token && !namespace, 'AD CS uses a signed collector and its Windows identity');
      } else if (isGoogle) {
        assert.ok(!input.provider.origin && !scope && !namespace, 'Google CA Service uses the enrolled project, location, and CA pool');
        gcp = googleCaPolicy(input.provider.gcp);
        assert.equal(typeof input.token, 'string', 'Enter a Google service account key');
        assert.ok(input.token || (prior?.config.kind === kind && hash(prior.config.gcp) === hash(gcp)),
          'Upload the service account key for the selected Google CA pool');
        if (input.token) {
          googleCaKey(gcp.serviceAccount, input.token);
          secret = this.setup.secretBox(target, { token: input.token });
        } else secret = prior.secret;
        origin = googleCaOrigin;
      } else if (isAcme) {
        assert.ok(!input.provider.origin && !scope && !namespace, 'ACME uses the enrolled issuer and account URLs');
        acme = acmeInventoryPolicy(input.provider.acme, this.setup.allowed);
        assert.ok(typeof input.token === 'string' && input.token.length <= 16384, 'Enter the ACME account key in PEM format');
        const retained = prior?.config.acme;
        assert.ok(input.token || retained && retained.account === acme.account && retained.keySha256 === acme.keySha256 &&
          retained.directory === acme.directory, 'Enter the key for the enrolled ACME account');
        if (input.token) {
          acmeAccountKey(acme, input.token);
          secret = this.setup.secretBox(target, { token: input.token });
        } else secret = prior.secret;
        origin = new URL(acme.directory).origin;
      } else if (isCt) {
        assert.ok(!input.provider.origin && !scope && !namespace, 'Certificate transparency uses the fixed CT Search endpoint');
        ct = ctPolicy(input.provider.ct);
        assert.ok(this.ctBindings(target).some(row => row.domain === ct.domain), 'Choose an enrolled public DNS name on an owned monitored workflow');
        assert.ok(!this.providers(target).some(row => row.id !== input.id && row.config.ct?.domain === ct.domain),
          'This public hostname already has a certificate transparency source');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token), 'Enter a valid CT Search API key');
        assert.ok(input.token || prior?.config.kind === kind, 'Enter the CT Search API key');
        origin = ctOrigin;
        secret = input.token ? this.setup.secretBox(target, { token: input.token }) : prior.secret;
      } else {
        let url;
        try {
          url = new URL(input.provider.origin);
        } catch {
          assert.fail('Enter an HTTPS issuer origin');
        }
        assert.ok(url.protocol === 'https:' && url.href === url.origin + '/' &&
          (this.setup.allowed.has(url.origin) || (kind === 'digicert' && url.origin === 'https://www.digicert.com')),
        'Enter an allowed HTTPS issuer origin');
        origin = url.origin;
        if (isAzure) {
          assert.ok(azureVaultOrigin.test(origin) && scope === '' && namespace === '', 'Use a public Azure Key Vault HTTPS origin and an Entra application');
          requireShape(input.provider.azure, ['tenantId', 'clientId', 'certificates']);
          const { tenantId, clientId, certificates } = input.provider.azure;
          assert.match(tenantId, azureGuid, 'Enter the Microsoft Entra tenant ID');
          assert.match(clientId, azureGuid, 'Enter the Microsoft Entra application ID');
          assert.ok(Array.isArray(certificates) && certificates.length <= 100 &&
            certificates.every(name => typeof name === 'string' && azureCertificateName.test(name.toLowerCase())),
          'Enter up to 100 Key Vault certificate names');
          azure = { tenantId: tenantId.toLowerCase(), clientId: clientId.toLowerCase(),
            certificates: [...new Set(certificates.map(name => name.toLowerCase()))].sort() };
        } else assert.ok(typeof scope === 'string' && (kind === 'vault-pki' ?
          /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+){0,6}$/.test(scope) && scope.length <= 160 :
          /^[1-9][0-9]{0,14}$/.test(scope)), 'Enter the PKI mount or DigiCert division ID');
        assert.ok(typeof namespace === 'string' && namespace.length <= 160 && (!namespace || (kind === 'vault-pki' &&
          /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\/?$/.test(namespace))), 'Enter a valid Vault namespace');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token), 'Enter a valid provider credential');
        const changedConnection = prior && (prior.config.kind !== kind || prior.config.origin !== origin ||
          prior.config.scope !== scope || prior.config.namespace !== namespace ||
          (isAzure && (prior.config.azure?.tenantId !== azure.tenantId || prior.config.azure?.clientId !== azure.clientId)));
        assert.ok(input.token || (prior && !changedConnection), 'Enter the provider credential');
        secret = input.token ? this.setup.secretBox(target, { token: input.token }) : prior.secret;
      }
      const config = { kind, label: label.trim(), origin, scope, namespace: namespace || '', intervalMinutes, renewalDays, ...(aws && { aws }),
        ...(azure && { azure }), ...(ct && { ct }), ...(acme && { acme }), ...(gcp && { gcp }) };
      const revision = hash({ config, secret, prior: prior?.revision ?? null });
      this.db.prepare('INSERT INTO trust_issuers VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
        ' revision=excluded.revision,config=excluded.config,secret=excluded.secret')
        .run(this.scope(target), input.id, revision, JSON.stringify(config), secret);
      if (ct && prior?.config.ct?.domain === ct.domain) {
        this.db.prepare('UPDATE trust_issuer_snapshots SET revision=? WHERE scope=? AND id=? AND revision=?')
          .run(revision, this.scope(target), input.id, prior.revision);
      }
      this.setup.audit(target, actor, 'save-issuer', input.id);
    });
  }

  publishAdcs(target, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload } = openSignedEnvelope(document, 'adcs-inventory', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'provider', 'revision', 'observedAt', 'inventory']);
    assert.equal(payload.targetSha256, this.scope(target), 'AD CS collection belongs to a different target');
    assert.match(payload.provider, identifier);
    freshness(payload.observedAt, now, 1200);
    const inventory = validateAdcsInventory(payload.inventory);
    const at = Date.parse(payload.observedAt);
    const inserted = this.trust.transaction(() => {
      const provider = this.providers(target).find(item => item.id === payload.provider);
      assert.ok(provider?.config.kind === 'adcs', 'Unknown enrolled AD CS collector source');
      assert.equal(payload.revision, provider.revision, 'AD CS enrollment changed');
      assert.equal(inventory.ca.toLowerCase(), provider.config.scope.toLowerCase(), 'AD CS collection is for another certification authority');
      const prior = this.db.prepare('SELECT document,revision FROM trust_issuer_snapshots WHERE scope=? AND id=?')
        .get(this.scope(target), provider.id);
      const saved = prior?.revision === provider.revision && prior.document ? JSON.parse(prior.document) : null;
      if (saved && Date.parse(saved.observedAt) >= at) {
        assert.equal(hash(saved.evidence), hash(document), 'Stale or conflicting AD CS collection');
        return false;
      }
      this.db.prepare('INSERT INTO trust_issuer_snapshots VALUES (?,?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
        ' revision=excluded.revision,checked_at=excluded.checked_at,error=NULL,document=excluded.document')
        .run(this.scope(target), provider.id, provider.revision, now, null, JSON.stringify({ ...inventory,
          observedAt: payload.observedAt, total: inventory.certificates.length, skipped: 0, evidence: document }));
      return true;
    });
    if (inserted) this.notify(target, payload.provider, now);
    return { provider: payload.provider, observedAt: payload.observedAt, certificates: inventory.certificates.length };
  }

  state(target, now = Date.now()) {
    const topology = this.readTopology(target);
    const observed = new Map(topology.certificates.map(item => [item.sha256, item]));
    return this.snapshots(target).map(source => {
      const current = source.inventory;
      const azureOperations = new Map((current?.operations ?? []).map(operation => [operation.name, operation]));
      const coverage = !current ? 'unverified' : source.error || now - Date.parse(current.observedAt) > source.intervalMinutes * 120000 ?
        'stale' : current.complete ? 'current' : 'partial';
      if (source.kind === 'certificate-transparency') {
        const paths = this.ctBindings(target, now).filter(row => row.domain === source.ct.domain);
        const issuances = (current?.issuances ?? []).map(row => ({ ...row, finding: ctFinding(source.ct, row, paths) }));
        const { cursor, ...inventory } = current ?? {};
        return { ...source, coverage, coverageLinked: paths.length > 0, paths, inventory: current ? { ...inventory, issuances } : null };
      }
      const inventoryKey = certificate => ['aws-acm', 'azure-key-vault', 'acme', 'google-ca'].includes(source.kind) ?
        certificate.externalId + ':' + certificate.fingerprint : certificate.fingerprint;
      const inventory = new Map((current?.certificates ?? []).map(certificate => [inventoryKey(certificate), certificate]));
      for (const record of this.managedHistory?.(target, source.id, source.revision) ?? []) {
        const key = inventoryKey(record);
        if (record.providerStatus === 'revoked' || !inventory.has(key)) inventory.set(key, record);
      }
      const certificates = [...inventory.values()].map(certificate => {
        const paths = observed.get(certificate.fingerprint)?.paths ?? [];
        const linked = observed.get(certificate.fingerprint)?.services.filter(service => !service.suppressed) ?? [];
        const remaining = Math.ceil((Date.parse(certificate.expiresAt) - now) / day);
        const findings = [];
        const operation = certificate.azureVersion && !certificate.historical && !certificate.azureUnverified ? azureOperations.get(certificate.externalId) : null;
        if (operation?.status === 'failed') findings.push('key-vault-issuance-failed');
        if (certificate.reason && !certificate.acmUnverified) findings.push('compromise-reported');
        if (certificate.providerStatus === 'revoked' && !certificate.acmUnverified) findings.push('revoked');
        else if (remaining <= 0) findings.push('expired');
        else if (remaining <= source.renewalDays) findings.push('renewal-window');
        if (paths.some(item => item.status === 'broken' && item.trust === 'rejected')) findings.push('client-rejected');
        if (certificate.renewed && paths.some(item => item.source === 'observed' && item.status === 'healthy')) {
          findings.push('renewed-order-prior-certificate-observed');
        }
        if (!certificate.acmUnverified && !certificate.historical && certificate.renewalStatus === 'FAILED' && certificate.providerStatus === 'issued') {
          findings.push('acm-renewal-failed');
        }
        if (!certificate.azureUnverified && !certificate.historical && certificate.providerStatus === 'disabled') {
          findings.push('key-vault-certificate-disabled');
        }
        if (certificate.azureSuperseded && !certificate.azureUnverified &&
          paths.some(item => item.source === 'observed' && item.status === 'healthy')) {
          findings.push('key-vault-prior-leaf-observed');
        }
        if (certificate.acmSuperseded && !certificate.acmUnverified && paths.some(item => item.source === 'observed' && item.status === 'healthy')) {
          findings.push('acm-replaced-leaf-observed');
        }
        return { ...certificate, remaining, findings, paths, services: linked, ...(operation && { azureOperation: operation }) };
      });
      return { ...source, coverage, inventory: current ? { ...current, certificates } : null };
    });
  }

  ctReport(target, id, now = Date.now()) {
    const source = this.state(target, now).find(item => item.id === id && item.ct);
    assert.ok(source, 'Choose a certificate transparency source');
    const paths = source.paths.map(({ workflow, version, path, owner, knownFingerprints }) =>
      ({ workflow, version, path, owner: owner.id, knownFingerprints }));
    const payload = { schemaVersion: 1, kind: 'certificate-transparency-report', targetSha256: this.scope(target),
      source: id, revision: source.revision, policy: source.ct, at: new Date(now).toISOString(),
      observedAt: source.inventory?.observedAt ?? null, complete: source.inventory?.complete ?? false, error: Boolean(source.error),
      intervalMinutes: source.intervalMinutes, coverage: source.coverage, paths, issuances: source.inventory?.issuances ?? [] };
    return { evidence: seal(payload, this.trust.scope(target).privateKey) };
  }

  googleCaReport(target, id, now = Date.now()) {
    const source = this.state(target, now).find(item => item.id === id && item.kind === 'google-ca');
    assert.ok(source, 'Choose an enrolled Google CA Service pool');
    const { project, location, pool } = source.gcp;
    const certificates = (source.inventory?.certificates ?? []).map(item => ({
      resource: item.externalId, fingerprint: item.fingerprint, status: item.providerStatus, reason: item.reason, revokedAt: item.revokedAt,
      paths: item.paths.filter(path => path.owner?.id).map(path => ({
        workflow: path.workflow, owner: path.owner.id, path: path.path, vantage: path.vantage ?? null,
      })),
    }));
    const payload = { schemaVersion: 1, kind: 'google-ca-report', targetSha256: this.scope(target), source: id, revision: source.revision,
      pool: { project, location, pool }, at: new Date(now).toISOString(), observedAt: source.inventory?.observedAt ?? null,
      intervalMinutes: source.intervalMinutes, complete: source.inventory?.complete ?? false,
      error: Boolean(source.error), coverage: source.coverage, certificates };
    return { evidence: seal(payload, this.trust.scope(target).privateKey) };
  }

  #notifyCt(target, provider, at, prior) {
    const source = this.state(target, at).find(item => item.id === provider.id);
    const groups = Map.groupBy(source.paths, row => row.workflow);
    const signals = source.coverage === 'current' || source.coverage === 'partial' ?
      source.inventory.issuances.filter(row => row.finding.status === 'unexpected-issuance' && Date.parse(row.expiresAt) > at)
        .map(row => ({ signal: row.finding.observed ? 'unexpected-issuance-observed' : 'unexpected-issuance', key: row.issuance, fingerprint: row.fingerprint })) : [];
    if (source.error && !prior?.error && prior?.inventory) signals.push({ signal: 'coverage-lost', key: prior.checkedAt });
    if (!source.error && prior?.error && source.inventory) signals.push({ signal: 'coverage-restored', key: prior.checkedAt });
    const scope = this.scope(target);
    const insert = this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
    for (const [workflow, paths] of groups) {
      const recipients = [...new Set(paths.map(item => item.owner.id))].sort();
      for (const { signal, key, fingerprint } of signals) {
        const id = hash({ scope, source: source.id, domain: source.ct.domain, workflow, signal, key, recipients });
        const detail = fingerprint ? 'CT entry ' + fingerprint.slice(0, 12) + ' for ' + source.ct.domain : 'CT Search coverage for ' + source.ct.domain;
        const message = { id, kind: 'certificate-transparency-' + signal, target, workflow, name: paths[0].name, recipients,
          at: new Date(at).toISOString(), ...(fingerprint && { fingerprint }),
          findings: paths.map(path => ({ from: path.from, to: path.to, status: signal, detail, supportGroup: path.owner })) };
        insert.run(id, scope, at, JSON.stringify(message));
      }
    }
  }

  notify(target, id, at, retirement = null) {
    const source = this.state(target, at).find(candidate => candidate.id === id);
    if (!source?.inventory || !['current', 'partial'].includes(source.coverage)) return;
    const insert = this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
    const scope = this.scope(target);
    const replacementPaths = retirement ? this.readTopology(target).certificates.find(item => item.sha256 === retirement.replacementFingerprint)?.paths ?? [] : [];
    for (const certificate of source.inventory.certificates) {
      const signal = ['compromise-reported', 'revoked', 'key-vault-certificate-disabled', 'expired', 'acm-renewal-failed',
        'acm-replaced-leaf-observed', 'key-vault-prior-leaf-observed', 'renewal-window']
        .find(value => certificate.findings.includes(value));
      const failedRequest = certificate.azureOperation?.status === 'failed' ? certificate.azureOperation.requestId : null;
      if ((!signal && !failedRequest) || certificate.azureUnverified) continue;
      const byWorkflow = new Map();
      const pathsForNotification = retirement?.fingerprint === certificate.fingerprint ?
        replacementPaths.filter(path => retirement.impact.some(row => row.workflow === path.workflow && row.path === path.path &&
          row.vantage === (path.vantage ?? null))) : [];
      for (const path of [...certificate.paths, ...pathsForNotification]) {
        if (!path.owner?.id || path.source === 'last-observed-before-rejection' || path.status === 'unverified') continue;
        if (!byWorkflow.has(path.workflow)) byWorkflow.set(path.workflow, []);
        const paths = byWorkflow.get(path.workflow);
        if (!paths.some(row => row.path === path.path && row.vantage === path.vantage)) paths.push(path);
      }
      for (const [workflow, paths] of byWorkflow) {
        const recipients = [...new Set(paths.map(path => path.owner.id))].sort();
        const signals = [signal, failedRequest && 'key-vault-issuance-failed'].filter(Boolean);
        for (const kind of signals) {
          const eventId = hash({ scope, provider: id, fingerprint: certificate.fingerprint, workflow, signal: kind, recipients,
            ...(kind === 'key-vault-issuance-failed' && { request: failedRequest }) });
          const message = { id: eventId, kind: 'issuer-certificate-' + kind, target, name: workflow, workflow,
            at: new Date(at).toISOString(), fingerprint: certificate.fingerprint, issuerSource: source.label, recipients,
            findings: paths.map(path => ({ from: path.connection.from, to: path.connection.to, status: kind,
              detail: source.label + ' · ' + certificate.fingerprint.slice(0, 12) + '…', supportGroup: path.owner })) };
          insert.run(eventId, scope, at, JSON.stringify(message));
        }
      }
    }
  }

  async refresh(target, id, fetcher = fetch) {
    const key = this.scope(target) + ':' + id;
    if (this.running.has(key)) return this.running.get(key);
    const provider = this.providers(target).find(row => row.id === id);
    assert.ok(provider, 'Unknown issuer connection');
    assert.notEqual(provider.config.kind, 'adcs', 'Run the Windows AD CS collector to refresh this source');
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    const prior = provider.config.ct ? this.snapshots(target).find(source => source.id === id) : null;
    const run = (async () => {
      let result;
      let error;
      try {
        const previous = ['aws-acm', 'azure-key-vault'].includes(provider.config.kind) ?
          this.snapshots(target).find(source => source.id === id)?.inventory : null;
        if (provider.config.ct) {
          assert.ok(this.ctBindings(target).some(row => row.domain === provider.config.ct.domain), 'The CT hostname is outside enrolled workflows');
          result = await readCertificateTransparency(provider.config.ct, this.setup.open(target, provider.secret).token, fetcher, prior.inventory);
        } else if (provider.config.acme) {
          const { acme } = provider.config;
          const token = this.setup.open(target, provider.secret).token;
          const { certificates, skipped } = await inBatches(acme.certificateUrls, async url =>
            certificateMetadata(await readEnrolledAcmeLeaf(acme, token, url, this.setup.allowed, fetcher), {
              externalId: url, providerStatus: 'published',
            }));
          result = { certificates, skipped, complete: skipped === 0 };
        } else if (provider.config.kind === 'aws-acm') {
          result = acmInventory(await this.acm.read(target, provider.config.aws), previous);
        } else result = await readIssuer(provider.config, this.setup.open(target, provider.secret).token, fetcher, previous);
      } catch (cause) {
        error = cause.status ? 'Issuer returned HTTP ' + cause.status + '.' : 'Could not read the issuer inventory. Check its access and scope.';
      }
      if (!this.writable() || !this.providers(target).some(row => row.id === id && row.revision === provider.revision)) return;
      const at = Date.now();
      const persist = () => this.db.prepare('INSERT INTO trust_issuer_snapshots VALUES (?,?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
        ' revision=excluded.revision,checked_at=excluded.checked_at,error=excluded.error,document=' +
        ' CASE WHEN trust_issuer_snapshots.revision=excluded.revision THEN COALESCE(excluded.document,trust_issuer_snapshots.document)' +
        ' ELSE excluded.document END')
        .run(this.scope(target), id, provider.revision, at, error ?? null, result ? JSON.stringify({ ...result, observedAt: new Date(at).toISOString() }) : null);
      if (provider.config.ct) this.trust.transaction(() => {
        persist();
        this.#notifyCt(target, provider, at, prior);
      });
      else {
        persist();
        if (result) this.notify(target, id, at);
      }
    })();
    this.running.set(key, run);
    try {
      return await run;
    } finally {
      this.running.delete(key);
    }
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextTickAt) return;
    this.nextTickAt = now + 5000;
    for (const target of targets) {
      const scope = this.scope(target);
      for (const provider of this.providers(target)) {
        if (provider.config.kind === 'adcs') continue;
        if (this.running.has(scope + ':' + provider.id)) continue;
        const checked = this.db.prepare('SELECT checked_at FROM trust_issuer_snapshots WHERE scope=? AND id=? AND revision=?')
          .get(scope, provider.id, provider.revision);
        if (!checked || now - checked.checked_at >= provider.config.intervalMinutes * 60000) {
          void this.refresh(target, provider.id).catch(() => {});
        }
      }
    }
  }
}
