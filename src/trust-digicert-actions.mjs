import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { verify } from 'node:crypto';
import { digest } from './operator-evidence.mjs';
import { digiCertRequest, digiId, listDigiReissues } from './trust-issuers.mjs';

const require = createRequire(import.meta.url);
const maximumCrlBytes = 2 * 1024 * 1024;
const approvalStates = ['submitted', 'pending', 'approved', 'rejected'];
const date = value => new Date(value).toISOString();
const id = value => {
  const normalized = String(value ?? '');
  assert.match(normalized, digiId, 'Expected a CertCentral numeric identifier');
  return normalized;
};

export function validateCrlUrl(value, allowed, defaultOrigins = ['https://crl3.digicert.com', 'https://crl4.digicert.com']) {
  const url = new URL(value);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash &&
    (allowed.has(url.origin) || defaultOrigins.includes(url.origin)),
  'Use an allowed HTTPS CRL URL without credentials or redirects');
  assert.match(url.pathname, /^\/[A-Za-z0-9_./-]+\.crl$/i, 'Enter the issuer CRL path');
  return url.href;
}

export async function readDigiOrder(provider, token, orderId, fetcher) {
  const order = await digiCertRequest(provider, token, '/order/certificate/' + id(orderId), fetcher);
  assert.equal(id(order?.id), orderId, 'CertCentral returned another order');
  assert.equal(id(order.container?.id), provider.scope, 'CertCentral order is outside the enrolled division');
  assert.equal(order.product?.type, 'ssl_certificate', 'Managed CertCentral actions require a TLS certificate order');
  assert.ok(order.container?.is_active !== false, 'CertCentral division is inactive');
  return order;
}

export const digiMarker = proposal => 'Trustspan issuer action ' + proposal.id;

export async function eligibleDigiOrder(provider, token, order, proposal, now, fetcher, knownPredecessor) {
  const primary = id(order.certificate?.id);
  assert.equal(order.status, 'issued', 'The CertCentral order must be issued and clear of pending changes');
  assert.ok(!order.requests?.some(request => ['reissue', 'revoke'].includes(request.type) && ['pending', 'submitted'].includes(request.status)),
    'A CertCentral change is already pending on this order');
  if (proposal.replacement) {
    assert.equal(primary, proposal.certificateId, 'The primary certificate changed on this CertCentral order');
    assert.equal(order.order_valid_till, proposal.orderValidThrough, 'The CertCentral order validity changed');
    assert.equal(id(order.certificate?.server_platform?.id), proposal.serverPlatformId, 'The CertCentral server platform changed');
    assert.match(proposal.orderValidThrough, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(Date.parse(proposal.orderValidThrough + 'T23:59:59.999Z') > now, 'The CertCentral order has expired');
  } else if (primary !== proposal.certificateId && !knownPredecessor) {
    const reissues = await listDigiReissues(provider, token, proposal.orderId, fetcher);
    assert.ok(reissues.some(item => String(item.id) === proposal.certificateId), 'The leaf is outside the approved CertCentral order');
  }
}

export async function sendDigiAction(provider, token, proposal, csr, fetcher) {
  if (proposal.action === 'renew') {
    const response = await digiCertRequest(provider, token, '/order/certificate/' + id(proposal.orderId) + '/reissue', fetcher, {
      body: { certificate: { common_name: proposal.replacement.commonName, dns_names: proposal.replacement.dns.filter(name =>
        name !== proposal.replacement.commonName.toLowerCase()), csr: csr.replace(/[\r\n]+/g, ''),
      server_platform: { id: Number(proposal.serverPlatformId) } },
      comments: digiMarker(proposal), skip_approval: false },
    });
    assert.equal(id(response?.id), proposal.orderId);
    assert.equal(response.requests?.length, 1, 'CertCentral did not return one reissue request');
    return id(response.requests[0].id);
  }
  const response = await digiCertRequest(provider, token, '/certificate/' + id(proposal.certificateId) + '/revoke', fetcher, {
    method: 'PUT', body: { comment: digiMarker(proposal), skip_approval: false },
  });
  assert.equal(response?.type, 'revoke', 'CertCentral did not return a revocation request');
  return id(response.id);
}

export async function readDigiRequest(provider, token, order, record, fetcher) {
  const { proposal, dispatchedAt } = record;
  const type = proposal.action === 'renew' ? 'reissue' : 'revoke';
  const matchId = record.providerRequest?.id;
  const tracked = matchId ? null : (order.requests ?? []).filter(request => request.type === type && request.comments === digiMarker(proposal));
  if (!matchId && tracked.length === 0) return null;
  if (!matchId) assert.equal(tracked.length, 1, 'Multiple CertCentral requests match the action');
  const requestId = matchId ?? id(tracked[0].id);
  const request = await digiCertRequest(provider, token, '/request/' + id(requestId), fetcher);
  assert.equal(id(request?.id), requestId);
  assert.equal(id(request.order?.id), proposal.orderId, 'CertCentral request is for another order');
  assert.equal(id(request.order?.container?.id), provider.scope, 'CertCentral request is outside the enrolled division');
  assert.equal(request.type, type, 'CertCentral request type differs from the approved action');
  assert.equal(request.comments, digiMarker(proposal), 'CertCentral request marker does not match the approved action');
  const timestamp = Date.parse(request.date);
  assert.ok(Number.isFinite(timestamp) && timestamp >= Date.parse(dispatchedAt) - 1000 && timestamp <= Date.now() + 5000,
    'CertCentral request timestamp is outside the operation window');
  assert.ok(approvalStates.includes(request.status), 'Unknown CertCentral request state');
  return { id: requestId, status: request.status, type, at: date(timestamp), orderId: proposal.orderId };
}

export async function fetchIssuerCrl(url, fetcher) {
  const response = await fetcher(new URL(url), { headers: { accept: 'application/pkix-crl' }, redirect: 'error', signal: AbortSignal.timeout(12000) });
  assert.ok(response.ok, 'Could not read the configured issuer CRL');
  let length = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    length += chunk.length;
    assert.ok(length <= maximumCrlBytes, 'The issuer CRL exceeded its size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export { fetchIssuerCrl as fetchDigiCrl, issuerCrlEvidence as digiCrlEvidence };

function certificateCrlPoint(original, url, AsnParser, X509Certificate, CRLDistributionPoints) {
  const extension = new X509Certificate(original.raw).getExtension('2.5.29.31');
  assert.ok(extension, 'The predecessor certificate has no CRL distribution point');
  const points = AsnParser.parse(extension.value, CRLDistributionPoints);
  const configuredUrl = new URL(url);
  assert.equal(configuredUrl.protocol, 'https:');
  for (const point of points) {
    if (point.cRLIssuer || point.reasons !== undefined) continue;
    for (const name of point.distributionPoint?.fullName ?? []) {
      const uri = name.uniformResourceIdentifier;
      if (!uri || !URL.canParse(uri)) continue;
      const presented = new URL(uri);
      if (presented.protocol === 'http:' && !presented.port) presented.protocol = 'https:';
      if (!presented.username && !presented.password && presented.href === configuredUrl.href) return uri;
    }
  }
  assert.fail('The allowed HTTPS CRL does not match the predecessor certificate distribution point');
}

export function issuerCrlEvidence(encoded, issuer, original, now, crlUrl) {
  assert.ok(encoded.length > 0 && encoded.length <= maximumCrlBytes, 'Invalid issuer CRL size');
  require('reflect-metadata');
  const { X509Crl, X509Certificate, X509CrlReason } = require('@peculiar/x509');
  const { AsnParser } = require('@peculiar/asn1-schema');
  const { CertificateList, IssuingDistributionPoint, CRLDistributionPoints } = require('@peculiar/asn1-x509');
  const crl = new X509Crl(encoded);
  const parsed = AsnParser.parse(crl.rawData, CertificateList);
  assert.ok(parsed.tbsCertListRaw && parsed.signatureAlgorithm.isEqual(parsed.tbsCertList.signature), 'Inconsistent CRL signature algorithm');
  assert.equal(crl.issuer, new X509Certificate(issuer.raw).subject, 'The CRL is for another issuer');
  assert.ok(crl.thisUpdate.getTime() <= now + 5000 && crl.nextUpdate?.getTime() > now, 'The issuer CRL is outside its validity window');
  assert.equal(crl.getExtension('2.5.29.27'), null, 'Supply a complete issuer CRL');
  const distribution = crl.getExtension('2.5.29.28');
  const boundPoint = crlUrl ? certificateCrlPoint(original, crlUrl, AsnParser, X509Certificate, CRLDistributionPoints) : null;
  if (distribution) {
    const idp = AsnParser.parse(distribution.value, IssuingDistributionPoint);
    assert.ok(!idp.indirectCRL, 'Indirect CRLs require separate issuer binding');
    if (boundPoint) assert.ok(!idp.onlyContainsCACerts && !idp.onlyContainsAttributeCerts && idp.onlySomeReasons === undefined &&
      idp.distributionPoint?.fullName?.some(name => name.uniformResourceIdentifier === boundPoint), 'The CRL partition differs from the certificate distribution point');
  }
  const algorithm = crl.signatureAlgorithm;
  const name = algorithm.name.toUpperCase();
  const hashName = (typeof algorithm.hash === 'string' ? algorithm.hash : algorithm.hash?.name)?.toLowerCase().replace('-', '');
  assert.ok(name === 'ED25519' && issuer.publicKey.asymmetricKeyType === 'ed25519' ||
    ['sha256', 'sha384', 'sha512'].includes(hashName) &&
      (name === 'ECDSA' && issuer.publicKey.asymmetricKeyType === 'ec' || name === 'RSASSA-PKCS1-V1_5' && issuer.publicKey.asymmetricKeyType === 'rsa'),
  'The issuer CRL uses an unsupported signature algorithm');
  const signature = verify(name === 'ED25519' ? null : hashName, Buffer.from(parsed.tbsCertListRaw), issuer.publicKey, Buffer.from(crl.signature));
  assert.ok(signature, 'Issuer CRL signature verification failed');
  const entry = crl.findRevoked(new X509Certificate(original.raw));
  if (!entry || [X509CrlReason.removeFromCRL, X509CrlReason.certificateHold].includes(entry.reason)) return null;
  assert.ok(!entry.extensions.some(item => item.type === '2.5.29.29'), 'CRL entry belongs to another issuer');
  assert.ok(entry.revocationDate.getTime() <= now + 5000, 'CRL revocation time is in the future');
  const revocationReason = entry.reason === X509CrlReason.keyCompromise ? 'key-compromise' :
    entry.reason === X509CrlReason.cACompromise ? 'ca-compromise' : null;
  return { crlPem: crl.toString('pem'), crlSha256: digest(Buffer.from(crl.rawData)), revokedAt: entry.revocationDate.toISOString(), revocationReason,
    ...(crlUrl && { revocationCode: entry.reason === X509CrlReason.keyCompromise ? 'KEY_COMPROMISE' :
      entry.reason === X509CrlReason.superseded ? 'SUPERSEDED' : entry.reason === X509CrlReason.cessationOfOperation ? 'CESSATION_OF_OPERATION' : null }) };
}
