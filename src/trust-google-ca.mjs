import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import { identifier, requireShape, sha256 } from './release-state.mjs';

export const googleCaOrigin = 'https://privateca.googleapis.com';
export const googleTokenUrl = 'https://oauth2.googleapis.com/token';
const projectId = /^(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[1-9][0-9]{0,19})$/;
const locationId = /^[a-z][a-z0-9-]{0,62}$/;
const resourceId = /^[A-Za-z0-9_-]{1,63}$/;
const serviceAccountEmail = /^[a-z0-9][a-z0-9._-]{0,126}@[a-z0-9][a-z0-9-]{1,62}\.iam\.gserviceaccount\.com$/;
const timestamp = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/;
const revocationReasons = { KEY_COMPROMISE: 'key-compromise', CA_COMPROMISE: 'ca-compromise' };

export function googleCaPolicy(input) {
  requireShape(input, ['project', 'location', 'pool', 'serviceAccount']);
  googleCaParent(input);
  assert.match(input.serviceAccount, serviceAccountEmail, 'Enter a valid Google service account email');
  return { ...input };
}

export function googleCaKey(account, value) {
  assert.ok(typeof value === 'string' && value.length > 0 && value.length <= 16384, 'Supply a Google service account JSON key');
  let document;
  try { document = JSON.parse(value); }
  catch { assert.fail('The Google service account key is not valid JSON'); }
  assert.ok(document?.type === 'service_account' && document.client_email === account &&
    document.token_uri === googleTokenUrl && typeof document.private_key === 'string',
  'The key must belong to the enrolled Google service account and use the Google token endpoint');
  assert.match(document.private_key_id, /^[a-f0-9]{40}$/i, 'Google service account key ID is invalid');
  let key;
  try { key = createPrivateKey(document.private_key); }
  catch { assert.fail('The Google service account private key is invalid'); }
  assert.ok(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048,
    'Google OAuth requires an RSA private key of at least 2048 bits');
  return { key, kid: document.private_key_id };
}

export function googleTokenRequest(account, secret, now = Date.now()) {
  const { key, kid } = googleCaKey(account, secret);
  const base64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const iat = Math.floor(now / 1000);
  const input = base64({ alg: 'RS256', typ: 'JWT', kid }) + '.' + base64({ iss: account, aud: googleTokenUrl,
    scope: 'https://www.googleapis.com/auth/cloud-platform', iat, exp: iat + 300 });
  return new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion: input + '.' + sign('RSA-SHA256', Buffer.from(input), key).toString('base64url') });
}

export function googleCaParent(config) {
  for (const [field, pattern] of Object.entries({ project: projectId, location: locationId, pool: resourceId })) {
    assert.match(config[field], pattern, 'Enter a valid Google CA Service ' + field);
  }
  return 'projects/' + config.project + '/locations/' + config.location + '/caPools/' + config.pool;
}

export function googleCaRecord(parent, certificate) {
  assert.ok(googleCaCertificateName(parent, certificate?.name),
    'Google CA Service returned a certificate outside the enrolled CA pool');
  assert.ok(googleCaAuthorityName(parent, certificate.issuerCertificateAuthority),
    'Google CA Service returned an issuer outside the enrolled CA pool');
  assert.ok(typeof certificate.pemCertificate === 'string' && certificate.pemCertificate.startsWith('-----BEGIN CERTIFICATE-----'),
    'Google CA Service did not return a public leaf');
  const revocation = certificate.revocationDetails;
  if (revocation !== undefined) assert.ok(revocation && typeof revocation.revocationState === 'string' &&
    /^[A-Z_]{1,50}$/.test(revocation.revocationState) && timestamp.test(revocation.revocationTime) &&
    Number.isFinite(Date.parse(revocation.revocationTime)), 'Google CA Service returned incomplete revocation details');
  return { externalId: certificate.name, issuerResource: certificate.issuerCertificateAuthority,
    providerStatus: revocation ? 'revoked' : 'issued', reason: revocation ? (revocationReasons[revocation.revocationState] ?? null) : null,
    revocationCode: revocation?.revocationState ?? null,
    revokedAt: revocation ? new Date(revocation.revocationTime).toISOString() : null };
}

export function googleCaCertificateName(parent, name) {
  const prefix = parent + '/certificates/';
  return typeof name === 'string' && name.startsWith(prefix) && resourceId.test(name.slice(prefix.length));
}

export function googleCaAuthorityName(parent, name) {
  const prefix = parent + '/certificateAuthorities/';
  return typeof name === 'string' && name.startsWith(prefix) && resourceId.test(name.slice(prefix.length));
}

export function googleCaTemplateName(config, value) {
  const prefix = 'projects/' + config.project + '/locations/' + config.location + '/certificateTemplates/';
  return typeof value === 'string' && value.startsWith(prefix) && resourceId.test(value.slice(prefix.length));
}

export function googleCaCreateRequest(config, proposal, csr) {
  const parent = googleCaParent(config);
  assert.ok(googleCaAuthorityName(parent, proposal.issuerResource) && googleCaCertificateName(parent, proposal.replacementId),
    'Google CA issuance is outside the approved CA pool');
  assert.ok(Number.isSafeInteger(proposal.ttlHours) && proposal.ttlHours >= 24 && proposal.ttlHours <= 2160);
  if (proposal.template !== null) assert.ok(googleCaTemplateName(config, proposal.template), 'Use a template in the enrolled project and location');
  const params = new URLSearchParams({ certificateId: proposal.replacementId.split('/').at(-1), requestId: proposal.requestId,
    issuingCertificateAuthorityId: proposal.issuerResource.split('/').at(-1) });
  return { path: '/v1/' + parent + '/certificates?' + params, body: { pemCsr: csr, lifetime: String(proposal.ttlHours * 3600) + 's',
    ...(proposal.template && { certificateTemplate: proposal.template }) } };
}

export function verifyGoogleCaReport(report, scope) {
  assert.equal(report.targetSha256, scope.selected.targetSha256);
  assert.match(report.source, identifier);
  assert.match(report.revision, sha256);
  requireShape(report.pool, ['project', 'location', 'pool']);
  const parent = googleCaParent(report.pool);
  assert.ok(Number.isSafeInteger(report.intervalMinutes) && report.intervalMinutes >= 5 && report.intervalMinutes <= 1440);
  assert.ok(typeof report.complete === 'boolean' && typeof report.error === 'boolean' && Array.isArray(report.certificates));
  const asOf = Date.parse(report.at);
  const checked = Date.parse(report.observedAt);
  assert.ok(report.observedAt === null || (Number.isFinite(checked) && checked <= asOf));
  const coverage = report.observedAt === null ? 'unverified' : report.error || asOf - checked > report.intervalMinutes * 120000 ?
    'stale' : report.complete ? 'current' : 'partial';
  assert.equal(report.coverage, coverage);
  assert.ok(report.certificates.length <= (report.observedAt ? 500 : 0));
  for (const item of report.certificates) {
    assert.ok(googleCaCertificateName(parent, item.resource));
    assert.match(item.fingerprint, sha256);
    assert.ok(['issued', 'revoked'].includes(item.status));
    assert.ok(item.status === 'revoked' ? Number.isFinite(Date.parse(item.revokedAt)) && item.revokedAt <= report.at : item.revokedAt === null);
    assert.ok(item.reason === null || (item.status === 'revoked' && Object.values(revocationReasons).includes(item.reason)));
    assert.ok(Array.isArray(item.paths));
    for (const path of item.paths) {
      assert.match(path.workflow, identifier);
      assert.match(path.owner, identifier);
      assert.match(path.path, sha256);
    }
  }
  return { kind: report.kind, source: report.source, coverage, certificates: report.certificates.length,
    revoked: report.certificates.filter(item => item.status === 'revoked').length, at: report.at };
}
