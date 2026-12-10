import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { requireShape, sha256 } from './release-state.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';

const maxMembers = 32;
export const bundleStores = ['static-bundle', 'dynamic-source'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

export function inspectTrustBundle(pem) {
  assert.ok(typeof pem === 'string' && Buffer.byteLength(pem) <= 32 * 1024 && /^[ -~\r\n\t]+$/.test(pem),
    'Upload an ASCII CA certificate bundle of at most 32 KiB');
  const certificates = [...pem.matchAll(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g)];
  assert.ok(certificates.length && certificates.length <= maxMembers, 'Use between 1 and 32 PEM CA certificates');
  let end = 0;
  const members = new Set();
  for (const block of certificates) {
    assert.equal(pem.slice(end, block.index).trim(), '', 'The bundle must contain only CA certificates');
    const certificate = new X509Certificate(block[0]);
    assert.ok(certificate.ca, 'The bundle contains an end-entity certificate');
    members.add(digest(certificate.raw));
    end = block.index + block[0].length;
  }
  assert.equal(pem.slice(end).trim(), '', 'The bundle must contain only CA certificates');
  return { digest: digest(pem), members: [...members].sort() };
}

export function validateTlsAnchorObservation(check) {
  if (check.retirement && Object.hasOwn(check.retirement, 'anchorControl')) {
    assert.ok(check.endpoint && [undefined, 'wsman-identify'].includes(check.endpoint.operation), 'CA retirement controls require HTTPS');
    const { retirement } = check;
    const control = retirement.anchorControl;
    requireShape(control, ['leafSha256', 'endpointSha256', 'candidateAnchorSha256']);
    for (const field of Object.keys(control)) assert.match(control[field], sha256);
    assert.match(retirement.identitySha256, sha256);
    assert.ok(['accepted', 'rejected'].includes(retirement.outcome) && !Object.hasOwn(retirement, 'reason') &&
      control.candidateAnchorSha256 === check.transport?.trustAnchorSha256 &&
      control.candidateAnchorSha256 !== retirement.identitySha256 && control.leafSha256 !== retirement.identitySha256,
    'CA retirement requires distinct current and retired anchors and the authenticated retired leaf');
  }
  if (!check.transport || !Object.hasOwn(check.transport, 'trustAnchorSha256')) return;
  assert.match(check.transport.trustAnchorSha256, sha256);
  assert.match(check.identitySha256, sha256);
  assert.ok(check.trust === 'accepted' && ['TLSv1.2', 'TLSv1.3'].includes(check.transport.protocol) &&
    check.endpoint && [undefined, 'wsman-identify', ldapsOperation].includes(check.endpoint.operation) && !check.ssh,
  'A TLS trust anchor requires an accepted HTTPS observation or LDAPS observation');
}

export function validateBundleMembers(members) {
  assert.ok(Array.isArray(members) && members.length >= 1 && members.length <= maxMembers, 'Invalid certificate bundle membership');
  for (const [index, member] of members.entries()) {
    assert.match(member, sha256);
    if (index) assert.ok(members[index - 1] < member, 'Certificate bundle members must be unique and sorted');
  }
}

export function prepareConsumerBundles(rules, prior) {
  assert.ok(Array.isArray(rules) && rules.length <= 50, 'Enroll up to fifty consumers per workflow');
  return rules.map(rule => {
    assert.ok(rule && typeof rule === 'object' && !Array.isArray(rule), 'Use a consumer enrollment object');
    const { bundlePem, declaredBundle, ...rest } = rule;
    if (bundlePem === undefined && declaredBundle === undefined) return rest;
    assert.ok(bundleStores.includes(rest.store), 'Select a trust bundle store for CA membership');
    assert.ok(bundlePem === undefined || declaredBundle === undefined, 'Supply one trust bundle per consumer declaration');
    if (bundlePem !== undefined) return { ...rest, declaredBundle: inspectTrustBundle(bundlePem) };
    requireShape(declaredBundle, ['digest', 'members']);
    const previous = prior.find(item => item.id === rest.id && item.path === rest.path && item.vantage === rest.vantage);
    assert.deepEqual(declaredBundle, previous?.declaredBundle, 'Upload the exact PEM bytes to register a new trust bundle');
    return { ...rest, declaredBundle: previous.declaredBundle };
  });
}
