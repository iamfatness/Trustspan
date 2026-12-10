import assert from 'node:assert/strict';
import { isIP } from 'node:net';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { ldapsOperation, validateLdapsEndpoint } from './trust-ldaps.mjs';
import { sshOperation, validateSshEndpointPin } from './trust-ssh.mjs';
import { matchesDnsPolicy } from './trust-dns.mjs';

export function httpsProbeUrl(value) {
  const url = new URL(value);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Use a configured HTTPS endpoint');
  return url;
}

export function httpsProbeAuthority(url) {
  const port = Number(url.port || '443');
  assert.ok(port > 0, 'Use a configured HTTPS port');
  return { hostname: url.hostname.replace(/^\[|\]$/g, ''), port };
}

export const hasHttpsEndpointPin = endpoint => Boolean(endpoint && Object.hasOwn(endpoint, 'requestTargetSha256'));

export function validateHttpsEndpointPin(endpoint) {
  const wsman = Object.hasOwn(endpoint, 'operation');
  requireShape(endpoint, ['hostname', 'port', 'requestTargetSha256', ...(wsman ? ['operation'] : [])]);
  assert.ok(!wsman || endpoint.operation === 'wsman-identify', 'Choose an HTTPS probe operation for the endpoint pin');
  assert.ok(typeof endpoint.hostname === 'string' && endpoint.hostname.length <= 253 &&
    endpoint.hostname === endpoint.hostname.toLowerCase() &&
    (isIP(endpoint.hostname) || /^[a-z0-9][a-z0-9.-]*$/.test(endpoint.hostname)) &&
    Number.isInteger(endpoint.port) && endpoint.port > 0 && endpoint.port <= 65535, 'Invalid HTTPS endpoint authority');
  assert.match(endpoint.requestTargetSha256, sha256, 'Pin the HTTPS request target digest');
}

export function verifyHttpsEndpointPin(probe, signer, location) {
  if (Object.hasOwn(probe.transport ?? {}, 'publicKeySha256')) {
    assert.ok(hasHttpsEndpointPin(probe.endpoint) && sha256.test(probe.identitySha256) &&
      ['accepted', 'disallowed'].includes(probe.trust), 'Peer public-key evidence requires a completed HTTPS check of the enrolled endpoint');
    assert.match(probe.transport.publicKeySha256, sha256, 'Invalid peer public-key digest');
  }
  if (!hasHttpsEndpointPin(probe.endpoint) && !hasHttpsEndpointPin(location?.endpoint)) return;
  assert.ok(hasHttpsEndpointPin(location?.endpoint) && location.id === probe.vantage && location.signer === signer,
    'Use the enrolled HTTPS observer and endpoint for the required path');
  validateHttpsEndpointPin(location.endpoint);
  assert.deepEqual(probe.endpoint, location.endpoint, 'Probe must use the enrolled HTTPS endpoint and request target');
}

export function verifyLdapsAnchorEnrollment(probe, signer, location) {
  if (probe.endpoint?.operation !== ldapsOperation || !probe.transport?.trustAnchorSha256) return;
  assert.ok(location?.endpoint?.operation === ldapsOperation && location.id === probe.vantage && location.signer === signer,
    'Use the enrolled LDAPS observer and endpoint for TLS anchor evidence');
  validateLdapsEndpoint(location.endpoint);
  assert.deepEqual(probe.endpoint, location.endpoint, 'Probe must use the enrolled LDAPS endpoint');
}

export function validateVantages(value, paths, evidenceKeys) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), 'Set locations by required path');
  const known = new Set(paths.map(path => path.id));
  const enrolled = new Set(evidenceKeys.map(evidenceKeyId));
  const locationKeys = new Map();
  const keyLocations = new Map();
  return Object.fromEntries(Object.entries(value).map(([path, locations]) => {
    assert.ok(known.has(path), 'Observer location is outside required paths');
    assert.ok(Array.isArray(locations) && locations.length >= 1 && locations.length <= 12, 'Enter one to twelve observer locations per path');
    const seen = new Set();
    for (const item of locations) {
      requireShape(item, ['id', 'signer', ...(Object.hasOwn(item, 'endpoint') ? ['endpoint'] : [])]);
      if (Object.hasOwn(item, 'endpoint')) {
        if (hasHttpsEndpointPin(item.endpoint)) validateHttpsEndpointPin(item.endpoint);
        else if (item.endpoint.operation === sshOperation) validateSshEndpointPin(item.endpoint);
        else validateLdapsEndpoint(item.endpoint);
      }
      assert.match(item.id, identifier, 'Use a lowercase observer location identifier');
      assert.match(item.signer, sha256, 'Pin the observer signing key digest');
      assert.ok(enrolled.has(item.signer), 'Observer key is outside target enrollment');
      assert.ok(!seen.has(item.id), 'Observer locations on a path must be distinct');
      assert.ok(!locationKeys.has(item.id) || locationKeys.get(item.id) === item.signer, 'Use the same key for a location across this workflow');
      assert.ok(!keyLocations.has(item.signer) || keyLocations.get(item.signer) === item.id, 'Use different observer keys for different locations');
      seen.add(item.id);
      locationKeys.set(item.id, item.signer);
      keyLocations.set(item.signer, item.id);
    }
    assert.ok(locations.every(item => hash(item.endpoint ?? null) === hash(locations[0].endpoint ?? null)),
      'Use the same endpoint for every observer on this path');
    return [path, [...locations].sort((a, b) => a.id.localeCompare(b.id))];
  }));
}

export function checkStream(policy, lane, location) {
  return hash({ policy, lane, ...(location && { location }) });
}

export function pathChecks(item) {
  return item.locations ?? [item];
}

export function workflowProbeState(probe, now, maxAgeSeconds, dnsEnrollment) {
  if (!probe || now - Date.parse(probe.observedAt) >= maxAgeSeconds * 1000) return 'unverified';
  if (dnsEnrollment && !matchesDnsPolicy(dnsEnrollment, probe)) return 'unverified';
  if (probe.trust === 'disallowed' || probe.retirement?.outcome === 'accepted' || probe.dns?.status === 'mismatch') return 'policy-violation';
  if (probe.trust === 'rejected' || probe.operation === 'failed' || probe.dns?.status === 'missing') return 'broken';
  return probe.trust === 'accepted' && probe.operation === 'passed' ? 'healthy' : 'unverified';
}

export function summaryState(items) {
  return ['policy-violation', 'broken', 'unverified', 'healthy'].find(value => items.some(item => item.status === value));
}

export function matchesRetiredCaControl(observed, approved) {
  return Boolean(observed && approved && observed.endpointSha256 === approved.endpointSha256 && observed.leafSha256 === approved.leafSha256);
}

const retirementPair = (path, observer) => JSON.stringify([path, observer ?? null]);

export function validateRetiredCaControls(controls, identity) {
  assert.match(identity, sha256, 'Specify the retired CA fingerprint');
  assert.ok(Array.isArray(controls) && controls.length > 0 && controls.length <= 1200, 'Approve bounded CA controls for the required observers');
  const result = new Map();
  for (const control of controls) {
    requireShape(control, ['path', 'observer', 'endpointSha256', 'leafSha256']);
    for (const field of ['path', 'endpointSha256', 'leafSha256']) assert.match(control[field], sha256);
    if (control.observer !== null) assert.match(control.observer, identifier);
    assert.notEqual(control.leafSha256, identity, 'Approve the served leaf for the retired CA control');
    const key = retirementPair(control.path, control.observer);
    assert.ok(!result.has(key), 'Approve one CA control per required path and observer');
    result.set(key, control);
  }
  return result;
}

export function verifiedPathRetirement(check, identity, approvedCaControl) {
  const retirement = check.retirement;
  return check.status === 'healthy' && retirement?.identitySha256 === identity && retirement.outcome === 'rejected' &&
    (approvedCaControl ? matchesRetiredCaControl(retirement.anchorControl, approvedCaControl) : !retirement.anchorControl);
}

export function verifiedRetirement(paths, identity, retiredCaControls) {
  const controls = retiredCaControls && validateRetiredCaControls(retiredCaControls, identity);
  const pairs = paths.flatMap(item => pathChecks(item).map(check => [item.path.id, check]));
  return (!controls || controls.size === pairs.length) && pairs.every(([path, check]) => {
    const approved = controls?.get(retirementPair(path, check.vantage));
    return (!controls || approved) && verifiedPathRetirement(check, identity, approved);
  });
}
