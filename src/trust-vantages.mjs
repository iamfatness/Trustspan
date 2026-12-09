import assert from 'node:assert/strict';
import { isIP } from 'node:net';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { ldapsEndpoint } from './trust-ldaps.mjs';
import { sshEndpoint, sshOperation } from './trust-ssh.mjs';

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
  if (!hasHttpsEndpointPin(probe.endpoint) && !hasHttpsEndpointPin(location?.endpoint)) return;
  assert.ok(hasHttpsEndpointPin(location?.endpoint) && location.id === probe.vantage && location.signer === signer,
    'Use the enrolled HTTPS observer and endpoint for the required path');
  validateHttpsEndpointPin(location.endpoint);
  assert.deepEqual(probe.endpoint, location.endpoint, 'Probe must use the enrolled HTTPS endpoint and request target');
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
        const { hostname, port, operation, hostKeySha256, userCaSha256, hostCaSha256 } = item.endpoint;
        if (hasHttpsEndpointPin(item.endpoint)) validateHttpsEndpointPin(item.endpoint);
        else if (operation === sshOperation) {
          assert.deepEqual(item.endpoint, sshEndpoint('ssh://' + hostname + ':' + port, hostKeySha256, userCaSha256, hostCaSha256),
            'Use the exact enrolled SSH endpoint and fingerprints');
        } else assert.deepEqual(item.endpoint, ldapsEndpoint('ldaps://' + hostname + ':' + port), 'Use the exact enrolled LDAPS endpoint');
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

export function summaryState(items) {
  return ['policy-violation', 'broken', 'unverified', 'healthy'].find(value => items.some(item => item.status === value));
}

export function verifiedRetirement(paths, identity) {
  return paths.every(path => pathChecks(path).every(check => check.status === 'healthy' &&
    check.retirement?.identitySha256 === identity && check.retirement.outcome === 'rejected'));
}
