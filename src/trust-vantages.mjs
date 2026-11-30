import assert from 'node:assert/strict';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { ldapsEndpoint } from './trust-ldaps.mjs';
import { sshEndpoint, sshOperation } from './trust-ssh.mjs';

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
        if (operation === sshOperation) {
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
