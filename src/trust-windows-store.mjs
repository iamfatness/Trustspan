import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { seal } from './operator-evidence.mjs';
import { requireShape, sha256 } from './release-state.mjs';
import { windowsCollector } from './trust-adcs.mjs';

export const windowsHostname = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export function validateWindowsStores(inventory) {
  requireShape(inventory, ['host', 'stores']);
  assert.match(inventory.host, windowsHostname);
  assert.ok(Array.isArray(inventory.stores) && inventory.stores.length === 2 &&
    new Set(inventory.stores.map(item => item.name)).size === 2, 'Expected My and Root certificate stores');
  for (const store of inventory.stores) {
    requireShape(store, ['name', 'state', 'certificates']);
    assert.ok(['My', 'Root'].includes(store.name) && ['current', 'partial', 'unverified'].includes(store.state), 'Invalid Windows certificate store');
    assert.ok(Array.isArray(store.certificates) && store.certificates.length <= 100 &&
      (store.state !== 'unverified' || store.certificates.length === 0), 'Invalid certificate store coverage');
    const seen = new Set();
    for (const certificate of store.certificates) {
      requireShape(certificate, ['sha256', 'expiresAt']);
      assert.match(certificate.sha256, sha256);
      assert.ok(!seen.has(certificate.sha256), 'Duplicate certificate fingerprint in store');
      seen.add(certificate.sha256);
      assert.ok(Number.isFinite(Date.parse(certificate.expiresAt)) &&
        new Date(certificate.expiresAt).toISOString() === certificate.expiresAt, 'Invalid certificate expiry');
    }
  }
  return inventory;
}

export function signWindowsStores(config, raw, key) {
  requireShape(raw, ['host', 'stores']);
  assert.match(config.targetSha256, sha256);
  assert.match(config.enrollment, sha256);
  assert.match(config.revision, sha256);
  assert.ok(Array.isArray(raw.stores) && raw.stores.length === 2, 'Expected two Windows certificate stores');
  const stores = raw.stores.map(store => {
    requireShape(store, ['name', 'state', 'certificates']);
    assert.ok(Array.isArray(store.certificates) && store.certificates.length <= 100);
    const certificates = new Map();
    for (const encoded of store.certificates) {
      assert.ok(typeof encoded === 'string' && encoded.length <= 65536 && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded),
        'Invalid public certificate data');
      const certificate = new X509Certificate(Buffer.from(encoded, 'base64'));
      const sha256 = certificate.fingerprint256.replaceAll(':', '').toLowerCase();
      certificates.set(sha256, { sha256, expiresAt: certificate.validToDate.toISOString() });
    }
    return { name: store.name, state: store.state, certificates: [...certificates.values()] };
  });
  const inventory = validateWindowsStores({ host: raw.host, stores });
  return seal({ schemaVersion: 1, kind: 'windows-stores', targetSha256: config.targetSha256, enrollment: config.enrollment,
    revision: config.revision, observedAt: new Date().toISOString(), inventory }, key);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  windowsCollector(signWindowsStores, 'windows-observation').catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
