import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';
import { seal } from './operator-evidence.mjs';
import { requireShape, sha256 } from './release-state.mjs';
import { windowsCollector } from './trust-adcs.mjs';

export const windowsHostname = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
export const windowsListenerKinds = ['iis', 'winrm', 'ldaps'];
const listenerKinds = inventory => windowsListenerKinds.filter(kind => Object.hasOwn(inventory, kind));
const time = value => Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

function certificate(encoded) {
  assert.ok(typeof encoded === 'string' && encoded.length <= 65536 && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded), 'Invalid public certificate data');
  const leaf = new X509Certificate(Buffer.from(encoded, 'base64'));
  return { sha256: leaf.fingerprint256.replaceAll(':', '').toLowerCase(), expiresAt: leaf.validToDate.toISOString() };
}

function validateListeners(listeners, kind, host) {
  requireShape(listeners, ['state', 'bindings']);
  assert.ok(['current', 'partial', 'unverified', 'unavailable'].includes(listeners.state));
  assert.ok(Array.isArray(listeners.bindings) && listeners.bindings.length <= 64 &&
    (['current', 'partial'].includes(listeners.state) || listeners.bindings.length === 0), 'Invalid Windows listener coverage');
  const seen = new Set();
  for (const row of listeners.bindings) {
    requireShape(row, listenerFields(kind));
    assert.ok(typeof row.site === 'string' && row.site.trim().length && /^[^\p{Cc}]{1,160}$/u.test(row.site), 'Invalid listener name');
    assert.ok(row.ip === '*' || isIP(row.ip) && !row.ip.includes('%'), 'Invalid listener address');
    assert.ok(Number.isInteger(row.port) && row.port >= 1 && row.port <= 65535, 'Invalid listener port');
    if (row.hostname !== '') assert.match(row.hostname, windowsHostname);
    assert.ok(['ip', 'sni', 'central'].includes(row.mode), 'Invalid IIS certificate source');
    assert.ok(row.store === null || typeof row.store === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(row.store));
    assert.ok(row.mode !== 'central' || row.configured === null, 'Central Certificate Store bindings cannot assert a local certificate hash');
    if (kind === 'winrm') {
      assert.ok(row.site === 'WinRM HTTPS' && row.mode === 'ip' && row.store === 'My' && typeof row.enabled === 'boolean',
        'Invalid WinRM HTTPS listener');
      assert.ok(row.local === null ? row.probeAddress === null : row.enabled && typeof row.probeAddress === 'string' &&
        isIP(row.probeAddress) && !row.probeAddress.includes('%') && (row.ip === '*' || row.ip === row.probeAddress),
      'WinRM TLS evidence must match an enabled listener address');
    }
    if (kind === 'ldaps') {
      assert.ok(host.includes('.') && row.hostname === host && row.mode === 'ip' && row.ip === '*' &&
        row.configured === null && row.store === null &&
        (row.port === 636 && row.site === 'AD DS LDAPS' || row.port === 3269 && row.site === 'AD DS Global Catalog'),
      'Expected a local AD DS TLS endpoint for the enrolled domain controller');
      assert.ok(row.local === null ? row.probeAddress === null : ['127.0.0.1', '::1'].includes(row.probeAddress),
        'AD DS certificate evidence requires a loopback observation');
    }
    for (const leaf of [row.configured, row.local]) if (leaf !== null) {
      requireShape(leaf, ['sha256', 'expiresAt']);
      assert.match(leaf.sha256, sha256);
      assert.ok(time(leaf.expiresAt));
    }
    const id = JSON.stringify([row.site, row.ip, row.port, row.hostname]);
    assert.ok(!seen.has(id), 'Duplicate Windows TLS listener');
    seen.add(id);
  }
  if (kind === 'ldaps' && ['current', 'partial'].includes(listeners.state)) {
    assert.equal(listeners.bindings.length, 2, 'Expected LDAPS and Global Catalog coverage entries');
    assert.ok(listeners.state !== 'current' || listeners.bindings.every(row => row.local), 'Current AD DS coverage requires both TLS observations');
  }
}

const listenerFields = kind => ['site', 'ip', 'port', 'hostname', 'mode', 'store', 'configured', 'local',
  ...(kind === 'winrm' ? ['enabled'] : []), ...(['winrm', 'ldaps'].includes(kind) ? ['probeAddress'] : [])];
const storeNames = inventory => ['My', 'Root', ...(Object.hasOwn(inventory, 'ldaps') ? ['NTDS-My'] : [])];

export function validateWindowsStores(inventory) {
  requireShape(inventory, ['host', 'stores', ...listenerKinds(inventory)]);
  assert.match(inventory.host, windowsHostname);
  const names = storeNames(inventory);
  assert.ok(Array.isArray(inventory.stores) && inventory.stores.length === names.length &&
    new Set(inventory.stores.map(item => item.name)).size === names.length, 'Expected My and Root plus NTDS My when collecting AD DS');
  for (const store of inventory.stores) {
    requireShape(store, ['name', 'state', 'certificates']);
    assert.ok(names.includes(store.name) && ['current', 'partial', 'unverified'].includes(store.state), 'Invalid Windows certificate store');
    assert.ok(Array.isArray(store.certificates) && store.certificates.length <= 100 &&
      (store.state !== 'unverified' || store.certificates.length === 0), 'Invalid certificate store coverage');
    const seen = new Set();
    for (const certificate of store.certificates) {
      requireShape(certificate, ['sha256', 'expiresAt']);
      assert.match(certificate.sha256, sha256);
      assert.ok(!seen.has(certificate.sha256), 'Duplicate certificate fingerprint in store');
      seen.add(certificate.sha256);
      assert.ok(time(certificate.expiresAt), 'Invalid certificate expiry');
    }
  }
  for (const kind of listenerKinds(inventory)) validateListeners(inventory[kind], kind, inventory.host);
  return inventory;
}

export function signWindowsStores(config, raw, key) {
  requireShape(raw, ['host', 'stores', ...listenerKinds(raw)]);
  assert.match(config.targetSha256, sha256);
  assert.match(config.enrollment, sha256);
  assert.match(config.revision, sha256);
  assert.ok(Array.isArray(raw.stores) && raw.stores.length === storeNames(raw).length, 'Unexpected Windows certificate stores');
  const stores = raw.stores.map(store => {
    requireShape(store, ['name', 'state', 'certificates']);
    assert.ok(Array.isArray(store.certificates) && store.certificates.length <= 100);
    const certificates = new Map();
    for (const encoded of store.certificates) {
      const leaf = certificate(encoded);
      certificates.set(leaf.sha256, leaf);
    }
    return { name: store.name, state: store.state, certificates: [...certificates.values()] };
  });
  const listeners = Object.fromEntries(listenerKinds(raw).map(kind => {
    requireShape(raw[kind], ['state', 'bindings']);
    const { state, bindings } = raw[kind];
    assert.ok(Array.isArray(bindings) && bindings.length <= 64);
    return [kind, { state, bindings: bindings.map(row => {
      requireShape(row, listenerFields(kind));
      return { ...row, configured: row.configured === null ? null : certificate(row.configured),
        local: row.local === null ? null : certificate(row.local) };
    }) }];
  }));
  const inventory = validateWindowsStores({ host: raw.host, stores, ...listeners });
  return seal({ schemaVersion: 1, kind: 'windows-stores', targetSha256: config.targetSha256, enrollment: config.enrollment,
    revision: config.revision, observedAt: new Date().toISOString(), inventory }, key);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  windowsCollector(signWindowsStores, 'windows-observation').catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
