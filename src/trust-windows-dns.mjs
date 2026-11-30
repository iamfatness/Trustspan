import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { windowsCollector } from './trust-adcs.mjs';
import { normalizeCloudflareDnsValue, providerName } from './trust-cloudflare-dns.mjs';
import { windowsHostname } from './trust-windows-store.mjs';

export const windowsDnsZoneId = /^windows-dns-[a-f0-9]{64}$/;
const dnsScope = /^[a-z0-9_.-]{1,80}$/;
const stateNames = ['current', 'partial', 'unverified'];

export function windowsDnsChangeScope(proposal) {
  const { domain, server, scope, signer, inventorySigner } = proposal.windows;
  assert.match(inventorySigner, sha256);
  assert.notEqual(signer, inventorySigner, 'Windows DNS inventory and action runner must use separate keys');
  windowsDnsConfig({ domain, server, signer, autoDiscover: false });
  const zone = windowsDnsZone({ domain, server }, { name: proposal.zoneName, scope });
  assert.equal(zone.id, proposal.zone, 'Windows DNS zone scope differs from the reviewed server');
  assert.ok(proposal.visibility === 'private' && ['A', 'AAAA'].includes(proposal.type) &&
    providerName(proposal.name) === proposal.name && (proposal.name === zone.name || proposal.name.endsWith('.' + zone.name)),
  'Choose a static address record in the enrolled Windows DNS scope');
  assert.equal(proposal.before.length, 1, 'Windows DNS changes require a single static address record');
  assert.equal(proposal.after.length, 1, 'Windows DNS changes must leave one static address record');
  for (const row of [...proposal.before, ...proposal.after]) {
    assert.ok(row.type === proposal.type && row.name === proposal.name && row.proxied === false &&
      normalizeCloudflareDnsValue(row.type, row.content) === row.content && Number.isSafeInteger(row.ttl) &&
      row.ttl >= 0 && row.ttl <= 0x7fffffff, 'Invalid Windows DNS address change');
  }
  assert.equal(proposal.before[0].static, true, 'Windows DNS must report the original record as static');
  return zone;
}

export function windowsDnsReadback(proposal, data) {
  const zone = windowsDnsChangeScope(proposal);
  if (data === null) return null;
  requireShape(data, ['server', 'domain', 'zoneName', 'scope', 'rows']);
  assert.ok(data.server === proposal.windows.server && data.domain === proposal.windows.domain &&
    data.zoneName === zone.name && data.scope === zone.scope && Array.isArray(data.rows) && data.rows.length <= 32,
  'Windows DNS read-back is outside the approved server or zone scope');
  return data.rows.map(input => {
    requireShape(input, ['content', 'ttl', 'static']);
    assert.ok(Number.isSafeInteger(input.ttl) && input.ttl >= 0 && input.ttl <= 0x7fffffff && typeof input.static === 'boolean');
    const content = normalizeCloudflareDnsValue(proposal.type, input.content);
    return { id: hash({ name: proposal.name, type: proposal.type, content }), name: proposal.name, type: proposal.type,
      content, ttl: input.ttl, static: input.static, proxied: false };
  });
}

export function windowsDnsConfig(input) {
  requireShape(input, ['domain', 'server', 'signer', 'autoDiscover']);
  assert.match(input.domain, windowsHostname, 'Enter the Active Directory DNS domain');
  assert.ok(input.domain.includes('.'), 'Enter the complete Active Directory DNS domain');
  assert.match(input.server, windowsHostname, 'Enter the Windows DNS server hostname');
  assert.ok(input.server.endsWith('.' + input.domain), 'The DNS server must be inside the enrolled domain');
  assert.match(input.signer, sha256, 'Choose the signing key enrolled for Windows DNS');
  assert.equal(typeof input.autoDiscover, 'boolean');
  return input;
}

export function windowsDnsZone(config, input) {
  requireShape(input, ['name', 'scope']);
  const name = providerName(input.name);
  assert.ok(name === config.domain || name.endsWith('.' + config.domain), 'The DNS zone must be inside the enrolled domain');
  if (input.scope !== null) assert.match(input.scope, dnsScope, 'Enter a Windows DNS zone scope');
  const identity = { name, scope: input.scope === name ? null : input.scope };
  return { id: 'windows-dns-' + hash({ server: config.server, ...identity }), ...identity, visibility: 'private' };
}

export function windowsDnsInventory(config, inventory) {
  requireShape(inventory, ['domain', 'server', 'state', 'zones']);
  assert.equal(inventory.domain, config.domain);
  assert.equal(inventory.server, config.server);
  assert.ok(stateNames.includes(inventory.state) && Array.isArray(inventory.zones) && inventory.zones.length <= 16 &&
    (inventory.state !== 'unverified' || !inventory.zones.length), 'Invalid Windows DNS inventory');
  assert.ok(Buffer.byteLength(JSON.stringify(inventory)) <= 350_000, 'Windows DNS inventory exceeds the signing limit');
  const selected = new Set();
  let count = 0;
  const zones = inventory.zones.map(row => {
    requireShape(row, ['name', 'scope', 'state', 'adIntegrated', 'signed', 'records']);
    const identity = windowsDnsZone(config, { name: row.name, scope: row.scope });
    assert.ok(!selected.has(identity.id), 'Windows DNS inventory repeats a zone scope');
    selected.add(identity.id);
    assert.ok(stateNames.includes(row.state) && typeof row.adIntegrated === 'boolean' && typeof row.signed === 'boolean' &&
      Array.isArray(row.records) && row.records.length <= 1500 &&
      (row.state !== 'unverified' || !row.records.length), 'Invalid Windows DNS zone or record limits');
    assert.ok((count += row.records.length) <= 1500, 'Windows DNS inventory exceeds the record limit');
    const ids = new Set();
    const records = row.records.map(input => {
      requireShape(input, ['name', 'type', 'value', 'ttl', ...(Object.hasOwn(input, 'static') ? ['static'] : [])]);
      if (Object.hasOwn(input, 'static')) assert.ok(['A', 'AAAA'].includes(input.type) && typeof input.static === 'boolean');
      assert.ok(['A', 'AAAA', 'CNAME', 'NS', 'CAA'].includes(input.type), 'Unexpected Windows DNS record type');
      assert.ok(Number.isSafeInteger(input.ttl) && input.ttl >= 0 && input.ttl <= 0x7fffffff, 'Invalid Windows DNS record TTL');
      const name = providerName(input.name, true);
      assert.ok(name === identity.name || name.endsWith('.' + identity.name), 'Windows DNS record is outside the reported zone');
      const content = ['CNAME', 'NS'].includes(input.type) ? providerName(input.value, false, true) :
        normalizeCloudflareDnsValue(input.type, input.value);
      const id = hash({ name, type: input.type, content });
      assert.ok(!ids.has(id), 'Windows DNS inventory repeats a record');
      ids.add(id);
      return { id, name, type: input.type, ttl: input.ttl, content, proxied: false,
        ...(Object.hasOwn(input, 'static') && { static: input.static }) };
    }).sort((a, b) => a.id.localeCompare(b.id));
    const nameservers = records.filter(record => record.name === identity.name && record.type === 'NS').map(record => record.content).sort();
    return { identity, state: row.state, observation: {
      ...identity, status: 'active', recordsComplete: row.state === 'current', partial: row.state === 'partial',
      nameservers, dnssec: { status: row.signed ? 'signed' : 'disabled' }, adIntegrated: row.adIntegrated, records,
    } };
  });
  return { state: inventory.state, zones };
}

export function signWindowsDns(config, inventory, privateKey, now = Date.now()) {
  assert.match(config.targetSha256, sha256);
  assert.match(config.source, identifier);
  assert.match(config.revision, sha256);
  windowsDnsInventory(config, inventory);
  return seal({ schemaVersion: 1, kind: 'windows-dns-inventory', targetSha256: config.targetSha256, source: config.source,
    revision: config.revision, observedAt: new Date(now).toISOString(), inventory }, privateKey);
}

export function verifyWindowsDnsReport(report, scope) {
  requireShape(report, ['schemaVersion', 'kind', 'targetSha256', 'at', 'source', 'revision', 'windows', 'inventory']);
  const { payload, signer } = openSignedEnvelope(report.inventory, 'windows-dns-inventory', scope.trust.evidenceKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'source', 'revision', 'observedAt', 'inventory']);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.targetSha256, report.targetSha256);
  assert.equal(payload.source, report.source);
  assert.equal(payload.revision, report.revision);
  assert.match(report.source, identifier);
  assert.match(report.revision, sha256);
  const config = windowsDnsConfig(report.windows);
  assert.equal(signer, config.signer);
  const observed = Date.parse(payload.observedAt);
  assert.ok(Number.isFinite(observed) && observed <= Date.parse(report.at) + 5000, 'Invalid Windows DNS observation time');
  const { zones, state } = windowsDnsInventory(config, payload.inventory);
  return { kind: report.kind, source: report.source, server: config.server, observedAt: payload.observedAt, zones: zones.length, state };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  windowsCollector(signWindowsDns, 'windows-dns-observation', 'Submitted signed Windows DNS inventory').catch(error => {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  });
}
