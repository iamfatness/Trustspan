import assert from 'node:assert/strict';
import { hash, requireShape } from './release-state.mjs';
import { azureBearer, azureGuid, azureJson } from './trust-azure-auth.mjs';
import { normalizeCloudflareDnsValue, providerName } from './trust-cloudflare-dns.mjs';

const origin = 'https://management.azure.com';
const resources = { public: 'dnsZones', private: 'privateDnsZones' };
const version = { public: '2023-07-01-preview', private: '2018-09-01' };
const recordCollections = { public: 'recordsets', private: 'ALL' };
const recordTypes = ['A', 'AAAA', 'CNAME', 'CAA', 'NS', 'DS'];
const unique = list => [...new Set(list)].sort();
export const azureDnsZoneId = /^\/subscriptions\/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\/resourcegroups\/([a-z0-9_().-]{1,90})\/providers\/microsoft\.network\/(dnszones|privatednszones)\/([a-z0-9.-]{1,253})$/i;

export function azureDnsConfig(input) {
  requireShape(input, ['tenantId', 'clientId', 'subscriptionId']);
  for (const [name, id] of Object.entries(input)) assert.match(id, azureGuid, 'Enter the Azure ' + name + ' GUID');
  return Object.fromEntries(Object.entries(input).map(([name, id]) => [name, id.toLowerCase()]));
}

export function azureZoneIdentity(id, subscription) {
  assert.equal(typeof id, 'string', 'Enter a full Azure DNS zone resource ID');
  const parts = azureDnsZoneId.exec(id.toLowerCase());
  assert.ok(parts && parts[1] === subscription && !parts[2].endsWith('.'), 'Select a DNS zone in the enrolled Azure subscription');
  const name = providerName(parts[4]);
  assert.ok(name.includes('.'));
  return { id: id.toLowerCase(), name, visibility: parts[3] === 'dnszones' ? 'public' : 'private' };
}

export function azureDnsToken(config, secret, fetcher) {
  return azureBearer(config, secret, origin + '/.default', fetcher);
}

export function azureDnsChangeType(visibility, type) {
  return ['A', 'AAAA'].includes(type) || visibility === 'public' && ['CAA', 'DS'].includes(type);
}

export const azureDnsEtag = /^(?:W\/)?(?:"[a-zA-Z0-9._:{}=-]{1,128}"|[a-zA-Z0-9._:{}=-]{1,128})$/;

function recordUrl(zone, name, type) {
  assert.ok(azureDnsChangeType(zone.visibility, type), 'Choose a supported Azure DNS record type');
  assert.ok(name === zone.name || name.endsWith('.' + zone.name), 'Choose a name inside the Azure zone');
  assert.match(name, /^[a-z0-9.-]+$/);
  const relative = name === zone.name ? '@' : name.slice(0, -(zone.name.length + 1));
  return new URL(zone.id + '/' + type + '/' + relative + '?api-version=' + version[zone.visibility], origin);
}

export async function readAzureDnsRecordSet(zone, name, type, token, fetcher) {
  const url = recordUrl(zone, name, type);
  let result;
  try {
    result = await request(url.href, null, token, fetcher, AbortSignal.timeout(12_000));
  } catch (error) {
    if (error.status === 404) return { etag: null, rows: [] };
    throw error;
  }
  assert.equal(result?.id?.toLowerCase(), url.pathname.toLowerCase(), 'Azure returned a different record set');
  assert.match(result.etag, azureDnsEtag, 'Azure must report a record set ETag');
  assert.ok(result.properties.isAutoRegistered !== true, 'Azure-managed DNS records cannot be changed through Trustspan');
  const { metadata } = result.properties;
  return { etag: result.etag, rows: records([result], zone), metadata };
}

export async function changeAzureDnsRecordSet(zone, proposal, reviewed, token, fetcher) {
  const url = recordUrl(zone, proposal.name, proposal.type);
  assert.equal(reviewed.etag, proposal.etag, 'Azure DNS record set version changed after approval');
  const removing = !proposal.after.length;
  assert.ok(!removing || reviewed.etag, 'Azure DNS deletion requires a reviewed ETag');
  if (proposal.type === 'DS') assert.ok(!removing && proposal.delegation, 'Azure DNSSEC actions require a child and a retained delegation');
  const headers = { authorization: 'Bearer ' + token, accept: 'application/json',
    ...(reviewed.etag ? { 'If-Match': reviewed.etag } : { 'If-None-Match': '*' }) };
  let body;
  if (!removing) {
    const type = proposal.type;
    const privateZone = zone.visibility === 'private';
    const recordField = type === 'CAA' ? 'caaRecords' : (privateZone ? type.toLowerCase() : type) + 'Records';
    const ttlField = privateZone ? 'ttl' : 'TTL';
    const rows = proposal.after.map(({ content }) => {
      if (type === 'A') return { ipv4Address: content };
      if (type === 'AAAA') return { ipv6Address: content };
      if (type === 'DS') return { keyTag: content.keyTag, algorithm: content.algorithm,
        digest: { algorithmType: content.digestType, value: content.digest.toUpperCase() } };
      const match = /^(\d+) ([a-z0-9]+) (.*)$/i.exec(content);
      assert.ok(match, 'Invalid approved Azure CAA value');
      return { flags: Number(match[1]), tag: match[2], value: match[3] };
    });
    headers['content-type'] = 'application/json';
    body = JSON.stringify({ properties: { [ttlField]: proposal.after[0].ttl,
      ...(reviewed.metadata !== undefined && { metadata: reviewed.metadata }), [recordField]: rows } });
  }
  const response = await fetcher(url, { method: removing ? 'DELETE' : 'PUT', headers, body,
    signal: AbortSignal.timeout(12_000), redirect: 'error' });
  if (!response.ok) {
    const error = new Error('Azure DNS returned HTTP ' + response.status);
    error.status = response.status;
    await response.body?.cancel();
    throw error;
  }
  await response.body?.cancel();
}

function request(path, query, token, fetcher, deadline) {
  const url = new URL(path, origin);
  if (query) url.search = new URLSearchParams(query).toString();
  return azureJson(fetcher, url, { signal: AbortSignal.any([deadline, AbortSignal.timeout(12_000)]),
    headers: { authorization: 'Bearer ' + token, accept: 'application/json' } });
}

async function pages(path, apiVersion, token, fetcher, signal, limit, recordPaths = []) {
  const rows = [];
  const seen = new Set();
  let next = path + '?api-version=' + apiVersion + '&$top=100';
  while (next && seen.size < 10 && rows.length < limit) {
    const url = new URL(next, origin);
    assert.ok(url.origin === origin && !url.username && !url.password && !url.hash &&
      [path.toLowerCase(), ...recordPaths].includes(url.pathname.toLowerCase()) && url.href.length <= 8192 &&
      url.searchParams.get('api-version') === apiVersion && !seen.has(url.href),
    'Azure returned a continuation outside the enrolled resource collection');
    seen.add(url.href);
    const result = await request(url.href, null, token, fetcher, signal);
    assert.ok(Array.isArray(result?.value) && result.value.length <= 100, 'Azure returned an invalid inventory page');
    assert.ok(result.nextLink == null || typeof result.nextLink === 'string', 'Azure returned an invalid continuation');
    rows.push(...result.value);
    next = result.nextLink || null;
  }
  return { rows: rows.slice(0, limit), partial: Boolean(next) || rows.length > limit };
}

function zone(response, subscription, visibility) {
  const identity = azureZoneIdentity(response?.id, subscription);
  assert.equal(identity.visibility, visibility, 'Azure returned a zone in another DNS view');
  assert.equal(providerName(response.name), identity.name, 'Azure returned a mismatched DNS zone name');
  const data = response.properties;
  assert.ok(data && typeof data === 'object', 'Azure returned no zone properties');
  if (visibility === 'public') assert.ok(!data.zoneType || data.zoneType.toLowerCase() === 'public',
    'Azure returned a private DNS zone from the public zone API');
  const state = data.provisioningState?.toLowerCase();
  const status = !state || state === 'succeeded' ? 'active' : ['creating', 'updating'].includes(state) ? 'pending' : 'unverified';
  const nameservers = visibility === 'public' ? data.nameServers ?? [] : [];
  assert.ok(Array.isArray(nameservers) && nameservers.length <= 32, 'Azure returned an invalid nameserver list');
  return { ...identity, status, nameservers: unique(nameservers.map(value => providerName(value))) };
}

export async function discoverAzureDnsZones(config, token, fetcher = fetch) {
  const signal = AbortSignal.timeout(40_000);
  const results = await Promise.allSettled(Object.entries(resources).map(async ([visibility, kind]) => {
    const path = '/subscriptions/' + config.subscriptionId + '/providers/Microsoft.Network/' + kind;
    const { rows, partial } = await pages(path, version[visibility], token, fetcher, signal, 250);
    return { zones: rows.map(item => zone(item, config.subscriptionId, visibility)), partial };
  }));
  const fatal = results.find(item => item.status === 'rejected' && item.reason.status !== 403);
  if (fatal) throw fatal.reason;
  if (results.every(item => item.status === 'rejected')) throw results[0].reason;
  const zones = results.flatMap(item => item.status === 'fulfilled' ? item.value.zones : []);
  assert.equal(new Set(zones.map(item => item.id)).size, zones.length, 'Azure zone discovery repeated a resource');
  return { zones: zones.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)),
    partial: results.some(item => item.status === 'rejected' || item.value.partial) };
}

function ds(keyTag, algorithm, digestType, digest) {
  assert.ok(Number.isInteger(keyTag) && keyTag >= 0 && keyTag <= 65535 &&
    [algorithm, digestType].every(value => Number.isInteger(value) && value >= 0 && value <= 255),
  'Azure returned invalid DS metadata');
  assert.match(digest, /^(?:[a-f0-9]{2}){1,64}$/i, 'Azure returned an invalid DS digest');
  return { keyTag, algorithm, digestType, digest: digest.toLowerCase() };
}

function values(type, data) {
  if (type === 'A' || type === 'AAAA') return (data[type + 'Records'] ?? data[type.toLowerCase() + 'Records'] ?? []).map(item =>
    normalizeCloudflareDnsValue(type, type === 'A' ? item.ipv4Address : item.ipv6Address));
  if (type === 'NS') return (data.NSRecords ?? []).map(item => providerName(item.nsdname));
  if (type === 'CNAME') {
    const record = data.CNAMERecord ?? data.cnameRecord;
    return record ? [providerName(record.cname, false, true)] : [];
  }
  if (type === 'CAA') return (data.caaRecords ?? data.CAARecords ?? []).map(item =>
    normalizeCloudflareDnsValue(type, item.flags + ' ' + item.tag + ' ' + item.value));
  return (data.DSRecords ?? []).map(item => ds(item.keyTag, item.algorithm, item.digest.algorithmType, item.digest.value));
}

function records(rows, current) {
  const ids = new Set();
  const records = rows.flatMap(raw => {
    assert.equal(typeof raw.id, 'string', 'Azure returned a record outside the enrolled zone');
    const root = current.id + '/';
    assert.ok(raw.id.toLowerCase().startsWith(root), 'Azure returned a record outside the enrolled zone');
    const [recordType, relative, ...extra] = raw.id.toLowerCase().slice(root.length).split('/');
    assert.ok(relative && !extra.length && raw.name?.toLowerCase() === relative && !ids.has(raw.id.toLowerCase()),
      'Azure returned an invalid or duplicate record set');
    ids.add(raw.id.toLowerCase());
    const type = recordType.toUpperCase();
    if (!recordTypes.includes(type)) return [];
    const name = relative === '@' ? current.name : providerName(relative + '.' + current.name, true);
    const data = raw.properties;
    assert.ok(data && Number.isSafeInteger(data.TTL ?? data.ttl) && (data.TTL ?? data.ttl) >= 0 &&
      (data.TTL ?? data.ttl) <= 0x7fffffff, 'Azure returned an invalid DNS record TTL');
    const ttl = data.TTL ?? data.ttl;
    const alias = Boolean(data.targetResource?.id || data.trafficManagementProfile?.id);
    assert.ok(!alias || ['A', 'AAAA', 'CNAME'].includes(type), 'Azure returned an unsupported alias type');
    const content = alias ? [null] : values(type, data);
    assert.ok(content.length <= 50, 'Azure returned too many values in one DNS record set');
    return content.map(value => ({ id: hash({ set: raw.id.toLowerCase(), value }), name, type, content: value, ttl, proxied: false,
      ...(alias && { alias: true }), ...(data.isAutoRegistered === true && { managed: true }) }));
  });
  return records.sort((a, b) => a.name.localeCompare(b.name) || a.type.localeCompare(b.type) || a.id.localeCompare(b.id));
}

async function security(current, token, fetcher, signal) {
  if (current.visibility === 'private') return { status: 'not applicable', expectedDsRecords: [] };
  const path = current.id + '/dnssecConfigs/default';
  let result;
  try {
    result = await request(path, { 'api-version': version.public }, token, fetcher, signal);
  } catch (error) {
    return error.status === 404 ? { status: 'disabled', expectedDsRecords: [] } : null;
  }
  assert.equal(result.id?.toLowerCase(), path.toLowerCase(), 'Azure returned a DNSSEC configuration for another zone');
  const { provisioningState, signingKeys = [] } = result.properties;
  assert.ok(Array.isArray(signingKeys) && signingKeys.length <= 32);
  const signerRecords = signingKeys.flatMap(({ delegationSignerInfo = [] }) => {
    assert.ok(Array.isArray(delegationSignerInfo) && delegationSignerInfo.length <= 16);
    return delegationSignerInfo;
  });
  const expectedDsRecords = signerRecords.map(({ record }) => {
    assert.equal(typeof record, 'string');
    const fields = record.trim().split(/\s+/);
    assert.ok(fields.length === 4 && fields.slice(0, 3).every(field => /^\d{1,5}$/.test(field)));
    return ds(Number(fields[0]), Number(fields[1]), Number(fields[2]), fields[3]);
  }).sort((a, b) => a.keyTag - b.keyTag || a.digest.localeCompare(b.digest));
  const state = provisioningState?.toLowerCase();
  const status = state === 'succeeded' && expectedDsRecords.length ? 'active' : state === 'failed' ? 'error' : 'pending';
  return { status, expectedDsRecords: status === 'active' ? expectedDsRecords : [] };
}

export async function readAzureDnsZone(config, selected, token, fetcher = fetch) {
  assert.deepEqual(azureZoneIdentity(selected.id, config.subscriptionId), selected, 'Azure zone differs from enrollment');
  const signal = AbortSignal.timeout(50_000);
  const apiVersion = version[selected.visibility];
  const current = zone(await request(selected.id, { 'api-version': apiVersion }, token, fetcher, signal),
    config.subscriptionId, selected.visibility);
  assert.equal(current.id, selected.id, 'Azure returned a different enrolled zone');
  // ARM can place a record type in the continuation URL for a zone-wide list.
  const recordPaths = current.visibility === 'public' ? [...recordTypes, 'MX', 'PTR', 'SOA', 'SRV', 'TXT', 'TLSA'].map(type =>
    current.id + '/' + type.toLowerCase()) : [];
  const [inventory, dnssec] = await Promise.all([
    pages(current.id + '/' + recordCollections[current.visibility], apiVersion, token, fetcher, signal, 500, recordPaths),
    security(current, token, fetcher, signal),
  ]);
  return { ...current, records: records(inventory.rows, current), recordsComplete: !inventory.partial,
    scanned: inventory.rows.length, dnssec, partial: inventory.partial || !dnssec || current.status === 'unverified' };
}
