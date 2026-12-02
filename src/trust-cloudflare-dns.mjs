import assert from 'node:assert/strict';
import { isIP, SocketAddress } from 'node:net';

const origin = 'https://api.cloudflare.com/client/v4';
export const cloudflareId = /^[a-f0-9]{32}$/;
const dnsLabel = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const zoneStates = new Set(['active', 'pending', 'moved', 'initializing', 'deleted', 'deactivated', 'read only']);
const dnssecStates = new Set(['active', 'pending', 'disabled', 'pending-disabled', 'error']);
const recordTypes = ['A', 'AAAA', 'CNAME', 'CAA', 'NS', 'DS'];
const bounded = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const unique = values => [...new Set(values)].sort();

export { request as cloudflareRequest };

export function providerName(value, wildcard = false, service = wildcard) {
  assert.ok(typeof value === 'string' && value.length <= 254, 'Enter a valid DNS name');
  const name = value.toLowerCase().replace(/\.$/, '');
  const labels = name.split('.');
  if (wildcard && labels[0] === '*') labels.shift();
  assert.ok(labels.length && labels.every(label => dnsLabel.test(label)) &&
    (service || !name.includes('_')) && !isIP(name), 'Enter a valid DNS name');
  return name;
}

async function request(path, token, fetcher, signal, body, method = 'PATCH') {
  const timeout = AbortSignal.timeout(12_000);
  const response = await fetcher(new URL(origin + path), { redirect: 'error', signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    headers: { authorization: 'Bearer ' + token, accept: 'application/json', ...(body && { 'content-type': 'application/json' }) },
    ...(body && { method, body: JSON.stringify(body) }) });
  if (!response.ok) {
    const error = new Error('Cloudflare returned HTTP ' + response.status);
    error.status = response.status;
    throw error;
  }
  const parts = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    assert.ok(length <= 4 * 1024 * 1024, 'Cloudflare response is too large');
    parts.push(chunk);
  }
  const document = JSON.parse(Buffer.concat(parts).toString('utf8'));
  assert.equal(document.success, true, 'Cloudflare did not accept the request');
  return document;
}

export function normalizeCloudflareDnsValue(type, content) {
  assert.ok(typeof content === 'string');
  if (type === 'CAA') {
    const parts = /^(0|[1-9][0-9]{0,2}) ([a-zA-Z0-9]{1,15}) ([\x20-\x7e]{0,200})$/.exec(content);
    assert.ok(parts && Number(parts[1]) <= 255, 'Use a CAA value in flags tag value format');
    return parts[1] + ' ' + parts[2].toLowerCase() + ' ' + parts[3];
  }
  const family = type === 'A' ? 4 : type === 'AAAA' ? 6 : 0;
  assert.ok(family && !content.includes('%') && isIP(content) === family, 'Use an address of the record family');
  return new SocketAddress({ address: content, family: family === 4 ? 'ipv4' : 'ipv6' }).address;
}

function wireValue(type, value) {
  if (type === 'DS') return { data: { key_tag: value.keyTag, algorithm: value.algorithm, digest_type: value.digestType, digest: value.digest } };
  const content = normalizeCloudflareDnsValue(type, value);
  if (type === 'CAA') {
    const [, flags, tag, value] = /^(\d+) (\w+) (.*)$/.exec(content);
    return { data: { flags: Number(flags), tag, value } };
  }
  return { content };
}

export async function replaceCloudflareDnsValue(zoneId, recordId, type, value, token, fetcher = fetch) {
  assert.match(zoneId, cloudflareId);
  assert.match(recordId, cloudflareId);
  await request('/zones/' + zoneId + '/dns_records/' + recordId, token, fetcher, null, wireValue(type, value));
}

export async function changeCloudflareRecordSet(proposal, token, fetcher = fetch) {
  assert.match(proposal.zone, cloudflareId);
  const retained = new Map(proposal.after.filter(row => row.id !== null).map(row => [row.id, row]));
  const deletes = [];
  const patches = [];
  for (const row of proposal.before) {
    assert.match(row.id, cloudflareId);
    const next = retained.get(row.id);
    if (!next) deletes.push({ id: row.id });
    else if (row.ttl !== next.ttl) patches.push({ id: row.id, ttl: next.ttl });
  }
  const posts = proposal.after.filter(row => row.id === null).map(row => ({ name: row.name, type: row.type, ttl: row.ttl,
    ...(['A', 'AAAA'].includes(row.type) && { proxied: false }), ...wireValue(row.type, row.content) }));
  const changes = { ...(deletes.length && { deletes }), ...(patches.length && { patches }), ...(posts.length && { posts }) };
  assert.ok(Object.keys(changes).length, 'The approved record set did not change');
  await request('/zones/' + proposal.zone + '/dns_records/batch', token, fetcher, null, changes, 'POST');
}

function zone(values, accountId) {
  assert.match(values?.id, cloudflareId);
  assert.equal(values.account?.id, accountId, 'Cloudflare returned a DNS zone outside the enrolled account');
  const name = providerName(values.name);
  assert.ok(zoneStates.has(values.status), 'Cloudflare returned an unknown zone state');
  const servers = values.vanity_name_servers?.length ? values.vanity_name_servers : (values.name_servers ?? []);
  assert.ok(Array.isArray(servers) && servers.length <= 32, 'Cloudflare nameserver inventory is too large');
  return { id: values.id, name, status: values.status, nameservers: unique(servers.map(server => providerName(server))) };
}

export async function discoverCloudflareZones(accountId, token, fetcher = fetch) {
  const zones = new Map();
  const seen = new Set();
  let partial = false;
  const signal = AbortSignal.timeout(40_000);
  for (let page = 1; page <= 10; page++) {
    const params = new URLSearchParams({ 'account.id': accountId, per_page: '50', page: String(page), order: 'name' });
    const data = await request('/zones?' + params, token, fetcher, signal);
    assert.ok(Array.isArray(data.result) && data.result.length <= 50, 'Cloudflare returned an invalid zone page');
    for (const item of data.result) {
      const result = zone(item, accountId);
      assert.ok(!seen.has(result.id), 'Cloudflare returned overlapping zone pages');
      seen.add(result.id);
      zones.set(result.id, { id: result.id, name: result.name, status: result.status });
    }
    partial = data.result_info?.total_pages ? page < data.result_info.total_pages : data.result.length === 50;
    if (!partial) break;
  }
  return { zones: [...zones.values()].sort((a, b) => a.name.localeCompare(b.name)), partial };
}

function ds(data) {
  const parts = [data?.algorithm, data?.digest_type, data?.key_tag];
  assert.ok(parts.every(value => typeof value === 'number' || typeof value === 'string' && /^[0-9]+$/.test(value)), 'Invalid Cloudflare DS record');
  const [algorithm, digestType, keyTag] = parts.map(Number);
  assert.ok(bounded(algorithm, 0, 255) && bounded(digestType, 0, 255) && bounded(keyTag, 0, 65535));
  assert.match(data.digest, /^(?:[a-fA-F0-9]{2}){1,64}$/);
  return { algorithm, digestType, keyTag, digest: data.digest.toLowerCase() };
}

function record(values, suffix) {
  if (!recordTypes.includes(values.type)) return null;
  assert.match(values.id, cloudflareId);
  const name = providerName(values.name, true);
  assert.ok(name === suffix || name.endsWith('.' + suffix), 'Cloudflare returned records outside the enrolled zone');
  const { type, id, ttl } = values;
  assert.ok(bounded(ttl, 1, 0x7fffffff));
  const proxied = values.proxied === true;
  const privateRouting = values.private_routing === true;
  let content;
  if (type === 'A' || type === 'AAAA') {
    assert.ok(typeof values.content === 'string' && !values.content.includes('%') && isIP(values.content) === (type === 'A' ? 4 : 6));
    // Proxied origin addresses are unnecessary for comparing what public clients resolve.
    content = proxied || privateRouting ? null : new SocketAddress({ address: values.content, family: type === 'A' ? 'ipv4' : 'ipv6' }).address;
  } else if (type === 'CAA') {
    const { flags, tag, value } = values.data ?? {};
    assert.ok(bounded(flags, 0, 255) && /^[A-Za-z0-9]{1,15}$/.test(tag ?? '') && typeof value === 'string' && /^[\x20-\x7e]{0,200}$/.test(value));
    content = flags + ' ' + tag.toLowerCase() + ' ' + value;
  } else if (type === 'DS') content = ds(values.data);
  else if (type === 'CNAME' || type === 'NS') content = proxied || privateRouting ? null : providerName(values.content, false, type === 'CNAME');
  const modified = Date.parse(values.modified_on);
  return { id, name, type, ttl, proxied, content, ...(privateRouting && { privateRouting }),
    ...((proxied || privateRouting) && Number.isFinite(modified) && { changedAt: new Date(modified).toISOString() }) };
}

async function records(base, name, token, fetcher, signal) {
  let cursor = '';
  let partial = false;
  const cursors = new Set();
  const ids = new Set();
  const supported = [];
  const limit = 500;
  for (let page = 0; page < 10; page++) {
    const params = new URLSearchParams({ cursor, per_page: '100' });
    const response = await request(base + '/dns_records?' + params, token, fetcher, signal);
    assert.ok(Array.isArray(response.result) && response.result.length <= 100, 'Cloudflare returned invalid DNS record pagination');
    const capacity = limit - ids.size;
    for (const raw of response.result.slice(0, capacity)) {
      assert.match(raw.id, cloudflareId);
      assert.ok(!ids.has(raw.id), 'Cloudflare returned overlapping DNS record pages');
      ids.add(raw.id);
      const item = record(raw, name);
      if (item) supported.push(item);
    }
    const next = response.result_info?.cursor ?? '';
    assert.ok(typeof next === 'string' && next.length <= 8192 && (!next || !cursors.has(next)), 'Invalid Cloudflare DNS record cursor');
    if (next) cursors.add(next);
    partial = Boolean(next) || response.result.length > capacity || (response.result_info?.total_count ?? 0) > ids.size ||
      !response.result_info && response.result.length === 100;
    if (!next || ids.size >= limit) break;
    cursor = next;
  }
  return { records: supported.sort((a, b) => a.name.localeCompare(b.name) || a.type.localeCompare(b.type) || a.id.localeCompare(b.id)),
    scanned: ids.size, partial };
}

const packId = /^(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/;
const shortLabel = value => typeof value === 'string' && /^[\x20-\x7e]{1,100}$/.test(value) ? value : null;

function certificateHosts(hosts, zone) {
  assert.ok(Array.isArray(hosts) && hosts.length <= 100, 'Invalid Cloudflare certificate hostnames');
  return unique(hosts.map(host => providerName(host, true, false)).filter(host => {
    const name = host.replace(/^\*\./, '');
    return name === zone || name.endsWith('.' + zone);
  }));
}

async function readCertificatePacks(base, zone, token, fetcher, signal) {
  const packs = new Map();
  let partial;
  for (let page = 1; page <= 4; page++) {
    const params = new URLSearchParams({ status: 'all', per_page: '50', page: String(page) });
    const response = await request(base + '/ssl/certificate_packs?' + params, token, fetcher, signal);
    assert.ok(Array.isArray(response.result) && response.result.length <= 50, 'Invalid Cloudflare certificate pack page');
    for (const pack of response.result) {
      assert.match(pack.id, packId);
      assert.ok(!packs.has(pack.id), 'Cloudflare returned overlapping certificate pack pages');
      assert.ok(Array.isArray(pack.certificates) && pack.certificates.length <= 32, 'Invalid Cloudflare certificate pack members');
      const certificates = pack.certificates.map(cert => {
        if (cert.zone_id != null) assert.equal(cert.zone_id, zone.id, 'Cloudflare returned a certificate from a different zone');
        const expiry = Date.parse(cert.expires_on);
        return { hosts: certificateHosts(cert.hosts, zone.name), status: shortLabel(cert.status),
          issuer: shortLabel(cert.issuer), expiresAt: Number.isFinite(expiry) ? new Date(expiry).toISOString() : null };
      }).filter(cert => cert.hosts.length);
      packs.set(pack.id, { id: pack.id, hosts: certificateHosts(pack.hosts, zone.name), type: shortLabel(pack.type),
        status: shortLabel(pack.status), authority: shortLabel(pack.certificate_authority), certificates });
    }
    const total = response.result_info?.total_pages;
    partial = bounded(total, 1, Number.MAX_SAFE_INTEGER) ? page < total : response.result.length === 50;
    if (!partial) break;
  }
  return { coverage: partial ? 'partial' : 'current', packs: [...packs.values()].filter(pack => pack.hosts.length) };
}

async function readCustomEdgeCertificates(base, zone, rawPlan, token, fetcher, signal) {
  const reportedPlan = typeof rawPlan === 'string' ? rawPlan.toLowerCase() : null;
  const plan = ['free', 'pro', 'business', 'enterprise'].includes(reportedPlan) ? reportedPlan : null;
  if (['free', 'pro'].includes(plan)) return { plan, coverage: 'unavailable', certificates: [] };
  const rows = new Map();
  try {
    for (let page = 1; page <= 4; page++) {
      const params = new URLSearchParams({ page: String(page), per_page: '50' });
      const { result, result_info: pages } = await request(base + '/custom_certificates?' + params, token, fetcher, signal);
      assert.ok(Array.isArray(result) && result.length <= 50, 'Invalid Cloudflare custom certificate page');
      for (const item of result) {
        assert.match(item.id, packId);
        assert.equal(item.zone_id, zone.id, 'Cloudflare custom certificate is outside the enrolled zone');
        assert.ok(!rows.has(item.id), 'Cloudflare returned overlapping custom certificate pages');
        const expiry = Date.parse(item.expires_on);
        const hosts = certificateHosts(item.hosts, zone.name);
        rows.set(item.id, { id: item.id, hosts, status: shortLabel(item.status), issuer: shortLabel(item.issuer),
          signature: shortLabel(item.signature), priority: Number.isSafeInteger(item.priority) ? item.priority : null,
          expiresAt: Number.isFinite(expiry) ? new Date(expiry).toISOString() : null });
      }
      const partial = Number.isInteger(pages?.total_pages) ? page < pages.total_pages : result.length === 50;
      if (!partial || page === 4) return { plan, coverage: partial ? 'partial' : 'current',
        certificates: [...rows.values()].filter(item => item.hosts.length).sort((a, b) => a.id.localeCompare(b.id)) };
    }
  } catch {
    return { plan, coverage: 'unverified', certificates: [] };
  }
}

export async function readCloudflareZone(accountId, selected, token, fetcher = fetch, includeEdgeCertificates = false) {
  assert.match(selected.id, cloudflareId);
  const base = '/zones/' + selected.id;
  const signal = AbortSignal.timeout(55_000);
  const raw = (await request(base, token, fetcher, signal)).result;
  const details = zone(raw, accountId);
  assert.equal(details.id, selected.id, 'Cloudflare returned a different zone');
  assert.equal(details.name, selected.name, 'Cloudflare zone name changed from the enrollment');
  const [inventory, security, edgeTls, custom] = await Promise.all([
    records(base, details.name, token, fetcher, signal),
    request(base + '/dnssec', token, fetcher, signal).then(({ result }) => {
      assert.ok(dnssecStates.has(result?.status), 'Cloudflare returned an unknown DNSSEC state');
      return { status: result.status, expectedDs: result.status === 'active' ? ds(result) : null };
    }).catch(() => null),
    includeEdgeCertificates ? readCertificatePacks(base, details, token, fetcher, signal)
      .catch(() => ({ coverage: 'unverified', packs: [] })) : null,
    includeEdgeCertificates ? readCustomEdgeCertificates(base, details, raw.plan?.legacy_id ?? raw.plan?.name, token, fetcher, signal) : null,
  ]);
  return { ...details, ...inventory, dnssec: security, ...(edgeTls && { edgeTls: { ...edgeTls, custom } }),
    recordsComplete: !inventory.partial, partial: inventory.partial || !security };
}
