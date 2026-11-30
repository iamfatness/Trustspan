import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP, SocketAddress } from 'node:net';
import { hash, requireShape } from './release-state.mjs';

const types = { A: 1, AAAA: 28 };
const dnsName = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

function writeQuery(name, type) {
  const labels = name.split('.').map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, 'ascii')]));
  const header = Buffer.alloc(12);
  header.writeUInt16BE(randomInt(65536), 0);
  header.writeUInt16BE(0x0120, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(1, 10);
  const query = Buffer.from([0, 0, types[type], 0, 1]);
  const opt = Buffer.from([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
  return Buffer.concat([header, ...labels, query, opt]);
}

function readName(packet, start) {
  const parts = [];
  const visited = new Set();
  let cursor = start;
  let end = null;
  while (true) {
    assert.ok(cursor < packet.length && !visited.has(cursor) && visited.size <= 128, 'Invalid DNS name');
    visited.add(cursor);
    const length = packet[cursor++];
    if (length === 0) return { name: parts.join('.').toLowerCase(), next: end ?? cursor };
    if ((length & 0xc0) === 0xc0) {
      assert.ok(cursor < packet.length, 'Invalid DNS compression pointer');
      end ??= cursor + 1;
      cursor = ((length & 0x3f) << 8) | packet[cursor];
      continue;
    }
    assert.ok(length <= 63 && cursor + length <= packet.length, 'Invalid DNS label');
    parts.push(packet.toString('ascii', cursor, cursor + length));
    cursor += length;
  }
}

function readAnswers(packet, query, name, type) {
  assert.ok(packet.length >= 12 && packet.readUInt16BE() === query.readUInt16BE(), 'Unexpected DNS response');
  const flags = packet.readUInt16BE(2);
  assert.ok((flags & 0xfb00) === 0x8100 && packet.readUInt16BE(4) === 1, 'Invalid DNS response flags');
  const question = readName(packet, 12);
  assert.ok(question.name === name && question.next + 4 <= packet.length &&
    packet.readUInt16BE(question.next) === types[type] && packet.readUInt16BE(question.next + 2) === 1,
  'Resolver returned a different question');
  const code = flags & 15;
  if (code === 3) return { addresses: [], authenticated: Boolean(flags & 0x20), missing: true };
  if (code !== 0) return { addresses: [], authenticated: false, resolverFailed: true };
  let pos = question.next + 4;
  const answers = packet.readUInt16BE(6);
  assert.ok(answers <= 512, 'DNS response is too large');
  const records = new Map();
  const aliases = new Map();
  for (let i = 0; i < answers; i++) {
    const entry = readName(packet, pos);
    const head = entry.next;
    assert.ok(head + 10 <= packet.length, 'Truncated DNS record');
    const number = packet.readUInt16BE(head);
    const recordClass = packet.readUInt16BE(head + 2);
    const length = packet.readUInt16BE(head + 8);
    const offset = head + 10;
    pos = offset + length;
    assert.ok(pos <= packet.length, 'Truncated DNS record value');
    if (recordClass !== 1) continue;
    if (number === 5) {
      const alias = readName(packet, offset);
      assert.equal(alias.next, pos, 'Invalid CNAME response');
      assert.ok(dnsName.test(alias.name) && (!aliases.has(entry.name) || aliases.get(entry.name) === alias.name),
        'Ambiguous CNAME response');
      aliases.set(entry.name, alias.name);
    } else if (number === types[type] && length === (type === 'A' ? 4 : 16)) {
      const address = type === 'A' ? Array.from(packet.subarray(offset, pos)).join('.') :
        Array.from({ length: 8 }, (_, part) => packet.readUInt16BE(offset + part * 2).toString(16)).join(':');
      if (!records.has(entry.name)) records.set(entry.name, []);
      records.get(entry.name).push(address);
    }
  }
  const visited = new Set();
  let canonical = name;
  while (aliases.has(canonical)) {
    assert.ok(!visited.has(canonical) && visited.size < 20, 'Invalid CNAME chain');
    visited.add(canonical);
    canonical = aliases.get(canonical);
  }
  const addresses = records.get(canonical) ?? [];
  return { addresses, authenticated: Boolean(flags & 0x20), missing: addresses.length === 0 };
}

async function doh(config, name, type, fetcher) {
  const url = new URL(config.resolverUrl);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Choose an HTTPS DNS resolver');
  const query = writeQuery(name, type);
  const response = await fetcher(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
    headers: { accept: 'application/dns-message', 'content-type': 'application/dns-message' }, body: query });
  assert.ok(response.ok && response.headers.get('content-type')?.split(';')[0].trim() === 'application/dns-message',
    'Resolver returned an invalid response');
  const parts = [];
  let size = 0;
  for await (const part of response.body) {
    size += part.length;
    assert.ok(size <= 65535, 'DNS response is too large');
    parts.push(part);
  }
  return readAnswers(Buffer.concat(parts), query, name, type);
}

function normalize(address) {
  const family = isIP(address) === 6 ? 'ipv6' : 'ipv4';
  return new SocketAddress({ address, family }).address;
}

export function dnsPolicy(config, hostname) {
  const name = hostname.toLowerCase().replace(/\.$/, '');
  assert.match(name, dnsName, 'DNS policy requires the workflow endpoint hostname');
  assert.ok(!isIP(name), 'DNS policy requires a hostname');
  const type = config.recordType ?? 'A';
  assert.ok(Object.hasOwn(types, type), 'DNS workflow checks support A and AAAA');
  const family = type === 'A' ? 4 : 6;
  assert.ok(typeof config.zone === 'string', 'Set the enrolled DNS zone');
  const zone = config.zone.toLowerCase().replace(/\.$/, '');
  assert.match(zone, dnsName);
  assert.ok(name === zone || name.endsWith('.' + zone), 'Workflow hostname is outside the enrolled zone');
  const resolver = config.resolverUrl ? 'doh' : 'system';
  if (config.resolverUrl) {
    const url = new URL(config.resolverUrl);
    assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Choose an HTTPS DNS resolver');
  }
  assert.ok(typeof config.requireDnssec === 'boolean' && (!config.requireDnssec || resolver === 'doh'),
    'DNSSEC policy requires an explicitly trusted HTTPS validating resolver');
  assert.ok(Array.isArray(config.expectedAddresses) && config.expectedAddresses.length <= 40 &&
    config.expectedAddresses.every(address => typeof address === 'string' && isIP(address) === family && !address.includes('%')),
  'Expected IP addresses must match the DNS record type');
  const expected = [...new Set(config.expectedAddresses.map(normalize))].sort();
  const resolverSha256 = config.resolverUrl ? hash(new URL(config.resolverUrl).href) : null;
  const policySha256 = hash({ zone, name, type, expected, resolverSha256, requireDnssec: config.requireDnssec });
  return { zone, name, type, family, expected, resolver, resolverSha256, policySha256 };
}

export function validateDnsPolicy(value) {
  requireShape(value, ['name', 'zone', 'recordType', 'resolverUrl', 'requireDnssec', 'expectedAddresses']);
  assert.ok(typeof value.name === 'string' && typeof value.resolverUrl === 'string' && value.resolverUrl.length <= 400,
    'Enter a workflow hostname and resolver URL');
  const policy = dnsPolicy(value, value.name);
  return { ...value, name: policy.name, zone: policy.zone, expectedAddresses: policy.expected };
}

export function matchesDnsPolicy(enrollment, observation) {
  if (!observation?.dns || observation.observedAt < enrollment.updatedAt) return false;
  const rule = dnsPolicy(enrollment.config, enrollment.config.name);
  const dns = observation.dns;
  if (dns.name !== rule.name || dns.zone !== rule.zone || dns.type !== rule.type || dns.resolver !== rule.resolver ||
    dns.resolverSha256 !== rule.resolverSha256 || dns.policySha256 !== rule.policySha256) return false;
  if (dns.status !== 'resolved') return true;
  const addresses = [...new Set(dns.addresses.map(normalize))].sort();
  return (!enrollment.config.requireDnssec || dns.authenticated) && (!rule.expected.length ||
    (rule.expected.length === addresses.length && rule.expected.every((value, index) => value === addresses[index])));
}

export async function checkWorkflowDns(config, hostname, { fetcher = fetch, networkLookup = lookup } = {}) {
  const { name, zone, type, family, resolver, expected, resolverSha256, policySha256 } = dnsPolicy(config, hostname);
  let result;
  try {
    if (resolver === 'doh') result = await doh(config, name, type, fetcher);
    else {
      const answer = await networkLookup(name, { family, all: true, order: 'verbatim' });
      result = { addresses: answer.map(item => item.address), authenticated: false, missing: !answer.length };
    }
  } catch (error) {
    result = { addresses: [], authenticated: false, missing: resolver === 'system' && ['ENOTFOUND', 'ENODATA'].includes(error?.code),
      resolverFailed: true };
  }
  if (result.addresses.length > 40 || !result.addresses.every(address => isIP(address) === family && !address.includes('%'))) {
    result = { addresses: [], authenticated: false, resolverFailed: true };
  }
  const addresses = [...new Set(result.addresses.map(normalize))].sort();
  const exact = !expected.length || (expected.length === addresses.length && expected.every((ip, index) => ip === addresses[index]));
  const status = (config.requireDnssec && !result.authenticated) ? 'unverified' : result.missing ? 'missing' :
    result.resolverFailed ? 'unverified' : !exact ? 'mismatch' : 'resolved';
  const details = { missing: 'DNS returned no usable address', unverified: 'DNS resolution or required validation is unverified',
    mismatch: 'DNS addresses differ from the enrolled policy', resolved: 'DNS answered for the enrolled hostname' };
  return { zone, name, type, resolver, resolverSha256, policySha256, status, authenticated: result.authenticated, addresses, detail: details[status] };
}

export function observedLookup(dns, hostname, options, callback) {
  const type = dns.type === 'A' ? 4 : 6;
  if (hostname.toLowerCase().replace(/\.$/, '') !== dns.name || (options.family && options.family !== type)) {
    return callback(Object.assign(new Error('DNS check does not cover this lookup'), { code: 'ENOTFOUND' }));
  }
  if (options.all) return callback(null, dns.addresses.map(address => ({ address, family: type })));
  callback(null, dns.addresses[0], type);
}
