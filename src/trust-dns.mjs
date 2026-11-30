import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP, SocketAddress } from 'node:net';
import { hash, requireShape } from './release-state.mjs';
import { dnsAnswerAlgorithms, dnskeySigners, dnskeyType, rrsigType } from './trust-dnssec.mjs';

const types = { A: 1, AAAA: 28, NS: 2, SOA: 6, DS: 43, DNSKEY: dnskeyType, CAA: 257 };
const dnsName = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const caaRecord = /^(?:[0-9]{1,3}) [a-z0-9]{1,15} [\x20-\x7e]{0,200}$/;
const validCaa = value => typeof value === 'string' && caaRecord.test(value) && Number(value.split(' ')[0]) <= 255;
const queryStates = ['answered', 'authenticated', 'unverified'];
const parentName = name => name.split('.').slice(1).join('.');

function unique(values) {
  return [...new Set(values)].sort();
}

function writeQuery(name, type) {
  const labels = name.split('.').map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, 'ascii')]));
  const header = Buffer.alloc(12);
  header.writeUInt16BE(randomInt(65536), 0);
  header.writeUInt16BE(0x0120, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(1, 10);
  const query = Buffer.from([0, types[type] >> 8, types[type] & 255, 0, 1]);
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

function readValue(packet, type, offset, end) {
  const length = end - offset;
  if (type === 'A' || type === 'AAAA') {
    assert.equal(length, type === 'A' ? 4 : 16, 'Invalid address record');
    return type === 'A' ? Array.from(packet.subarray(offset, end)).join('.') :
      Array.from({ length: 8 }, (_, part) => packet.readUInt16BE(offset + part * 2).toString(16)).join(':');
  }
  if (type === 'NS' || type === 'SOA') {
    const primary = readName(packet, offset);
    assert.match(primary.name, dnsName);
    if (type === 'NS') {
      assert.equal(primary.next, end);
      return primary.name;
    }
    const mailbox = readName(packet, primary.next);
    assert.equal(mailbox.next + 20, end);
    return { primary: primary.name, serial: packet.readUInt32BE(mailbox.next) };
  }
  if (type === 'DS') {
    assert.ok(length >= 5 && length <= 68, 'Invalid delegation signer record');
    return { keyTag: packet.readUInt16BE(offset), algorithm: packet[offset + 2], digestType: packet[offset + 3],
      digest: packet.subarray(offset + 4, end).toString('hex') };
  }
  assert.ok(length >= 3 && packet[offset + 1] > 0 && packet[offset + 1] <= length - 2, 'Invalid CAA record');
  const tagEnd = offset + 2 + packet[offset + 1];
  const caa = packet[offset] + ' ' + packet.toString('latin1', offset + 2, tagEnd).toLowerCase() + ' ' + packet.toString('latin1', tagEnd, end);
  assert.match(caa, caaRecord);
  return caa;
}

function readAnswers(packet, query, name, type, followCaa, signingZone) {
  assert.ok(packet.length >= 12 && packet.readUInt16BE() === query.readUInt16BE(), 'Unexpected DNS response');
  const flags = packet.readUInt16BE(2);
  assert.ok((flags & 0xfb00) === 0x8100 && packet.readUInt16BE(4) === 1, 'Invalid DNS response flags');
  const question = readName(packet, 12);
  assert.ok(question.name === name && question.next + 4 <= packet.length &&
    packet.readUInt16BE(question.next) === types[type] && packet.readUInt16BE(question.next + 2) === 1,
  'Resolver returned a different question');
  const code = flags & 15;
  if (code === 3) return { values: [], authenticated: Boolean(flags & 0x20), missing: true };
  if (code !== 0) return { values: [], authenticated: false, resolverFailed: true };
  let pos = question.next + 4;
  const answers = packet.readUInt16BE(6);
  assert.ok(answers <= 512, 'DNS response is too large');
  const records = new Map();
  const aliases = new Map();
  const signatures = [];
  const addressRecords = [];
  let hasDname = false;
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
    } else if (number === 39) {
      hasDname = true;
    } else if ((type === 'DNSKEY' || signingZone) && number === rrsigType && entry.name === name) {
      if (length < 20 || length > 1296 || packet.readUInt16BE(offset) !== types[type]) continue;
      try {
        const signer = readName(packet, offset + 18);
        if (signer.name === (signingZone ?? name) && signer.next < pos) {
          signatures.push(Buffer.concat([packet.subarray(offset, offset + 18), packet.subarray(signer.next, pos)]).toString('base64url'));
        }
      } catch (error) {
        if (type === 'DNSKEY') throw error;
      }
    } else if (number === types[type]) {
      if (!records.has(entry.name)) records.set(entry.name, []);
      records.get(entry.name).push(type === 'DNSKEY' ? packet.subarray(offset, pos).toString('base64url') : readValue(packet, type, offset, pos));
      if (signingZone && entry.name === name) addressRecords.push(packet.subarray(offset, pos).toString('base64url'));
    }
  }
  const visited = new Set();
  let canonical = name;
  while (aliases.has(canonical)) {
    assert.ok(!visited.has(canonical) && visited.size < 20, 'Invalid CNAME chain');
    visited.add(canonical);
    canonical = aliases.get(canonical);
  }
  const values = ['A', 'AAAA'].includes(type) || followCaa || canonical === name ? records.get(canonical) ?? [] : [];
  return { values, authenticated: Boolean(flags & 0x20), missing: values.length === 0, canonical,
    ...(type === 'DNSKEY' && { signatures }),
    ...(signingZone && !hasDname && aliases.size === 0 && addressRecords.length && signatures.length &&
      { answerProof: { records: unique(addressRecords), signatures: unique(signatures) } }) };
}

async function doh(config, name, type, fetcher, followCaa = false, budget, signingZone) {
  const url = new URL(config.resolverUrl);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Choose an HTTPS DNS resolver');
  const query = writeQuery(name, type);
  const timeout = AbortSignal.timeout(8000);
  const response = await fetcher(url, { method: 'POST', redirect: 'error', signal: budget ? AbortSignal.any([budget, timeout]) : timeout,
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
  return readAnswers(Buffer.concat(parts), query, name, type, followCaa, signingZone);
}

function normalize(address) {
  const family = isIP(address) === 6 ? 'ipv6' : 'ipv4';
  return new SocketAddress({ address, family }).address;
}

function zoneRules(input) {
  requireShape(input, ['expectedNameservers', 'expectedCaa', 'requireDs', ...(Object.hasOwn(input, 'proveDnskey') ? ['proveDnskey'] : [])]);
  assert.ok(Array.isArray(input.expectedNameservers) && input.expectedNameservers.length <= 32 &&
    input.expectedNameservers.every(name => typeof name === 'string' && dnsName.test(name.replace(/\.$/, ''))), 'Enter valid nameservers');
  assert.ok(input.expectedCaa === null || (Array.isArray(input.expectedCaa) && input.expectedCaa.length <= 32 &&
    input.expectedCaa.every(validCaa)),
  'Enter CAA records as flags, tag, and value');
  assert.ok(typeof input.requireDs === 'boolean', 'Invalid DNSSEC delegation policy');
  assert.ok(!Object.hasOwn(input, 'proveDnskey') || typeof input.proveDnskey === 'boolean' && (!input.proveDnskey || input.requireDs),
    'DNSKEY proof requires authenticated DS records');
  return { expectedNameservers: unique(input.expectedNameservers.map(name => name.toLowerCase().replace(/\.$/, ''))),
    expectedCaa: input.expectedCaa === null ? null : unique(input.expectedCaa), requireDs: input.requireDs,
    ...(input.proveDnskey && { proveDnskey: true }) };
}

function effectiveCaaRule(value) {
  requireShape(value, ['expected']);
  assert.ok(value.expected === null || Array.isArray(value.expected) && value.expected.length <= 32 && value.expected.every(validCaa),
    'Enter effective CAA records as flags, tag, and value');
  return { expected: value.expected === null ? null : unique(value.expected) };
}

export function validateEffectiveCaa(audit, hostname) {
  requireShape(audit, ['status', 'steps']);
  assert.ok(['current', 'mismatch', 'unverified'].includes(audit.status));
  assert.ok(Array.isArray(audit.steps) && audit.steps.length > 0 && audit.steps.length <= 127, 'Invalid CAA search scope');
  let expected = hostname;
  for (const [index, step] of audit.steps.entries()) {
    requireShape(step, ['name', 'owner', 'status', 'records']);
    assert.ok(expected && step.name === expected && queryStates.includes(step.status), 'CAA evidence must follow the original name tree');
    assert.ok(Array.isArray(step.records) && step.records.length <= 32 && step.records.every(validCaa) &&
      hash(step.records) === hash(unique(step.records)), 'Invalid effective CAA records');
    if (step.records.length) assert.match(step.owner, dnsName, 'CAA records have no resolved owner');
    else assert.equal(step.owner, null);
    if (step.status === 'unverified') assert.equal(step.records.length, 0);
    if (index < audit.steps.length - 1) assert.ok(step.records.length === 0 && step.status !== 'unverified', 'CAA search continued after a terminal answer');
    expected = parentName(expected);
  }
  const last = audit.steps.at(-1);
  assert.ok(last.records.length || !expected || last.status === 'unverified', 'CAA search stopped before reaching the top-level label');
  if (last.status === 'unverified') assert.equal(audit.status, 'unverified');
}

function classifyEffective(rule, steps, requireDnssec) {
  if (steps.some(step => step.status === 'unverified' || requireDnssec && step.status !== 'authenticated')) return 'unverified';
  return rule.expected === null || hash(rule.expected) === hash(steps.at(-1).records) ? 'current' : 'mismatch';
}

async function readCaa(config, name, fetcher, budget) {
  const visited = new Set();
  let query = name;
  let authenticated = true;
  while (query) {
    assert.ok(!visited.has(query) && visited.size < 20, 'Invalid CAA alias chain');
    visited.add(query);
    const response = await doh(config, query, 'CAA', fetcher, true, budget);
    assert.ok(!response.resolverFailed && response.values.length <= 32);
    authenticated &&= response.authenticated;
    if (response.values.length) return { name, owner: response.canonical, records: unique(response.values),
      status: authenticated ? 'authenticated' : 'answered' };
    query = response.canonical && response.canonical !== query ? response.canonical : '';
  }
  return { name, owner: null, records: [], status: authenticated ? 'authenticated' : 'answered' };
}

async function checkEffectiveCaa(config, rule, hostname, fetcher) {
  const steps = [];
  const budget = AbortSignal.timeout(15_000);
  for (let name = hostname; name; name = parentName(name)) {
    try {
      const result = await readCaa(config, name, fetcher, budget);
      steps.push(result);
      if (result.records.length) break;
    } catch {
      steps.push({ name, owner: null, status: 'unverified', records: [] });
      break;
    }
  }
  return { status: classifyEffective(rule, steps, config.requireDnssec), steps };
}

export function validateZoneAudit(audit, zone, observedAt, dns) {
  requireShape(audit, ['status', 'queries', 'soa', 'nameservers', 'caa', 'delegation',
    ...(Object.hasOwn(audit, 'dnskey') ? ['dnskey'] : []), ...(Object.hasOwn(audit, 'answerSignatures') ? ['answerSignatures'] : [])]);
  assert.ok(['current', 'mismatch', 'unverified'].includes(audit.status));
  requireShape(audit.queries, ['SOA', 'NS', 'CAA', 'DS']);
  assert.ok(Object.values(audit.queries).every(state => ['answered', 'authenticated', 'unverified'].includes(state)));
  if (audit.soa !== null) {
    requireShape(audit.soa, ['primary', 'serial']);
    assert.match(audit.soa.primary, dnsName);
    assert.ok(Number.isInteger(audit.soa.serial) && audit.soa.serial >= 0 && audit.soa.serial <= 0xffffffff);
  }
  assert.ok(Array.isArray(audit.nameservers) && audit.nameservers.length <= 32 && audit.nameservers.every(name => dnsName.test(name)));
  assert.ok(Array.isArray(audit.caa) && audit.caa.length <= 32 && audit.caa.every(record => typeof record === 'string' && caaRecord.test(record)));
  assert.ok(Array.isArray(audit.delegation) && audit.delegation.length <= 32);
  for (const record of audit.delegation) {
    requireShape(record, ['keyTag', 'algorithm', 'digestType', 'digest']);
    assert.ok(Number.isInteger(record.keyTag) && record.keyTag >= 0 && record.keyTag <= 65535);
    assert.ok([record.algorithm, record.digestType].every(value => Number.isInteger(value) && value >= 0 && value <= 255));
    assert.match(record.digest, /^(?:[a-f0-9]{2}){1,64}$/);
  }
  if (Object.hasOwn(audit, 'dnskey')) {
    requireShape(audit.dnskey, ['collectedAt', 'proof', 'signers']);
    const { collectedAt, proof, signers } = audit.dnskey;
    const age = Date.parse(observedAt) - Date.parse(collectedAt);
    assert.ok(age >= 0 && age <= 60_000 && dnsName.test(zone), 'DNSKEY proof is outside the signed workflow check');
    const verified = proof && audit.queries.DS === 'authenticated' ? dnskeySigners(proof, zone, audit.delegation, collectedAt) : [];
    assert.ok(proof === null || audit.queries.DS === 'authenticated', 'DNSKEY proof requires an authenticated DS response');
    assert.deepEqual(signers, verified, 'DNSKEY signers differ from the verified signatures');
  }
  if (Object.hasOwn(audit, 'answerSignatures')) {
    const evidence = audit.answerSignatures;
    requireShape(evidence, ['proof', 'algorithms']);
    assert.ok(audit.dnskey && dns?.authenticated && dnsName.test(dns.name), 'Answer signature proof requires validated workflow DNS');
    const verified = verifyAnswerProof(evidence.proof, audit, zone, dns);
    assert.deepEqual(evidence.algorithms, verified, 'Answer algorithms differ from the verified signatures');
  }
}

function verifyAnswerProof(proof, audit, zone, dns) {
  if (proof === null) return [];
  assert.ok(audit.dnskey.proof, 'Answer signature proof requires the DNSKEY set');
  const algorithms = dnsAnswerAlgorithms(proof, audit.dnskey.proof, dns.name, types[dns.type], zone,
    audit.delegation, audit.dnskey.collectedAt);
  const addresses = proof.records.map(record => {
    const rdata = Buffer.from(record, 'base64url');
    return normalize(readValue(rdata, dns.type, 0, rdata.length));
  });
  assert.deepEqual(unique(addresses), unique(dns.addresses.map(normalize)), 'Signed addresses differ from the workflow answer');
  return algorithms;
}

function classifyZone(rule, audit, requireDnssec) {
  if (!audit.soa || !audit.nameservers.length || ['SOA', 'NS', 'CAA'].some(type => audit.queries[type] === 'unverified' ||
    (requireDnssec && audit.queries[type] !== 'authenticated')) || (rule.requireDs && audit.queries.DS !== 'authenticated') ||
    (rule.proveDnskey && !audit.dnskey?.signers.length)) return 'unverified';
  const exact = (expected, actual) => hash(expected) === hash(unique(actual));
  return (rule.expectedNameservers.length > 0 && !exact(rule.expectedNameservers, audit.nameservers)) ||
    (rule.expectedCaa !== null && !exact(rule.expectedCaa, audit.caa)) || (rule.requireDs && audit.delegation.length === 0) ? 'mismatch' : 'current';
}

async function checkZone(config, rule, name, fetcher) {
  const results = await Promise.all(['SOA', 'NS', 'CAA', 'DS'].map(async type => {
    try {
      const response = await doh(config, name, type, fetcher);
      assert.ok(!response.resolverFailed && response.values.length <= (type === 'SOA' ? 1 : 32));
      return [type, { values: response.values, status: response.authenticated ? 'authenticated' : 'answered' }];
    } catch {
      return [type, { values: [], status: 'unverified' }];
    }
  }));
  const { SOA, NS, CAA, DS } = Object.fromEntries(results);
  const audit = { soa: SOA.values[0] ?? null, nameservers: unique(NS.values), caa: unique(CAA.values), delegation: DS.values,
    queries: Object.fromEntries(results.map(([type, observation]) => [type, observation.status])) };
  if (rule.proveDnskey) {
    let collectedAt = new Date().toISOString();
    let proof = null;
    let signers = [];
    if (DS.status === 'authenticated' && DS.values.length) {
      try {
        const keys = await doh(config, name, 'DNSKEY', fetcher);
        collectedAt = new Date().toISOString();
        if (keys.authenticated && keys.canonical === name && keys.values.length && keys.signatures.length) {
          const candidate = { keys: unique(keys.values), signatures: unique(keys.signatures) };
          signers = dnskeySigners(candidate, name, DS.values, collectedAt);
          proof = candidate;
        }
      } catch {
        // Keep DNSKEY proof unverified when the approved resolver does not return usable evidence.
      }
    }
    audit.dnskey = { collectedAt, proof, signers };
  }
  return { ...audit, status: classifyZone(rule, audit, config.requireDnssec) };
}

export function dnsPolicy(config, hostname) {
  const name = hostname.toLowerCase().replace(/\.$/, '');
  assert.match(name, dnsName, 'DNS policy requires the workflow endpoint hostname');
  assert.ok(!isIP(name), 'DNS policy requires a hostname');
  const type = config.recordType ?? 'A';
  assert.ok(['A', 'AAAA'].includes(type), 'DNS workflow checks support A and AAAA');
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
  const expected = unique(config.expectedAddresses.map(normalize));
  const resolverSha256 = config.resolverUrl ? hash(new URL(config.resolverUrl).href) : null;
  const zoneChecks = Object.hasOwn(config, 'zoneChecks') ? zoneRules(config.zoneChecks) : null;
  assert.ok(!zoneChecks?.proveDnskey || config.requireDnssec, 'DNSKEY proof requires a validating resolver policy');
  const effectiveCaa = Object.hasOwn(config, 'effectiveCaa') ? effectiveCaaRule(config.effectiveCaa) : null;
  assert.ok(!(zoneChecks || effectiveCaa) || resolver === 'doh', 'Zone and effective CAA checks require a trusted DNS-over-HTTPS resolver');
  const policySha256 = hash({ zone, name, type, expected, resolverSha256, requireDnssec: config.requireDnssec,
    ...(zoneChecks && { zoneChecks }), ...(effectiveCaa && { effectiveCaa }) });
  return { zone, name, type, family, expected, resolver, resolverSha256, policySha256, zoneChecks, effectiveCaa };
}

export function validateDnsPolicy(value) {
  requireShape(value, ['name', 'zone', 'recordType', 'resolverUrl', 'requireDnssec', 'expectedAddresses',
    ...(Object.hasOwn(value, 'zoneChecks') ? ['zoneChecks'] : []), ...(Object.hasOwn(value, 'effectiveCaa') ? ['effectiveCaa'] : [])]);
  assert.ok(typeof value.name === 'string' && typeof value.resolverUrl === 'string' && value.resolverUrl.length <= 400,
    'Enter a workflow hostname and resolver URL');
  const policy = dnsPolicy(value, value.name);
  return { ...value, name: policy.name, zone: policy.zone, expectedAddresses: policy.expected,
    ...(policy.zoneChecks && { zoneChecks: policy.zoneChecks }), ...(policy.effectiveCaa && { effectiveCaa: policy.effectiveCaa }) };
}

export function matchesDnsPolicy(enrollment, observation) {
  if (!observation?.dns || observation.observedAt < enrollment.updatedAt) return false;
  const rule = dnsPolicy(enrollment.config, enrollment.config.name);
  const dns = observation.dns;
  if (dns.name !== rule.name || dns.zone !== rule.zone || dns.type !== rule.type || dns.resolver !== rule.resolver ||
    dns.resolverSha256 !== rule.resolverSha256 || dns.policySha256 !== rule.policySha256) return false;
  const prerequisites = [];
  if (dns.zoneAudit) {
    if (Boolean(dns.zoneAudit.dnskey) !== Boolean(rule.zoneChecks?.proveDnskey)) return false;
    if (!rule.zoneChecks || classifyZone(rule.zoneChecks, dns.zoneAudit, enrollment.config.requireDnssec) !== dns.zoneAudit.status) return false;
    prerequisites.push(dns.zoneAudit.status);
  } else if (rule.zoneChecks && dns.status === 'resolved') return false;
  if (dns.effectiveCaa) {
    if (!rule.effectiveCaa || classifyEffective(rule.effectiveCaa, dns.effectiveCaa.steps, enrollment.config.requireDnssec) !== dns.effectiveCaa.status) return false;
    prerequisites.push(dns.effectiveCaa.status);
  } else if (rule.effectiveCaa && dns.status === 'resolved') return false;
  if (prerequisites.length) {
    if (rule.zoneChecks && !dns.zoneAudit || rule.effectiveCaa && !dns.effectiveCaa) return false;
    const blocking = ['mismatch', 'unverified'].find(state => prerequisites.includes(state));
    if (blocking) return dns.status === blocking;
    if (dns.status !== 'resolved') return false;
  }
  if (dns.status !== 'resolved') return true;
  const addresses = unique(dns.addresses.map(normalize));
  return (!enrollment.config.requireDnssec || dns.authenticated) && (!rule.expected.length ||
    (rule.expected.length === addresses.length && rule.expected.every((value, index) => value === addresses[index])));
}

export async function checkWorkflowDns(config, hostname, { fetcher = fetch, networkLookup = lookup } = {}) {
  const { name, zone, type, family, resolver, expected, resolverSha256, policySha256, zoneChecks, effectiveCaa } = dnsPolicy(config, hostname);
  let result;
  try {
    if (resolver === 'doh') result = await doh(config, name, type, fetcher, false, undefined, zoneChecks?.proveDnskey ? zone : undefined);
    else {
      const answer = await networkLookup(name, { family, all: true, order: 'verbatim' });
      result = { values: answer.map(item => item.address), authenticated: false, missing: !answer.length };
    }
  } catch (error) {
    result = { values: [], authenticated: false, missing: resolver === 'system' && ['ENOTFOUND', 'ENODATA'].includes(error?.code),
      resolverFailed: true };
  }
  if (result.values.length > 40 || !result.values.every(address => isIP(address) === family && !address.includes('%'))) {
    result = { values: [], authenticated: false, resolverFailed: true };
  }
  const addresses = unique(result.values.map(normalize));
  const exact = !expected.length || (expected.length === addresses.length && expected.every((ip, index) => ip === addresses[index]));
  const status = (config.requireDnssec && !result.authenticated) ? 'unverified' : result.missing ? 'missing' :
    result.resolverFailed ? 'unverified' : !exact ? 'mismatch' : 'resolved';
  const details = { missing: 'DNS returned no usable address', unverified: 'DNS resolution or required validation is unverified',
    mismatch: 'DNS addresses differ from the enrolled policy', resolved: 'DNS answered for the enrolled hostname' };
  const observation = { zone, name, type, resolver, resolverSha256, policySha256, status, authenticated: result.authenticated, addresses,
    detail: details[status] };
  if (status !== 'resolved' || !(zoneChecks || effectiveCaa)) return observation;
  const [zoneAudit, caaAudit] = await Promise.all([zoneChecks && checkZone(config, zoneChecks, zone, fetcher),
    effectiveCaa && checkEffectiveCaa(config, effectiveCaa, name, fetcher)]);
  if (zoneAudit?.dnskey) {
    let proof = null;
    let algorithms = [];
    if (zoneAudit.dnskey.proof && result.answerProof) {
      try {
        algorithms = verifyAnswerProof(result.answerProof, zoneAudit, zone, observation);
        proof = result.answerProof;
      } catch {
        // An unusable address signature is separate from DNS resolution and DNSKEY validation.
      }
    }
    zoneAudit.answerSignatures = { proof, algorithms };
  }
  const blocking = ['mismatch', 'unverified'].find(state => state === zoneAudit?.status || state === caaAudit?.status);
  return { ...observation, ...(zoneAudit && { zoneAudit }), ...(caaAudit && { effectiveCaa: caaAudit }),
    ...(blocking && { status: blocking, detail: blocking === 'mismatch' ? 'DNS records differ from the enrolled trust policy' : 'Required DNS record evidence is unverified' }) };
}

export function observedLookup(dns, hostname, options, callback) {
  const type = dns.type === 'A' ? 4 : 6;
  if (hostname.toLowerCase().replace(/\.$/, '') !== dns.name || (options.family && options.family !== type)) {
    return callback(Object.assign(new Error('DNS check does not cover this lookup'), { code: 'ENOTFOUND' }));
  }
  if (options.all) return callback(null, dns.addresses.map(address => ({ address, family: type })));
  callback(null, dns.addresses[0], type);
}
