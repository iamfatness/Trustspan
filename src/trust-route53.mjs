import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { normalizeCloudflareDnsValue, providerName } from './trust-cloudflare-dns.mjs';
import { hash, identifier, requireShape } from './release-state.mjs';

export const hostedZoneId = /^Z[A-Z0-9]{1,31}$/;
const roleArnPattern = /^arn:aws:iam::([0-9]{12}):role\/[A-Za-z0-9+=,.@_/-]{1,256}$/;
const supportedTypes = new Set(['A', 'AAAA', 'CAA', 'CNAME', 'NS', 'DS']);
const routingAttributes = ['SetIdentifier', 'HealthCheckId', 'Weight', 'Region', 'GeoLocation', 'Failover',
  'MultiValueAnswer', 'TrafficPolicyInstanceId', 'CidrRoutingConfig', 'GeoProximityLocation'];
const timeouts = { connectionTimeout: 4000, requestTimeout: 10_000, throwOnRequestTimeout: true };
const uniq = values => [...new Set(values)].sort();
const require = createRequire(import.meta.url);
const sdk = () => require('@aws-sdk/client-route-53');

function sdkClient({ roleArn, externalId, write }) {
  const { Route53Client } = sdk();
  const { fromTemporaryCredentials } = require('@aws-sdk/credential-providers');
  const region = 'us-east-1';
  const credentials = fromTemporaryCredentials({
    params: { RoleArn: roleArn, RoleSessionName: write ? 'TrustspanRoute53Change' : 'TrustspanRoute53Inventory',
      DurationSeconds: 900, ...(externalId && { ExternalId: externalId }) },
    clientConfig: { region, endpoint: 'https://sts.us-east-1.amazonaws.com', requestHandler: timeouts, maxAttempts: 2 },
  });
  return new Route53Client({ region, endpoint: 'https://route53.amazonaws.com', maxAttempts: write ? 1 : 2, requestHandler: timeouts, credentials });
}

function roleLists(encoded, write) {
  const result = new Map();
  const document = encoded ? JSON.parse(encoded) : {};
  assert.ok(document && typeof document === 'object' && !Array.isArray(document), 'Set Route 53 role approvals by Trustspan target');
  for (const [target, roles] of Object.entries(document)) {
    assert.match(target, identifier);
    assert.ok(Array.isArray(roles) && roles.length <= 16, 'Approve up to sixteen Route 53 roles per target');
    const entries = new Map();
    for (const role of roles) {
      assert.ok(role && typeof role === 'object', 'Enter a Route 53 role object');
      requireShape(role, ['roleArn', ...(write ? ['zones'] : []), ...(Object.hasOwn(role, 'externalId') ? ['externalId'] : [])]);
      assert.match(role.roleArn, roleArnPattern, 'Use a standard AWS IAM role ARN for Route 53');
      assert.ok(!entries.has(role.roleArn), 'Duplicate Route 53 role');
      if (role.externalId !== undefined) assert.match(role.externalId, /^[A-Za-z0-9+=,.@:/_-]{2,1224}$/, 'Invalid STS external ID');
      if (write) assert.ok(Array.isArray(role.zones) && role.zones.length >= 1 && role.zones.length <= 32 &&
        role.zones.every(id => hostedZoneId.test(id)), 'Approve exact Route 53 hosted zone IDs for write access');
      entries.set(role.roleArn, role);
    }
    result.set(target, entries);
  }
  return result;
}

function zone(value) {
  assert.ok(typeof value?.Id === 'string' && typeof value.Config?.PrivateZone === 'boolean', 'Route 53 returned an invalid hosted zone');
  const id = value.Id.replace(/^\/hostedzone\//, '');
  assert.match(id, hostedZoneId);
  return { id, name: providerName(value.Name), visibility: value.Config.PrivateZone ? 'private' : 'public', status: 'active' };
}

function recordName(name) {
  return providerName(name.replace(/^\\052\./, '*.'), true);
}

function ds(value) {
  const match = /^([0-9]{1,5})\s+([0-9]{1,3})\s+([0-9]{1,3})\s+((?:[a-fA-F0-9]{2}){1,64})$/.exec(value);
  assert.ok(match, 'Route 53 returned an invalid DS record');
  const [, tag, alg, digest, bytes] = match;
  assert.ok(Number(tag) <= 65535 && Number(alg) <= 255 && Number(digest) <= 255);
  return { keyTag: Number(tag), algorithm: Number(alg), digestType: Number(digest), digest: bytes.toLowerCase() };
}

function recordContent(type, value) {
  assert.ok(typeof value === 'string' && value.length <= 1024);
  if (type === 'CAA') {
    const parts = /^(\d{1,3})\s+(\w{1,15})\s+(".*")$/.exec(value);
    assert.ok(parts, 'Route 53 returned invalid CAA data');
    return normalizeCloudflareDnsValue(type, Number(parts[1]) + ' ' + parts[2] + ' ' + JSON.parse(parts[3]));
  }
  if (type === 'A' || type === 'AAAA') return normalizeCloudflareDnsValue(type, value);
  if (type === 'DS') return ds(value);
  return providerName(value, false, type === 'CNAME');
}

export function route53Value(type, content) {
  if (type === 'DS') {
    const value = [content.keyTag, content.algorithm, content.digestType, content.digest].join(' ');
    assert.deepEqual(ds(value), content, 'Use a canonical DNSSEC delegation signer record');
    return value;
  }
  normalizeCloudflareDnsValue(type, content);
  if (type !== 'CAA') return content;
  const [, flags, tag, value] = /^(\d+) (\w+) (.*)$/.exec(content);
  return flags + ' ' + tag + ' ' + JSON.stringify(value);
}

function recordRows(record, id, name) {
  const type = record.Type;
  if (!supportedTypes.has(type)) return [];
  const policy = routingAttributes.some(key => record[key] !== undefined && record[key] !== false);
  const routing = policy ? 'policy' : 'simple';
  const basis = { name, type, proxied: false, routing };
  if (record.AliasTarget) return [{ ...basis, id, ttl: null, alias: true, content: providerName(record.AliasTarget.DNSName, false, true) }];
  assert.ok(Number.isSafeInteger(record.TTL) && record.TTL >= 0 && record.TTL <= 0x7fffffff);
  assert.ok(Array.isArray(record.ResourceRecords) && record.ResourceRecords.length > 0 && record.ResourceRecords.length <= 500);
  return [...record.ResourceRecords].sort((a, b) => String(a.Value).localeCompare(String(b.Value))).map(({ Value }, index) => ({ ...basis, id: hash({ id, index }).slice(0, 32),
    ttl: record.TTL, content: recordContent(type, Value), providerValue: Value }));
}

async function records(client, selected, abortSignal) {
  const { ListResourceRecordSetsCommand } = sdk();
  const seen = new Set();
  const cursors = new Set();
  const rows = [];
  let cursor = {};
  let partial = false;
  let recordsComplete = false;
  for (let page = 0; page < 5; page++) {
    const data = await client.send(new ListResourceRecordSetsCommand({ HostedZoneId: selected.id, MaxItems: 100, ...cursor }), { abortSignal });
    assert.ok(typeof data.IsTruncated === 'boolean' && Array.isArray(data.ResourceRecordSets) && data.ResourceRecordSets.length <= 100,
      'Route 53 returned invalid record-set pagination');
    for (const raw of data.ResourceRecordSets) {
      assert.ok(typeof raw.Name === 'string' && typeof raw.Type === 'string', 'Route 53 returned an invalid record set');
      const id = hash({ name: raw.Name.toLowerCase(), type: raw.Type, set: raw.SetIdentifier ?? null }).slice(0, 32);
      assert.ok(!seen.has(id), 'Route 53 returned overlapping record-set pages');
      seen.add(id);
      if (!supportedTypes.has(raw.Type)) continue;
      let name;
      try {
        name = recordName(raw.Name);
      } catch {
        partial = true;
        continue;
      }
      assert.ok(name === selected.name || name.endsWith('.' + selected.name), 'Route 53 returned a record outside the enrolled zone');
      try {
        const entries = recordRows(raw, id, name);
        if (rows.length + entries.length > 1000) return { records: rows, scanned: seen.size, recordsComplete: false, partial: true };
        rows.push(...entries);
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION' && !(error instanceof SyntaxError)) throw error;
        partial = true;
      }
    }
    if (!data.IsTruncated) {
      recordsComplete = !partial;
      break;
    }
    assert.ok(typeof data.NextRecordName === 'string' && data.NextRecordName.length <= 1024 &&
      typeof data.NextRecordType === 'string' && data.NextRecordType.length <= 32 &&
      (data.NextRecordIdentifier === undefined || typeof data.NextRecordIdentifier === 'string' && data.NextRecordIdentifier.length <= 128));
    cursor = { StartRecordName: data.NextRecordName, StartRecordType: data.NextRecordType,
      ...(data.NextRecordIdentifier !== undefined && { StartRecordIdentifier: data.NextRecordIdentifier }) };
    const marker = hash(cursor);
    assert.ok(!cursors.has(marker), 'Route 53 repeated a record-set cursor');
    cursors.add(marker);
  }
  return { records: rows.sort((a, b) => a.name.localeCompare(b.name) || a.type.localeCompare(b.type) || a.id.localeCompare(b.id)),
    scanned: seen.size, recordsComplete, partial: !recordsComplete };
}

async function dnssec(client, selected, abortSignal) {
  if (selected.visibility === 'private') return { status: 'not-applicable', expectedDsRecords: [] };
  const { GetDNSSECCommand } = sdk();
  const data = await client.send(new GetDNSSECCommand({ HostedZoneId: selected.id }), { abortSignal });
  const state = data.Status?.ServeSignature;
  assert.ok(['SIGNING', 'NOT_SIGNING', 'DELETING', 'ACTION_NEEDED', 'INTERNAL_FAILURE'].includes(state));
  const keys = data.KeySigningKeys ?? [];
  assert.ok(Array.isArray(keys) && keys.length <= 32);
  const records = keys.filter(key => key.Status === 'ACTIVE').map(key => ds(key.DSRecord));
  if (state === 'SIGNING') assert.ok(records.length, 'Route 53 did not return active DNSSEC delegation data');
  const states = { SIGNING: 'active', NOT_SIGNING: 'disabled', DELETING: 'pending-disabled', ACTION_NEEDED: 'error', INTERNAL_FAILURE: 'error' };
  return { status: states[state], expectedDsRecords: state === 'SIGNING' ? records.sort((a, b) => hash(a).localeCompare(hash(b))) : [] };
}

export class Route53Dns {
  constructor(readers, writers, makeClient = sdkClient) {
    this.readers = roleLists(readers, false);
    this.writers = roleLists(writers, true);
    this.makeClient = makeClient;
    this.clients = new Map();
    const read = new Set([...this.readers.values()].flatMap(entries => [...entries.keys()]));
    for (const entries of this.writers.values()) for (const role of entries.keys()) {
      assert.ok(!read.has(role), 'Route 53 inventory and write roles must be separate');
    }
  }

  roles(target) {
    return [...(this.readers.get(target)?.keys() ?? [])];
  }

  validate(target, readRole) {
    assert.ok(this.readers.get(target)?.has(readRole), 'Choose a Route 53 inventory role approved for this target');
    return roleArnPattern.exec(readRole)[1];
  }

  actionRoles(target, readRole, zoneId) {
    if (!this.readers.get(target)?.has(readRole)) return [];
    const account = roleArnPattern.exec(readRole)[1];
    return [...(this.writers.get(target)?.values() ?? [])].filter(row => roleArnPattern.exec(row.roleArn)[1] === account && row.zones.includes(zoneId))
      .map(row => row.roleArn);
  }

  #client(target, roleArn, write = false) {
    const allowed = (write ? this.writers : this.readers).get(target)?.get(roleArn);
    assert.ok(allowed, 'Choose an approved Route 53 role');
    const key = hash({ target, roleArn, write });
    if (!this.clients.has(key)) {
      if (this.clients.size >= 64) this.clients.delete(this.clients.keys().next().value);
      this.clients.set(key, this.makeClient({ roleArn, externalId: allowed.externalId, write }));
    }
    return this.clients.get(key);
  }

  async discover(target, readRole) {
    const { paginateListHostedZones } = sdk();
    const client = this.#client(target, readRole);
    const abortSignal = AbortSignal.timeout(40_000);
    const seen = new Set();
    const zones = [];
    let partial = false;
    let pages = 0;
    for await (const data of paginateListHostedZones({ client, pageSize: 50, stopOnSameToken: true }, {}, { abortSignal })) {
      assert.ok(Array.isArray(data.HostedZones) && data.HostedZones.length <= 50 && typeof data.IsTruncated === 'boolean');
      for (const item of data.HostedZones) {
        const output = zone(item);
        assert.ok(!seen.has(output.id), 'Route 53 returned overlapping hosted zone pages');
        seen.add(output.id);
        zones.push(output);
        if (zones.length === 500) return { zones: zones.sort((a, b) => a.name.localeCompare(b.name)), partial: data.IsTruncated };
      }
      partial = data.IsTruncated;
      if (partial) assert.ok(typeof data.NextMarker === 'string' && data.NextMarker.length > 0 && data.NextMarker.length <= 1024);
      if (++pages >= 10) break;
    }
    return { zones: zones.sort((a, b) => a.name.localeCompare(b.name)), partial };
  }

  async readZone(target, readRole, selected) {
    const { GetHostedZoneCommand } = sdk();
    assert.match(selected.id, hostedZoneId);
    const client = this.#client(target, readRole);
    const abortSignal = AbortSignal.timeout(55_000);
    const result = await client.send(new GetHostedZoneCommand({ Id: selected.id }), { abortSignal });
    const current = zone(result.HostedZone);
    assert.equal(current.id, selected.id, 'Route 53 returned a different zone');
    assert.equal(current.name, selected.name, 'Route 53 zone name changed from enrollment');
    assert.equal(current.visibility, selected.visibility, 'Route 53 zone visibility changed from enrollment');
    const delegation = result.DelegationSet?.NameServers ?? [];
    assert.ok(Array.isArray(delegation) && delegation.length <= 32);
    const nameservers = current.visibility === 'public' ? uniq(delegation.map(name => providerName(name))) : [];
    const [inventory, security] = await Promise.all([records(client, current, abortSignal), dnssec(client, current, abortSignal).catch(() => null)]);
    return { ...current, ...inventory, nameservers, dnssec: security, partial: inventory.partial || !security };
  }

  async replace(target, readRole, writeRole, proposal) {
    const { ChangeResourceRecordSetsCommand } = sdk();
    assert.ok(this.actionRoles(target, readRole, proposal.zone).includes(writeRole), 'Route 53 write role is no longer approved for this zone');
    const client = this.#client(target, writeRole, true);
    const rows = list => ({ Name: proposal.name + '.', Type: proposal.type, TTL: list[0].ttl,
      ResourceRecords: list.map(row => ({ Value: row.providerValue })) });
    const changes = [...(proposal.before.length ? [{ Action: 'DELETE', ResourceRecordSet: rows(proposal.before) }] : []),
      ...(proposal.after.length ? [{ Action: 'CREATE', ResourceRecordSet: rows(proposal.after) }] : [])];
    assert.ok(changes.length, 'The approved record set did not change');
    const data = await client.send(new ChangeResourceRecordSetsCommand({ HostedZoneId: proposal.zone, ChangeBatch: {
      Comment: 'Trustspan DNS change ' + proposal.id,
      Changes: changes,
    } }), { abortSignal: AbortSignal.timeout(20_000) });
    assert.ok(typeof data.ChangeInfo?.Id === 'string' && /^\/change\/[A-Z0-9]{1,64}$/.test(data.ChangeInfo.Id) &&
      ['PENDING', 'INSYNC'].includes(data.ChangeInfo.Status), 'Route 53 returned an unverified change receipt');
    return { id: data.ChangeInfo.Id, status: data.ChangeInfo.Status };
  }
}
