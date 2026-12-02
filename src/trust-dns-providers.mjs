import assert from 'node:assert/strict';
import { hash, identifier, requireShape } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { cloudflareId, discoverCloudflareZones, providerName, readCloudflareZone } from './trust-cloudflare-dns.mjs';
import { matchesDnsPolicy } from './trust-dns.mjs';
import { hostedZoneId } from './trust-route53.mjs';
import { azureDnsConfig, azureDnsToken, azureDnsZoneId, azureZoneIdentity, discoverAzureDnsZones, readAzureDnsZone } from './trust-azure-dns.mjs';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { windowsDnsConfig, windowsDnsInventory, windowsDnsZone, windowsDnsZoneId } from './trust-windows-dns.mjs';

const date = now => new Date(now).toISOString();
const exact = (a, b) => hash([...new Set(a)].sort()) === hash([...new Set(b)].sort());
const tokenPattern = /^[!-~]{8,4096}$/;
export const dnsProviderKind = source => source.config?.kind ?? source.kind ?? 'cloudflare';
const zonePattern = kind => ({ route53: hostedZoneId, 'azure-dns': azureDnsZoneId, 'windows-dns': windowsDnsZoneId }[kind] ?? cloudflareId);
const providerLabel = source => ({ route53: 'Route 53', 'azure-dns': 'Azure DNS', 'windows-dns': 'Windows DNS' }[dnsProviderKind(source)] ?? 'Cloudflare');

function visibleRecords(zone, hostname) {
  return zone.records.filter(record => record.name === hostname ||
    record.type === 'CAA' && hostname.endsWith('.' + record.name) ||
    ['NS', 'DS'].includes(record.type) && record.name === zone.name);
}

function relation(zone, enrollment, check, coverage, now, bindingAt) {
  const rule = enrollment.config;
  const evidence = (!bindingAt || check.observedAt > bindingAt) && Date.parse(check.expiresAt) > now &&
    matchesDnsPolicy(enrollment, check) ? check.dns : null;
  const relations = { address: 'unverified', nameservers: 'unverified', caa: 'unverified', delegation: 'unverified' };
  if (!zone || zone.status !== 'active' || !evidence || coverage === 'stale') return { resolver: evidence, relations };
  const hostRecords = zone.records.filter(item => item.name === rule.name && [rule.recordType, 'CNAME'].includes(item.type));
  if (hostRecords.some(item => item.proxied)) relations.address = 'proxied';
  else if (hostRecords.some(item => item.privateRouting)) relations.address = 'private-routing';
  else if (hostRecords.some(item => item.type === 'CNAME' || item.alias)) relations.address = 'alias';
  else if (hostRecords.some(item => item.routing === 'policy')) relations.address = 'routing-policy';
  else if (zone.recordsComplete && hostRecords.length && evidence.addresses.length) {
    relations.address = exact(hostRecords.map(item => item.content), evidence.addresses) ? 'match' : 'different';
  }
  const audit = evidence.zoneAudit;
  if (audit) {
    if (zone.nameservers.length && audit.queries.NS !== 'unverified') {
      relations.nameservers = exact(zone.nameservers, audit.nameservers) ? 'match' : 'different';
    }
    if (zone.recordsComplete && audit.queries.CAA !== 'unverified' && !zone.records.some(item => item.name === zone.name &&
      (item.type === 'CNAME' || item.type === 'CAA' && item.routing === 'policy'))) {
      const caa = zone.records.filter(item => item.type === 'CAA' && item.name === zone.name).map(item => item.content);
      relations.caa = exact(caa, audit.caa) ? 'match' : 'different';
    }
    const expectedDs = zone.dnssec?.expectedDsRecords ?? [zone.dnssec?.expectedDs].filter(Boolean);
    if (expectedDs.length && audit.queries.DS !== 'unverified') {
      relations.delegation = audit.delegation.some(value => expectedDs.some(item => hash(value) === hash(item))) ? 'match' : 'different';
    }
  }
  return { resolver: evidence, relations };
}

function projection(zone, hostname) {
  if (!zone) return null;
  const { status, nameservers, dnssec, partial } = zone;
  const records = visibleRecords(zone, hostname).map(({ id, ...record }) => hash(record)).sort();
  return { status, nameservers, dnssec, partial, records };
}

export class DnsProviders {
  constructor(trust, setup, topology, writable, fetcher = fetch, route53 = null) {
    this.trust = trust;
    this.setup = setup;
    this.topology = topology;
    this.writable = writable;
    this.fetcher = fetcher;
    this.route53 = route53;
    this.db = trust.db;
    this.running = new Map();
    this.nextTick = 0;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_dns_sources (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      'config TEXT NOT NULL,secret TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_dns_snapshots (scope TEXT NOT NULL,source TEXT NOT NULL,zone TEXT NOT NULL,revision TEXT NOT NULL,' +
      'checked_at INTEGER NOT NULL,error TEXT,document TEXT,PRIMARY KEY(scope,source,zone));' +
      'CREATE TABLE IF NOT EXISTS trust_windows_dns_receipts (scope TEXT NOT NULL,source TEXT NOT NULL,revision TEXT NOT NULL,' +
      'observed_at TEXT NOT NULL,state TEXT NOT NULL,zones TEXT NOT NULL,evidence TEXT NOT NULL,PRIMARY KEY(scope,source));' +
      'CREATE TABLE IF NOT EXISTS trust_dns_associations (scope TEXT NOT NULL,path TEXT NOT NULL,source TEXT NOT NULL,zone TEXT NOT NULL,updated_at TEXT NOT NULL,' +
      'PRIMARY KEY(scope,path));');
  }

  #sources(target) {
    return this.db.prepare('SELECT s.id,s.revision,s.config,s.secret,w.observed_at,w.state,w.zones AS discovered FROM trust_dns_sources s ' +
      'LEFT JOIN trust_windows_dns_receipts w ON w.scope=s.scope AND w.source=s.id AND w.revision=s.revision WHERE s.scope=? ORDER BY s.id')
      .all(this.setup.scope(target)).map(({ id, revision, config, secret, observed_at, state, discovered }) => {
        config = JSON.parse(config);
        if (!config.windows) return { id, revision, config, secret };
        const manual = config.zones;
        return { id, revision, secret, manual, collection: observed_at ? { observedAt: observed_at, state } : null,
          config: { ...config, zones: [...manual, ...JSON.parse(discovered ?? '[]')] } };
      });
  }

  #secret(target, id, revision, accountId, input) {
    assert.match(id, identifier);
    assert.match(accountId, cloudflareId, 'Enter the Cloudflare account ID');
    const prior = this.#sources(target).find(source => source.id === id);
    assert.equal(revision, prior?.revision ?? null, 'DNS provider connection changed');
    if (input === '') {
      assert.ok(prior?.config.accountId === accountId && dnsProviderKind(prior) === 'cloudflare', 'Enter the read token for this Cloudflare account');
      return { prior, token: this.setup.open(target, prior.secret).token };
    }
    assert.ok(typeof input === 'string' && tokenPattern.test(input), 'Enter a scoped Cloudflare API token');
    return { prior, token: input };
  }

  #azureCredential(target, prior, config, token) {
    if (token === '') {
      assert.ok(prior?.config.azure && hash(prior.config.azure) === hash(config), 'Enter the client secret for this Azure DNS connection');
      return this.setup.open(target, prior.secret).token;
    }
    assert.ok(typeof token === 'string' && tokenPattern.test(token), 'Enter the Microsoft Entra client secret');
    return token;
  }

  async discover(target, input) {
    if (input.kind === 'azure-dns') {
      requireShape(input, ['kind', 'id', 'revision', 'azure', 'token']);
      assert.match(input.id, identifier);
      const prior = this.#sources(target).find(source => source.id === input.id);
      assert.equal(input.revision, prior?.revision ?? null, 'DNS provider connection changed');
      assert.ok(!prior || dnsProviderKind(prior) === 'azure-dns', 'Use a new connection ID to change DNS providers');
      const config = azureDnsConfig(input.azure);
      const token = await azureDnsToken(config, this.#azureCredential(target, prior, config, input.token), this.fetcher);
      return discoverAzureDnsZones(config, token, this.fetcher);
    }
    if (input.kind === 'route53') {
      requireShape(input, ['kind', 'id', 'revision', 'readRole']);
      assert.match(input.id, identifier);
      const prior = this.#sources(target).find(source => source.id === input.id);
      assert.equal(input.revision, prior?.revision ?? null, 'DNS provider connection changed');
      assert.ok(this.route53, 'Approve a Route 53 role on this Trustspan target');
      return this.route53.discover(target, input.readRole);
    }
    requireShape(input, ['id', 'revision', 'accountId', 'token']);
    const { token } = this.#secret(target, input.id, input.revision, input.accountId, input.token);
    return discoverCloudflareZones(input.accountId, token, this.fetcher);
  }

  configure(target, actor, input) {
    requireShape(input, ['id', 'revision', 'configuration', 'token']);
    assert.match(input.id, identifier);
    const scope = this.setup.scope(target);
    this.trust.transaction(() => {
      if (input.configuration === null) {
        const prior = this.#sources(target).find(source => source.id === input.id);
        assert.ok(prior && prior.revision === input.revision, 'DNS provider connection changed');
        this.db.prepare('DELETE FROM trust_dns_sources WHERE scope=? AND id=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_dns_snapshots WHERE scope=? AND source=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_windows_dns_receipts WHERE scope=? AND source=?').run(scope, input.id);
      } else {
        const kind = dnsProviderKind(input.configuration);
        assert.ok(['route53', 'cloudflare', 'azure-dns', 'windows-dns'].includes(kind), 'Choose a supported DNS provider');
        requireShape(input.configuration, ['label', 'intervalMinutes', 'zones',
          ...(kind === 'route53' ? ['kind', 'readRole'] : kind === 'azure-dns' ? ['kind', 'azure'] : kind === 'windows-dns' ? ['kind', 'windows'] :
            ['accountId', ...(Object.hasOwn(input.configuration, 'kind') ? ['kind'] : []),
              ...(Object.hasOwn(input.configuration, 'edgeCertificates') ? ['edgeCertificates'] : [])])]);
        const edgeCertificates = input.configuration.edgeCertificates ?? false;
        assert.ok(typeof edgeCertificates === 'boolean', 'Choose whether to collect Cloudflare edge certificates');
        const { label, intervalMinutes, zones, readRole } = input.configuration;
        const sources = this.#sources(target);
        const prior = sources.find(source => source.id === input.id);
        assert.equal(input.revision, prior?.revision ?? null, 'DNS provider connection changed');
        assert.ok(!prior || dnsProviderKind(prior) === kind, 'Use a new connection ID to change DNS providers');
        let accountId = input.configuration.accountId;
        let secret;
        let azure;
        let windows;
        if (kind === 'azure-dns') {
          azure = azureDnsConfig(input.configuration.azure);
          accountId = azure.subscriptionId;
          const token = this.#azureCredential(target, prior, azure, input.token);
          secret = input.token ? this.setup.secretBox(target, { token }) : prior.secret;
        } else if (kind === 'route53') {
          assert.ok(this.route53 && input.token === '', 'Route 53 uses a deployment-approved IAM role');
          accountId = this.route53.validate(target, readRole);
          secret = '';
        } else if (kind === 'windows-dns') {
          assert.equal(input.token, '', 'Windows DNS uses a signed collector');
          windows = windowsDnsConfig(input.configuration.windows);
          assert.ok(this.trust.scope(target).trust.evidenceKeys.some(key => evidenceKeyId(key) === windows.signer),
            'Choose a Windows DNS collector key enrolled on this target');
          assert.ok(!sources.some(row => row.id !== input.id && row.config.windows?.server === windows.server),
            'This Windows DNS server is already enrolled on the target');
          accountId = windows.server;
          secret = '';
        } else {
          const { token } = this.#secret(target, input.id, input.revision, accountId, input.token);
          secret = input.token ? this.setup.secretBox(target, { token }) : prior.secret;
        }
        assert.ok(prior || sources.length < 8, 'Enroll up to eight DNS provider connections per target');
        assert.ok(typeof label === 'string' && label.trim() && label.length <= 100 && !/[\r\n\0]/.test(label), 'Enter a DNS connection name');
        assert.ok(Number.isSafeInteger(intervalMinutes) && intervalMinutes >= 1 && intervalMinutes <= 1440, 'Use a refresh interval of 1–1440 minutes');
        assert.ok(Array.isArray(zones) && (zones.length > 0 || windows?.autoDiscover) && zones.length <= 16,
          'Select one to sixteen DNS zones or enable Windows DNS discovery');
        const claimed = new Set(sources.filter(source => source.id !== input.id).flatMap(source => source.config.zones.map(item => item.id)));
        const selected = zones.map(value => {
          if (windows) {
            const zone = windowsDnsZone(windows, value);
            assert.ok(!claimed.has(zone.id), 'This Windows DNS zone scope is already enrolled');
            claimed.add(zone.id);
            return zone;
          }
          requireShape(value, ['id', 'name', ...(kind !== 'cloudflare' ? ['visibility'] : [])]);
          if (kind === 'azure-dns') {
            const selected = azureZoneIdentity(value.id, accountId);
            assert.equal(selected.name, providerName(value.name), 'Azure DNS zone name differs from its resource ID');
            assert.equal(selected.visibility, value.visibility, 'Azure DNS visibility differs from its resource ID');
            value = selected;
          }
          assert.match(value.id, zonePattern(kind), 'Enter the provider zone ID');
          assert.ok(!claimed.has(value.id), 'This DNS zone is already enrolled on the target');
          claimed.add(value.id);
          const name = providerName(value.name);
          assert.ok(name.includes('.'), 'Enter the complete DNS zone name');
          if (kind === 'route53') assert.ok(['public', 'private'].includes(value.visibility), 'Choose the Route 53 hosted zone visibility');
          return { id: value.id, name, ...(kind !== 'cloudflare' && { visibility: value.visibility }) };
        });
        const config = { label: label.trim(), accountId, intervalMinutes, zones: selected, ...(kind === 'route53' && { kind, readRole }),
          ...(azure && { kind, azure }), ...(windows && { kind, windows }), ...(edgeCertificates && { edgeCertificates }) };
        const revision = hash({ config, secret, prior: prior?.revision ?? null });
        this.db.prepare('INSERT INTO trust_dns_sources VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET ' +
          'revision=excluded.revision,config=excluded.config,secret=excluded.secret').run(scope, input.id, revision, JSON.stringify(config), secret);
        if (windows) this.db.prepare('DELETE FROM trust_windows_dns_receipts WHERE scope=? AND source=?').run(scope, input.id);
        const keep = new Set(selected.filter(item => !windows && prior?.config.accountId === accountId && prior.config.readRole === readRole &&
          hash(prior.config.azure ?? null) === hash(azure ?? null) &&
          prior.config.zones.some(saved => saved.id === item.id && saved.name === item.name && saved.visibility === item.visibility)).map(item => item.id));
        for (const saved of prior?.config.zones ?? []) {
          if (keep.has(saved.id)) {
            this.db.prepare("UPDATE trust_dns_snapshots SET revision=?, checked_at=0, error='Refresh required after editing' WHERE scope=? AND source=? AND zone=?")
              .run(revision, scope, input.id, saved.id);
          } else this.db.prepare('DELETE FROM trust_dns_snapshots WHERE scope=? AND source=? AND zone=?').run(scope, input.id, saved.id);
        }
      }
      this.setup.audit(target, actor, input.configuration ? 'configure-dns-provider' : 'remove-dns-provider', input.id);
    });
  }

  #snapshot(scope, source, zoneId) {
    const row = this.db.prepare('SELECT checked_at,error,document FROM trust_dns_snapshots WHERE scope=? AND source=? AND zone=? AND revision=?')
      .get(scope, source.id, zoneId, source.revision);
    return { checkedAt: row?.checked_at || null, error: row?.error ?? null, observation: row?.document ? JSON.parse(row.document) : null };
  }

  connection(target, sourceId, zoneId) {
    const source = this.#sources(target).find(item => item.id === sourceId);
    const zone = source?.config.zones.find(item => item.id === zoneId);
    assert.ok(zone, 'Choose an enrolled DNS provider zone');
    return { source, zone };
  }

  windowsActionSnapshot(target, source, zone, now) {
    const { observation, error } = this.#snapshot(this.setup.scope(target), source, zone.id);
    assert.ok(!error && observation?.recordsComplete && observation.adIntegrated &&
      Date.parse(observation.observedAt) + Math.min(source.config.intervalMinutes * 120_000, 120_000) > now,
    'Refresh the signed Windows DNS inventory for this Active Directory zone scope');
    return observation;
  }

  async readZone(target, source, zone, azureToken = null, inventoryRefresh = false) {
    assert.notEqual(dnsProviderKind(source), 'windows-dns', 'Windows DNS inventory arrives through its signed collector');
    if (dnsProviderKind(source) === 'azure-dns') {
      const token = await (azureToken ?? azureDnsToken(source.config.azure, this.setup.open(target, source.secret).token, this.fetcher));
      return readAzureDnsZone(source.config.azure, zone, token, this.fetcher);
    }
    if (dnsProviderKind(source) === 'route53') return this.route53.readZone(target, source.config.readRole, zone);
    const { token } = this.setup.open(target, source.secret);
    return readCloudflareZone(source.config.accountId, zone, token, this.fetcher, inventoryRefresh && source.config.edgeCertificates);
  }

  affectedPaths(target, source, zone, name, type, now) {
    return this.#zoneLinks(this.#sources(target), this.#links(target, now), source, zone).filter(({ enrollment }) => {
      const rule = enrollment.config;
      return type === 'DS' ? rule.zone === name : type === 'CAA' ? rule.name === name || rule.name.endsWith('.' + name) :
        rule.name === name && rule.recordType === type;
    });
  }

  bind(target, actor, input) {
    requireShape(input, ['workflow', 'path', 'association']);
    return this.trust.transaction(() => {
      const id = hash({ workflow: input.workflow, path: input.path });
      const policy = this.topology.corrections(target).find(item => item.kind === 'dns' && item.id === id);
      assert.ok(policy, 'Choose a workflow path with a DNS policy');
      const scope = this.setup.scope(target);
      let sourceId = '';
      let zoneId = '';
      if (input.association !== null) {
        requireShape(input.association, ['source', 'zone']);
        const { source, zone } = this.connection(target, input.association.source, input.association.zone);
        assert.equal(zone.name, policy.value.config.zone, 'The provider zone differs from the workflow DNS policy');
        sourceId = source.id;
        zoneId = zone.id;
      }
      const current = this.#bindings(target).get(id);
      if ((current?.source ?? '') === sourceId && (current?.zone ?? '') === zoneId) return;
      this.db.prepare('INSERT INTO trust_dns_associations VALUES (?,?,?,?,?) ON CONFLICT(scope,path) DO UPDATE SET ' +
        'source=excluded.source,zone=excluded.zone,updated_at=excluded.updated_at')
        .run(scope, id, sourceId, zoneId, date(Date.now()));
      this.setup.audit(target, actor, 'associate-dns-provider-path', id);
    });
  }

  #bindings(target) {
    const scope = this.setup.scope(target);
    return new Map(this.db.prepare('SELECT path,source,zone,updated_at AS updatedAt FROM trust_dns_associations WHERE scope=?').all(scope)
      .map(({ path, source, zone, updatedAt }) => [path, { source, zone, updatedAt }]));
  }

  #zoneLinks(sources, links, source, zone) {
    const uniqueName = zone.visibility !== 'private' && sources.reduce((total, entry) =>
      total + entry.config.zones.filter(row => row.name === zone.name).length, 0) === 1;
    return (links.get(zone.name) ?? []).filter(({ association }) =>
      association?.source ? association.source === source.id && association.zone === zone.id : uniqueName);
  }

  #links(target, now) {
    const policies = new Map(this.topology.corrections(target).filter(item => item.kind === 'dns').map(item => [item.id, item.value]));
    const associations = this.#bindings(target);
    const byZone = new Map();
    for (const workflow of this.trust.view(target, now).workflows) {
      for (const path of workflow.health.paths) {
        const id = hash({ workflow: workflow.id, path: path.path.id });
        const enrollment = policies.get(id);
        if (!enrollment) continue;
        if (!byZone.has(enrollment.config.zone)) byZone.set(enrollment.config.zone, []);
        for (const check of pathChecks(path)) byZone.get(enrollment.config.zone)
          .push({ workflow, path, enrollment, check, association: associations.get(id) ?? null });
      }
    }
    return byZone;
  }

  view(target, now = Date.now(), selectedZone = null) {
    const scope = this.setup.scope(target);
    const sources = this.#sources(target);
    if (selectedZone !== null) {
      assert.ok(cloudflareId.test(selectedZone) || hostedZoneId.test(selectedZone) || azureDnsZoneId.test(selectedZone) ||
        windowsDnsZoneId.test(selectedZone), 'Enter an enrolled DNS zone ID');
      const owner = sources.find(source => source.config.zones.some(zone => zone.id === selectedZone));
      assert.ok(owner, 'Unknown DNS zone for this target');
      const { observation } = this.#snapshot(scope, owner, selectedZone);
      return { records: observation?.records ?? [], ...(owner.config.edgeCertificates && { edgePacks: observation?.edgeTls?.packs ?? [],
        customEdgeCertificates: observation?.edgeTls?.custom?.certificates ?? [] }) };
    }
    const links = this.#links(target, now);
    const policies = new Map();
    for (const rows of links.values()) for (const { workflow, path, enrollment, association } of rows) {
      policies.set(hash({ workflow: workflow.id, path: path.path.id }), { workflow: workflow.id, name: workflow.name, path: path.path.id,
        hostname: enrollment.config.name, zone: enrollment.config.zone,
        association: association?.source ? { source: association.source, zone: association.zone } : null });
    }
    return { storageReady: Boolean(this.setup.key), policies: [...policies.values()], route53Roles: this.route53?.roles(target) ?? [],
      targetSha256: scope, windowsDnsSigners: (this.trust.scope(target).trust?.evidenceKeys ?? []).map(evidenceKeyId), sources: sources.map(source => ({
      id: source.id, revision: source.revision, ...source.config, refreshing: this.running.has(scope + ':' + source.id),
      ...(source.config.windows && { manual: source.manual, collection: source.collection && {
        ...source.collection, state: Date.parse(source.collection.observedAt) + source.config.intervalMinutes * 120_000 <= now ?
          'stale' : source.collection.state,
      } }),
      zones: source.config.zones.map(enrolled => {
        const { checkedAt, error, observation } = this.#snapshot(scope, source, enrolled.id);
        const coverage = !observation ? 'unverified' : error || Date.parse(observation.observedAt) + source.config.intervalMinutes * 120_000 <= now ?
          'stale' : observation.partial ? 'partial' : 'current';
        const paths = this.#zoneLinks(sources, links, source, enrolled).map(({ workflow, path, enrollment, check, association }) => ({
          workflow: workflow.id, name: workflow.name, path: path.path.id, from: path.path.from.name, to: path.path.to.name,
          owner: path.owner, vantage: check.vantage ?? null, hostname: enrollment.config.name, observedAt: check.observedAt,
          ...(source.config.edgeCertificates && { clientTls: check.evidence && Date.parse(check.expiresAt) > now &&
            (!association?.updatedAt || check.observedAt > association.updatedAt) && check.identitySha256 ?
            { fingerprint: check.identitySha256, status: check.status } : null }),
          ...relation(observation, enrollment, check, coverage, now, association?.updatedAt),
        }));
        const { records, edgeTls, ...metadata } = observation ?? {};
        const summary = observation ? { ...metadata, recordsCount: records.length } : null;
        const edgeCoverage = edgeTls && edgeTls.coverage !== 'unverified' && coverage === 'stale' ? 'stale' : edgeTls?.coverage ?? 'unverified';
        const custom = edgeTls?.custom;
        const customCoverage = coverage === 'stale' && custom && custom.coverage !== 'unverified' ? 'stale' : custom?.coverage ?? 'unverified';
        return { ...enrolled, observation: summary, coverage, error, checkedAt: checkedAt ? date(checkedAt) : null, paths,
          ...(source.config.edgeCertificates && { edgeTls: { coverage: edgeCoverage, count: edgeTls?.packs.length ?? 0,
            custom: { coverage: customCoverage, count: custom?.certificates.length ?? 0, plan: custom?.plan ?? null } } }) };
      }),
    })) };
  }

  refresh(target, id) {
    const scope = this.setup.scope(target);
    const key = scope + ':' + id;
    if (this.running.has(key)) return this.running.get(key);
    const source = this.#sources(target).find(item => item.id === id);
    assert.ok(source, 'Unknown DNS provider connection');
    assert.notEqual(dnsProviderKind(source), 'windows-dns', 'Run the enrolled Windows DNS collector to refresh inventory');
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    const run = this.#refresh(target, scope, source).finally(() => this.running.delete(key));
    this.running.set(key, run);
    return run;
  }

  async #refresh(target, scope, source) {
    const provider = providerLabel(source);
    const azureToken = dnsProviderKind(source) === 'azure-dns' ?
      Promise.resolve().then(() => azureDnsToken(source.config.azure, this.setup.open(target, source.secret).token, this.fetcher)) : null;
    for (let i = 0; i < source.config.zones.length; i += 3) {
      const results = await Promise.all(source.config.zones.slice(i, i + 3).map(async zone => {
        try {
          const data = await this.readZone(target, source, zone, azureToken, true);
          return { zone, current: { ...data, observedAt: date(Date.now()) }, error: null };
        } catch (cause) {
          const status = cause.status ?? cause.$metadata?.httpStatusCode;
          return { zone, current: null, error: status ? provider + ' returned HTTP ' + status + '.' : provider + ' zone inventory could not be verified.' };
        }
      }));
      const saved = this.trust.transaction(() => {
        const sources = this.#sources(target);
        if (!this.writable() || !sources.some(item => item.id === source.id && item.revision === source.revision)) return false;
        const at = Date.now();
        const links = this.#links(target, at);
        for (const { zone, current, error } of results) {
          const prior = this.#snapshot(scope, source, zone.id);
          this.#saveSnapshot(scope, source, zone, at, error, current ?? prior.observation);
          this.#notify(target, scope, source, zone, prior, current, this.#zoneLinks(sources, links, source, zone), at);
        }
        return true;
      });
      if (!saved) return;
    }
  }

  #saveSnapshot(scope, source, zone, at, error, value) {
    this.db.prepare('INSERT INTO trust_dns_snapshots VALUES (?,?,?,?,?,?,?) ON CONFLICT(scope,source,zone) DO UPDATE SET ' +
      'revision=excluded.revision,checked_at=excluded.checked_at,error=excluded.error,document=excluded.document')
      .run(scope, source.id, zone.id, source.revision, at, error, JSON.stringify(value));
  }

  publishWindows(target, document, now = Date.now()) {
    const scope = this.setup.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'windows-dns-inventory', this.trust.scope(target).trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'source', 'revision', 'observedAt', 'inventory']);
    assert.equal(payload.schemaVersion, 1);
    assert.equal(payload.targetSha256, scope, 'Windows DNS inventory belongs to another target');
    freshness(payload.observedAt, now, 1200);
    return this.trust.transaction(() => {
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      const sources = this.#sources(target);
      const source = sources.find(row => row.id === payload.source);
      assert.ok(source?.config.windows && source.revision === payload.revision && source.config.windows.signer === signer,
        'The Windows DNS enrollment or signing key changed');
      const { state, zones } = windowsDnsInventory(source.config.windows, payload.inventory);
      const existing = this.db.prepare('SELECT observed_at,evidence FROM trust_windows_dns_receipts WHERE scope=? AND source=? AND revision=?')
        .get(scope, source.id, source.revision);
      if (existing && payload.observedAt <= existing.observed_at) {
        assert.equal(hash(document), hash(JSON.parse(existing.evidence)), 'Stale or conflicting Windows DNS inventory');
        return { source: source.id, observedAt: payload.observedAt, duplicate: true };
      }
      const observed = new Map(zones.map(zone => [zone.identity.id, zone]));
      const manual = new Set(source.manual.map(zone => zone.id));
      const enrolled = new Map(source.config.zones.map(zone => [zone.id, zone]));
      let coverage = state;
      for (const { identity, observation } of zones) {
        if (enrolled.has(identity.id)) continue;
        assert.ok(source.config.windows.autoDiscover && observation.adIntegrated, 'Unexpected Windows DNS zone scope');
        if (enrolled.size < 16) enrolled.set(identity.id, identity);
        else coverage = 'partial';
      }
      const discovered = [...enrolled.values()].filter(zone => !manual.has(zone.id));
      this.db.prepare('INSERT INTO trust_windows_dns_receipts VALUES (?,?,?,?,?,?,?) ON CONFLICT(scope,source) DO UPDATE SET ' +
        'revision=excluded.revision,observed_at=excluded.observed_at,state=excluded.state,zones=excluded.zones,evidence=excluded.evidence')
        .run(scope, source.id, source.revision, payload.observedAt, coverage, JSON.stringify(discovered), JSON.stringify(document));
      source.config.zones = [...enrolled.values()];
      const at = Date.parse(payload.observedAt);
      const links = this.#links(target, now);
      for (const zone of enrolled.values()) {
        const prior = this.#snapshot(scope, source, zone.id);
        const received = observed.get(zone.id);
        const current = received && received.state !== 'unverified' ? { ...received.observation, observedAt: payload.observedAt } : null;
        this.#saveSnapshot(scope, source, zone, at, current ? null : 'No current inventory from the enrolled Windows DNS scope.',
          current ?? prior.observation);
        this.#notify(target, scope, source, zone, prior, current, this.#zoneLinks(sources, links, source, zone), now);
      }
      return { source: source.id, observedAt: payload.observedAt, zones: enrolled.size, coverage };
    });
  }

  windowsReceipt(target, id) {
    const source = this.#sources(target).find(row => row.id === id && row.config.windows);
    assert.ok(source, 'Unknown Windows DNS connection');
    const row = this.db.prepare('SELECT evidence FROM trust_windows_dns_receipts WHERE scope=? AND source=? AND revision=?')
      .get(this.setup.scope(target), id, source.revision);
    assert.ok(row, 'No signed Windows DNS inventory is available');
    return { evidence: seal({ schemaVersion: 1, kind: 'windows-dns-report', targetSha256: this.setup.scope(target),
      at: date(Date.now()), source: id, revision: source.revision, windows: source.config.windows,
      inventory: JSON.parse(row.evidence),
    }, this.trust.scope(target).privateKey) };
  }

  #expireWindows(target, scope, sources, source, now) {
    if (!source.collection || Date.parse(source.collection.observedAt) + source.config.intervalMinutes * 120_000 > now) return;
    const overdue = source.config.zones.map(zone => ({ zone, prior: this.#snapshot(scope, source, zone.id) }))
      .filter(({ prior }) => prior.observation && !prior.error);
    if (!overdue.length) return;
    this.trust.transaction(() => {
      const links = this.#links(target, now);
      for (const { zone, prior } of overdue) {
        this.#saveSnapshot(scope, source, zone, prior.checkedAt, 'The Windows DNS collector missed its expected interval.', prior.observation);
        this.#notify(target, scope, source, zone, prior, null, this.#zoneLinks(sources, links, source, zone), now);
      }
    });
  }

  #notify(target, scope, source, zone, prior, current, paths, at) {
    const seen = new Map();
    const provider = providerLabel(source);
    for (const { workflow, path, enrollment, check } of paths) {
      if (!workflow.policy || !path.owner?.id) continue;
      const name = enrollment.config.name;
      const signals = new Map();
      if (!current && !prior.error || current?.partial && prior.observation && !prior.observation.partial) {
        signals.set('coverage-lost', provider + (current ? ' DNS inventory is partial' : ' DNS inventory unavailable'));
      }
      if (current && !current.partial && (prior.error && prior.checkedAt || prior.observation?.partial)) {
        signals.set('coverage-restored', provider + ' DNS inventory restored');
      }
      if (current && !current.partial && prior.observation && !prior.observation.partial &&
        hash(projection(prior.observation, name)) !== hash(projection(current, name))) {
        signals.set('changed', provider + ' DNS configuration changed');
      }
      for (const [signal, detail] of signals) {
        const key = hash({ workflow: workflow.id, signal });
        if (!seen.has(key)) seen.set(key, { workflow, signal, findings: [] });
        seen.get(key).findings.push({ from: path.path.from.name, to: path.path.to.name, vantage: check.vantage ?? null, status: signal,
          detail: name + ' · ' + detail, supportGroup: path.owner });
      }
    }
    for (const { workflow, signal, findings } of seen.values()) {
      const recipients = [...new Set(findings.map(item => item.supportGroup.id))].sort();
      const id = hash({ scope, source: source.id, zone: zone.id, previous: prior.checkedAt, workflow: workflow.id, signal, recipients });
      const message = { id, kind: 'dns-provider-' + signal, target, workflow: workflow.id,
        name: workflow.name, at: date(at), recipients, findings };
      this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)').run(id, scope, at, JSON.stringify(message));
    }
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextTick || this.running.size >= 4) return;
    this.nextTick = now + 5000;
    const due = [];
    const checked = this.db.prepare('SELECT MIN(checked_at) AS at, COUNT(*) AS count FROM trust_dns_snapshots WHERE scope=? AND source=? AND revision=?');
    for (const target of targets) {
      const scope = this.setup.scope(target);
      const sources = this.#sources(target);
      for (const source of sources) {
        if (source.config.windows) {
          this.#expireWindows(target, scope, sources, source, now);
          continue;
        }
        if (this.running.has(scope + ':' + source.id)) continue;
        const row = checked.get(scope, source.id, source.revision);
        const last = row.count === source.config.zones.length ? row.at : 0;
        if (last + source.config.intervalMinutes * 60_000 <= now) due.push({ target, source: source.id, last });
      }
    }
    due.sort((a, b) => a.last - b.last);
    for (const item of due.slice(0, 4 - this.running.size)) void this.refresh(item.target, item.source).catch(() => {});
  }
}
