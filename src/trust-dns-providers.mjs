import assert from 'node:assert/strict';
import { hash, identifier, requireShape } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { cloudflareId, discoverCloudflareZones, providerName, readCloudflareZone } from './trust-cloudflare-dns.mjs';
import { matchesDnsPolicy } from './trust-dns.mjs';

const date = now => new Date(now).toISOString();
const exact = (a, b) => hash([...new Set(a)].sort()) === hash([...new Set(b)].sort());
const tokenPattern = /^[!-~]{8,4096}$/;

function visibleRecords(zone, hostname) {
  return zone.records.filter(record => record.name === hostname ||
    record.type === 'CAA' && hostname.endsWith('.' + record.name) ||
    ['NS', 'DS'].includes(record.type) && record.name === zone.name);
}

function relation(zone, enrollment, check, coverage, now) {
  const rule = enrollment.config;
  const evidence = Date.parse(check.expiresAt) > now && matchesDnsPolicy(enrollment, check) ? check.dns : null;
  const relations = { address: 'unverified', nameservers: 'unverified', caa: 'unverified', delegation: 'unverified' };
  if (!zone || zone.status !== 'active' || !evidence || coverage === 'stale') return { resolver: evidence, relations };
  const hostRecords = zone.records.filter(item => item.name === rule.name && [rule.recordType, 'CNAME'].includes(item.type));
  if (hostRecords.some(item => item.proxied)) relations.address = 'proxied';
  else if (hostRecords.some(item => item.type === 'CNAME')) relations.address = 'alias';
  else if (zone.recordsComplete && hostRecords.length && evidence.addresses.length) {
    relations.address = exact(hostRecords.map(item => item.content), evidence.addresses) ? 'match' : 'different';
  }
  const audit = evidence.zoneAudit;
  if (audit) {
    if (zone.nameservers.length && audit.queries.NS !== 'unverified') {
      relations.nameservers = exact(zone.nameservers, audit.nameservers) ? 'match' : 'different';
    }
    if (zone.recordsComplete && audit.queries.CAA !== 'unverified' && !zone.records.some(item => item.name === zone.name && item.type === 'CNAME')) {
      const caa = zone.records.filter(item => item.type === 'CAA' && item.name === zone.name).map(item => item.content);
      relations.caa = exact(caa, audit.caa) ? 'match' : 'different';
    }
    if (zone.dnssec?.expectedDs && audit.queries.DS !== 'unverified') {
      relations.delegation = audit.delegation.some(value => hash(value) === hash(zone.dnssec.expectedDs)) ? 'match' : 'different';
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
  constructor(trust, setup, topology, writable, fetcher = fetch) {
    this.trust = trust;
    this.setup = setup;
    this.topology = topology;
    this.writable = writable;
    this.fetcher = fetcher;
    this.db = trust.db;
    this.running = new Map();
    this.nextTick = 0;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_dns_sources (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      'config TEXT NOT NULL,secret TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_dns_snapshots (scope TEXT NOT NULL,source TEXT NOT NULL,zone TEXT NOT NULL,revision TEXT NOT NULL,' +
      'checked_at INTEGER NOT NULL,error TEXT,document TEXT,PRIMARY KEY(scope,source,zone));');
  }

  #sources(target) {
    return this.db.prepare('SELECT id,revision,config,secret FROM trust_dns_sources WHERE scope=? ORDER BY id').all(this.setup.scope(target))
      .map(row => ({ ...row, config: JSON.parse(row.config) }));
  }

  #secret(target, id, revision, accountId, input) {
    assert.match(id, identifier);
    assert.match(accountId, cloudflareId, 'Enter the Cloudflare account ID');
    const prior = this.#sources(target).find(source => source.id === id);
    assert.equal(revision, prior?.revision ?? null, 'DNS provider connection changed');
    if (input === '') {
      assert.ok(prior?.config.accountId === accountId, 'Enter the read token for this Cloudflare account');
      return { prior, token: this.setup.open(target, prior.secret).token };
    }
    assert.ok(typeof input === 'string' && tokenPattern.test(input), 'Enter a scoped Cloudflare API token');
    return { prior, token: input };
  }

  async discover(target, input) {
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
      } else {
        requireShape(input.configuration, ['label', 'accountId', 'intervalMinutes', 'zones']);
        const { label, accountId, intervalMinutes, zones } = input.configuration;
        const { prior, token } = this.#secret(target, input.id, input.revision, accountId, input.token);
        const sources = this.#sources(target);
        assert.ok(prior || sources.length < 8, 'Enroll up to eight DNS provider connections per target');
        assert.ok(typeof label === 'string' && label.trim() && label.length <= 100 && !/[\r\n\0]/.test(label), 'Enter a DNS connection name');
        assert.ok(Number.isSafeInteger(intervalMinutes) && intervalMinutes >= 1 && intervalMinutes <= 1440, 'Use a refresh interval of 1–1440 minutes');
        assert.ok(Array.isArray(zones) && zones.length > 0 && zones.length <= 16, 'Select one to sixteen DNS zones');
        const claimed = new Set(sources.filter(source => source.id !== input.id).flatMap(source => source.config.zones.map(item => item.id)));
        const selected = zones.map(value => {
          requireShape(value, ['id', 'name']);
          assert.match(value.id, cloudflareId, 'Enter the Cloudflare zone ID');
          assert.ok(!claimed.has(value.id), 'This Cloudflare zone is already enrolled on the target');
          claimed.add(value.id);
          const name = providerName(value.name);
          assert.ok(name.includes('.'), 'Enter the complete Cloudflare zone name');
          return { id: value.id, name };
        });
        const config = { label: label.trim(), accountId, intervalMinutes, zones: selected };
        const secret = input.token ? this.setup.secretBox(target, { token }) : prior.secret;
        const revision = hash({ config, secret, prior: prior?.revision ?? null });
        this.db.prepare('INSERT INTO trust_dns_sources VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET ' +
          'revision=excluded.revision,config=excluded.config,secret=excluded.secret').run(scope, input.id, revision, JSON.stringify(config), secret);
        const keep = new Set(selected.filter(item => prior?.config.accountId === accountId &&
          prior.config.zones.some(saved => saved.id === item.id && saved.name === item.name)).map(item => item.id));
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

  readZone(target, source, zone) {
    const { token } = this.setup.open(target, source.secret);
    return readCloudflareZone(source.config.accountId, zone, token, this.fetcher);
  }

  affectedPaths(target, zone, name, type, now) {
    return (this.#links(target, now).get(zone) ?? []).filter(({ enrollment }) => {
      const rule = enrollment.config;
      return type === 'CAA' ? rule.name === name || rule.name.endsWith('.' + name) :
        rule.name === name && rule.recordType === type;
    });
  }

  #links(target, now) {
    const policies = new Map(this.topology.corrections(target).filter(item => item.kind === 'dns').map(item => [item.id, item.value]));
    const byZone = new Map();
    for (const workflow of this.trust.view(target, now).workflows) {
      for (const path of workflow.health.paths) {
        const enrollment = policies.get(hash({ workflow: workflow.id, path: path.path.id }));
        if (!enrollment) continue;
        if (!byZone.has(enrollment.config.zone)) byZone.set(enrollment.config.zone, []);
        for (const check of pathChecks(path)) byZone.get(enrollment.config.zone).push({ workflow, path, enrollment, check });
      }
    }
    return byZone;
  }

  view(target, now = Date.now(), selectedZone = null) {
    const scope = this.setup.scope(target);
    const sources = this.#sources(target);
    if (selectedZone !== null) {
      assert.match(selectedZone, cloudflareId);
      const owner = sources.find(source => source.config.zones.some(zone => zone.id === selectedZone));
      assert.ok(owner, 'Unknown DNS zone for this target');
      return { records: this.#snapshot(scope, owner, selectedZone).observation?.records ?? [] };
    }
    const links = this.#links(target, now);
    return { storageReady: Boolean(this.setup.key), sources: sources.map(source => ({
      id: source.id, revision: source.revision, ...source.config, refreshing: this.running.has(scope + ':' + source.id),
      zones: source.config.zones.map(enrolled => {
        const { checkedAt, error, observation } = this.#snapshot(scope, source, enrolled.id);
        const coverage = !observation ? 'unverified' : error || Date.parse(observation.observedAt) + source.config.intervalMinutes * 120_000 <= now ?
          'stale' : observation.partial ? 'partial' : 'current';
        const paths = (links.get(enrolled.name) ?? []).map(({ workflow, path, enrollment, check }) => ({
          workflow: workflow.id, name: workflow.name, path: path.path.id, from: path.path.from.name, to: path.path.to.name,
          owner: path.owner, vantage: check.vantage ?? null, hostname: enrollment.config.name, observedAt: check.observedAt,
          ...relation(observation, enrollment, check, coverage, now),
        }));
        const { records, ...metadata } = observation ?? {};
        const summary = observation ? { ...metadata, recordsCount: records.length } : null;
        return { ...enrolled, observation: summary, coverage, error, checkedAt: checkedAt ? date(checkedAt) : null, paths };
      }),
    })) };
  }

  refresh(target, id) {
    const scope = this.setup.scope(target);
    const key = scope + ':' + id;
    if (this.running.has(key)) return this.running.get(key);
    const source = this.#sources(target).find(item => item.id === id);
    assert.ok(source, 'Unknown DNS provider connection');
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    const run = this.#refresh(target, scope, source).finally(() => this.running.delete(key));
    this.running.set(key, run);
    return run;
  }

  async #refresh(target, scope, source) {
    const token = this.setup.open(target, source.secret).token;
    for (let i = 0; i < source.config.zones.length; i += 3) {
      const results = await Promise.all(source.config.zones.slice(i, i + 3).map(async zone => {
        try {
          const data = await readCloudflareZone(source.config.accountId, zone, token, this.fetcher);
          return { zone, current: { ...data, observedAt: date(Date.now()) }, error: null };
        } catch (cause) {
          return { zone, current: null, error: cause.status ? 'Cloudflare returned HTTP ' + cause.status + '.' : 'Cloudflare zone inventory could not be verified.' };
        }
      }));
      const saved = this.trust.transaction(() => {
        if (!this.writable() || !this.#sources(target).some(item => item.id === source.id && item.revision === source.revision)) return false;
        const at = Date.now();
        const links = this.#links(target, at);
        for (const { zone, current, error } of results) {
          const prior = this.#snapshot(scope, source, zone.id);
          this.db.prepare('INSERT INTO trust_dns_snapshots VALUES (?,?,?,?,?,?,?) ON CONFLICT(scope,source,zone) DO UPDATE SET ' +
            'revision=excluded.revision,checked_at=excluded.checked_at,error=excluded.error,document=excluded.document')
            .run(scope, source.id, zone.id, source.revision, at, error, JSON.stringify(current ?? prior.observation));
          this.#notify(target, scope, source, zone, prior, current, links.get(zone.name) ?? [], at);
        }
        return true;
      });
      if (!saved) return;
    }
  }

  #notify(target, scope, source, zone, prior, current, paths, at) {
    const seen = new Map();
    for (const { workflow, path, enrollment, check } of paths) {
      if (!workflow.policy || !path.owner?.id) continue;
      const name = enrollment.config.name;
      const signals = new Map();
      if (!current && !prior.error || current?.partial && prior.observation && !prior.observation.partial) {
        signals.set('coverage-lost', current ? 'Cloudflare DNS inventory is partial' : 'Cloudflare DNS inventory unavailable');
      }
      if (current && !current.partial && (prior.error && prior.checkedAt || prior.observation?.partial)) {
        signals.set('coverage-restored', 'Cloudflare DNS inventory restored');
      }
      if (current && !current.partial && prior.observation && !prior.observation.partial &&
        hash(projection(prior.observation, name)) !== hash(projection(current, name))) {
        signals.set('changed', 'Cloudflare DNS configuration changed');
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
      for (const source of this.#sources(target)) {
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
