import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { windowsCollector } from './trust-adcs.mjs';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { validateWindowsStores, windowsHostname, windowsListenerKinds } from './trust-windows-store.mjs';

const toDate = now => new Date(now).toISOString();
const domainName = /^(?=.{1,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const publishedStates = ['current', 'partial', 'unverified'];
const reportPageSize = 50;
const hostPageSize = 25;
const directoryScopeLimit = 48;
const supportedBase = /^(?=.{1,600}$)(?:(?:ou|cn)=[a-z0-9 _.-]{1,80},)*(?:dc=[a-z0-9-]{1,63},)+dc=[a-z0-9-]{1,63}$/i;
const metadata = key => ({ host: key.host, service: key.service, maxAgeSeconds: key.maxAgeSeconds, signer: key.signer ?? null });

function scopeName(domain, searchBase) {
  assert.match(domain, domainName, 'Enter the enrolled Active Directory DNS domain');
  assert.match(domain, windowsHostname);
  assert.match(searchBase, supportedBase, 'Use an AD search base such as OU=Web,DC=corp,DC=example');
  const base = searchBase.toLowerCase();
  const namingContext = domain.split('.').map(label => 'dc=' + label).join(',');
  assert.ok(base.split(',').filter(rdn => rdn.startsWith('dc=')).join(',') === namingContext,
    'The search base is outside this Active Directory domain');
  return base;
}

export function validateFleetInventory(inventory) {
  requireShape(inventory, ['domain', 'searchBase', 'state', 'hosts']);
  assert.equal(inventory.searchBase, scopeName(inventory.domain, inventory.searchBase));
  assert.ok(publishedStates.includes(inventory.state) && Array.isArray(inventory.hosts) && inventory.hosts.length <= 500 &&
    (inventory.state !== 'unverified' || !inventory.hosts.length), 'Invalid Windows fleet inventory');
  assert.deepEqual(inventory.hosts, [...new Set(inventory.hosts)].sort(), 'AD DNS hostnames must be distinct and sorted');
  for (const host of inventory.hosts) {
    assert.match(host, windowsHostname);
    assert.ok(host.endsWith('.' + inventory.domain), 'AD host is outside the enrolled domain');
  }
  return inventory;
}

export function signWindowsFleet(config, raw, privateKey) {
  requireShape(raw, ['domain', 'searchBase', 'state', 'hosts']);
  assert.match(config.targetSha256, sha256);
  assert.match(config.source, identifier);
  assert.match(config.revision, sha256);
  assert.equal(raw.domain, config.domain, 'Collection is for another AD domain');
  assert.equal(raw.searchBase.toLowerCase(), config.searchBase, 'Collection is for another AD search base');
  assert.ok(Array.isArray(raw.hosts) && raw.hosts.length <= 500);
  const inventory = validateFleetInventory({ ...raw, searchBase: raw.searchBase.toLowerCase(), hosts: [...new Set(raw.hosts)].sort() });
  return seal({ schemaVersion: 1, kind: 'windows-fleet-directory', targetSha256: config.targetSha256, source: config.source,
    revision: config.revision, observedAt: toDate(Date.now()), inventory }, privateKey);
}

function hostFindings(row, fingerprint, at, scope) {
  if (!row.evidence) {
    return { host: row.host, service: row.service, owner: row.owner, observedAt: null, coverage: 'unverified', stores: [], listeners: [] };
  }
  const { payload, signer } = openSignedEnvelope(row.evidence, 'windows-stores', scope.trust.evidenceKeys);
  assert.ok(payload.targetSha256 === scope.selected.targetSha256 && payload.enrollment === row.id && payload.revision === row.revision &&
    payload.inventory.host === row.host && (!row.signer || signer === row.signer) && (!windowsListenerKinds.some(kind => payload.inventory[kind]) || signer === row.signer),
  'The Windows receipt does not match the enrolled host and signing key');
  const inventory = validateWindowsStores(payload.inventory);
  const age = Date.parse(at) - Date.parse(payload.observedAt);
  assert.ok(Number.isFinite(age) && age >= -5000, 'Windows collection was outside the report period');
  const current = age <= row.maxAgeSeconds * 1000;
  const states = windowsListenerKinds.flatMap(kind => inventory[kind] ? [inventory[kind].state] : []);
  const coverage = !current ? 'stale' : new Set(states).size <= 1 ? states[0] ?? 'unverified' :
    states.some(state => ['current', 'partial'].includes(state)) ? 'partial' : 'unverified';
  const stores = inventory.stores.map(store => ({ name: store.name, state: current ? store.state : 'stale',
    certificate: store.certificates.some(leaf => leaf.sha256 === fingerprint) ? 'found' : store.state === 'current' ? 'absent' : 'unverified' }));
  const listeners = windowsListenerKinds.flatMap(kind => (inventory[kind]?.bindings ?? []).map(binding => {
    const result = leaf => leaf ? (leaf.sha256 === fingerprint ? 'match' : 'other-certificate') : 'unverified';
    return { site: binding.site, ip: binding.ip, port: binding.port, hostname: binding.hostname, mode: binding.mode,
      configured: result(binding.configured), local: result(binding.local),
      state: !current ? 'stale' : kind === 'ldaps' && !binding.local ? 'unverified' : 'observed',
      ...(kind === 'winrm' && { enabled: binding.enabled, probeAddress: binding.probeAddress }),
      ...(kind === 'ldaps' && { listener: kind, probeAddress: binding.probeAddress }) };
  }));
  return { host: row.host, service: row.service, owner: row.owner, observedAt: payload.observedAt, coverage, stores, listeners };
}

export class WindowsFleet {
  constructor(trust, setup, topology) {
    this.trust = trust;
    this.setup = setup;
    this.topology = topology;
    this.db = trust.db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_windows_fleet (scope TEXT NOT NULL,id TEXT NOT NULL,document TEXT NOT NULL,' +
      'PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_windows_fleet_observations (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      'observed_at TEXT NOT NULL,evidence TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_windows_directory_indexed (scope TEXT NOT NULL, id TEXT NOT NULL, revision TEXT NOT NULL,' +
      ' observed_at TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_windows_directory_hosts (scope TEXT NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,source,host));' +
      'CREATE INDEX IF NOT EXISTS trust_windows_directory_by_host ON trust_windows_directory_hosts(scope,host,source);');
  }

  #sources(target) {
    return this.db.prepare('SELECT document FROM trust_windows_fleet WHERE scope=? ORDER BY id').all(this.topology.scope(target))
      .map(row => JSON.parse(row.document));
  }

  keys(target) {
    return this.trust.scope(target).trust.evidenceKeys.map(evidenceKeyId);
  }

  configure(target, actor, input) {
    requireShape(input, ['id', 'revision', 'configuration']);
    assert.match(input.id, identifier);
    return this.trust.transaction(() => {
      const scope = this.topology.scope(target);
      const sources = this.#sources(target);
      const prior = sources.find(row => row.id === input.id);
      assert.equal(input.revision, prior?.revision ?? null, 'Windows directory configuration changed');
      if (input.configuration === null) {
        assert.ok(prior, 'Choose an enrolled Windows directory scope');
        this.db.prepare('DELETE FROM trust_windows_fleet WHERE scope=? AND id=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_windows_fleet_observations WHERE scope=? AND id=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_windows_directory_indexed WHERE scope=? AND id=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_windows_directory_hosts WHERE scope=? AND source=?').run(scope, input.id);
      } else {
        requireShape(input.configuration, ['domain', 'searchBase', 'signer', 'maxAgeSeconds']);
        assert.ok(prior || sources.length < directoryScopeLimit, 'Enroll up to ' + directoryScopeLimit + ' Windows directory scopes');
        const { domain, signer, maxAgeSeconds } = input.configuration;
        const searchBase = scopeName(domain, input.configuration.searchBase);
        assert.ok(!sources.some(row => row.id !== input.id && row.domain === domain && row.searchBase === searchBase), 'This directory search base is already enrolled');
        assert.match(signer, sha256, 'Choose a Windows directory signing key');
        assert.ok(this.keys(target).includes(signer), 'Windows directory key is outside the target');
        assert.ok(Number.isInteger(maxAgeSeconds) && maxAgeSeconds >= 300 && maxAgeSeconds <= 604800, 'Set a collection age between five minutes and seven days');
        const config = { id: input.id, domain, searchBase, signer, maxAgeSeconds };
        const document = { ...config, revision: hash({ config, prior: prior?.revision ?? null, at: toDate(Date.now()) }) };
        this.db.prepare('INSERT INTO trust_windows_fleet VALUES (?,?,?) ON CONFLICT(scope,id) DO UPDATE SET document=excluded.document')
          .run(scope, input.id, JSON.stringify(document));
      }
      this.setup.audit(target, actor, 'configure-windows-directory', input.id);
    });
  }

  #observation(target, source, now) {
    const row = this.db.prepare('SELECT observed_at,evidence FROM trust_windows_fleet_observations WHERE scope=? AND id=? AND revision=?')
      .get(this.topology.scope(target), source.id, source.revision);
    if (!row) return { state: 'unverified', observedAt: null, hosts: [] };
    const { payload: { inventory } } = openSignedEnvelope(JSON.parse(row.evidence), 'windows-fleet-directory', this.trust.scope(target).trust.evidenceKeys);
    const state = Date.parse(row.observed_at) + source.maxAgeSeconds * 1000 < now ? 'stale' : inventory.state;
    return { state, observedAt: row.observed_at, hosts: inventory.hosts };
  }

  #indexDirectory(scope, id, revision, observedAt, inventory) {
    this.db.prepare('DELETE FROM trust_windows_directory_hosts WHERE scope=? AND source=?').run(scope, id);
    const insert = this.db.prepare('INSERT INTO trust_windows_directory_hosts VALUES (?,?,?)');
    for (const host of inventory.hosts) insert.run(scope, id, host);
    this.db.prepare('INSERT INTO trust_windows_directory_indexed VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET ' +
      ' revision=excluded.revision, observed_at=excluded.observed_at, state=excluded.state')
      .run(scope, id, revision, observedAt, inventory.state);
  }

  ensureDirectoryIndex(target, source = '') {
    const scope = this.topology.scope(target);
    const unindexed = this.db.prepare(`
      SELECT o.id,o.revision,o.observed_at,o.evidence FROM trust_windows_fleet_observations o
      JOIN trust_windows_fleet s USING(scope,id)
      LEFT JOIN trust_windows_directory_indexed i ON i.scope=o.scope AND i.id=o.id AND i.revision=o.revision AND i.observed_at=o.observed_at
      WHERE o.scope=? AND (?='' OR o.id=?) AND o.revision=json_extract(s.document,'$.revision') AND i.id IS NULL
    `).all(scope, source, source);
    if (!unindexed.length) return;
    const sources = new Map(this.#sources(target).map(row => [row.id, row]));
    this.trust.transaction(() => {
      for (const row of unindexed) {
        const { payload, signer } = openSignedEnvelope(JSON.parse(row.evidence), 'windows-fleet-directory', this.trust.scope(target).trust.evidenceKeys);
        const enrollment = sources.get(row.id);
        assert.equal(signer, enrollment.signer);
        assert.equal(payload.targetSha256, scope);
        assert.equal(payload.source, row.id);
        assert.equal(payload.revision, row.revision);
        assert.equal(payload.observedAt, row.observed_at);
        const inventory = validateFleetInventory(payload.inventory);
        assert.equal(inventory.domain, enrollment.domain);
        assert.equal(inventory.searchBase, enrollment.searchBase);
        this.#indexDirectory(scope, row.id, row.revision, row.observed_at, inventory);
      }
    });
  }

  searchHosts(target, { search, source, offset }, now = Date.now()) {
    assert.ok(typeof search === 'string' && search.length <= 253 && /^[a-z0-9.-]*$/.test(search),
      'Enter all or part of a Windows hostname');
    assert.ok(!source || identifier.test(source), 'Choose a Windows directory scope');
    assert.ok(Number.isSafeInteger(offset) && offset >= 0 && offset % hostPageSize === 0, 'Choose a valid Windows host page');
    const scope = this.topology.scope(target);
    const sources = new Map(this.#sources(target).map(row => [row.id, row]));
    assert.ok(!source || sources.has(source), 'Choose an enrolled Windows directory scope');
    this.ensureDirectoryIndex(target, source);
    const conditions = `FROM trust_windows_directory_hosts h
      JOIN trust_windows_directory_indexed i ON i.scope=h.scope AND i.id=h.source
      JOIN trust_windows_fleet s ON s.scope=h.scope AND s.id=h.source AND json_extract(s.document,'$.revision')=i.revision
      WHERE h.scope=? AND (?='' OR h.source=?) AND instr(h.host,?)>0`;
    const filters = [scope, source, source, search];
    const rows = this.db.prepare('SELECT h.host,h.source,i.observed_at,i.state ' + conditions +
      ' ORDER BY h.host,h.source LIMIT ? OFFSET ?').all(...filters, hostPageSize + 1, offset);
    const linked = this.#directoryLinks(this.topology.map(target));
    return { offset, next: rows.length > hostPageSize ? offset + hostPageSize : null,
      results: rows.slice(0, hostPageSize).map(row => ({ ...linked(row.host), source: row.source,
        domain: sources.get(row.source).domain, observedAt: row.observed_at,
        state: Date.parse(row.observed_at) + sources.get(row.source).maxAgeSeconds * 1000 < now ? 'stale' : row.state })) };
  }

  publish(target, document, now = Date.now()) {
    const scope = this.topology.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'windows-fleet-directory', this.trust.scope(target).trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'source', 'revision', 'observedAt', 'inventory']);
    assert.equal(payload.targetSha256, scope, 'Directory inventory targets another environment');
    freshness(payload.observedAt, now, 1200);
    const inventory = validateFleetInventory(payload.inventory);
    return this.trust.transaction(() => {
      const source = this.#sources(target).find(row => row.id === payload.source);
      assert.ok(source && source.revision === payload.revision && source.signer === signer, 'The Windows directory enrollment or signing key changed');
      assert.equal(inventory.domain, source.domain);
      assert.equal(inventory.searchBase, source.searchBase);
      const previous = this.db.prepare('SELECT revision,observed_at,evidence FROM trust_windows_fleet_observations WHERE scope=? AND id=?')
        .get(scope, source.id);
      if (previous?.revision === source.revision && previous.observed_at >= payload.observedAt) {
        assert.equal(hash(JSON.parse(previous.evidence)), hash(document), 'Stale or conflicting Windows directory inventory');
      } else {
        this.db.prepare('INSERT INTO trust_windows_fleet_observations VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET ' +
          'revision=excluded.revision,observed_at=excluded.observed_at,evidence=excluded.evidence')
          .run(scope, source.id, source.revision, payload.observedAt, JSON.stringify(document));
        this.#indexDirectory(scope, source.id, source.revision, payload.observedAt, inventory);
      }
      return { source: source.id, observedAt: payload.observedAt, hosts: inventory.hosts.length };
    });
  }

  #directoryLinks(topology) {
    const serviceByName = new Map();
    const offer = (name, id, basis) => {
      if (!serviceByName.has(name)) serviceByName.set(name, new Map());
      const services = serviceByName.get(name);
      services.set(id, [...new Set([...(services.get(id) ?? []), basis])]);
    };
    const services = topology.services.filter(item => !item.id.startsWith('entry:'));
    for (const { id, ci } of services) if (ci?.fqdn) offer(ci.fqdn, id, 'ServiceNow CI FQDN');
    const paths = new Map(topology.workflows.flatMap(workflow => workflow.edges.map(edge => [hash({ workflow: workflow.id, path: edge.id }), edge.to.id])));
    for (const item of topology.corrections) {
      if (item.kind === 'dns' && paths.has(item.id)) offer(item.value.config.name, paths.get(item.id), 'Workflow DNS policy');
    }
    const enrolled = new Map();
    for (const row of topology.windowsStores) enrolled.set(row.host, [...(enrolled.get(row.host) ?? []), row.id]);
    return host => ({ host, enrolled: enrolled.get(host) ?? [],
      candidates: [...(serviceByName.get(host) ?? [])].map(([service, basis]) => ({ service, basis })) });
  }

  view(target, canEdit, now = Date.now(), includeHosts = true) {
    const topology = this.topology.map(target);
    const linked = includeHosts ? this.#directoryLinks(topology) : null;
    const services = topology.services.filter(item => !item.id.startsWith('entry:'));
    return { targetSha256: topology.targetSha256, revision: topology.revision,
      ...(canEdit && { keys: this.keys(target) }), services: services.map(row => ({ id: row.id, name: row.name, owner: row.ci?.support ?? null })),
      enrolled: topology.windowsStores.map(row => ({ id: row.id, revision: row.revision, ...metadata(row), observedAt: row.observedAt,
        ...Object.fromEntries(windowsListenerKinds.filter(kind => row[kind]).map(kind => [kind, { state: row[kind].state,
          count: row[kind].bindings.length }])) })), sources: this.#sources(target).map(source => {
        const observation = this.#observation(target, source, now);
        return { ...source, state: observation.state, observedAt: observation.observedAt,
          ...(includeHosts ? { hosts: observation.hosts.map(linked) } : { hostCount: observation.hosts.length }) };
      }) };
  }

  enroll(target, actor, input, now = Date.now()) {
    requireShape(input, ['source', 'revision', 'observedAt', 'topologyRevision', 'hosts']);
    const source = this.#sources(target).find(row => row.id === input.source);
    assert.ok(source && source.revision === input.revision, 'Windows directory configuration changed');
    const observation = this.#observation(target, source, now);
    assert.ok(['current', 'partial'].includes(observation.state) && observation.observedAt === input.observedAt,
      'Refresh the signed directory listing before enrolling hosts');
    assert.ok(Array.isArray(input.hosts) && input.hosts.every(row => row && observation.hosts.includes(row.host)),
      'Choose hosts from the current directory listing');
    return this.topology.enrollWindowsBatch(target, actor, input.topologyRevision, input.hosts);
  }

  hostReceipt(target, id) {
    assert.match(id, sha256);
    const row = this.topology.windowsStores(target, this.topology.corrections(target)).find(item => item.id === id);
    assert.ok(row?.signer, 'Choose an enrolled Windows host with a pinned collector key');
    const saved = this.db.prepare('SELECT document FROM trust_windows_stores WHERE scope=? AND id=? AND revision=?')
      .get(this.topology.scope(target), id, row.revision);
    assert.ok(saved, 'Collect signed Windows host evidence before deployment');
    return { enrollment: row, evidence: JSON.parse(saved.document).document };
  }

  report(target, fingerprint, now = Date.now(), offset = 0) {
    assert.match(fingerprint, sha256, 'Enter the certificate SHA-256 fingerprint');
    assert.ok(Number.isSafeInteger(offset) && offset >= 0 && offset % reportPageSize === 0, 'Invalid Windows fleet report page');
    const scope = this.trust.scope(target);
    const topology = this.topology.map(target);
    const at = toDate(now);
    const services = new Map(topology.services.map(row => [row.id, row.ci?.support ?? null]));
    const read = this.db.prepare('SELECT document FROM trust_windows_stores WHERE scope=? AND id=? AND revision=?');
    const hosts = [...topology.windowsStores].sort((a, b) => a.host.localeCompare(b.host) || a.id.localeCompare(b.id))
      .slice(offset, offset + reportPageSize).map(row => {
        const saved = read.get(topology.targetSha256, row.id, row.revision);
        return { id: row.id, revision: row.revision, ...metadata(row), owner: services.get(row.service) ?? null,
          evidence: saved ? JSON.parse(saved.document).document : null };
      });
    const report = { schemaVersion: 1, kind: 'windows-fleet-report', targetSha256: topology.targetSha256, at,
      fingerprint, hostCount: topology.windowsStores.length, offset, hosts,
      findings: hosts.map(row => hostFindings(row, fingerprint, at, scope)) };
    return { at, fingerprint, hostCount: report.hostCount, offset, next: offset + reportPageSize < report.hostCount ? offset + reportPageSize : null,
      previous: offset ? offset - reportPageSize : null, findings: report.findings, evidence: seal(report, scope.privateKey) };
  }
}

export function verifyWindowsFleetReport(payload, scope) {
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.match(payload.fingerprint, sha256);
  assert.ok(Number.isInteger(payload.hostCount) && Number.isSafeInteger(payload.offset) && payload.offset >= 0 &&
    payload.offset % reportPageSize === 0 && payload.hosts.length === Math.max(0, Math.min(payload.hostCount - payload.offset, reportPageSize)) &&
    new Set(payload.hosts.map(row => row.id)).size === payload.hosts.length, 'Windows report has incomplete or repeated host evidence');
  for (const row of payload.hosts) {
    assert.equal(row.id, hash({ host: row.host, service: row.service }));
    assert.match(row.revision, sha256);
    assert.ok(Number.isInteger(row.maxAgeSeconds) && row.maxAgeSeconds >= 300 && row.maxAgeSeconds <= 604800);
  }
  assert.deepEqual(payload.findings, payload.hosts.map(row => hostFindings(row, payload.fingerprint, payload.at, scope)),
    'Windows findings differ from the signed host receipts');
  return { kind: payload.kind, fingerprint: payload.fingerprint, hosts: payload.findings.length, hostCount: payload.hostCount, offset: payload.offset,
    matchingLocalListeners: payload.findings.flatMap(row => row.listeners).filter(row => row.state === 'observed' && row.local === 'match').length,
    at: payload.at };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  windowsCollector(signWindowsFleet, 'windows-fleet-observation').catch(error => {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  });
}
