import assert from 'node:assert/strict';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { validateDnsPolicy } from './trust-dns.mjs';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { validateWindowsStores, windowsHostname, windowsListenerKinds } from './trust-windows-store.mjs';
import { pathChecks } from './trust-vantages.mjs';

const entityId = /^[a-zA-Z0-9:_./-]{1,180}$/;
const ciId = /^[a-f0-9]{32}$/;

export function reviewedWorkflowPaths(workflow) {
  return [...new Set(workflow.reviewedPaths ?? workflow.paths.map(path => path.id))].sort();
}

export class TrustTopology {
  constructor(trust, readInventory) {
    this.trust = trust;
    this.db = trust.db;
    this.readInventory = readInventory;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_topology_edits (scope TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,' +
      ' document TEXT NOT NULL, PRIMARY KEY(scope,kind,id));' +
      'CREATE TABLE IF NOT EXISTS trust_topology_history (scope TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,' +
      ' document TEXT NOT NULL, at TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_windows_stores (scope TEXT NOT NULL,id TEXT NOT NULL,observed_at TEXT NOT NULL,' +
      ' revision TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,id));');
  }

  scope(target) {
    return this.trust.scope(target).selected.targetSha256;
  }

  corrections(target) {
    return this.db.prepare('SELECT kind,id,document FROM trust_topology_edits WHERE scope=? ORDER BY kind,id').all(this.scope(target))
      .map(({ kind, id, document }) => ({ kind, id, value: JSON.parse(document) }));
  }

  snapshot(target, raw) {
    const corrections = this.corrections(target);
    if (!raw && !corrections.length) return null;
    const observed = structuredClone(raw ?? { workflows: [], unmatched: [], ciOptions: [], ciRecords: [], services: [] });
    const entities = new Map((observed.services ?? []).map(item => [item.id, item]));
    const cis = new Map((observed.ciRecords ?? []).map(item => [item.id, item]));
    for (const workflow of observed.workflows) {
      entities.set(workflow.entry.id, workflow.entry);
      for (const edge of workflow.edges) {
        entities.set(edge.from.id, edge.from);
        entities.set(edge.to.id, edge.to);
      }
    }
    for (const { kind, id, value } of corrections) {
      if (kind !== 'service') continue;
      const current = entities.get(id);
      entities.set(id, { ...current, id, name: value.name,
        ci: value.ci === null ? current?.ci ?? null : cis.get(value.ci) ?? null, manual: true });
    }
    for (const workflow of observed.workflows) {
      workflow.entry = entities.get(workflow.entry.id);
      for (const edge of workflow.edges) {
        edge.from = entities.get(edge.from.id);
        edge.to = entities.get(edge.to.id);
      }
    }
    for (const { kind, id, value } of corrections) {
      if (kind !== 'workflow') continue;
      const entry = entities.get(value.entry);
      if (!entry) continue;
      const known = observed.workflows.find(item => item.id === id);
      if (known) {
        known.name = value.name;
        continue;
      }
      const ingress = { id: 'entry:' + id, name: value.name, ci: entry.ci, manual: true };
      entities.set(ingress.id, ingress);
      observed.workflows.push({ id, name: value.name, entry, edges: [
        { id: hash({ from: ingress.id, to: entry.id }), from: ingress, to: entry, sources: ['configured-entry'], lastSeen: null },
      ] });
    }
    for (const { kind, value } of corrections) {
      if (kind !== 'path') continue;
      const id = hash({ from: value.from, to: value.to });
      const workflow = observed.workflows.find(item => item.id === value.workflow);
      if (!workflow) continue;
      if (value.hidden) {
        workflow.edges = workflow.edges.filter(edge => edge.id !== id);
        continue;
      }
      const from = entities.get(value.from);
      const to = entities.get(value.to);
      if (!from || !to) continue;
      const edge = workflow.edges.find(item => item.id === id);
      if (edge) edge.sources = [...new Set([...edge.sources, 'manual'])];
      else workflow.edges.push({ id, from, to, sources: ['manual'], lastSeen: null });
    }
    observed.services = [...entities.values()];
    observed.unmatched = observed.unmatched.filter(row => {
      const service = entities.get(row.id);
      return !service?.ci?.owner || !service?.ci?.support;
    });
    return observed;
  }

  map(target) {
    const snapshot = this.trust.snapshot(target);
    const current = this.trust.list(target).flatMap(workflow => this.trust.evaluate(target, workflow, workflow.policy,
      Date.now(), workflow.monitoringSince).paths.flatMap(item => pathChecks(item).map(check =>
        ({ ...check, path: item.path, owner: item.owner, workflow: workflow.id, policy: workflow.policy }))));
    const inventory = this.readInventory(target);
    const certificates = new Map();
    function add(certificate, source, observedAt, coverage = null) {
      const saved = certificates.get(certificate.sha256) ?? { ...certificate, sources: [], paths: [], services: [] };
      if (!saved.sources.some(item => item.kind === source && item.observedAt === observedAt)) saved.sources.push({ kind: source, observedAt, coverage });
      certificates.set(certificate.sha256, saved);
      return saved;
    }
    const chains = new Map();
    const report = inventory?.report;
    if (report) {
      if (report.issued?.certificate) add(report.issued.certificate, 'issued', inventory.observedAt, inventory.coverage);
      for (const item of report.trust?.anchors ?? []) add(item, 'published-bundle', inventory.observedAt, inventory.coverage);
      for (const [mode, details] of Object.entries(report.active)) {
        const chain = details.authentication.chain;
        for (const item of chain) add(item, mode + '-inventory', inventory.observedAt, inventory.coverage);
        const leaf = chain.find(item => item.role === 'leaf');
        if (leaf) {
          const matches = chains.get(leaf.sha256) ?? new Set();
          for (const item of chain) if (item.sha256 !== leaf.sha256) matches.add(item.sha256);
          chains.set(leaf.sha256, matches);
        }
      }
    }
    for (const issuer of this.issuerInventory?.(target) ?? []) {
      const stale = issuer.error || Date.now() - Date.parse(issuer.inventory?.observedAt) > issuer.intervalMinutes * 120000;
      for (const record of issuer.inventory?.certificates ?? []) {
        const certificate = add({ sha256: record.fingerprint, expiresAt: record.expiresAt }, 'issuer-inventory', issuer.inventory.observedAt,
          stale ? 'stale' : issuer.inventory.complete ? 'current' : 'partial');
        (certificate.issuers ??= []).push({ id: issuer.id, label: issuer.label, status: record.providerStatus, reason: record.reason });
      }
    }
    for (const { path, workflow, policy, vantage, observedAt, identitySha256, status, trust, owner, ssh } of current) {
      if (ssh) continue;
      const prior = !identitySha256 && trust === 'rejected' && status === 'broken' ?
        this.trust.history(target, workflow, policy, path.id).checks.find(item =>
          item.vantage === vantage && !item.ssh && item.identitySha256 && item.trust === 'accepted') : null;
      const fingerprint = identitySha256 ?? prior?.identitySha256;
      if (!fingerprint) continue;
      const source = prior ? 'last-observed-before-rejection' : 'observed';
      const connection = { from: path.from.name, to: path.to.name };
      const served = add({ sha256: fingerprint }, 'signed-client-check', prior?.observedAt ?? observedAt, status);
      const link = { workflow, path: path.id, source, observedAt, status, trust, owner, connection, ...(vantage && { vantage }) };
      served.paths.push(link);
      served.services.push({ id: path.to.id, source });
      for (const issuer of chains.get(fingerprint) ?? []) {
        const certificate = certificates.get(issuer);
        certificate.paths.push({ ...link, source: 'matching-signed-inventory' });
        certificate.services.push({ id: path.to.id, source: 'matching-signed-inventory' });
      }
    }
    const corrections = this.corrections(target);
    const windowsStores = this.windowsStores(target, corrections);
    for (const enrollment of windowsStores) {
      for (const store of enrollment.stores) {
        const source = store.name === 'Root' ? 'windows-installed-trust-anchor' : 'windows-installed-certificate';
        for (const item of store.certificates) {
          const certificate = add(item, source, enrollment.observedAt, store.state);
          certificate.services.push({ id: enrollment.service, source, host: enrollment.host });
        }
      }
      for (const kind of windowsListenerKinds) {
        const local = kind === 'iis' ? 'windows-local-tls' : 'windows-' + kind + '-local-tls';
        for (const binding of enrollment[kind]?.bindings ?? []) {
          for (const [source, leaf] of [['windows-' + kind + '-binding', binding.configured], [local, binding.local]]) {
            if (!leaf) continue;
            const certificate = add(leaf, source, enrollment.observedAt, enrollment[kind].state);
            certificate.services.push({ id: enrollment.service, source, host: enrollment.host, site: binding.site,
              port: binding.port, hostname: binding.hostname });
          }
        }
      }
    }
    for (const { id, kind, value } of corrections) {
      if (kind !== 'certificate') continue;
      const certificate = add({ sha256: value.fingerprint }, 'manual', null);
      if (value.hidden) {
        for (const link of certificate.services) if (link.id === value.service) link.suppressed = true;
      } else certificate.services.push({ id: value.service, source: 'manual', correction: id });
    }
    return { revision: hash({ snapshot, corrections }), services: snapshot?.services ?? [],
      ...(snapshot?.connectorOriginSha256 && { connectorOriginSha256: snapshot.connectorOriginSha256 }),
      ...(snapshot?.traceCoverage && { traceCoverage: { ...snapshot.traceCoverage, at: snapshot.refreshedAt } }),
      workflows: snapshot?.workflows ?? [], cis: snapshot?.ciOptions ?? [], certificates: [...certificates.values()], corrections,
      targetSha256: this.scope(target), windowsStores };
  }

  #windowsValue(target, map, value, prior) {
    requireShape(value, ['host', 'service', 'maxAgeSeconds', ...(Object.hasOwn(value, 'signer') ? ['signer'] : [])]);
    assert.ok(typeof value.host === 'string' && map.services.some(item => item.id === value.service) && !value.service.startsWith('entry:'),
      'Choose the service for this host');
    const host = value.host.toLowerCase().replace(/\.$/, '');
    assert.match(host, windowsHostname, 'Enter the Windows DNS hostname');
    assert.ok(Number.isInteger(value.maxAgeSeconds) && value.maxAgeSeconds >= 300 && value.maxAgeSeconds <= 604800,
      'Store freshness must be between 300 seconds and seven days');
    const signer = value.signer ?? null;
    if (signer !== null) {
      assert.match(signer, sha256, 'Choose an enrolled Windows host signing key');
      assert.ok(this.trust.scope(target).trust.evidenceKeys.some(key => evidenceKeyId(key) === signer), 'Windows signing key is outside the target');
      assert.ok(!map.windowsStores.some(item => item.id !== prior?.id && item.signer === signer && item.host !== host),
        'Use a separate signing key for each Windows host');
    }
    return { ...value, host, ...(signer !== null && { signer }), revision: hash({ value, prior: prior?.revision, at: new Date().toISOString() }) };
  }

  enrollWindowsBatch(target, actor, revision, entries) {
    assert.ok(Array.isArray(entries) && entries.length >= 1 && entries.length <= 50, 'Select up to 50 Windows hosts');
    return this.trust.transaction(() => {
      const map = this.map(target);
      assert.equal(revision, map.revision, 'Topology changed. Reload before enrolling hosts.');
      const insert = this.db.prepare("INSERT INTO trust_topology_edits VALUES (?,'windows-store',?,?)");
      const history = this.db.prepare('INSERT INTO trust_topology_history VALUES (?,?,?,?,?)');
      for (const entry of entries) {
        assert.ok(entry.signer, 'Pin an enrolled signing key for each Windows host');
        const value = this.#windowsValue(target, map, entry);
        assert.ok(!map.windowsStores.some(row => row.host === value.host), 'This Windows host is already enrolled');
        const id = hash({ host: value.host, service: value.service });
        insert.run(this.scope(target), id, JSON.stringify(value));
        history.run(this.scope(target), actor, 'set', JSON.stringify({ kind: 'windows-store', id, value: entry }), new Date().toISOString());
        map.windowsStores.push({ id, ...value });
      }
      return this.map(target);
    });
  }

  edit(target, actor, input) {
    requireShape(input, ['revision', 'kind', 'id', 'value']);
    return this.trust.transaction(() => {
      const map = this.map(target);
      assert.equal(input.revision, map.revision, 'Topology changed. Reload before editing.');
      const { kind, value } = input;
      assert.ok(['service', 'workflow', 'path', 'certificate', 'dns', 'windows-store'].includes(kind), 'Unsupported topology correction');
      const exists = id => map.services.some(item => item.id === id);
      const editedAt = new Date().toISOString();
      let id = input.id;
      if (value === null) {
        assert.ok(map.corrections.some(edit => edit.kind === kind && edit.id === id), 'Unknown manual correction');
        this.db.prepare('DELETE FROM trust_topology_edits WHERE scope=? AND kind=? AND id=?').run(this.scope(target), kind, id);
      } else {
        let persisted = value;
        if (kind === 'dns') {
          requireShape(value, ['workflow', 'path', 'config']);
          assert.ok(map.workflows.some(item => item.id === value.workflow && item.edges.some(edge => edge.id === value.path)),
            'Choose a discovered workflow path');
          id = hash({ workflow: value.workflow, path: value.path });
          persisted = { ...value, config: validateDnsPolicy(value.config), updatedAt: new Date().toISOString() };
        }
        if (kind === 'windows-store') {
          const prior = map.windowsStores.find(row => row.id === input.id);
          const normalized = this.#windowsValue(target, map, value, prior);
          id = hash({ host: normalized.host, service: normalized.service });
          const existing = map.windowsStores.find(row => row.id === id);
          if (input.id) {
            assert.ok(prior, 'Unknown Windows host enrollment');
            assert.ok(!existing || existing.id === prior.id, 'The corrected Windows host and service are already enrolled');
            if (id !== prior.id) this.db.prepare("DELETE FROM trust_topology_edits WHERE scope=? AND kind='windows-store' AND id=?")
              .run(this.scope(target), prior.id);
          }
          persisted = !prior && existing ? this.#windowsValue(target, map, value, existing) : normalized;
        }
        if (kind === 'service') {
          requireShape(value, ['name', 'ci']);
          assert.ok(entityId.test(id) && (exists(id) || /^manual:[a-z][a-z0-9-]{0,62}$/.test(id)), 'Select a service or a manual service identifier');
          assert.ok(value.ci === null || value.ci === '' || (ciId.test(value.ci) && map.cis.some(ci => ci.id === value.ci)),
            'Configuration item is outside the discovery scope');
        }
        if (kind === 'workflow') {
          requireShape(value, ['name', 'entry']);
          assert.match(id, identifier);
          assert.ok(exists(value.entry) && !value.entry.startsWith('entry:'), 'Choose an existing entry service');
        }
        if (kind === 'service' || kind === 'workflow') {
          assert.ok(typeof value.name === 'string' && value.name.trim() && value.name.length <= 160, 'Enter a name');
        }
        if (kind === 'path') {
          requireShape(value, ['workflow', 'from', 'to', 'hidden']);
          const workflow = map.workflows.find(item => item.id === value.workflow);
          assert.ok(workflow && exists(value.from) && exists(value.to) && value.from !== value.to &&
            typeof value.hidden === 'boolean', 'Choose a workflow and two services');
          const path = hash({ from: value.from, to: value.to });
          id = hash({ workflow: value.workflow, path });
          if (value.hidden) assert.ok(!value.from.startsWith('entry:') && workflow.edges.some(item => item.id === path),
            'Choose an existing dependency other than the entry path');
          else {
            const scope = this.trust.scope(target);
            const declaration = seal({ schemaVersion: 1, kind: 'trust-path-declaration', targetSha256: scope.selected.targetSha256,
              workflow: value.workflow, path, from: value.from, to: value.to, actor, at: editedAt }, scope.privateKey);
            persisted = { ...value, declaration: { at: editedAt, evidence: declaration } };
          }
        }
        if (kind === 'certificate') {
          requireShape(value, ['fingerprint', 'service', ...(Object.hasOwn(value, 'hidden') ? ['hidden'] : [])]);
          assert.match(value.fingerprint, sha256);
          assert.ok(exists(value.service), 'Choose an enrolled or discovered service');
          assert.ok(!Object.hasOwn(value, 'hidden') || typeof value.hidden === 'boolean', 'Choose a certificate correction action');
          if (value.hidden) assert.ok(map.certificates.find(item => item.sha256 === value.fingerprint)?.services
            .some(item => item.id === value.service && item.source !== 'manual'), 'Choose a certificate link from discovery or signed evidence');
          id = hash({ fingerprint: value.fingerprint, service: value.service });
        }
        this.db.prepare('INSERT INTO trust_topology_edits VALUES (?,?,?,?) ON CONFLICT(scope,kind,id) DO UPDATE SET document=excluded.document')
          .run(this.scope(target), kind, id, JSON.stringify(persisted));
      }
      this.db.prepare('INSERT INTO trust_topology_history VALUES (?,?,?,?,?)')
        .run(this.scope(target), actor, value === null ? 'reset' : 'set', JSON.stringify({ kind, id, value }), editedAt);
      return this.map(target);
    });
  }

  hasHiddenRequiredPath(target, workflow) {
    const required = new Set(workflow.paths.map(path => path.id));
    return this.corrections(target).some(({ kind, value }) => kind === 'path' && value.workflow === workflow.id &&
      value.hidden && required.has(hash({ from: value.from, to: value.to })));
  }

  dnsEnrollment(target, workflow, path) {
    const row = this.db.prepare("SELECT document FROM trust_topology_edits WHERE scope=? AND kind='dns' AND id=?")
      .get(this.scope(target), hash({ workflow, path }));
    return row ? JSON.parse(row.document) : null;
  }

  windowsStores(target, corrections, now = Date.now()) {
    const scope = this.scope(target);
    const stored = this.db.prepare('SELECT revision,observed_at,document FROM trust_windows_stores WHERE scope=? AND id=?');
    return corrections.filter(item => item.kind === 'windows-store').map(({ id, value }) => {
      const row = stored.get(scope, id);
      const current = row?.revision === value.revision ? row : null;
      const stale = current && now - Date.parse(current.observed_at) > value.maxAgeSeconds * 1000;
      const inventory = current ? JSON.parse(current.document).inventory : null;
      const stores = (inventory?.stores ?? []).map(store =>
        ({ ...store, state: stale && store.state !== 'unverified' ? 'stale' : store.state }));
      const listeners = Object.fromEntries(windowsListenerKinds.filter(kind => inventory?.[kind]).map(kind => {
        const { state, bindings } = inventory[kind];
        return [kind, { state: stale && ['current', 'partial'].includes(state) ? 'stale' : state, bindings }];
      }));
      return { id, ...value, observedAt: current?.observed_at ?? null, stores, ...listeners };
    });
  }

  publishWindowsStores(target, document, now = Date.now(), requirePin = false) {
    const scope = this.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'windows-stores', this.trust.scope(target).trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'enrollment', 'revision', 'observedAt', 'inventory']);
    assert.equal(payload.targetSha256, scope, 'Windows collection belongs to a different target');
    assert.match(payload.enrollment, sha256);
    freshness(payload.observedAt, now, 1200);
    const inventory = validateWindowsStores(payload.inventory);
    return this.trust.transaction(() => {
      const enrollment = this.corrections(target).find(item => item.kind === 'windows-store' && item.id === payload.enrollment)?.value;
      assert.equal(enrollment?.revision, payload.revision, 'Windows enrollment changed');
      assert.ok(enrollment && enrollment.host === inventory.host, 'Windows collection is for a different host');
      if (requirePin || enrollment.signer || windowsListenerKinds.some(kind => inventory[kind])) assert.equal(signer, enrollment.signer, 'Use the host’s pinned Windows signing key');
      const saved = this.db.prepare('SELECT revision,observed_at,document FROM trust_windows_stores WHERE scope=? AND id=?')
        .get(scope, payload.enrollment);
      if (saved?.revision === payload.revision && saved.observed_at >= payload.observedAt) {
        const previous = JSON.parse(saved.document);
        assert.equal(hash(previous.document), hash(document), 'Stale or conflicting Windows inventory collection');
      } else {
        this.db.prepare('INSERT INTO trust_windows_stores VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
          ' observed_at=excluded.observed_at,revision=excluded.revision,document=excluded.document')
          .run(scope, payload.enrollment, payload.observedAt, payload.revision, JSON.stringify({ inventory, document }));
      }
      return { enrollment: payload.enrollment, observedAt: payload.observedAt };
    });
  }
}
