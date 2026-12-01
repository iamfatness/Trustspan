import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { EstateWorkloads, exportEstate, exportEstateSelection, searchEstate } from '../../src/trust-estate.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { hash } from '../../src/release-state.mjs';
import { evidenceKeyId, seal, target as enrollmentTarget } from '../../src/operator-evidence.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWindowsFleet, WindowsFleet } from '../../src/trust-windows-fleet.mjs';

const mode = process.argv.slice(2).join(' ');
const failover = mode === '--http --failover';
const httpMode = mode === '--http' || failover;
assert.ok(!mode || httpMode, 'Use --http for the loopback coordinator run or --http --failover to exercise a restored standby');
const directoryPath = httpMode ? mkdtempSync(join(tmpdir(), 'trustspan-estate-http-')) : null;
const database = directoryPath ? join(directoryPath, 'estate.sqlite') : ':memory:';
const db = new DatabaseSync(database);
let dbOpen = true;
const manifests = new Map();
const manifestFor = id => {
  if (!manifests.has(id)) manifests.set(id, { schemaVersion: 1, targetId: id, environment: 'demo', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('estate-' + id) });
  return manifests.get(id);
};
const scopeFor = id => httpMode ? enrollmentTarget(manifestFor(id)).targetSha256 : hash(id);
const setup = { scope: scopeFor };
new DnsProviders({ db }, setup);
new IssuerLifecycle({ db }, setup);
const now = Date.now();
const observedAt = new Date(now - 500).toISOString();
const argoFor = (index, application = 'worker-' + index) => ({
  context: 'estate-fixture', namespace: 'argocd', application, project: 'estate-fixture',
  repoURL: 'https://git.example/estate', path: 'fixture', destinationNamespace: index < 6 ? 'commerce' : 'fulfillment',
});
const kube = Array.from({ length: 12 }, (_, index) => ({ target: 'kube-' + index, argo: argoFor(index) }));
const restricted = { target: 'restricted', argo: argoFor(0, 'secret-worker') };
function scopeForArgo({ target, argo }) {
  return { target, scope: scopeFor(target),
    kubernetes: { application: argo.application, namespace: argo.destinationNamespace, binding: hash(argo) } };
}
const allowed = [{ target: 'external', scope: scopeFor('external') }, { target: 'internal', scope: scopeFor('internal') },
  ...kube.map(scopeForArgo)];
const resourceKinds = [['apps', 'Deployment'], ['apps', 'StatefulSet'], ['apps', 'DaemonSet'], ['batch', 'Job'], ['batch', 'CronJob']];
const argoTargets = new Map([...kube, restricted].map(({ target, argo }) => [target,
  { selected: { targetSha256: scopeFor(target) }, deploymentBinding: hash(argo), argo }]));
const readFailures = new Set();
const changedBindings = new Set();
const oversizedApplications = new Set();
const workloads = new EstateWorkloads(db, argoTargets, async argo => {
  if (readFailures.has(argo.application)) throw new Error('Fixture cluster unavailable');
  const resources = resourceKinds.map(([group, kind]) => ({
    group, kind, namespace: argo.destinationNamespace, name: argo.application + '-' + kind.toLowerCase(),
    status: kind === 'Job' ? 'OutOfSync' : 'Synced', health: { status: kind === 'Job' ? 'Missing' : 'Healthy' },
  }));
  if (oversizedApplications.has(argo.application)) {
    for (let i = 0; i < 500; i++) resources.push({ ...resources[0], name: 'additional-worker-' + i });
  }
  return { metadata: { name: argo.application, namespace: argo.namespace },
    spec: { project: changedBindings.has(argo.application) ? 'another-project' : argo.project,
      destination: { namespace: argo.destinationNamespace, server: 'https://kubernetes.default.svc' },
      source: { repoURL: argo.repoURL, path: argo.path } },
    status: { reconciledAt: observedAt, resources: [...resources, resources[0],
      { ...resources[0], namespace: 'unrelated', name: 'outside-enrollment' }] } };
});
const domain = index => 'site-' + String(index + 1).padStart(3, '0') + '.example';
const leaf = (stem, name) => ({ fingerprint: hash(stem), externalId: stem, subject: 'CN=' + name, names: 'DNS:' + name });
const storeZones = (target, source, visibility, names) => {
  const revision = hash(source);
  const zones = names.map(name => ({ id: hash(name).slice(0, 32), name, visibility }));
  db.prepare('INSERT INTO trust_dns_sources VALUES (?,?,?,?,?)')
    .run(scopeFor(target), source, revision, JSON.stringify({ kind: 'route53', zones, intervalMinutes: 30 }), '{}');
  const add = db.prepare('INSERT INTO trust_dns_snapshots VALUES (?,?,?,?,?,?,?)');
  for (const zone of zones) add.run(scopeFor(target), source, zone.id, revision, now, null, JSON.stringify({ observedAt, partial: false }));
};
const storeCertificates = (target, source, kind, certificates, error = null) => {
  const revision = hash(source);
  db.prepare('INSERT INTO trust_issuers VALUES (?,?,?,?,?)')
    .run(scopeFor(target), source, revision, JSON.stringify({ kind, intervalMinutes: 30 }), '{}');
  db.prepare('INSERT INTO trust_issuer_snapshots VALUES (?,?,?,?,?,?)')
    .run(scopeFor(target), source, revision, now, error, JSON.stringify({ observedAt, certificates, complete: true }));
};
const options = { target: '', kind: '', coverage: '', search: '', offset: 0 };
const search = filters => searchEstate(db, allowed, { ...options, ...filters }, now);
function all(filters) {
  const results = [];
  for (let offset = 0; offset !== null;) {
    const page = search({ ...filters, offset });
    assert.ok(page.results.length <= 25);
    results.push(...page.results);
    offset = page.next;
  }
  assert.equal(new Set(results.map(item => item.id)).size, results.length);
  return results;
}
try {
  storeZones('external', 'public-one', 'public', Array.from({ length: 160 }, (_, index) => domain(index)));
  storeZones('external', 'public-two', 'public', Array.from({ length: 160 }, (_, index) => domain(index + 160)));
  storeZones('restricted', 'restricted-dns', 'private', ['site-restricted.example']);
  storeCertificates('external', 'public-acm', 'aws-acm', Array.from({ length: 180 }, (_, i) => leaf('public-' + i, domain(i))));
  storeCertificates('internal', 'private-ca', 'vault-pki', Array.from({ length: 260 }, (_, i) => leaf('internal-' + i, 'printer-' + i + '.corp.example')));
  storeCertificates('restricted', 'restricted-ca', 'vault-pki', [leaf('restricted', 'restricted.corp.example')]);
  const observer = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const targetId = 'external';
  const targetDigest = scopeFor(targetId);
  const scope = { selected: { targetSha256: targetDigest }, trust: { evidenceKeys: [createPublicKey(observer.publicKey)] } };
  const trust = new TrustOperations(db, new Map([[targetId, scope]]));
  const fleet = new WindowsFleet(trust, { audit() {} }, {
    scope: scopeFor, map: () => ({ targetSha256: targetDigest, services: [], workflows: [], windowsStores: [], corrections: [] }),
  });
  const signer = evidenceKeyId(observer.publicKey);
  const internalDomain = 'internal.example';
  for (const [kind, count] of [['server', 5000], ['desktop', 15000]]) {
    for (let offset = 0; offset < count; offset += 500) {
      const source = kind + '-' + (offset / 500);
      const searchBase = 'ou=' + source + ',dc=internal,dc=example';
      fleet.configure(targetId, 'fixture-admin', { id: source, revision: null, configuration: {
        domain: internalDomain, searchBase, signer, maxAgeSeconds: 3600,
      } });
      const { revision } = fleet.view(targetId, false, Date.now(), false).sources.find(row => row.id === source);
      const hosts = Array.from({ length: 500 }, (_, i) =>
        kind + '-' + String(offset + i + 1).padStart(5, '0') + '.' + internalDomain);
      fleet.publish(targetId, signWindowsFleet({ targetSha256: targetDigest, source, revision, domain: internalDomain, searchBase },
        { domain: internalDomain, searchBase, state: 'current', hosts }, observer.privateKey));
    }
  }
  const directory = fleet.view(targetId, false, Date.now(), false);
  assert.equal(directory.sources.reduce((total, row) => total + row.hostCount, 0), 20_000);

  for (let batch = 0; batch < Math.ceil(argoTargets.size / 4); batch++) await workloads.tick(now);
  const started = performance.now();
  const zones = all({ target: 'external', kind: 'domain' });
  const publicCertificates = all({ target: 'external', kind: 'certificate' });
  const privateCertificates = all({ target: 'internal', kind: 'certificate' });
  const applications = all({ kind: 'kubernetes' });
  assert.equal(zones.length, 320);
  assert.equal(publicCertificates.length, 180);
  assert.equal(privateCertificates.length, 260);
  assert.equal(applications.filter(row => row.coverage === 'enrolled').length, 12);
  assert.equal(applications.filter(row => row.coverage === 'current').length, 60);
  assert.deepEqual(search({ kind: 'kubernetes', target: 'kube-7', search: 'worker-7-job' }).results.map(row => row.details),
    ['Job · fulfillment · OutOfSync · Missing']);
  assert.equal(search({ kind: 'kubernetes', search: 'secret-worker' }).results.length, 0);
  assert.equal(search({ kind: 'kubernetes', search: 'outside-enrollment' }).results.length, 0);
  const staleWorkloads = searchEstate(db, allowed, { ...options, kind: 'kubernetes', target: 'kube-7', coverage: 'stale' },
    Date.parse(observedAt) + 300_001);
  assert.equal(staleWorkloads.results.length, 5);
  const changedEnrollment = allowed.map(row => row.target === 'kube-7' ?
    { ...row, kubernetes: { ...row.kubernetes, binding: hash('new-application-binding') } } : row);
  assert.deepEqual(searchEstate(db, changedEnrollment, { ...options, target: 'kube-7', kind: 'kubernetes' }, now)
    .results.map(row => row.coverage), ['enrolled']);
  readFailures.add('worker-0');
  changedBindings.add('worker-1');
  oversizedApplications.add('worker-2');
  for (let batch = 0; batch < Math.ceil(argoTargets.size / 4); batch++) await workloads.tick(now + 60_001);
  assert.equal(search({ kind: 'kubernetes', target: 'kube-0', coverage: 'stale' }).results.length, 5);
  assert.deepEqual(search({ kind: 'kubernetes', target: 'kube-1' }).results.map(row => row.coverage), ['enrolled']);
  assert.equal(all({ kind: 'kubernetes', target: 'kube-2', coverage: 'partial' }).length, 500);
  readFailures.clear();
  changedBindings.clear();
  oversizedApplications.clear();
  for (let batch = 0; batch < Math.ceil(argoTargets.size / 4); batch++) await workloads.tick(now + 120_002);
  assert.equal(search({ kind: 'kubernetes', target: 'kube-2', coverage: 'current' }).results.length, 5);
  assert.ok(zones.every(row => row.coverage === 'current'));
  assert.deepEqual(search({ search: 'SITE-180.EXAMPLE' }).results.map(item => item.kind).sort(), ['certificate', 'domain']);
  assert.deepEqual(search({ search: 'site-181.example' }).results.map(item => item.kind), ['domain']);
  assert.deepEqual(search({ kind: 'certificate', search: hash('public-179') }).results.map(item => item.reference), ['public-179']);
  assert.equal(search({ kind: 'kubernetes', coverage: 'enrolled', search: 'FULFILLMENT' }).results.length, 6);
  assert.deepEqual(search({ search: 'restricted' }).results, []);
  assert.throws(() => search({ target: 'restricted' }), /accessible target/);
  db.prepare('UPDATE trust_issuer_snapshots SET error=? WHERE scope=? AND id=?')
    .run('fixture unavailable', scopeFor('internal'), 'private-ca');
  assert.equal(search({ kind: 'certificate', coverage: 'stale', search: 'printer-259.corp.example' }).results.length, 1);
  console.log('Estate inventory verified 320 public zones, 180 public certificates, 260 internal certificates, 12 enrolled Kubernetes applications, and 60 Argo CD workload rows in ' +
    Math.round(performance.now() - started) + ' ms of in-process search checks.');

  const firstWindowsPage = search({ kind: 'windows' });
  const secondWindowsPage = search({ kind: 'windows', offset: firstWindowsPage.next });
  assert.equal(firstWindowsPage.results.length, 25);
  assert.equal(firstWindowsPage.results[0].name, 'desktop-00001.internal.example');
  assert.equal(secondWindowsPage.results[0].name, 'desktop-00026.internal.example');
  const desktop = search({ search: 'DESKTOP-15000.INTERNAL.EXAMPLE', coverage: 'current' }).results[0];
  assert.equal(desktop.kind, 'windows');
  assert.equal(desktop.source, 'desktop-29');
  assert.equal(desktop.details, internalDomain);
  const filters = { target: '', kind: '', coverage: '', search: '' };
  const exported = exportEstate(db, allowed, filters, now);
  assert.equal(exported.count, 20_832);
  assert.deepEqual(exported.filters, filters);
  assert.deepEqual(exported.assets.slice(0, 25), search({}).results);
  assert.equal(new Set(exported.assets.map(row => row.id)).size, exported.count);
  assert.equal(exported.assets.filter(row => row.kind === 'windows').length, 20_000);
  assert.ok(exported.assets.every(row => row.target !== 'restricted'));
  const selected = [desktop, exported.assets.find(row => row.kind === 'domain')];
  const selectedExport = exportEstateSelection(db, allowed, selected.map(row => row.id), Date.parse(desktop.observed) + 3_600_001);
  assert.equal(selectedExport.count, 2);
  assert.deepEqual(selectedExport.assets.map(row => row.id), selected.map(row => row.id));
  assert.equal(selectedExport.assets[0].coverage, 'stale');
  const restrictedAsset = searchEstate(db, [scopeForArgo(restricted)], { ...options, target: 'restricted', kind: 'domain' }, now).results[0];
  assert.throws(() => exportEstateSelection(db, allowed, [desktop.id, restrictedAsset.id], now), /no longer available/);
  assert.throws(() => exportEstateSelection(db, allowed, [desktop.id, desktop.id], now), /distinct inventory assets/);
  const thousand = exported.assets.filter(row => row.kind === 'windows').slice(-1000).map(row => row.id);
  assert.deepEqual(exportEstateSelection(db, allowed, thousand, now).assets.map(row => row.id), thousand);
  const moreApplications = Array.from({ length: 4_169 }, (_, index) => ({
    target: 'additional-' + index, scope: 'additional-' + index,
    kubernetes: { application: 'additional-' + index, namespace: 'fixture' },
  }));
  assert.throws(() => exportEstate(db, allowed.concat(moreApplications), filters, now), /Narrow the export/);
  const narrowExport = exportEstate(db, allowed.concat(moreApplications), { ...filters, kind: 'windows', target: 'external' }, now);
  assert.equal(narrowExport.count, 20_000);
  assert.equal(search({ kind: 'windows', target: 'internal' }).results.length, 0);
  assert.equal(searchEstate(db, allowed, { ...options, kind: 'windows', coverage: 'stale', search: desktop.name },
    Date.parse(desktop.observed) + 3_600_001).results[0].id, desktop.id);


  const owner = { id: 'payments', name: 'Payments support' };
  const entry = { id: 'checkout-service', name: 'Checkout service', ci: { id: 'checkout-service', owner, support: owner } };
  const workflows = Array.from({ length: 24 }, (_, i) => {
    const id = 'checkout-' + String(i + 1).padStart(2, '0');
    const from = { id: 'entry:' + id, name: 'Customer' };
    const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
    return { id, name: id, entry, edges: [path] };
  });
  trust.discover(targetId, { workflows, services: [entry], unmatched: [] });
  const snapshot = hash(trust.snapshot(targetId));
  const policy = hash('estate-soak-policy');
  const bindings = workflows.map(item => {
    const workflow = trust.confirm(targetId, item.id, 'fixture-operator', { snapshot, requiredPaths: [item.edges[0].id],
      maxAgeSeconds: 300, successCriterion: 'Checkout completes' });
    trust.monitor(targetId, item.id, 'fixture-operator', { version: workflow.version, policy });
    return { workflow: item.id, version: workflow.version, path: item.edges[0].id };
  });
  const seconds = Number(process.env.TRUSTSPAN_ESTATE_SOAK_SECONDS ?? 10);
  assert.ok(Number.isInteger(seconds) && seconds >= 1 && seconds <= 300, 'Choose an estate soak between 1 and 300 seconds');
  if (httpMode) {
    const coordinator = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const approver = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const targets = [...allowed, scopeForArgo(restricted)].map(row => {
      const argo = argoTargets.get(row.target)?.argo ?? null;
      const verification = { manifest: manifestFor(row.target), mode: argo ? 'deploy' : 'report',
        deploymentBinding: argo ? hash(argo) : null, coordinatorKey: coordinator.publicKey, trust: { schemaVersion: 1,
          environment: 'demo', targetSha256: row.scope, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey],
          maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
      return { ...row, configuration: { verification, argo } };
    });
    // An upgraded database can have signed observations before the directory index exists.
    db.prepare('DELETE FROM trust_windows_directory_indexed WHERE scope=? AND id=?').run(targetDigest, 'desktop-29');
    db.prepare('DELETE FROM trust_windows_directory_hosts WHERE scope=? AND source=?').run(targetDigest, 'desktop-29');
    db.close();
    dbOpen = false;
    const { runEstateHttp } = await import('./estate-http-load.mjs');
    const result = await runEstateHttp({ dir: directoryPath, database, targets, observer, approver, coordinator,
      bindings, targetDigest, policy, seconds, failover });
    const after = new DatabaseSync(database, { readOnly: true });
    try {
      const queued = after.prepare(`
        SELECT json_extract(document,'$.workflow') AS workflow, json_extract(document,'$.kind') AS kind
        FROM trust_notifications WHERE scope=? ORDER BY rowid
      `).all(targetDigest);
      const recoveries = new Set(bindings.slice(0, bindings.length / 2).map(row => row.workflow));
      assert.equal(queued.length, bindings.length + recoveries.size);
      for (const binding of bindings) {
        assert.deepEqual(queued.filter(row => row.workflow === binding.workflow).map(row => row.kind),
          recoveries.has(binding.workflow) ? ['trust-incident-opened', 'trust-incident-recovered'] : ['trust-incident-opened']);
      }
    } finally {
      after.close();
    }
    console.log(JSON.stringify({ scenario: 'mixed-estate-http', observationClients: 4, readerClients: 3, ...result }));
  } else {
    const soakStarted = performance.now();
    const queryTimes = [];
    let checks = 0;
    let passes = 0;
    while (performance.now() - soakStarted < seconds * 1000 || passes < 3) {
      const instant = Date.now();
      for (const binding of bindings) {
        trust.observe(targetId, binding.workflow, seal({ schemaVersion: 1, kind: 'workflow-check',
          targetSha256: targetDigest, ...binding, policy, lane: 'live', observedAt: new Date(instant).toISOString(),
          identitySha256: null, trust: 'rejected', operation: 'unverified', detail: 'Fixture verifier rejected the connection',
        }, observer.privateKey), instant);
        checks++;
      }
      const beforeQueries = performance.now();
      assert.equal(search({ search: 'site-180.example' }).results.length, 2);
      assert.equal(fleet.searchHosts(targetId, { search: 'desktop-15000', source: '', offset: 0 }).results[0].source, 'desktop-29');
      const inbox = trust.incidentInbox([targetId], { target: '', state: 'open', owner: 'payments', search: 'checkout-', offset: 0 });
      assert.equal(inbox.incidents.length, passes === 0 ? 0 : bindings.length);
      queryTimes.push(performance.now() - beforeQueries);
      passes++;
      await delay(20);
    }
    assert.equal(db.prepare('SELECT COUNT(*) AS pending FROM trust_notifications WHERE scope=?').get(targetDigest).pending, bindings.length);
    queryTimes.sort((a,b) => a-b);
    console.log('Mixed estate sustained ' + checks + ' signed checks across 24 workflows in ' +
      Math.round(performance.now() - soakStarted) + ' ms while polling estate, Windows, and incident views. Combined read p95 ' +
      Math.round(queryTimes[Math.ceil(queryTimes.length * 0.95) - 1]) + ' ms. Each incident queued one opening notice.');
  }
} finally {
  if (dbOpen) db.close();
  if (directoryPath) rmSync(directoryPath, { recursive: true, force: true });
}
