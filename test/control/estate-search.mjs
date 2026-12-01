import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { searchEstate } from '../../src/trust-estate.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { hash } from '../../src/release-state.mjs';
import { evidenceKeyId, seal, target as enrollmentTarget } from '../../src/operator-evidence.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWindowsFleet, WindowsFleet } from '../../src/trust-windows-fleet.mjs';

const httpMode = process.argv[2] === '--http';
assert.ok(process.argv.length === 2 || (process.argv.length === 3 && httpMode), 'Use --http for the loopback coordinator run');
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
const allowed = [{ target: 'external', scope: scopeFor('external') }, { target: 'internal', scope: scopeFor('internal') },
  ...Array.from({ length: 12 }, (_, index) => ({
    target: 'kube-' + index, scope: scopeFor('kube-' + index),
    kubernetes: { application: 'worker-' + index, namespace: index < 6 ? 'commerce' : 'fulfillment' },
  }))];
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

  const started = performance.now();
  const zones = all({ target: 'external', kind: 'domain' });
  const publicCertificates = all({ target: 'external', kind: 'certificate' });
  const privateCertificates = all({ target: 'internal', kind: 'certificate' });
  const applications = all({ kind: 'kubernetes' });
  assert.equal(zones.length, 320);
  assert.equal(publicCertificates.length, 180);
  assert.equal(privateCertificates.length, 260);
  assert.equal(applications.length, 12);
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
  console.log('Estate inventory verified 320 public zones, 180 public certificates, 260 internal certificates, and 12 enrolled Kubernetes applications in ' +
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
    const approver = generateKeyPairSync('ed25519').publicKey.export({ format: 'pem', type: 'spki' });
    const targets = [...allowed, { target: 'restricted', scope: scopeFor('restricted') }].map(row => {
      const argo = row.kubernetes ? { context: 'estate-fixture', namespace: 'argocd', application: row.kubernetes.application,
        project: 'estate-fixture', repoURL: 'https://git.example/estate', path: 'fixture', destinationNamespace: row.kubernetes.namespace } : null;
      const verification = { manifest: manifestFor(row.target), mode: argo ? 'deploy' : 'report',
        deploymentBinding: argo ? hash(argo) : null, coordinatorKey: coordinator.publicKey, trust: { schemaVersion: 1,
          environment: 'demo', targetSha256: row.scope, evidenceKeys: [observer.publicKey], approvalKeys: [approver],
          maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
      return { ...row, configuration: { verification, argo } };
    });
    // An upgraded database can have signed observations before the directory index exists.
    db.prepare('DELETE FROM trust_windows_directory_indexed WHERE scope=? AND id=?').run(targetDigest, 'desktop-29');
    db.prepare('DELETE FROM trust_windows_directory_hosts WHERE scope=? AND source=?').run(targetDigest, 'desktop-29');
    db.close();
    dbOpen = false;
    const { runEstateHttp } = await import('./estate-http-load.mjs');
    const result = await runEstateHttp({ dir: directoryPath, database, targets, observer, coordinator, bindings, targetDigest, policy, seconds });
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
