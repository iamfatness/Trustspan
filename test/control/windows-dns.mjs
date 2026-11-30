import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { DnsActions } from '../../src/trust-dns-actions.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { signWindowsDns, windowsDnsZone } from '../../src/trust-windows-dns.mjs';

const keys = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { format: 'pem', type: 'spki' },
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const [coordinator, observer, collector, approver] = Array.from({ length: 4 }, keys);
const target = 'windows-dns-stage';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Windows DNS fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey, collector.publicKey],
  approvalKeys: [approver.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const targets = new Map([[target, scope]]);
const domain = 'corp.example';
const host = 'checkout.' + domain;
const server = 'dc1.' + domain;
const windows = { domain, server, signer: evidenceKeyId(collector.publicKey), autoDiscover: true };
const defaultZone = windowsDnsZone(windows, { name: domain, scope: null });
const privateZone = windowsDnsZone(windows, { name: domain, scope: 'payments' });
const sourceId = 'corp-windows-dns';
let time = Date.now() - 5000;
const next = () => time += 100;
const date = now => new Date(now).toISOString();
const zone = (scope, value, state = 'current') => ({ name: domain, scope, state, adIntegrated: true, signed: false,
  records: state === 'unverified' ? [] : [
    { name: host, type: 'A', value, ttl: 300 },
    { name: domain, type: 'NS', value: server + '.', ttl: 3600 },
  ],
});

try {
  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map());
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  let writable = true;
  const providers = new DnsProviders(trust, setup, topology, () => writable, async () => assert.fail('The coordinator must not dial Windows DNS'));
  const actions = new DnsActions(trust, setup, providers, () => writable);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment API', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100 });
  const policy = hash('Windows DNS workflow policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const rule = { name: host, zone: domain, recordType: 'A', resolverUrl: '', requireDnssec: false, expectedAddresses: [] };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: path.id, config: rule } });

  const configuration = { kind: 'windows-dns', label: 'Corporate Windows DNS', windows, intervalMinutes: 5, zones: [] };
  const configure = (revision, configuration) => providers.configure(target, 'admin', { id: sourceId, revision, configuration, token: '' });
  assert.throws(() => configure(null, { ...configuration, windows: { ...windows, signer: hash('unknown signer') } }), /enrolled on this target/);
  assert.throws(() => configure(null, { ...configuration, zones: [{ name: 'another.example', scope: null }] }), /inside the enrolled domain/);
  configure(null, configuration);
  const source = () => providers.view(target, next()).sources[0];
  const select = id => source().zones.find(row => row.id === id);
  const collectorConfig = () => ({ ...source().windows, source: sourceId, revision: source().revision, targetSha256: scope.selected.targetSha256 });
  const receipt = (zones, state = 'current', key = collector.privateKey) =>
    signWindowsDns(collectorConfig(), { domain, server, state, zones }, key, next());
  const publish = document => providers.publishWindows(target, document, next());
  const alerts = () => db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.kind') LIKE 'dns-provider-%'")
    .all().map(row => JSON.parse(row.document));
  const observe = address => {
    const now = next();
    const { resolverSha256, policySha256 } = dnsPolicy(rule, host);
    const document = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256, workflow: 'checkout',
      path: path.id, version, policy, lane: 'live', observedAt: date(now), identitySha256: hash('fixture cert'),
      trust: 'accepted', operation: 'passed', detail: 'Fixture checkout completed',
      dns: { name: host, zone: domain, type: 'A', resolver: 'system', resolverSha256, policySha256,
        status: 'resolved', authenticated: false, addresses: [address], detail: 'Fixture Windows resolver' },
    }, observer.privateKey);
    trust.observe(target, 'checkout', document, now);
    return document;
  };
  const seed = [zone(null, '10.20.0.4'), zone('payments', '10.30.0.4')];
  assert.throws(() => publish(receipt(seed, 'current', observer.privateKey)), /signing key changed/);
  assert.throws(() => publish(receipt([...seed, { ...zone('other', '10.0.0.1'), adIntegrated: false }])), /Unexpected Windows DNS zone/);
  assert.throws(() => receipt([{ ...seed[0], records: [{ ...seed[0].records[0], name: 'fraud.example' }] }]), /outside the reported zone/);
  const initial = receipt(seed);
  assert.equal(publish(initial).zones, 2);
  assert.equal(publish(initial).duplicate, true);
  assert.deepEqual(source().zones.map(row => row.id), [defaultZone.id, privateZone.id]);
  assert.deepEqual(source().zones.map(row => row.paths.length), [0, 0]);
  assert.deepEqual(actions.access(target, [source()], true), {});
  assert.throws(() => actions.configure(target, 'admin', { source: sourceId, zone: privateZone.id, revision: null, token: 'fixture-readonly' }), /signed observation/);
  providers.bind(target, 'admin', { workflow: 'checkout', path: path.id, association: { source: sourceId, zone: privateZone.id } });
  time = Date.now() + 250;
  observe('10.30.0.4');
  assert.equal(select(privateZone.id).paths[0].relations.address, 'match');
  publish(receipt([zone(null, '10.20.0.5'), seed[1]]));
  assert.equal(alerts().length, 0, 'The default scope must not affect the named payments scope');
  assert.throws(() => publish(initial), /Stale or conflicting/);

  const updated = receipt([zone(null, '10.20.0.5'), zone('payments', '10.30.0.8')]);
  publish(updated);
  const beforeRecovery = select(privateZone.id);
  assert.equal(beforeRecovery.paths[0].relations.address, 'different');
  const change = alerts().find(row => row.kind === 'dns-provider-changed');
  assert.deepEqual(change.recipients, [owner.id]);
  const recovery = observe('10.30.0.8');
  const afterRecovery = select(privateZone.id);
  assert.equal(afterRecovery.paths[0].relations.address, 'match');
  const report = providers.windowsReceipt(target, sourceId).evidence;
  assert.equal(verifyTrustExport(report, 'windows-dns-report', scope).zones, 2);
  const { signer } = openSignedEnvelope(updated, 'windows-dns-inventory', scope.trust.evidenceKeys);
  assert.equal(signer, windows.signer);

  publish(receipt([zone(null, '10.20.0.5')], 'partial'));
  assert.equal(select(privateZone.id).coverage, 'stale');
  assert.equal(select(privateZone.id).paths[0].relations.address, 'unverified');
  assert.ok(alerts().some(row => row.kind === 'dns-provider-coverage-lost'));
  writable = false;
  assert.throws(() => publish(receipt(seed)), /reconcile-only/);
  writable = true;
  const oldRevision = receipt(seed);
  configure(source().revision, { ...configuration, windows: { ...windows, autoDiscover: false },
    zones: [{ name: domain, scope: 'payments' }] });
  assert.throws(() => publish(oldRevision), /enrollment or signing key changed/);
  assert.throws(() => publish(receipt(seed)), /Unexpected Windows DNS zone/);
  assert.equal(publish(receipt([seed[1]])).zones, 1);
  assert.equal(source().zones[0].scope, 'payments');
  const alertsBeforeExpiry = alerts().filter(row => row.kind === 'dns-provider-coverage-lost').length;
  const expiredAt = time + 601_000;
  providers.tick([target], expiredAt);
  providers.tick([target], expiredAt + 10_000);
  assert.equal(alerts().filter(row => row.kind === 'dns-provider-coverage-lost').length, alertsBeforeExpiry + 1);
  assert.equal(providers.view(target, expiredAt).sources[0].collection.state, 'stale');

  if (process.env.TRUSTSPAN_WINDOWS_DNS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINDOWS_DNS_EVIDENCE, JSON.stringify({
    source: 'Simulated Windows DNS provider inventory with signed resolver observations',
    verification, report, recovery, beforeRecovery, afterRecovery, notification: change,
  }, null, 2) + '\n');
  console.log('Verified signed Windows DNS inventory, isolated scopes, editable enrollment, owner routing, and resolver recovery.');
} finally {
  db.close();
}
