import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { DnsActions, dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { signWindowsDns, windowsDnsZone } from '../../src/trust-windows-dns.mjs';
import { runWindowsDnsAction } from '../../src/trust-windows-dns-runner.mjs';

const keys = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { format: 'pem', type: 'spki' },
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const [coordinator, observer, collector, approver, runner] = Array.from({ length: 5 }, keys);
const target = 'windows-dns-stage';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Windows DNS fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey, collector.publicKey, runner.publicKey],
  approvalKeys: [approver.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const runnerDirectory = mkdtempSync(join(tmpdir(), 'trustspan-windows-dns-action-'));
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
    { name: host, type: 'A', value, ttl: 300, static: true },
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
  const observe = (address, key = observer.privateKey) => {
    const now = next();
    const { resolverSha256, policySha256 } = dnsPolicy(rule, host);
    const document = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256, workflow: 'checkout',
      path: path.id, version, policy, lane: 'live', observedAt: date(now), identitySha256: hash('fixture cert'),
      trust: 'accepted', operation: 'passed', detail: 'Fixture checkout completed',
      dns: { name: host, zone: domain, type: 'A', resolver: 'system', resolverSha256, policySha256,
        status: 'resolved', authenticated: false, addresses: [address], detail: 'Fixture Windows resolver' },
    }, key);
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
  assert.equal(actions.access(target, [source()], true)[privateZone.id].active, false);
  const actionAccess = { source: sourceId, zone: privateZone.id, revision: null, runnerSigner: evidenceKeyId(runner.publicKey) };
  assert.throws(() => actions.configure(target, 'admin', { ...actionAccess, runnerSigner: windows.signer }), /separate key/);
  actions.configure(target, 'admin', actionAccess);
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

  const operator = { id: 'operator', role: 'operator' };
  const reviewer = { id: 'reviewer', role: 'approver', approvalKeyId: evidenceKeyId(approver.publicKey) };
  const changeRequest = { operation: 'record-set', source: sourceId, zone: privateZone.id, name: host,
    type: 'A', values: ['10.30.0.12'], ttl: 180, child: null };
  await assert.rejects(actions.propose(target, operator, { ...changeRequest, zone: defaultZone.id }), /Configure write access/);
  await assert.rejects(actions.propose(target, operator, { ...changeRequest, values: [] }), /TTL|leave one/);
  const { proposal } = await actions.propose(target, operator, changeRequest);
  assert.equal(proposal.windows.scope, 'payments');
  assert.deepEqual(proposal.impact.map(row => row.owner), [owner.id]);
  await assert.rejects(actions.propose(target, operator, { ...changeRequest, ttl: 181 }), /active request already covers/);
  const grantRequest = key => seal({ schemaVersion: 1, kind: 'windows-dns-runner-request', actionId: proposal.id,
    targetSha256: scope.selected.targetSha256, operation: 'apply', nonce: hash('fixture dispatch'), at: date(Date.now()) }, key);
  assert.throws(() => actions.windowsGrant(target, 'apply', grantRequest(runner.privateKey)), /approved Windows DNS action/);
  assert.throws(() => actions.windowsGrant(target, 'apply', grantRequest(collector.privateKey)), /enrolled Windows DNS action signer/);
  const approval = seal(dnsChangeApproval(proposal, date(Date.now())), approver.privateKey);
  actions.approve(target, proposal.id, reviewer, approval);
  writable = false;
  assert.throws(() => actions.windowsGrant(target, 'apply', grantRequest(runner.privateKey)), /reconcile-only/);
  writable = true;
  publish(receipt([zone(null, '10.20.0.5'), zone('payments', '10.30.0.10')]));
  assert.throws(() => actions.windowsGrant(target, 'apply', grantRequest(runner.privateKey)), /records changed/);
  publish(receipt([zone(null, '10.20.0.5'), zone('payments', '10.30.0.8')]));
  const config = { coordinatorOrigin: 'http://127.0.0.1:32100', tokenEnv: 'TRUSTSPAN_FIXTURE_WINDOWS_DNS_TOKEN',
    verificationFile: join(runnerDirectory, 'verification.json'), signingKeyFile: join(runnerDirectory, 'runner.pem'), stateDirectory: runnerDirectory, server };
  writeFileSync(config.verificationFile, JSON.stringify(verification));
  writeFileSync(config.signingKeyFile, runner.privateKey);
  process.env[config.tokenEnv] = 'fixture-action-bearer';
  let readback = { server, domain, zoneName: domain, scope: 'payments', rows: [{ content: '10.30.0.8', ttl: 300, static: true }] };
  let committed = 0;
  const fetcher = async (url, options) => {
    assert.equal(url.pathname, '/api/v1/trust-settings/' + target + '/windows-dns-runner');
    assert.equal(options.headers.authorization, 'Bearer fixture-action-bearer');
    const operation = url.searchParams.get('operation');
    const request = JSON.parse(options.body);
    return Response.json(operation === 'result' ? actions.windowsResult(target, request) : actions.windowsGrant(target, operation, request));
  };
  const local = (approved, operation) => {
    assert.deepEqual(approved, proposal);
    if (operation === 'apply') {
      assert.deepEqual(readback.rows, [{ content: '10.30.0.8', ttl: 300, static: true }]);
      committed += 1;
      readback = { ...readback, rows: [{ content: '10.30.0.12', ttl: 180, static: true }] };
      throw new Error('Fixture lost the cmdlet result');
    }
    return { execution: 'read-only', readback };
  };
  assert.equal((await runWindowsDnsAction('apply', config, proposal.id, { fetcher, change: local })).status, 'uncertain');
  await assert.rejects(runWindowsDnsAction('apply', config, proposal.id, { fetcher, change: local }), /can be claimed once/);
  const verifiedScope = { ...readback };
  readback.scope = null;
  assert.equal((await runWindowsDnsAction('inspect', config, proposal.id, { fetcher, change: local })).status, 'uncertain');
  readback = verifiedScope;
  assert.equal((await runWindowsDnsAction('inspect', config, proposal.id, { fetcher, change: local })).status, 'provider-observed');
  assert.equal(committed, 1);
  assert.equal(providers.view(target, Date.now(), defaultZone.id).records.find(row => row.type === 'A').content, '10.20.0.5');
  const readbackReport = actions.report(target, proposal.id);
  const verifyChange = result => verifyTrustExport(result.evidence, 'dns-change-report', scope);
  assert.equal(verifyChange(readbackReport).client, 'unverified');
  time = Math.max(Date.now() + 50, time);
  observe('10.30.0.12', runner.privateKey);
  assert.equal(verifyChange(actions.report(target, proposal.id)).client, 'unverified');
  observe('10.30.0.12');
  const clientVerified = actions.report(target, proposal.id, time);
  assert.equal(verifyChange(clientVerified).client, 'verified');
  const { payload: tampered } = openSignedEnvelope(clientVerified.evidence, 'dns-change-report', [scope.coordinator]);
  delete tampered.runnerReceipt;
  assert.throws(() => verifyTrustExport(seal(tampered, coordinator.privateKey), 'dns-change-report', scope));
  if (process.env.TRUSTSPAN_WINDOWS_DNS_CHANGE_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINDOWS_DNS_CHANGE_EVIDENCE, JSON.stringify({
    source: 'Simulated Windows DNS command results and signed checks from a separate resolver observer', verification,
    readback: readbackReport.evidence, clientVerified: clientVerified.evidence,
  }, null, 2) + '\n');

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
  console.log('Verified scoped static Windows DNS approval, one-time dispatch, ambiguous write inspection, and independent client evidence.');
} finally {
  db.close();
  rmSync(runnerDirectory, { recursive: true, force: true });
}
