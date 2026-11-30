import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { DnsActions, dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { dnssecFixture } from './dnssec-proof.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' } });
const [coordinator, east, west, approverKey] = Array.from({ length: 4 }, key);
const target = 'azure-dnssec-stage';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Azure DNSSEC fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [east.publicKey, west.publicKey],
  approvalKeys: [approverKey.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const targets = new Map([[target, scope]]);
const azure = { tenantId: '11111111-1111-1111-1111-111111111111', clientId: '22222222-2222-2222-2222-222222222222',
  subscriptionId: '33333333-3333-3333-3333-333333333333' };
const writer = { clientId: '44444444-4444-4444-4444-444444444444', secret: 'fixture-only-dnssec-write-secret' };
const readSecret = 'fixture-only-dnssec-inventory-secret';
const inventoryToken = 'fixture.arm.inventory';
const actionToken = 'fixture.arm.actions';
const root = '/subscriptions/' + azure.subscriptionId + '/resourcegroups/stage/providers/microsoft.network/dnszones/';
const parent = { id: root + 'shop.example', name: 'shop.example', visibility: 'public' };
const child = { id: root + 'pay.shop.example', name: 'pay.shop.example', visibility: 'public' };
const nameserver = 'ns1.pay.example';
const algorithmChange = process.argv.includes('--algorithm-change');
const { oldKey, newKey, proof, answerProof } = dnssecFixture(child.name, algorithmChange ? 14 : 13);
const predecessor = oldKey.ds;
const successor = newKey.ds;
const stringify = ({ keyTag, algorithm, digestType, digest }) => [keyTag, algorithm, digestType, digest].join(' ');
const dsPath = parent.id + '/DS/pay';
const date = now => new Date(now).toISOString();
const wire = ({ keyTag, algorithm, digestType, digest }) =>
  ({ keyTag, algorithm, digest: { algorithmType: digestType, value: digest.toUpperCase() } });
const read = ({ keyTag, algorithm, digest }) =>
  ({ keyTag, algorithm, digestType: digest.algorithmType, digest: digest.value.toLowerCase() });
const metadata = { fixture: 'private-metadata' };
let delegation = [predecessor];
let revision = 1;
let race = false;
let lostReply = false;
let writes = 0;
const etag = () => '"ds-' + revision + '"';
const record = () => ({ id: dsPath, name: 'pay', etag: etag(),
  properties: { TTL: 300, metadata, DSRecords: delegation.map(wire) } });

async function fetcher(url, options) {
  assert.equal(options.redirect, 'error');
  if (url.hostname === 'login.microsoftonline.com') {
    const client = options.body.get('client_id');
    assert.ok([azure.clientId, writer.clientId].includes(client));
    const writing = client === writer.clientId;
    assert.equal(url.pathname, '/' + azure.tenantId + '/oauth2/v2.0/token');
    assert.equal(options.body.get('client_secret'), writing ? writer.secret : readSecret);
    assert.equal(options.body.get('scope'), 'https://management.azure.com/.default');
    return Response.json({ token_type: 'Bearer', access_token: writing ? actionToken : inventoryToken });
  }
  assert.equal(url.origin, 'https://management.azure.com');
  assert.equal(url.searchParams.get('api-version'), '2023-07-01-preview');
  const route = url.pathname.toLowerCase();
  if (options.method === 'PUT') {
    assert.equal(route, dsPath.toLowerCase());
    assert.equal(options.headers.authorization, 'Bearer ' + actionToken);
    assert.equal(options.headers['If-None-Match'], undefined);
    writes += 1;
    if (race) revision += 1;
    if (options.headers['If-Match'] !== etag()) return new Response(null, { status: 412 });
    const { properties } = JSON.parse(options.body);
    assert.deepEqual(properties.metadata, metadata);
    assert.equal(properties.TTL, 300);
    const updated = properties.DSRecords.map(read);
    assert.ok(updated.some(row => stringify(row) === stringify(successor)));
    assert.ok(updated.every(row => [predecessor, successor].some(item => stringify(row) === stringify(item))));
    assert.deepEqual(properties.DSRecords, updated.map(wire));
    delegation = updated;
    revision += 1;
    if (lostReply) throw new Error('Fixture lost Azure response after apply');
    return new Response(null, { status: 204 });
  }
  assert.equal(options.method, undefined);
  assert.equal(options.headers.authorization, 'Bearer ' + inventoryToken);
  if (route === dsPath.toLowerCase()) return Response.json(record());
  for (const zone of [parent, child]) {
    if (route === zone.id) return Response.json({ ...zone, properties: { zoneType: 'Public',
      nameServers: [zone === child ? nameserver : 'ns1.shop.example'] } });
    if (route === zone.id + '/dnssecconfigs/default') {
      if (zone === parent) return new Response(null, { status: 404 });
      return Response.json({ id: route, properties: { provisioningState: 'Succeeded', signingKeys: [
        { delegationSignerInfo: [{ record: stringify(successor) }] },
      ] } });
    }
  }
  if (route === parent.id + '/recordsets') return Response.json({ value: [record(),
    { id: parent.id + '/NS/pay', name: 'pay', properties: { TTL: 300, NSRecords: [{ nsdname: nameserver }] } },
  ] });
  if (route === child.id + '/recordsets') return Response.json({ value: [] });
  assert.fail('Unexpected Azure DNSSEC fixture route ' + url.pathname);
}

const realNow = Date.now;
let clock = realNow() + 1000;
Date.now = () => ++clock;
try {
  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'c'.repeat(64) });
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const providers = new DnsProviders(trust, setup, topology, () => true, fetcher);
  const actions = new DnsActions(trust, setup, providers, () => true, fetcher);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'partner-pay', name: 'Payment service', ci: { id: 'payments-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete checkout', maxAgeSeconds: 120, vantages: { [path.id]: [
      { id: 'east', signer: evidenceKeyId(east.publicKey) }, { id: 'west', signer: evidenceKeyId(west.publicKey) },
    ] } });
  const policy = hash('Azure DNSSEC checkout');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const rule = { name: child.name, zone: child.name, recordType: 'A', resolverUrl: 'https://resolver.example/dns-query',
    requireDnssec: true, expectedAddresses: [], zoneChecks: {
      expectedNameservers: [nameserver], expectedCaa: [], requireDs: true, proveDnskey: true,
    } };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: path.id, config: rule } });
  const source = 'azure-rollover';
  providers.configure(target, 'admin', { id: source, revision: null, token: readSecret,
    configuration: { kind: 'azure-dns', label: 'Checkout Azure DNS', azure, intervalMinutes: 5, zones: [parent, child] } });
  providers.bind(target, 'admin', { workflow: 'checkout', path: path.id, association: { source, zone: child.id } });
  actions.configure(target, 'admin', { source, zone: parent.id, revision: null, application: writer });
  const observe = (vantage, delegation, signingKey, addressKeys = [signingKey].flat()) => {
    const now = Date.now();
    const at = date(now);
    const { resolverSha256, policySha256 } = dnsPolicy(rule, child.name);
    const key = vantage === 'east' ? east : west;
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', vantage, observedAt: at,
      identitySha256: hash('checkout certificate'), trust: 'accepted', operation: 'passed', detail: 'Fixture checkout passed',
      dns: { name: child.name, zone: child.name, type: 'A', resolver: 'doh', resolverSha256, policySha256,
        status: 'resolved', authenticated: true, addresses: ['192.0.2.10'], detail: 'Fixture authenticated resolver',
        zoneAudit: { status: 'current', queries: { SOA: 'authenticated', NS: 'authenticated', CAA: 'authenticated', DS: 'authenticated' },
          soa: { primary: nameserver, serial: 2026113001 }, nameservers: [nameserver], caa: [], delegation,
          dnskey: proof(signingKey, at, delegation),
          ...(algorithmChange && { answerSignatures: answerProof('192.0.2.10', addressKeys, at, delegation) }),
        },
      },
    }, key.privateKey), now);
  };
  const locations = (delegation, signingKey) => ['east', 'west'].forEach(vantage => observe(vantage, delegation, signingKey));
  const overlapKeys = algorithmChange ? [oldKey, newKey] : newKey;
  const authBefore = algorithmChange ? overlapKeys : oldKey;
  locations([predecessor], authBefore);
  const operator = { id: 'dnssec-operator', role: 'operator' };
  const approver = { id: 'dnssec-approver', role: 'approver', approvalKeyId: evidenceKeyId(approverKey.publicKey) };
  const request = { operation: 'record-set', source, zone: parent.id, name: child.name, type: 'DS', values: null,
    child: { source, zone: child.id }, ttl: 300 };
  const algorithmTiming = { signaturesAt: date(clock - 600_000), keysAt: date(clock - 240_000),
    priorRecordTtl: 300, priorDnskeyTtl: 120, propagationSeconds: 15 };
  const propose = async () => (await actions.propose(target, operator, {
    ...request, ...(algorithmChange && { algorithmTiming }),
  })).proposal;
  const approve = proposal => actions.approve(target, proposal.id, approver,
    seal(dnsChangeApproval(proposal, date(Date.now())), approverKey.privateKey));
  const execute = proposal => actions.execute(target, proposal.id, operator);
  const report = proposal => actions.report(target, proposal.id);
  const verify = ({ evidence }) => verifyTrustExport(evidence, 'dns-change-report', scope, new Map(), Date.now());

  await assert.rejects(actions.propose(target, operator, { ...request, values: [successor] }), /come from the enrolled child/);
  if (algorithmChange) {
    await assert.rejects(actions.propose(target, operator, request), /staging times/);
    await assert.rejects(actions.propose(target, operator, {
      ...request, algorithmTiming: { ...algorithmTiming, signaturesAt: date(clock - 300_000) },
    }), /signature cache waiting period/);
    observe('west', [predecessor], overlapKeys, [oldKey]);
    await assert.rejects(propose(), /Every delegation algorithm/);
    observe('west', [predecessor], overlapKeys);
  } else {
    const conflicting = await propose();
    assert.equal(conflicting.etag, etag());
    assert.deepEqual(conflicting.impact.map(row => row.vantage).sort(), ['east', 'west']);
    approve(conflicting);
    race = true;
    assert.equal((await execute(conflicting)).status, 'provider-rejected');
    assert.deepEqual(delegation, [predecessor]);
    race = false;
  }

  const overlap = await propose();
  if (algorithmChange) {
    assert.throws(() => approve(overlap), /DNSKEY cache waiting period/);
    clock += 136_000;
    observe('east', [predecessor], overlapKeys);
    assert.throws(() => approve(overlap), /every location/);
    observe('west', [predecessor], overlapKeys);
  }
  approve(overlap);
  if (algorithmChange) {
    observe('west', [predecessor], overlapKeys, [oldKey]);
    await assert.rejects(execute(overlap), /Every delegation algorithm/);
    assert.equal(writes, 0);
    observe('west', [predecessor], overlapKeys);
  }
  assert.equal((await execute(overlap)).status, 'provider-observed');
  assert.deepEqual(new Set(delegation.map(stringify)), new Set([predecessor, successor].map(stringify)));
  locations([predecessor, successor], overlapKeys);
  const publication = report(overlap);
  assert.equal(verify(publication).client, 'verified');

  const timing = { predecessors: [stringify(predecessor)], priorDnskeyTtl: 120, propagationSeconds: 15 };
  observe('west', [predecessor, successor], oldKey);
  await assert.rejects(actions.retire(target, overlap.id, operator, timing), /Each retained DS record/);
  if (algorithmChange) {
    observe('west', [predecessor, successor], overlapKeys, [newKey]);
    await assert.rejects(actions.retire(target, overlap.id, operator, timing), /Every delegation algorithm/);
  }
  observe('west', [predecessor, successor], overlapKeys);
  await actions.retire(target, overlap.id, operator, timing);
  await assert.rejects(actions.retire(target, overlap.id, operator, null), /cache waiting period/);
  clock += 436_000;
  await assert.rejects(actions.retire(target, overlap.id, operator, null), /every location/);
  revision += 1;
  locations([predecessor, successor], overlapKeys);
  await assert.rejects(actions.retire(target, overlap.id, operator, null), /Start a new retirement window/);
  await actions.retire(target, overlap.id, operator, timing);
  clock += 436_000;
  locations([predecessor, successor], overlapKeys);
  const { proposal: retirement } = await actions.retire(target, overlap.id, operator, null);
  assert.equal(retirement.etag, etag());
  assert.deepEqual(retirement.after.map(row => row.content), [successor]);
  if (algorithmChange) {
    observe('west', [predecessor, successor], overlapKeys, [newKey]);
    assert.throws(() => approve(retirement), /Every delegation algorithm/);
    observe('west', [predecessor, successor], overlapKeys);
  }
  approve(retirement);
  observe('west', [predecessor, successor], oldKey);
  await assert.rejects(execute(retirement), /Each retained DS record/);
  assert.equal(writes, algorithmChange ? 1 : 2);
  observe('west', [predecessor, successor], overlapKeys);
  lostReply = true;
  const applied = await execute(retirement);
  assert.equal(applied.status, 'provider-observed');
  assert.equal(applied.acknowledged, false);
  const beforeClientProof = report(retirement);
  assert.equal(verify(beforeClientProof).client, 'unverified');
  if (algorithmChange) {
    locations([successor], newKey);
    assert.equal(verify(report(retirement)).client, 'unverified', 'Fast clients cannot bypass the predecessor DS cache wait');
    clock += 316_000;
  }
  observe('east', [successor], newKey);
  assert.equal(verify(report(retirement)).client, 'unverified');
  observe('west', [successor], newKey);
  const final = report(retirement);
  assert.equal(verify(final).client, 'verified');
  assert.equal((await execute(retirement)).status, 'provider-observed');
  assert.equal(writes, algorithmChange ? 2 : 3, 'Reconcile a lost response without dispatching twice');
  if (process.env.TRUSTSPAN_AZURE_DNSSEC_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_AZURE_DNSSEC_EVIDENCE, JSON.stringify({
    source: 'Simulated Azure ARM with signed DNSSEC checks and simulated cache timing',
    verification, verifiedAt: date(Date.now()), publication: publication.evidence,
    beforeClientProof: beforeClientProof.evidence, retirement: final.evidence,
  }, null, 2) + '\n');
  console.log(algorithmChange ? 'Verified DNSSEC algorithm staging, dual-signed answers at each location, approval, dispatch, and recovery after the DS cache window.' :
    'Verified Azure DNSSEC overlap, conditional write conflicts, two-location retirement gates, and signed recovery.');
} finally {
  Date.now = realNow;
  db.close();
}
