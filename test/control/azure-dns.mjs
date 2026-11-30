import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { DnsActions, dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { changeAzureDnsRecordSet, readAzureDnsRecordSet } from '../../src/trust-azure-dns.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';

const keys = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { format: 'pem', type: 'spki' },
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const [coordinator, observer, approver] = Array.from({ length: 3 }, keys);
const target = 'azure-dns-stage';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Azure DNS fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const targets = new Map([[target, scope]]);
const azure = { tenantId: '11111111-2222-3333-4444-555555555555', clientId: '22222222-3333-4444-5555-666666666666',
  subscriptionId: '33333333-4444-5555-6666-777777777777' };
const name = 'checkout.example';
const host = 'pay.' + name;
const root = '/subscriptions/' + azure.subscriptionId + '/resourcegroups/fixtures/providers/microsoft.network/';
const pub = { id: root + 'dnszones/' + name, name, visibility: 'public' };
const priv = { id: root + 'privatednszones/' + name, name, visibility: 'private' };
const publicApi = '2023-07-01-preview';
const privateApi = '2018-09-01';
const digest = 'cd'.repeat(32);
const ds = { keyTag: 1847, algorithm: 13, digestType: 2, digest };
const secret = 'fixture-only-azure-arm-secret';
const token = 'fixture.arm.access.token';
const writer = { clientId: '44444444-5555-6666-7777-888888888888', secret: 'fixture-only-azure-action-secret' };
const writeToken = 'fixture.arm.action.token';
const calls = [];
let publicAddress = '192.0.2.20';
let privateAddress = '10.40.0.7';
let foreignPage = false;
let denied = false;
let signingDenied = false;
let mismatchedView = false;
let privateTtl = 300;
let revision = 1;
let race = false;
let lostReply = false;
let writes = 0;
let denyWriterToken = false;
let autoRegistered = false;
const date = now => new Date(now).toISOString();
const properties = value => value === pub ? { zoneType: 'Public', nameServers: ['ns1.example.'], metadata: { private: 'fixture-private-tags' } } :
  { provisioningState: 'Succeeded', numberOfRecordSets: 2 };
const zone = value => ({ id: value.id, name, properties: properties(value) });
const rr = (selected, type, short, properties) => ({ id: selected.id + '/' + type + '/' + short, name: short,
  properties: { TTL: 300, metadata: { value: 'fixture-private-tags' }, ...properties } });
const privateMetadata = { value: 'fixture-private-tags' };
const etag = () => '"etag-' + revision + '"';
const privateRecord = () => ({ id: priv.id + '/A/pay', name: 'pay', etag: etag(),
  properties: { ttl: privateTtl, metadata: privateMetadata, isAutoRegistered: autoRegistered, aRecords: [{ ipv4Address: privateAddress }] } });

async function fetcher(url, options) {
  assert.equal(options.redirect, 'error');
  calls.push({ host: url.hostname, path: url.pathname });
  if (url.hostname === 'login.microsoftonline.com') {
    assert.equal(url.pathname, '/' + azure.tenantId + '/oauth2/v2.0/token');
    assert.equal(options.method, 'POST');
    const writing = options.body.get('client_id') === writer.clientId;
    assert.deepEqual(Object.fromEntries(options.body), { grant_type: 'client_credentials', client_id: writing ? writer.clientId : azure.clientId,
      client_secret: writing ? writer.secret : secret, scope: 'https://management.azure.com/.default' });
    assert.equal(options.headers.authorization, undefined);
    if (writing && denyWriterToken) return new Response(null, { status: 400 });
    return Response.json({ token_type: 'Bearer', access_token: writing ? writeToken : token });
  }
  assert.equal(url.origin, 'https://management.azure.com');
  const route = url.pathname.toLowerCase();
  if (options.method === 'PUT' || options.method === 'DELETE') {
    assert.equal(route, priv.id + '/a/pay');
    assert.equal(url.searchParams.get('api-version'), privateApi);
    assert.equal(options.headers.authorization, 'Bearer ' + writeToken);
    writes += 1;
    if (race) revision += 1;
    if (privateAddress ? options.headers['If-Match'] !== etag() : options.headers['If-None-Match'] !== '*') {
      return new Response(null, { status: 412 });
    }
    if (options.method === 'DELETE') {
      assert.ok(privateAddress && options.body === undefined);
      privateAddress = null;
    } else {
      const { properties } = JSON.parse(options.body);
      assert.deepEqual(Object.keys(properties).sort(), privateAddress ? ['aRecords', 'metadata', 'ttl'] : ['aRecords', 'ttl']);
      if (privateAddress) assert.deepEqual(properties.metadata, privateMetadata);
      privateAddress = properties.aRecords[0].ipv4Address;
      privateTtl = properties.ttl;
    }
    revision += 1;
    if (lostReply) throw new Error('Fixture lost the reply after write');
    return new Response(null, { status: 204 });
  }
  assert.equal(options.headers.authorization, 'Bearer ' + token);
  assert.equal(options.method, undefined, 'Only the action identity may write');
  const selected = route.includes('privatednszones') ? priv : pub;
  assert.equal(url.searchParams.get('api-version'), selected === pub ? publicApi : privateApi);
  if (selected === priv && denied) return new Response(null, { status: 403 });
  if (route.endsWith('/microsoft.network/dnszones') || route.endsWith('/microsoft.network/privatednszones')) {
    if (url.searchParams.has('$skiptoken')) return Response.json({ value: [] });
    return Response.json({ value: [zone(mismatchedView && selected === pub ? priv : selected)], ...(selected === pub && {
      nextLink: (foreignPage ? 'https://other.example' : url.origin) + url.pathname + '?api-version=' + publicApi + '&$skiptoken=fixture',
    }) });
  }
  if (route === selected.id) return Response.json(zone(selected));
  if (route === priv.id + '/a/pay') return privateAddress ?
    Response.json(privateRecord()) : new Response(null, { status: 404 });
  if (route.endsWith('/dnssecconfigs/default')) {
    assert.equal(selected, pub, 'A private zone never queries the public DNSSEC endpoint');
    if (signingDenied) return new Response(null, { status: 403 });
    return Response.json({ id: pub.id + '/dnssecConfigs/default', properties: { provisioningState: 'Succeeded',
      signingKeys: [{ delegationSignerInfo: [] },
        { delegationSignerInfo: [{ record: ['1847', '13', '2', digest.toUpperCase()].join(' ') }] }] } });
  }
  if (route === pub.id + '/caa') {
    assert.equal(url.searchParams.get('$skipToken'), 'records');
    return Response.json({ value: [rr(pub, 'CAA', '@', { caaRecords: [{ flags: 0, tag: 'issue', value: 'example.net' }] })] });
  }
  assert.equal(route, selected.id + (selected === pub ? '/recordsets' : '/all'));
  return Response.json({ value: [...(selected === pub ? [rr(pub, 'A', 'pay', { ARecords: [{ ipv4Address: publicAddress }] })] :
    privateAddress ? [privateRecord()] : []),
    ...(selected === pub ? [rr(pub, 'A', 'alias', { targetResource: { id: '/fixture-private-alias' } }),
      rr(pub, 'DS', 'child', { DSRecords: [{ keyTag: 1847, algorithm: 13, digest: { algorithmType: 2, value: digest } }] }),
      rr(pub, 'TXT', 'hidden', { TXTRecords: [{ value: ['fixture-private-txt'] }] })] : [])],
    ...(selected === pub && { nextLink: url.origin + pub.id + '/CAA?api-version=' + publicApi + '&$skipToken=records' }),
  });
}

try {
  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64) });
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const providers = new DnsProviders(trust, setup, topology, () => true, fetcher);
  const actions = new DnsActions(trust, setup, providers, () => true, fetcher);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment API', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete payment', maxAgeSeconds: 100 });
  const policy = hash('DNS fixture policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const rule = { name: host, zone: name, recordType: 'A', resolverUrl: '', requireDnssec: false, expectedAddresses: [] };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: path.id, config: rule } });
  const id = 'azure-checkout';
  const discovery = { id, revision: null, kind: 'azure-dns', azure, token: secret };
  const zones = await providers.discover(target, discovery);
  assert.deepEqual(zones.zones.map(row => row.visibility), ['public', 'private']);
  assert.equal(zones.partial, false);
  denied = true;
  assert.equal((await providers.discover(target, discovery)).partial, true);
  denied = false;
  foreignPage = true;
  await assert.rejects(providers.discover(target, discovery), /continuation outside/);
  foreignPage = false;
  mismatchedView = true;
  await assert.rejects(providers.discover(target, discovery), /another DNS view/);
  mismatchedView = false;
  const configuration = { kind: 'azure-dns', label: 'Azure checkout DNS', azure, intervalMinutes: 5, zones: [pub, priv] };
  assert.throws(() => providers.configure(target, 'admin', { id, revision: null, token: secret,
    configuration: { ...configuration, zones: [{ ...pub, id: pub.id.replace(azure.subscriptionId, azure.tenantId) }] } }), /enrolled Azure subscription/);
  assert.throws(() => providers.configure(target, 'admin', { id, revision: null, token: secret,
    configuration: { ...configuration, zones: [{ ...pub, visibility: 'private' }] } }), /visibility differs/);
  providers.configure(target, 'admin', { id, revision: null, configuration, token: secret });
  assert.throws(() => actions.configure(target, 'admin', { source: id, zone: priv.id, revision: null,
    application: { clientId: azure.clientId, secret } }), /separate Azure application/);
  const beforeRefresh = calls.length;
  await providers.refresh(target, id);
  assert.equal(calls.slice(beforeRefresh).filter(call => call.host === 'login.microsoftonline.com').length, 1);
  const source = () => providers.view(target).sources[0];
  const get = selected => source().zones.find(row => row.id === selected.id);
  assert.ok(source().zones.every(row => row.paths.length === 0), 'Same-named views require explicit association');
  assert.deepEqual(get(pub).observation.dnssec.expectedDsRecords, [ds]);
  assert.equal(get(priv).observation.dnssec.status, 'not applicable');
  assert.equal(get(pub).coverage, 'current');
  const publicRecords = providers.view(target, Date.now(), pub.id).records;
  assert.ok(publicRecords.some(row => row.alias && row.content === null));
  assert.ok(publicRecords.some(row => row.type === 'CAA' && row.name === name));
  assert.ok(publicRecords.some(row => row.type === 'DS' && row.content.digest === digest));
  assert.doesNotMatch(JSON.stringify([publicRecords, source()]), /fixture-private-|fixture-only-azure-arm-secret|fixture.arm.access.token/);
  const bind = selected => providers.bind(target, 'admin', { workflow: 'checkout', path: path.id, association: { source: id, zone: selected.id } });
  const observe = async address => {
    await delay(5);
    const now = Date.now();
    const { resolverSha256, policySha256 } = dnsPolicy(rule, host);
    const result = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256, workflow: 'checkout',
      path: path.id, version, policy, lane: 'live', observedAt: date(now), identitySha256: hash('fixture leaf'),
      trust: 'accepted', operation: 'passed', detail: 'Fixture checkout succeeded',
      dns: { name: host, zone: name, type: 'A', resolver: 'system', resolverSha256, policySha256, status: 'resolved', authenticated: false, addresses: [address], detail: 'Fixture resolver' },
    }, observer.privateKey);
    trust.observe(target, 'checkout', result, now);
    return result;
  };
  bind(priv);
  const privateCheck = await observe(privateAddress);
  const privateView = get(priv);
  assert.equal(privateView.paths[0].relations.address, 'match');
  assert.equal(get(pub).paths.length, 0);
  publicAddress = '192.0.2.21';
  await providers.refresh(target, id);
  let alerts = db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  assert.ok(!alerts.some(row => row.kind === 'dns-provider-changed'), 'A public-zone change must not alert the private workflow');
  privateAddress = '10.40.0.8';
  await providers.refresh(target, id);
  assert.equal(get(priv).paths[0].relations.address, 'different');
  const beforePrivateRecovery = get(priv);
  alerts = db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  assert.ok(alerts.some(row => row.kind === 'dns-provider-changed' && row.recipients.includes(owner.id)));
  const afterPrivateCheck = await observe(privateAddress);
  const afterPrivateRecovery = get(priv);
  assert.equal(afterPrivateRecovery.paths[0].relations.address, 'match');
  bind(pub);
  signingDenied = true;
  await providers.refresh(target, id);
  assert.equal(get(pub).coverage, 'partial');
  assert.equal(get(pub).observation.recordsComplete, true);
  signingDenied = false;
  await providers.refresh(target, id);
  const publicCheck = await observe(publicAddress);
  const publicView = get(pub);
  assert.equal(publicView.paths[0].relations.address, 'match');
  assert.equal(get(priv).paths.length, 0);
  assert.ok(calls.filter(call => call.host === 'management.azure.com' && call.path.includes('/dnssecConfigs/')).length > 0);

  bind(priv);
  await observe(privateAddress);
  const requester = { id: 'dns-operator', role: 'operator' };
  const reviewer = { id: 'dns-reviewer', role: 'approver', approvalKeyId: evidenceKeyId(approver.publicKey) };
  const request = { operation: 'record-set', source: id, zone: priv.id, name: host, type: 'A',
    values: ['10.40.0.9'], ttl: 120, child: null };
  const propose = async input => (await actions.propose(target, requester, input)).proposal;
  const approve = proposal => actions.approve(target, proposal.id, reviewer,
    seal(dnsChangeApproval(proposal, date(Date.now())), approver.privateKey));
  const execute = proposal => actions.execute(target, proposal.id, requester);
  const verify = report => verifyTrustExport(report.evidence, 'dns-change-report', scope);
  await assert.rejects(propose(request), /Configure write access/);
  actions.configure(target, 'admin', { source: id, zone: priv.id, revision: null, application: writer });
  const access = actions.access(target, [source()], true);
  assert.ok(access[priv.id].active && !access[pub.id].active);
  assert.equal(access[priv.id].clientId, writer.clientId);
  assert.doesNotMatch(JSON.stringify(access), /fixture-only|fixture.arm/);
  await assert.rejects(propose({ ...request, zone: pub.id }), /Configure write access/);
  await assert.rejects(propose({ ...request, type: 'CAA' }), /type supported/);
  autoRegistered = true;
  await assert.rejects(propose(request), /provider-managed records/);
  autoRegistered = false;
  const stale = await propose(request);
  await assert.rejects(execute(stale), /Independent approval/);
  approve(stale);
  revision += 1;
  await assert.rejects(execute(stale), /version changed after approval/);
  assert.equal(writes, 0);
  actions.cancel(target, stale.id, requester);
  const conflict = await propose(request);
  approve(conflict);
  race = true;
  assert.equal((await execute(conflict)).status, 'provider-rejected');
  assert.equal(privateAddress, '10.40.0.8');
  race = false;
  const change = await propose(request);
  approve(change);
  denyWriterToken = true;
  await assert.rejects(execute(change), /Azure returned HTTP 400/);
  assert.equal(writes, 1);
  denyWriterToken = false;
  lostReply = true;
  const updated = await execute(change);
  assert.equal(updated.status, 'provider-observed');
  assert.equal(updated.acknowledged, false);
  const beforeClientProof = actions.report(target, change.id);
  assert.equal(verify(beforeClientProof).client, 'unverified');
  await observe(privateAddress);
  const afterClientProof = actions.report(target, change.id);
  assert.equal(verify(afterClientProof).client, 'verified');
  assert.equal((await execute(change)).status, 'provider-observed');
  assert.equal(writes, 2);
  assert.doesNotMatch(JSON.stringify(afterClientProof), /fixture-private-tags|fixture-only|fixture.arm/);
  lostReply = false;
  const deletion = await propose({ ...request, values: [], ttl: null });
  approve(deletion);
  assert.equal((await execute(deletion)).status, 'provider-observed');
  assert.equal(verify(actions.report(target, deletion.id)).client, 'unverified');
  const restoration = await propose(request);
  assert.equal(restoration.etag, null);
  approve(restoration);
  assert.equal((await execute(restoration)).status, 'provider-observed');
  assert.equal(writes, 4);
  assert.equal(publicAddress, '192.0.2.21');
  const caa = await readAzureDnsRecordSet(pub, name, 'CAA', token, async (url, options) => {
    assert.equal(url.pathname, pub.id + '/CAA/@');
    assert.equal(options.headers.authorization, 'Bearer ' + token);
    return Response.json({ ...rr(pub, 'CAA', '@', { caaRecords: [{ flags: 0, tag: 'issue', value: 'example.net' }] }), etag: '"public-v1"' });
  });
  assert.equal(caa.rows[0].content, '0 issue example.net');
  await changeAzureDnsRecordSet(pub, { name, type: 'CAA', etag: caa.etag,
    after: [{ content: '0 issuewire example.org', ttl: 600 }],
  }, caa, writeToken, async (url, options) => {
    assert.equal(url.pathname, pub.id + '/CAA/@');
    assert.equal(options.method, 'PUT');
    assert.equal(options.headers['If-Match'], '"public-v1"');
    assert.deepEqual(JSON.parse(options.body), { properties: { TTL: 600, metadata: privateMetadata,
      caaRecords: [{ flags: 0, tag: 'issuewire', value: 'example.org' }],
    } });
    return new Response(null, { status: 204 });
  });

  if (process.env.TRUSTSPAN_AZURE_DNS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_AZURE_DNS_EVIDENCE, JSON.stringify({
    source: 'Azure ARM and Entra fixtures with signed checkout resolver observations',
    verification, privateCheck, afterPrivateCheck, publicCheck, privateView, beforePrivateRecovery, afterPrivateRecovery, publicView,
    beforeClientProof: beforeClientProof.evidence, afterClientProof: afterClientProof.evidence,
  }, null, 2) + '\n');
  console.log('Verified Azure split-horizon discovery, owner alerts, scoped conditional DNS writes, and signed checkout recovery.');
} finally {
  db.close();
}
