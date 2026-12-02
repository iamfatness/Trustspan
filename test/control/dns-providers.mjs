import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { discoverCloudflareZones } from '../../src/trust-cloudflare-dns.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { dnssecFixture } from './dnssec-proof.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { DnsActions, dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const key = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { format: 'pem', type: 'spki' },
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const [coordinator, observer, reviewer] = Array.from({ length: 3 }, key);
const manifest = { schemaVersion: 1, targetId: 'cloudflare-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('provider DNS fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [reviewer.publicKey], evidenceKeys: [observer.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const checkout = { id: 'b'.repeat(32), name: 'shop.example' };
const returns = { id: 'c'.repeat(32), name: 'returns.example' };
const accountId = 'a'.repeat(32);
const apiOrigin = 'https://api.cloudflare.com';
const token = 'fixture-cloudflare-read-token';
const writeToken = 'fixture-cloudflare-zone-write-token';
const host = 'checkout.' + checkout.name;
const child = { id: 'f'.repeat(32), name: host };
const nameserver = 'ns1.shop.example';
const childNameserver = 'ns1.checkout.example';
const { oldKey, newKey, proof: dnskeyProof } = dnssecFixture(host);
const predecessor = oldKey.ds;
const ds = newKey.ds;
const dsData = key => ({ key_tag: key.keyTag, algorithm: key.algorithm, digest_type: key.digestType, digest: key.digest });
const validCaa = 'ca.example';
let issuer = validCaa;
let returnsDenied = false;
let badCheckoutScope = false;
let dnssecUnavailable = false;
let edgeUnavailable = false;
let partialHistory = false;
let firstPage = true;
let proxyCheckout = false;
const queries = [];
const writes = [];
let replyLost = false;
let applyChange = true;
let overlap = false;
let childDrift = false;
let addedDs = false;
let removedDs = false;
let customUnavailable = false;
const cloud = (result, result_info) => Response.json({ success: true, result, result_info });
const circle = input => ({ ...input, account: { id: accountId }, status: 'active', name_servers: [nameserver],
  plan: { legacy_id: input === checkout ? 'enterprise' : 'free' },
  owner: { email: 'private-fixture-contact@example.invalid' } });
const record = (id, name, type, data) => ({ id: hash(id).slice(0, 32), name, type, ttl: 300, ...data });
const fetcher = async (url, init) => {
  assert.equal(url.origin, apiOrigin);
  if (init.method === 'POST') {
    assert.equal(init.headers.authorization, 'Bearer ' + writeToken);
    assert.equal(init.redirect, 'error');
    assert.equal(url.pathname, '/client/v4/zones/' + checkout.id + '/dns_records/batch');
    if (addedDs) {
      assert.deepEqual(JSON.parse(init.body), { deletes: [{ id: hash('ds-before').slice(0, 32) }] });
      removedDs = true;
    } else {
      assert.deepEqual(JSON.parse(init.body), { posts: [{ name: host, type: 'DS', ttl: 300, data: dsData(ds) }] });
      addedDs = true;
    }
    return cloud({});
  }
  if (init.method === 'PATCH') {
    assert.equal(init.headers.authorization, 'Bearer ' + writeToken);
    assert.equal(init.redirect, 'error');
    assert.equal(url.pathname, '/client/v4/zones/' + checkout.id + '/dns_records/' + hash('caa' + checkout.id).slice(0, 32));
    const { data } = JSON.parse(init.body);
    assert.deepEqual(data, { flags: 0, tag: 'issue', value: validCaa });
    writes.push(data);
    if (applyChange) issuer = data.value;
    if (replyLost) throw new TypeError('Mock response lost after dispatch');
    return cloud({});
  }
  assert.equal(init.headers.authorization, 'Bearer ' + token);
  assert.equal(init.redirect, 'error');
  assert.equal(init.method ?? 'GET', 'GET');
  assert.ok(init.signal);
  queries.push(url.pathname + url.search);
  const targetPath = url.pathname.replace(/^\/client\/v4/, '');
  if (targetPath === '/zones') {
    assert.equal(url.searchParams.get('account.id'), accountId);
    if (firstPage) {
      firstPage = false;
      return cloud([circle(checkout)], { page: 1, total_pages: 2 });
    }
    return cloud([circle(returns)], { page: 2, total_pages: 2 });
  }
  const [, , zoneId, resource] = targetPath.split('/');
  const selected = [checkout, returns, child].find(zone => zone.id === zoneId);
  assert.equal(zoneId, selected.id);
  if (selected === returns && returnsDenied) return new Response(null, { status: 403 });
  if (!resource) return cloud({ ...circle(selected), ...(selected === child && { name_servers: [childDrift ? 'drift.example' : childNameserver] }),
    ...(selected === checkout && badCheckoutScope && { account: { id: 'd'.repeat(32) } }) });
  if (resource === 'dnssec') {
    if (dnssecUnavailable && selected === checkout) return new Response(null, { status: 503 });
    return cloud({ status: 'active', key_tag: ds.keyTag, algorithm: String(ds.algorithm), digest_type: String(ds.digestType), digest: ds.digest.toUpperCase() });
  }
  if (resource === 'ssl') {
    assert.equal(targetPath, '/zones/' + selected.id + '/ssl/certificate_packs');
    assert.equal(url.searchParams.get('status'), 'all');
    assert.equal(url.searchParams.get('page'), '1');
    if (edgeUnavailable) return new Response(null, { status: 403 });
    const hosts = ['*.' + selected.name, selected.name, 'outside.example'];
    return cloud([{ id: selected.id, hosts, status: 'active', type: 'universal',
      certificates: [{ hosts, zone_id: selected.id, status: 'active', issuer: 'Fixture CA', expires_on: '2030-01-01T00:00:00Z' }],
      validation_records: [{ txt_value: 'edge-dcv-fixture-secret' }],
    }], { total_pages: 1 });
  }
  if (resource === 'custom_certificates') {
    assert.equal(selected, checkout);
    assert.equal(url.searchParams.get('page'), '1');
    if (customUnavailable) return new Response(null, { status: 403 });
    return cloud([{ id: 'a'.repeat(32), zone_id: checkout.id, hosts: [checkout.name, 'outside.example'],
      status: 'active', issuer: 'Custom Fixture CA', signature: 'SHA256WithRSA', priority: 2,
      expires_on: '2030-01-01T00:00:00Z', private_key: 'opaque-private-fixture-data' }], { total_pages: 1 });
  }
  assert.equal(resource, 'dns_records');
  if (selected === child) return cloud([]);
  const hostname = 'checkout.' + selected.name;
  if (!url.searchParams.get('cursor')) return cloud([record('address' + selected.id, hostname, 'A',
    proxyCheckout ? { content: '10.20.30.40', proxied: true } : { content: '192.0.2.10' }),
    record('hidden-origin' + selected.id, 'proxied.' + selected.name, 'A', { content: '10.20.30.40', proxied: true }),
    record('private-txt' + selected.id, selected.name, 'TXT', { content: 'fixture-domain-verification-secret' })], { cursor: 'opaque / +' });
  assert.equal(url.searchParams.get('cursor'), 'opaque / +');
  return cloud([record('caa' + selected.id, selected.name, 'CAA', { data: { flags: 0, tag: 'issue', value: issuer } }),
    ...(overlap && selected === checkout ? [record('child-ns', host, 'NS', { content: childNameserver }),
      ...(!removedDs ? [record('ds-before', host, 'DS', { data: dsData(predecessor) })] : []),
      ...(addedDs ? [record('ds-after', host, 'DS', { data: dsData(ds) })] : [])] : [])],
    partialHistory ? { cursor: 'opaque / +' } : {});
};

try {
  assert.equal((await discoverCloudflareZones(accountId, token, fetcher)).zones.length, 2);
  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64) });
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Customer' };
  const to = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const version = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete the order', maxAgeSeconds: 100 }).version;
  const policy = hash('checkout DNS policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const namePolicy = { name: host, zone: checkout.name, resolverUrl: 'https://resolver.fixture/dns-query',
    recordType: 'A', requireDnssec: true, expectedAddresses: ['192.0.2.10'],
    zoneChecks: { expectedNameservers: [nameserver], expectedCaa: [`0 issue ${validCaa}`], requireDs: true },
    effectiveCaa: { expected: [`0 issue ${validCaa}`] } };
  const config = { workflow: 'checkout', path: path.id, config: namePolicy };
  const enroll = () => topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '', value: config });
  enroll();
  const providers = new DnsProviders(trust, setup, topology, () => true, fetcher);
  const provider = { id: 'edge-dns', revision: null, token,
    configuration: { label: 'Cloudflare checkout zones', accountId, intervalMinutes: 5, zones: [checkout, returns], edgeCertificates: true } };
  assert.throws(() => providers.configure(target, 'admin', { ...provider, token: 'invalid\ntoken' }), /scoped Cloudflare/);
  providers.configure(target, 'admin', provider);
  assert.throws(() => providers.configure(target, 'admin', { ...provider, id: 'duplicate' }), /already enrolled/);
  const view = () => providers.view(target).sources[0];
  const zone = () => view().zones.find(item => item.id === checkout.id);
  assert.equal(zone().coverage, 'unverified');
  assert.throws(() => providers.view(target, Date.now(), 'e'.repeat(32)), /Unknown DNS zone/);
  assert.equal(view().zones.length, 2);
  await Promise.all([providers.refresh(target, provider.id), providers.refresh(target, provider.id)]);
  assert.equal(zone().coverage, 'current');
  const records = providers.view(target, Date.now(), checkout.id).records;
  assert.equal(records.length, 3);
  assert.equal(records.find(item => item.proxied).content, null);
  assert.doesNotMatch(JSON.stringify([view(), records]), /10\.20\.30\.40|fixture-domain-verification-secret|private-fixture-contact|fixture-cloudflare-read-token/);
  assert.equal(queries.filter(query => query.startsWith('/client/v4/zones/' + checkout.id + '/dns_records')).length, 2);
  assert.deepEqual(zone().edgeTls, { coverage: 'current', count: 1, custom: { coverage: 'current', count: 1, plan: 'enterprise' } });
  const { edgePacks, customEdgeCertificates } = providers.view(target, Date.now(), checkout.id);
  assert.deepEqual(edgePacks[0].hosts, ['*.' + checkout.name, checkout.name]);
  assert.equal(edgePacks[0].certificates[0].expiresAt, '2030-01-01T00:00:00.000Z');
  assert.deepEqual(customEdgeCertificates, [{ id: 'a'.repeat(32), hosts: [checkout.name], status: 'active', issuer: 'Custom Fixture CA',
    signature: 'SHA256WithRSA', priority: 2, expiresAt: '2030-01-01T00:00:00.000Z' }]);
  assert.doesNotMatch(JSON.stringify([view(), edgePacks, customEdgeCertificates]), /outside\.example|edge-dcv-fixture-secret|opaque-private-fixture-data/);
  assert.deepEqual(view().zones.find(item => item.id === returns.id).edgeTls.custom, { coverage: 'unavailable', count: 0, plan: 'free' });
  edgeUnavailable = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().coverage, 'current');
  assert.deepEqual(zone().edgeTls, { coverage: 'unverified', count: 0, custom: { coverage: 'current', count: 1, plan: 'enterprise' } });
  edgeUnavailable = false;
  customUnavailable = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().edgeTls.coverage, 'current');
  assert.equal(zone().edgeTls.custom.coverage, 'unverified');
  customUnavailable = false;
  assert.equal(zone().paths[0].owner.id, owner.id);
  assert.equal(zone().paths[0].resolver, null);
  const check = async (value, rule = namePolicy, delegation = [ds], signingKey = null) => {
    await delay(4);
    const changed = value !== validCaa;
    const { resolverSha256, policySha256 } = dnsPolicy(rule, host);
    const now = Date.now();
    const status = changed ? 'mismatch' : 'current';
    const caa = ['0 issue ' + value];
    const check = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt: date(now),
      identitySha256: changed ? null : hash('checkout certificate'), trust: changed ? 'unknown' : 'accepted',
      operation: changed ? 'unverified' : 'passed', detail: changed ? 'CAA policy blocked the workflow' : 'Checkout passed',
      dns: { zone: rule.zone, name: host, type: 'A', resolver: 'doh', resolverSha256, policySha256,
        status: changed ? 'mismatch' : 'resolved', authenticated: true, addresses: ['192.0.2.10'], detail: 'Signed resolver result',
        zoneAudit: { status, queries: { SOA: 'authenticated', NS: 'authenticated', CAA: 'authenticated', DS: 'authenticated' },
          soa: { primary: rule.zoneChecks.expectedNameservers[0], serial: 2026113001 }, nameservers: rule.zoneChecks.expectedNameservers, caa, delegation,
          ...(signingKey && { dnskey: dnskeyProof(signingKey, date(now)) }) },
        ...(rule.effectiveCaa && { effectiveCaa: { status, steps: [{ name: host, owner: null, records: [], status: 'authenticated' },
          { name: checkout.name, owner: checkout.name, records: caa, status: 'authenticated' }] } }),
      },
    }, observer.privateKey);
    trust.observe(target, 'checkout', check, now);
    return check;
  };
  const date = time => new Date(time).toISOString();
  await check(validCaa);
  assert.deepEqual(zone().paths[0].relations, { address: 'match', nameservers: 'match', caa: 'match', delegation: 'match' });
  assert.equal(zone().paths[0].resolver.effectiveCaa.steps.at(-1).owner, checkout.name);
  issuer = 'unapproved.example';
  await providers.refresh(target, provider.id);
  const ahead = zone();
  assert.equal(ahead.paths[0].relations.caa, 'different');
  assert.equal(ahead.paths[0].resolver.status, 'resolved');
  assert.equal(trust.view(target).workflows[0].health.state, 'healthy', 'Provider drift must not fabricate a client failure');
  const blocked = await check(issuer);
  const incidentId = trust.view(target).workflows[0].incident.id;
  assert.equal(trust.view(target).workflows[0].health.state, 'policy-violation');
  assert.equal(zone().paths[0].relations.caa, 'match');
  returnsDenied = true;
  await providers.refresh(target, provider.id);
  assert.equal(view().zones.find(item => item.id === returns.id).coverage, 'stale');
  assert.equal(zone().coverage, 'current', 'One zone must retain coverage when another zone is denied');
  dnssecUnavailable = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().coverage, 'partial');
  assert.equal(zone().paths[0].relations.address, 'match');
  assert.equal(zone().paths[0].relations.delegation, 'unverified');
  dnssecUnavailable = false;
  badCheckoutScope = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().coverage, 'stale');
  assert.equal(zone().paths[0].relations.caa, 'unverified');
  badCheckoutScope = false;
  partialHistory = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().coverage, 'stale', 'An overlapping provider cursor must be rejected');
  partialHistory = false;
  returnsDenied = false;
  issuer = validCaa;
  await providers.refresh(target, provider.id);
  const resumed = await check(validCaa);
  const restored = zone();
  assert.equal(restored.paths[0].relations.caa, 'match');
  const incident = trust.exportIncident(target, 'checkout', incidentId);
  assert.equal(verifyTrustExport(incident, 'trust-incident', scope).recoveryVerified, true);
  const notices = db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.kind') LIKE 'dns-provider-%' ORDER BY rowid").all()
    .map(row => JSON.parse(row.document));
  assert.ok(notices.some(item => item.kind === 'dns-provider-changed'));
  assert.ok(notices.some(item => item.kind === 'dns-provider-coverage-lost'));
  assert.ok(notices.some(item => item.kind === 'dns-provider-coverage-restored'));
  assert.ok(notices.every(item => item.workflow === 'checkout' && item.recipients.includes(owner.id)));
  const cards = [];
  for (let round = 0; round < 12; round++) await trust.deliver(target, { routes: [{ id: 'payments-team', type: 'teams',
    group: owner.id, url: 'https://teams.fixture.invalid/checkout' }] }, async (_, request) => {
    cards.push(JSON.parse(request.body));
    return new Response(null, { status: 200 });
  }, Date.now() + 1000);
  assert.ok(cards.some(card => card.attachments[0].content.body[0].text.includes('dns-provider-changed')));
  assert.ok(cards.some(card => card.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  if (process.env.TRUSTSPAN_DNS_PROVIDER_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_DNS_PROVIDER_EVIDENCE, JSON.stringify({
    source: 'Cloudflare and Teams response fixtures with signed resolver observations', verification, providerChangedBeforeClient: ahead,
    blocked, resumed, restored, incident, notifications: notices,
  }, null, 2) + '\n');
  proxyCheckout = true;
  await providers.refresh(target, provider.id);
  assert.equal(zone().paths[0].relations.address, 'proxied', 'An edge IP must not be compared to a proxied origin address');
  assert.doesNotMatch(JSON.stringify(providers.view(target, Date.now(), checkout.id)), /10\.20\.30\.40/);
  enroll();
  assert.equal(zone().paths[0].resolver, null, 'Policy edits invalidate pre-edit comparison evidence');
  proxyCheckout = false;
  issuer = 'unapproved.example';
  const actions = new DnsActions(trust, setup, providers, () => true, fetcher);
  const operator = { id: 'change-operator', role: 'operator' };
  const approver = { id: 'change-approver', role: 'approver', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
  const zoneAccess = { source: provider.id, zone: checkout.id, revision: null };
  assert.throws(() => actions.configure(target, 'admin', { ...zoneAccess, token }), /separate Cloudflare token/);
  actions.configure(target, 'admin', { ...zoneAccess, token: writeToken });
  assert.equal(actions.access(target, providers.view(target).sources)[checkout.id].active, true);
  assert.equal(actions.access(target, providers.view(target).sources)[returns.id].active, false);
  const request = { source: provider.id, zone: checkout.id, record: hash('caa' + checkout.id).slice(0, 32),
    value: '0 issue ' + validCaa };
  const { proposal } = await actions.propose(target, operator, request);
  assert.equal(proposal.impact[0].owner, owner.id);
  assert.equal(proposal.impact[0].path, path.id);
  assert.equal(proposal.impact[0].enrollment.config.name, host, 'Apex CAA affects the monitored descendant');
  assert.doesNotMatch(JSON.stringify(proposal), new RegExp(writeToken));
  await assert.rejects(actions.propose(target, operator, request), /active request/);
  await assert.rejects(actions.execute(target, proposal.id, operator), /Independent approval/);
  const signed = seal(dnsChangeApproval(proposal, date(Date.now())), reviewer.privateKey);
  assert.throws(() => actions.approve(target, proposal.id, { ...approver, id: operator.id }, signed), /independent DNS approver/);
  assert.throws(() => actions.approve(target, proposal.id, approver, signed, Date.now() + 121_000), /expired|stale|freshness/i);
  actions.approve(target, proposal.id, approver, signed);
  await assert.rejects(actions.execute(target, proposal.id, { ...operator, id: 'other-operator' }), /requesting DNS operator/);
  issuer = 'unreviewed-change.example';
  await assert.rejects(actions.execute(target, proposal.id, operator), /Cloudflare record set changed/);
  assert.equal(writes.length, 0);
  issuer = 'unapproved.example';
  replyLost = true;
  applyChange = false;
  const uncertain = await actions.execute(target, proposal.id, operator);
  assert.equal(uncertain.status, 'uncertain');
  assert.equal((await actions.execute(target, proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.reconcile(target, proposal.id, operator)).status, 'uncertain');
  assert.equal(writes.length, 1, 'An ambiguous write is never automatically retried');
  issuer = validCaa;
  const result = await actions.reconcile(target, proposal.id, operator);
  assert.equal(result.status, 'provider-observed');
  assert.equal(result.acknowledged, false);
  const pending = actions.report(target, proposal.id);
  assert.equal(verifyTrustExport(pending.evidence, 'dns-change-report', scope).client, 'unverified');
  await check('wrong-client-result.example');
  assert.equal(actions.report(target, proposal.id).client, 'unverified');
  await check(validCaa);
  const verified = actions.report(target, proposal.id);
  assert.equal(verifyTrustExport(verified.evidence, 'dns-change-report', scope).client, 'verified');
  if (process.env.TRUSTSPAN_DNS_CHANGE_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_DNS_CHANGE_EVIDENCE, JSON.stringify({
    source: 'Cloudflare response and lost acknowledgement fixtures with signed resolver observations',
    verification, beforeClientProof: pending.evidence, afterClientProof: verified.evidence,
  }, null, 2) + '\n');
  enroll();
  assert.equal(actions.report(target, proposal.id).client, 'unverified', 'DNS policy re-enrollment invalidates the approved observation scope');
  overlap = true;
  providers.configure(target, 'admin', { ...provider, id: 'child-dns', configuration: { ...provider.configuration, zones: [child] } });
  const childPolicy = { ...namePolicy, zone: child.name, zoneChecks: { ...namePolicy.zoneChecks, expectedNameservers: [childNameserver] } };
  delete childPolicy.effectiveCaa;
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '', value: { ...config, config: childPolicy } });
  await check(validCaa, childPolicy, [predecessor]);
  const publish = { operation: 'record-set', source: provider.id, zone: checkout.id, name: host, type: 'DS',
    child: { source: 'child-dns', zone: child.id }, ttl: 300, values: null };
  await assert.rejects(actions.propose(target, operator, { ...publish, ttl: 600 }), /preserving existing/);
  const { proposal: delegation } = await actions.propose(target, operator, publish);
  assert.deepEqual(new Set(delegation.after.map(row => row.content)), new Set([predecessor, ds]));
  actions.approve(target, delegation.id, approver, seal(dnsChangeApproval(delegation, date(Date.now())), reviewer.privateKey));
  childDrift = true;
  await assert.rejects(actions.execute(target, delegation.id, operator), /must match the active DNSSEC child/);
  assert.equal(addedDs, false);
  childDrift = false;
  assert.equal((await actions.execute(target, delegation.id, operator)).status, 'provider-observed');
  await check(validCaa, childPolicy, [predecessor]);
  assert.equal(actions.report(target, delegation.id).client, 'unverified');
  await check(validCaa, childPolicy, [predecessor, ds]);
  assert.equal(verifyTrustExport(actions.report(target, delegation.id).evidence, 'dns-change-report', scope).client, 'verified');
  const proofPolicy = { ...childPolicy, zoneChecks: { ...childPolicy.zoneChecks, proveDnskey: true } };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '', value: { ...config, config: proofPolicy } });
  const inputs = { predecessors: [[predecessor.keyTag, 13, 2, predecessor.digest].join(' ')], priorDnskeyTtl: 120, propagationSeconds: 15 };
  await assert.rejects(actions.retire(target, delegation.id, operator, null), /Start the DNSSEC retirement window/);
  await check(validCaa, proofPolicy, [predecessor, ds], oldKey);
  await assert.rejects(actions.retire(target, delegation.id, operator, inputs), /Each retained DS record/);
  await check(validCaa, proofPolicy, [predecessor, ds], newKey);
  await assert.rejects(actions.retire(target, delegation.id, operator, { ...inputs,
    predecessors: [[ds.keyTag, 13, 2, ds.digest].join(' ')] }), /Choose published predecessor/);
  const { readyAt } = await actions.retire(target, delegation.id, operator, inputs);
  assert.equal(actions.list(target).find(row => row.proposal.id === delegation.id).retirementWindow.readyAt, readyAt);
  await assert.rejects(actions.retire(target, delegation.id, operator, null), /cache waiting period/);
  const realNow = Date.now;
  Date.now = () => realNow() + 436_000;
  try {
    await assert.rejects(actions.retire(target, delegation.id, operator, null), /every location/);
    await check(validCaa, proofPolicy, [predecessor, ds], newKey);
    const { proposal: retire } = await actions.retire(target, delegation.id, operator, null);
    assert.deepEqual(retire.after.map(row => row.content), [ds]);
    assert.equal(Date.parse(readyAt) - Date.parse(retire.retirement.checkpoint.at), 435_000);
    await assert.rejects(actions.execute(target, retire.id, operator), /Independent approval/);
    actions.approve(target, retire.id, approver, seal(dnsChangeApproval(retire, date(Date.now())), reviewer.privateKey));
    await check(validCaa, proofPolicy, [predecessor, ds], oldKey);
    await assert.rejects(actions.execute(target, retire.id, operator), /Each retained DS record/);
    assert.equal(removedDs, false);
    await check(validCaa, proofPolicy, [predecessor, ds], newKey);
    assert.equal((await actions.execute(target, retire.id, operator)).status, 'provider-observed');
    const verify = () => verifyTrustExport(actions.report(target, retire.id).evidence, 'dns-change-report', scope, Date.now());
    assert.equal(verify().client, 'unverified');
    await check(validCaa, proofPolicy, [ds], newKey);
    assert.equal(verify().client, 'verified');
    assert.equal(removedDs, true);
    if (process.env.TRUSTSPAN_DNS_RETIREMENT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_DNS_RETIREMENT_EVIDENCE,
      JSON.stringify({ source: 'Cloudflare and resolver fixtures with genuine ECDSA signatures and simulated cache timing',
        verification, verifiedAt: date(Date.now()), report: actions.report(target, retire.id).evidence }, null, 2) + '\n');
  } finally {
    Date.now = realNow;
  }
  console.log('Verified cross-zone Cloudflare discovery, provider versus signed resolver evidence, CAA incident recovery, and owner-routed alerts.');
  console.log('Verified independent DNS approval, approved scope drift, single dispatch, and signed client recovery after provider read-back.');
} finally {
  db.close();
}
