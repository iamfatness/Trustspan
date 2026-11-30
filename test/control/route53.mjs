import assert from 'node:assert/strict';
import { Route53Client } from '@aws-sdk/client-route-53';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { DnsActions, dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { DnsProviders } from '../../src/trust-dns-providers.mjs';
import { Route53Dns } from '../../src/trust-route53.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const keys = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { format: 'pem', type: 'spki' },
  privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const [coordinator, observer, reviewer] = Array.from({ length: 3 }, keys);
const manifest = { schemaVersion: 1, targetId: 'route53-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Route 53 DNS fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [reviewer.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const name = 'shop.example';
const publicZone = { id: 'ZPUBLIC53', name, visibility: 'public' };
const privateZone = { id: 'ZPRIVATE53', name, visibility: 'private' };
const host = 'checkout.' + name;
const caaIssuer = 'checkout-ca.example';
const server = 'ns-1.awsdns-00.com';
const ds = { keyTag: 1200, algorithm: 13, digestType: 2, digest: 'd1'.repeat(32) };
const readArn = 'arn:aws:iam::123456789012:role/trustspan-route53-read';
const writeArn = 'arn:aws:iam::123456789012:role/trustspan-route53-write';
const foreignArn = 'arn:aws:iam::987654321098:role/foreign-zone-writer';
const old = '192.0.2.10';
const successor = '192.0.2.11';
const rollbackAddress = '192.0.2.12';
let publicAddress = old;
let membershipChange = false;
let dsChange = false;
let publicTtl = 300;
let extraAddress = '192.0.2.20';
let privateDenied = false;
let staleWrite = false;
let loseReceipt = false;
let writes = 0;
let publicDnssecReads = 0;
const requests = [];
const roles = [];
const date = now => new Date(now).toISOString();
const dsBefore = '1199 13 2 ' + 'd0'.repeat(32);
const dsAfter = '1200 13 2 ' + ds.digest;
const tag = (name, value) => '<' + name + '>' + value + '</' + name + '>';
const hosted = selected => tag('HostedZone', tag('Id', '/hostedzone/' + selected.id) + tag('Name', selected.name + '.') +
  tag('Config', tag('PrivateZone', selected.visibility === 'private')));
const rr = (host, type, attributes) => tag('ResourceRecordSet', tag('Name', host + '.') + tag('Type', type) + attributes);
const values = (entries, ttl = 300) => tag('TTL', ttl) + tag('ResourceRecords', entries.map(value => tag('ResourceRecord', tag('Value', value))).join(''));
function xml(name, value, statusCode = 200) {
  return { response: { statusCode, headers: { 'content-type': 'application/xml', 'x-amzn-requestid': 'fixture-route53' },
    body: Readable.from(['<?xml version="1.0"?>' + tag(name, value)]) } };
}

function makeClient(context) {
  roles.push(context);
  assert.equal(context.roleArn, context.write ? writeArn : readArn);
  assert.equal(context.externalId, context.write ? 'change-window' : 'fixture-audience');
  return new Route53Client({ region: 'us-east-1', endpoint: 'https://route53.amazonaws.com', maxAttempts: 1,
    credentials: { accessKeyId: context.write ? 'MOCKWRITER' : 'MOCKREADER', secretAccessKey: 'fixture-secret-key' },
    requestHandler: { async handle(request) {
      assert.equal(request.hostname, 'route53.amazonaws.com');
      assert.match(request.headers.authorization, new RegExp('Credential=' + (context.write ? 'MOCKWRITER' : 'MOCKREADER') + '/'));
      const { method, path, query } = request;
      requests.push({ method, path, query });
      const relative = path.replace(/^\/2013-04-01\//, '');
      if (relative === 'hostedzone') {
        assert.equal(context.write, false);
        const page = query.marker ? privateZone : publicZone;
        return xml('ListHostedZonesResponse', tag('HostedZones', hosted(page)) + tag('IsTruncated', !query.marker) +
          (!query.marker ? tag('NextMarker', 'opaque +/') : ''));
      }
      const [, zoneId, resource] = relative.split('/');
      const zone = zoneId === publicZone.id ? publicZone : privateZone;
      assert.equal(zoneId, zone.id);
      if (zoneId === privateZone.id && privateDenied) return xml('ErrorResponse',
        tag('Error', tag('Code', 'AccessDenied') + tag('Message', 'private denial')), 403);
      if (!resource) return xml('GetHostedZoneResponse', hosted(zone) +
        (zone === publicZone ? tag('DelegationSet', tag('NameServers', tag('NameServer', server + '.'))) : ''));
      if (resource === 'dnssec') {
        assert.equal(zone, publicZone);
        publicDnssecReads++;
        return xml('GetDNSSECResponse', tag('Status', tag('ServeSignature', 'SIGNING')) +
          tag('KeySigningKeys', tag('member', tag('Status', 'ACTIVE') + tag('DSRecord', '1200 13 2 ' + ds.digest))));
      }
      assert.equal(resource, 'rrset');
      if (method === 'POST') {
        assert.equal(zone, publicZone);
        assert.equal(context.write, true);
        writes++;
        const body = Buffer.from(request.body).toString('utf8').replace(/>\s+</g, '><');
        assert.match(body, /<Action>DELETE<\/Action>.*<Action>CREATE<\/Action>/);
        if (dsChange) {
          const [deletion, creation] = body.split('<Action>CREATE</Action>');
          assert.ok(deletion.includes(tag('Type', 'DS')) && creation.includes(tag('Type', 'DS')));
          assert.ok(deletion.includes(tag('Value', dsBefore)) && deletion.includes(tag('Value', dsAfter)));
          assert.ok(!creation.includes(tag('Value', dsBefore)) && creation.includes(tag('Value', dsAfter)));
          assert.ok(deletion.includes(tag('TTL', 300)) && creation.includes(tag('TTL', 300)));
        } else if (membershipChange) {
          const [deletion, creation] = body.split('<Action>CREATE</Action>');
          for (const value of [successor, '192.0.2.20']) assert.ok(deletion.includes(tag('Value', value)));
          for (const value of [successor, '192.0.2.30']) assert.ok(creation.includes(tag('Value', value)));
          assert.ok(deletion.includes(tag('TTL', 300)));
          assert.ok(creation.includes(tag('TTL', 180)));
          publicTtl = 180;
          extraAddress = '192.0.2.30';
        } else {
          assert.match(body, /<Value>192\.0\.2\.10<\/Value>/);
          assert.equal((body.match(/<TTL>300<\/TTL>/g) ?? []).length, 2);
        }
        assert.match(body, /<Name>checkout\.shop\.example\.<\/Name>/);
        if (staleWrite) {
          publicAddress = rollbackAddress;
          return xml('ErrorResponse', tag('Error', tag('Code', 'InvalidChangeBatch') + tag('Message', 'stale delete')), 400);
        }
        publicAddress = successor;
        if (loseReceipt) throw new Error('Fixture loses the AWS acknowledgement after applying the transaction');
        return xml('ChangeResourceRecordSetsResponse', tag('ChangeInfo', tag('Id', '/change/CCHANGE53') + tag('Status', 'PENDING') +
          tag('SubmittedAt', new Date().toISOString())));
      }
      assert.equal(context.write, false);
      const out = resource => tag('ResourceRecordSets', resource);
      if (query.identifier) {
        assert.equal(query.name, 'routed.shop.example.');
        assert.equal(query.type, 'A');
        assert.equal(query.identifier, 'green');
        return xml('ListResourceRecordSetsResponse', out(rr('routed.' + name, 'A', tag('SetIdentifier', 'green') +
          tag('Weight', '99') + values(['192.0.2.51']))) + tag('IsTruncated', false));
      }
      if (zone === privateZone) return xml('ListResourceRecordSetsResponse', out(rr(host, 'A', values(['10.42.1.5']))) + tag('IsTruncated', false));
      const sets = rr(host, 'A', values([publicAddress, extraAddress], publicTtl)) + rr(name, 'CAA', values(['0 issue "' + caaIssuer + '"'])) +
        rr('alias.' + name, 'A', tag('AliasTarget', tag('HostedZoneId', 'ZELB') + tag('DNSName', 'blue.lb.example.') + tag('EvaluateTargetHealth', false))) +
        rr('routed.' + name, 'A', tag('SetIdentifier', 'blue') + tag('Weight', '1') + values(['192.0.2.50'])) +
        rr('private-txt.' + name, 'TXT', values(['never-report-this-txt']));
      return xml('ListResourceRecordSetsResponse', out(sets) + tag('IsTruncated', true) + tag('NextRecordName', 'routed.shop.example.') +
        tag('NextRecordType', 'A') + tag('NextRecordIdentifier', 'green'));
    } },
  });
}

try {
  const writeRoles = { [target]: [{ roleArn: writeArn, externalId: 'change-window', zones: [publicZone.id] },
    { roleArn: foreignArn, zones: [publicZone.id] }] };
  const route = new Route53Dns(JSON.stringify({ [target]: [{ roleArn: readArn, externalId: 'fixture-audience' }] }), JSON.stringify(writeRoles), makeClient);
  assert.throws(() => route.validate('other-stage', readArn), /approved for this target/);
  assert.deepEqual(route.actionRoles(target, readArn, publicZone.id), [writeArn]);
  assert.deepEqual(route.actionRoles(target, readArn, privateZone.id), []);
  assert.deepEqual((await route.discover(target, readArn)).zones.map(({ visibility }) => visibility), ['public', 'private']);
  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map());
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Customer' };
  const to = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const version = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete checkout', maxAgeSeconds: 100 }).version;
  const policy = hash('Checkout DNS protection');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const namePolicy = { name: host, zone: name, recordType: 'A', resolverUrl: 'https://resolver.fixture/dns-query',
    requireDnssec: true, expectedAddresses: [], zoneChecks: { expectedNameservers: [server], expectedCaa: ['0 issue ' + caaIssuer], requireDs: true },
    effectiveCaa: { expected: ['0 issue ' + caaIssuer] } };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: path.id, config: namePolicy } });
  const providers = new DnsProviders(trust, setup, topology, () => true, () => assert.fail('Do not dial Cloudflare'), route);
  const connection = { id: 'checkout-dns', revision: null, token: '',
    configuration: { kind: 'route53', label: 'Checkout DNS', readRole: readArn, zones: [publicZone, privateZone], intervalMinutes: 5 } };
  providers.configure(target, 'admin', connection);
  await providers.refresh(target, connection.id);
  const view = id => providers.view(target).sources[0].zones.find(item => item.id === id);
  assert.equal(view(publicZone.id).paths.length, 0, 'Do not infer split-horizon associations');
  assert.equal(view(privateZone.id).paths.length, 0);
  assert.equal(view(privateZone.id).observation.dnssec.status, 'not-applicable');
  assert.equal(publicDnssecReads, 1);
  const bind = zoneId => providers.bind(target, 'operator', { workflow: 'checkout', path: path.id, association: { source: connection.id, zone: zoneId } });
  bind(publicZone.id);
  assert.equal(view(privateZone.id).paths.length, 0);
  const learn = async addresses => {
    await delay(6);
    const now = Date.now();
    const rule = dnsPolicy(namePolicy, host);
    trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt: date(now), identitySha256: hash('checkout certificate'),
      trust: 'accepted', operation: 'passed', detail: 'Checkout passed',
      dns: { name: host, zone: name, type: 'A', resolver: 'doh', resolverSha256: rule.resolverSha256, policySha256: rule.policySha256,
        status: 'resolved', authenticated: true, addresses: [...addresses].sort(), detail: 'Signed resolver result',
        zoneAudit: { status: 'current', queries: { SOA: 'authenticated', NS: 'authenticated', CAA: 'authenticated', DS: 'authenticated' },
          soa: { primary: server, serial: 4 }, nameservers: [server], caa: ['0 issue ' + caaIssuer], delegation: [ds] },
        effectiveCaa: { status: 'current', steps: [{ name: host, owner: null, records: [], status: 'authenticated' },
          { name, owner: name, records: ['0 issue ' + caaIssuer], status: 'authenticated' }] },
      },
    }, observer.privateKey), now);
  };
  await learn([old, '192.0.2.20']);
  assert.deepEqual(view(publicZone.id).paths[0].relations, { address: 'match', nameservers: 'match', caa: 'match', delegation: 'match' });
  const getRecords = () => providers.view(target, Date.now(), publicZone.id).records;
  assert.ok(getRecords().some(row => row.alias));
  assert.equal(getRecords().filter(row => row.routing === 'policy').length, 2);
  assert.doesNotMatch(JSON.stringify(getRecords()), /never-report-this-txt/);
  assert.ok(requests.some(row => row.query.marker === 'opaque +/'));
  privateDenied = true;
  await providers.refresh(target, connection.id);
  assert.equal(view(privateZone.id).coverage, 'stale');
  assert.equal(view(publicZone.id).coverage, 'current');
  privateDenied = false;
  const dnsActions = new DnsActions(trust, setup, providers, () => true);
  assert.throws(() => dnsActions.configure(target, 'admin', { source: connection.id, zone: privateZone.id, revision: null, roleArn: writeArn }),
    /approved for this hosted zone/);
  dnsActions.configure(target, 'admin', { source: connection.id, zone: publicZone.id, revision: null, roleArn: writeArn });
  const operator = { id: 'operator', role: 'operator' };
  const approver = { id: 'reviewer', role: 'approver', approvalKeyId: evidenceKeyId(reviewer.publicKey) };
  const request = { source: connection.id, zone: publicZone.id, record: getRecords().find(row => row.content === old).id, value: successor };
  const approve = proposal => dnsActions.approve(target, proposal.id, approver,
    seal(dnsChangeApproval(proposal, date(Date.now())), reviewer.privateKey));
  const rejected = (await dnsActions.propose(target, operator, request)).proposal;
  approve(rejected);
  await delay(5);
  bind(privateZone.id);
  assert.equal(view(privateZone.id).paths[0].resolver, null, 'A change of DNS view invalidates the earlier resolver evidence');
  await assert.rejects(dnsActions.execute(target, rejected.id, operator), /Link the record set/);
  assert.equal(writes, 0);
  bind(publicZone.id);
  await assert.rejects(dnsActions.execute(target, rejected.id, operator), /changed after review/);
  dnsActions.cancel(target, rejected.id, operator);
  const concurrent = (await dnsActions.propose(target, operator, request)).proposal;
  approve(concurrent);
  staleWrite = true;
  assert.equal((await dnsActions.execute(target, concurrent.id, operator)).status, 'provider-rejected');
  assert.equal(publicAddress, rollbackAddress);
  publicAddress = old;
  const ambiguous = (await dnsActions.propose(target, operator, request)).proposal;
  approve(ambiguous);
  staleWrite = false;
  loseReceipt = true;
  const observed = await dnsActions.execute(target, ambiguous.id, operator);
  assert.equal(observed.status, 'provider-observed');
  assert.equal(observed.acknowledged, false);
  assert.equal((await dnsActions.execute(target, ambiguous.id, operator)).status, 'provider-observed');
  assert.equal(writes, 2, 'A lost write acknowledgement is never retried');
  const pending = dnsActions.report(target, ambiguous.id);
  const verify = evidence => verifyTrustExport(evidence, 'dns-change-report', scope);
  assert.equal(verify(pending.evidence).client, 'unverified');
  await learn([old, '192.0.2.20']);
  await providers.refresh(target, connection.id);
  assert.equal(view(publicZone.id).paths[0].relations.address, 'different');
  await learn([successor, '192.0.2.20']);
  const verified = dnsActions.report(target, ambiguous.id);
  assert.equal(verify(verified.evidence).client, 'verified');
  const notifications = db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.kind')='dns-provider-changed'").all()
    .map(row => JSON.parse(row.document));
  assert.ok(notifications.some(row => row.recipients.includes(owner.id) && row.findings.some(item => item.detail.includes('Route 53 DNS configuration changed'))));
  assert.equal(roles.filter(role => role.write).length, 1);
  publicAddress = old;
  loseReceipt = false;
  await delay(6);
  const accepted = (await dnsActions.propose(target, operator, request)).proposal;
  approve(accepted);
  const response = await dnsActions.execute(target, accepted.id, operator);
  assert.deepEqual(response.providerReceipt, { id: '/change/CCHANGE53', status: 'PENDING' });
  assert.equal(response.status, 'provider-observed');
  assert.equal(verify(dnsActions.report(target, accepted.id).evidence).client, 'unverified',
    'Provider submission and read-back do not prove new client resolution');
  if (process.env.TRUSTSPAN_ROUTE53_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ROUTE53_EVIDENCE, JSON.stringify({
    source: 'Route 53 SDK XML fixtures with signed resolver observations',
    verification, beforeClientProof: pending.evidence, afterClientProof: verified.evidence,
    pendingProviderReceipt: dnsActions.report(target, accepted.id).evidence, notifications,
  }, null, 2) + '\n');
  membershipChange = true;
  const edit = { operation: 'record-set', source: connection.id, zone: publicZone.id, name: host, type: 'A',
    values: [successor, '192.0.2.30'], ttl: 180, child: null };
  await assert.rejects(dnsActions.propose(target, operator, { ...edit, values: [successor, successor] }), /distinct/);
  const { proposal: set } = await dnsActions.propose(target, operator, edit);
  approve(set);
  assert.equal((await dnsActions.execute(target, set.id, operator)).status, 'provider-observed');
  assert.equal(verify(dnsActions.report(target, set.id).evidence).client, 'unverified');
  await learn(edit.values);
  assert.equal(verify(dnsActions.report(target, set.id).evidence).client, 'verified');
  dsChange = true;
  const retained = { ttl: 300, providerValue: dsAfter };
  const receipt = await providers.route53.replace(target, readArn, writeArn, { id: hash('approve exact DS retirement'),
    name: host, zone: publicZone.id, type: 'DS', before: [{ ttl: 300, providerValue: dsBefore }, retained], after: [retained] });
  assert.deepEqual(receipt, { id: '/change/CCHANGE53', status: 'PENDING' });
  console.log('Verified Route 53 split-horizon discovery, DNSSEC comparison, transactional membership and TTL changes, signed recovery, and owner routing.');
} finally {
  db.close();
}
