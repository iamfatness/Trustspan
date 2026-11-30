import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { openSignedEnvelope, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { checkWorkflowDns } from '../../src/trust-dns.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const target = 'ct-checkout';
const hostname = 'checkout.example.com';
const token = 'ct-fixture-read-only';
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, observer, approver] = Array.from({ length: 3 }, key);
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('CT checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollment(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const before = new Date(Date.now() - 86400000).toISOString();
const after = new Date(Date.now() + 86400000).toISOString();
const expected = hash('enrolled public key');
const cert = (id, names, key = hash('key-' + id)) => ({ id, dns_names: names, tbs_sha256: hash('issuance-' + id),
  cert_sha256: hash('cert-' + id), pubkey_sha256: key, not_before: before, not_after: after });
const old = cert('known', [hostname], expected);
const unexpected = cert('unexpected', ['*.example.com', 'unrelated.example.net']);

try {
  const trust = new TrustOperations(db, targets);
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'c'.repeat(64) });
  const issuers = new IssuerLifecycle(trust, setup, id => topology.map(id), () => true);
  topology.issuerInventory = id => issuers.snapshots(id);
  const owner = { id: 'payments', name: 'Payments support' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment', name: 'Payment service', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Complete checkout', maxAgeSeconds: 120 });
  const policy = hash('Checkout policy');
  trust.monitor(target, 'checkout', 'operator', { version, policy });
  const rule = { name: hostname, zone: 'example.com', recordType: 'A', resolverUrl: '', requireDnssec: false, expectedAddresses: [] };
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: path.id, config: rule } });
  const bind = issuerPolicy => ({ id: 'ct-payments', revision: null, token, provider: { kind: 'certificate-transparency',
    label: 'Checkout certificate transparency', origin: '', scope: '', namespace: '', intervalMinutes: 5, renewalDays: 30,
    ct: { domain: hostname, expectedKeys: [expected], expectedIssuances: [], ...issuerPolicy } } });
  assert.throws(() => issuers.configure(target, 'admin', bind({ domain: 'private.internal' })), /public workflow hostname/);
  assert.throws(() => issuers.configure(target, 'admin', bind({ domain: 'unrelated.example.net' })), /owned monitored workflow/);
  issuers.configure(target, 'admin', bind());
  const seen = [];
  let mode = 'scan';
  const fetcher = async (url, request) => {
    assert.equal(url.origin, 'https://api.certspotter.com');
    assert.equal(url.pathname, '/v1/issuances');
    assert.equal(url.searchParams.get('domain'), hostname);
    assert.equal(url.searchParams.get('include_subdomains'), null);
    assert.equal(url.searchParams.get('match_wildcards'), 'true');
    assert.deepEqual(url.searchParams.getAll('expand'), ['dns_names']);
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers.authorization, 'Bearer ' + token);
    const after = url.searchParams.get('after');
    seen.push(after);
    if (mode === 'unavailable') return new Response(null, { status: 503 });
    if (mode === 'out-of-scope') return Response.json([cert('other', ['unrelated.example.net'])]);
    return Response.json(after ? [] : [old, unexpected]);
  };
  const refresh = () => issuers.refresh(target, 'ct-payments', fetcher);
  const state = () => issuers.state(target)[0];
  const report = () => issuers.ctReport(target, 'ct-payments').evidence;
  const verify = evidence => verifyTrustExport(evidence, 'certificate-transparency-report', scope);
  const notifications = () => db.prepare('SELECT document FROM trust_notifications').all().map(row => JSON.parse(row.document));
  await refresh();
  const first = report();
  assert.equal(verify(first).coverage, 'partial');
  assert.equal(verify(first).unexpected, 1);
  assert.equal(state().inventory.certificates.length, 0);
  assert.equal(state().inventory.issuances[1].matchedName, '*.example.com');
  assert.doesNotMatch(JSON.stringify(state()), /unrelated\.example\.net|ct-fixture-read-only/);
  assert.deepEqual(notifications().map(message => [message.kind, message.recipients]), [['certificate-transparency-unexpected-issuance', [owner.id]]]);
  await refresh();
  assert.equal(verify(report()).coverage, 'current');
  assert.deepEqual(seen, [null, unexpected.id]);
  assert.equal(notifications().length, 1);

  const dns = await checkWorkflowDns(rule, hostname, { networkLookup: async () => [{ address: '192.0.2.10' }] });
  const observedAt = new Date().toISOString();
  trust.observe(target, 'checkout', seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
    workflow: 'checkout', version, path: path.id, policy, lane: 'live', observedAt, identitySha256: unexpected.cert_sha256,
    trust: 'accepted', operation: 'passed', detail: 'Checkout completed with the observed leaf', dns }, observer.privateKey), Date.now());
  assert.equal(trust.view(target).workflows[0].health.state, 'healthy');
  await refresh();
  const inUse = report();
  assert.equal(verify(inUse).unexpected, 1);
  assert.deepEqual(state().inventory.issuances[1].finding, { status: 'unexpected-issuance', observed: true });
  assert.equal(notifications().at(-1).kind, 'certificate-transparency-unexpected-issuance-observed');

  mode = 'unavailable';
  await refresh();
  await refresh();
  const outage = report();
  assert.equal(verify(outage).coverage, 'stale');
  assert.equal(verify(outage).unexpected, 1);
  assert.equal(notifications().filter(message => message.kind === 'certificate-transparency-coverage-lost').length, 1);
  mode = 'out-of-scope';
  await refresh();
  assert.equal(verify(report()).coverage, 'stale');
  assert.equal(verify(report()).unexpected, 1);
  mode = 'scan';
  await refresh();
  assert.equal(verify(report()).coverage, 'current');
  assert.equal(notifications().at(-1).kind, 'certificate-transparency-coverage-restored');

  issuers.configure(target, 'admin', { ...bind({ expectedIssuances: [unexpected.tbs_sha256] }), revision: state().revision, token: '' });
  const reviewed = report();
  assert.equal(verify(reviewed).unexpected, 0);
  assert.equal(verify(reviewed).coverage, 'current');
  const beforeRefresh = notifications().length;
  await refresh();
  assert.equal(seen.at(-1), unexpected.id, 'Acknowledging a known issuance preserves pagination');
  assert.equal(notifications().length, beforeRefresh);
  const { payload } = openSignedEnvelope(inUse, 'certificate-transparency-report', [scope.coordinator]);
  payload.issuances[1].finding.status = 'expected';
  assert.throws(() => verify(seal(payload, coordinator.privateKey)), /finding differs/);
  if (process.env.TRUSTSPAN_CT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_CT_EVIDENCE,
    JSON.stringify({ source: 'CT Search transport fixture and signed checkout observation', verification, first, inUse, outage, reviewed }, null, 2) + '\n');
  console.log('Verified scoped CT Search, pagination, ownership, observed unexpected issuance, reduced coverage, and signed review.');
} finally {
  db.close();
}
