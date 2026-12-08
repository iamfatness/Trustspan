import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkServerIdentity } from 'node:tls';
import { DatabaseSync } from 'node:sqlite';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as enrolledTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { runtimeConsumerEvents } from '../../src/trust-consumer-collector.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { impactReport } from '../../src/trust-impact.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-pinned-consumer-'));
const db = new DatabaseSync(':memory:');
const servers = [];
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, approver, issuer, distribution, storefront, settlement] = Array.from({ length: 6 }, key);
const target = 'pinned-consumer-fixture';
const manifest = { schemaVersion: 1, targetId: target, environment: 'loopback-pins', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('certificate pin rehearsal') };
const targetSha256 = enrolledTarget(manifest).targetSha256;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256, evidenceKeys: [issuer, distribution, storefront, settlement].map(pair => pair.publicKey),
  approvalKeys: [approver.publicKey], maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120,
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const trust = new TrustOperations(db, new Map([[target, scope]]));
const workflowId = 'checkout';
const policy = hash('checkout pin policy');
const responseBody = 'Checkout acknowledged';
let clock = Date.now() - 5_000;
const time = () => new Date(++clock).toISOString();

async function endpoint(name) {
  const certificate = join(directory, name + '.pem');
  const privateKey = join(directory, name + '.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', privateKey, '-out', certificate],
  { stdio: 'ignore' });
  const cert = readFileSync(certificate);
  const fingerprint = digest(new X509Certificate(cert).raw);
  const server = createServer({ cert, key: readFileSync(privateKey) }, (incoming, response) => {
    if (incoming.url === '/checkout') response.end(responseBody);
    else response.writeHead(503).end('Order application unavailable');
  });
  servers.push(server);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { cert, fingerprint, origin: 'https://127.0.0.1:' + server.address().port };
}

function pinnedClient(binding, observer, certificateAuthorities, initialPin) {
  let loaded = { digest: initialPin, stateAt: time() };
  let exercised = null;
  return {
    reload(digest) { loaded = { digest, stateAt: time() }; },
    checkout(endpoint, path = '/checkout') {
      const expected = loaded.digest;
      return new Promise((resolve, reject) => {
        const check = request(endpoint.origin + path, {
          agent: false, ca: certificateAuthorities, rejectUnauthorized: true, signal: AbortSignal.timeout(3000),
          checkServerIdentity(host, certificate) {
            return checkServerIdentity(host, certificate) ??
              (digest(certificate.raw) !== expected ? new Error('Pinned certificate differs from the peer') : undefined);
          },
        }, response => {
          response.setEncoding('utf8');
          let body = '';
          response.on('data', chunk => { body += chunk; });
          response.on('error', reject);
          response.on('end', () => {
            if (response.statusCode !== 200 || body !== responseBody) return reject(new Error('Checkout acknowledgment failed'));
            exercised = { digest: expected, stateAt: time() };
            resolve(body);
          });
        });
        check.on('error', reject);
        check.end();
      });
    },
    submit(available = true) {
      time();
      const events = runtimeConsumerEvents(binding, available ? { loaded, exercised } : null, clock);
      trust.observeConsumerRuntime(target, workflowId, events.map(event => signConsumerEvidence(event, observer.privateKey)), clock);
    },
  };
}

try {
  const previous = await endpoint('previous');
  const replacement = await endpoint('replacement');
  const entry = { id: 'checkout-gateway', name: 'Checkout gateway',
    ci: { id: 'checkout-gateway', support: { id: 'frontline', name: 'Frontline support' }, owner: { id: 'frontline', name: 'Frontline support' } } };
  const edge = { id: 'entry:checkout', name: 'Checkout client' };
  const downstream = (id, name) => ({ id, name,
    ci: { id, owner: { id, name }, support: { id, name } } });
  const pinned = downstream('settlement', 'Settlement support');
  const external = downstream('external', 'External partner support');
  const paths = [[edge, entry, 'configured-entry'], [entry, pinned, 'manual'], [entry, external, 'manual']]
    .map(([from, to, source]) => ({ id: hash({ from: from.id, to: to.id }), from, to, sources: [source] }));
  const tracked = (id, path, runtime) => ({ id, path, vantage: null, store: 'certificate-pin', refresh: 'manual',
    declaredDigest: previous.fingerprint, issuer: runtime ? evidenceKeyId(issuer.publicKey) : null,
    distribution: runtime ? evidenceKeyId(distribution.publicKey) : null, runtime: runtime ? evidenceKeyId(runtime.publicKey) : null });
  const consumers = [
    tracked('application-pin', paths[0].id, storefront),
    tracked('settlement-pin', paths[1].id, settlement),
    tracked('external-pin', paths[2].id, null),
  ];
  const discovery = trust.discover(target, { workflows: [{ id: workflowId, name: 'Checkout', entry, edges: paths }], unmatched: [] }, clock);
  const workflow = trust.confirm(target, workflowId, 'fixture-operator', { snapshot: hash(discovery),
    requiredPaths: paths.map(path => path.id), successCriterion: responseBody, maxAgeSeconds: 120, consumers }, clock);
  trust.monitor(target, workflowId, 'fixture-operator', { version: workflow.version, policy }, clock);
  const bindings = consumers.slice(0, 2).map(({ id, path }) =>
    ({ targetSha256, workflow: workflowId, version: workflow.version, path, policy, lane: 'live', vantage: null, consumer: id }));
  const ca = [previous.cert, replacement.cert];
  const application = pinnedClient(bindings[0], storefront, ca, previous.fingerprint);
  const partner = pinnedClient(bindings[1], settlement, ca, previous.fingerprint);
  const delivery = [['issued', issuer, time()], ['distributed', distribution, time()]];
  const confirmDelivery = () => {
    for (const [stage, signer, stateAt] of delivery) {
      const observedAt = time();
      for (const binding of bindings) trust.observeConsumer(target, workflowId,
        signConsumerEvidence({ ...binding, stage, digest: replacement.fingerprint, stateAt, observedAt, validUntil: null },
          signer.privateKey), clock);
    }
  };
  confirmDelivery();
  assert.equal(await application.checkout(previous), responseBody);
  assert.equal(await partner.checkout(previous), responseBody);
  application.submit();
  partner.submit();

  const topology = { map: () => ({ revision: hash(discovery), certificates: [], corrections: [], services: [], workflows: discovery.workflows }) };
  const subject = { kind: 'certificate', id: previous.fingerprint };
  const before = trust.consumerReport(target, workflowId, clock).evidence;
  const beforeImpact = impactReport(trust, topology, target, subject, clock).evidence;
  application.reload(replacement.fingerprint);
  await assert.rejects(application.checkout(replacement, '/unavailable'), /acknowledgment failed/);
  application.submit();
  const awaitingUse = trust.consumerReport(target, workflowId, clock).consumers.find(row => row.rule.id === 'application-pin');
  assert.equal(awaitingUse.status, 'exercised-different-digest');
  assert.equal(awaitingUse.stages.exercised.event.digest, previous.fingerprint);
  assert.equal(await application.checkout(replacement), responseBody);
  await assert.rejects(partner.checkout(replacement), /Pinned certificate differs/);
  assert.equal(await partner.checkout(previous), responseBody);
  application.submit();
  partner.submit();

  const after = trust.consumerReport(target, workflowId, clock).evidence;
  const afterImpact = impactReport(trust, topology, target, subject, clock).evidence;
  const plan = { schemaVersion: 1, workflow: workflowId, version: workflow.version, policy, consumer: consumers[0].id,
    previousDigest: previous.fingerprint, replacementDigest: replacement.fingerprint };
  const evidence = { before, after, beforeImpact, afterImpact };
  const review = verifyReloadReview(plan, evidence, scope);
  const progress = new Map(review.consumerProgress.map(row => [row.id, row]));
  assert.equal(review.consumerReadiness, 'held');
  assert.equal(progress.get('application-pin').after.status, 'replacement-verified');
  const primary = progress.get('application-pin').after.replacementTiming;
  assert.deepEqual([primary.distributionMs, primary.reloadMs, primary.firstUseMs], [review.distributionMs, review.reloadMs, review.firstUseMs]);
  assert.deepEqual(progress.get('settlement-pin').after.previousStages, ['loaded', 'exercised']);
  assert.equal(progress.get('settlement-pin').after.status, 'previous-material-observed');
  assert.equal(progress.get('settlement-pin').supportGroup, 'settlement');
  const pinnedTiming = progress.get('settlement-pin').after.replacementTiming;
  assert.equal(pinnedTiming.distributionMs, review.distributionMs);
  assert.deepEqual([pinnedTiming.loadedAt, pinnedTiming.exercisedAt, pinnedTiming.reloadMs, pinnedTiming.firstUseMs], [null, null, null, null]);
  assert.equal(progress.get('external-pin').after.status, 'runtime-unknown');
  assert.equal(progress.get('external-pin').after.loaded, null);
  assert.equal(progress.get('external-pin').after.declaredPrevious, true);
  assert.ok(Object.values(progress.get('external-pin').after.replacementTiming).every(value => value === null));
  assert.ok(review.remainingImpact.some(row => row.path === paths[1].id && row.confidence === 'consumer-observed'));
  assert.ok(review.remainingImpact.some(row => row.path === paths[2].id && row.confidence === 'potential'));
  const { payload: afterReport } = openSignedEnvelope(after, 'trust-consumer-report', [scope.coordinator]);
  const { issued } = afterReport.consumers.find(row => row.rule.id === 'application-pin').stages;
  const expiry = Date.parse(issued.event.observedAt) + afterReport.maxAgeSeconds * 1000;
  const expiryImpact = impactReport(trust, topology, target, subject, expiry).evidence;
  const afterExpiry = verifyReloadReview(plan, { ...evidence, afterImpact: expiryImpact }, scope, expiry);
  const expiredPrimary = afterExpiry.consumerProgress.find(row => row.id === 'application-pin').after;
  assert.equal(expiredPrimary.status, 'replacement-unverified');
  assert.equal(expiredPrimary.replacementTiming.issuedAt, null);
  assert.equal(expiredPrimary.replacementTiming.distributionMs, null);
  assert.equal(expiredPrimary.replacementTiming.firstUseMs, review.firstUseMs);
  partner.submit(false);
  const unavailable = verifyReloadReview(plan, { before, beforeImpact,
    after: trust.consumerReport(target, workflowId, clock).evidence,
    afterImpact: impactReport(trust, topology, target, subject, clock).evidence,
  }, scope);
  assert.equal(unavailable.consumerProgress.find(row => row.id === 'settlement-pin').after.status, 'runtime-unknown');
  assert.equal(unavailable.consumerReadiness, 'held');
  clock += 121_000;
  confirmDelivery();
  assert.equal(await application.checkout(replacement), responseBody);
  application.submit();
  partner.submit();
  const staleUse = verifyReloadReview(plan, { before, beforeImpact,
    after: trust.consumerReport(target, workflowId, clock).evidence,
    afterImpact: impactReport(trust, topology, target, subject, clock).evidence,
  }, scope, clock);
  const lastPin = staleUse.consumerProgress.find(row => row.id === 'settlement-pin').after;
  assert.deepEqual(lastPin.previousStages, ['loaded']);
  assert.equal(lastPin.exercised, null);
  assert.equal(staleUse.consumerReadiness, 'held');
  if (process.env.TRUSTSPAN_PINNED_RELOAD_EVIDENCE) {
    const sourceRevision = process.env.GITHUB_SHA;
    assert.match(sourceRevision, /^[a-f0-9]{40}$/, 'Set GITHUB_SHA to the source revision of the fixture');
    const report = seal({ schemaVersion: 1, kind: 'pinned-consumer-reload', evidenceClass: 'fixture', sourceRevision,
      plan, evidence, expiryImpact }, coordinator.privateKey);
    writeFileSync(process.env.TRUSTSPAN_PINNED_RELOAD_EVIDENCE, JSON.stringify({ verification, evidence: report }, null, 2) + '\n');
  }
  console.log('Verified a pinned client still exercising its previous certificate, fresh replacement use, and an unobserved partner.');
} finally {
  await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
  db.close();
  rmSync(directory, { recursive: true, force: true });
}
