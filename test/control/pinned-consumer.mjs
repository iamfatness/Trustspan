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
import { readCoordinatorBuild } from '../../src/coordinator-build.mjs';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as enrolledTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { runtimeConsumerEvents } from '../../src/trust-consumer-collector.mjs';
import { TrustConsumers, signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { impactReport } from '../../src/trust-impact.mjs';
import { TrustGraph } from '../../src/trust-graph.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { verifyCurrentConsumerReview, verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';

const unknownPredecessor = process.argv.includes('--unknown-predecessor');
const cohortOutcomes = unknownPredecessor || process.argv.includes('--cohort-outcomes');
const directory = mkdtempSync(join(tmpdir(), 'trustspan-pinned-consumer-'));
const db = new DatabaseSync(':memory:');
const servers = [];
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, approver, issuer, distribution, storefront, settlement] = Array.from({ length: 6 }, key);
const [storefrontProbe, settlementProbe, ledger] = Array.from({ length: 3 }, key);
const outcomeRule = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const target = 'pinned-consumer-fixture';
const manifest = { schemaVersion: 1, targetId: target, environment: 'loopback-pins', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('certificate pin rehearsal') };
const targetSha256 = enrolledTarget(manifest).targetSha256;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256,
  evidenceKeys: [issuer, distribution, storefront, settlement, ...(cohortOutcomes ? [storefrontProbe, settlementProbe, ledger] : [])]
    .map(pair => pair.publicKey),
  approvalKeys: [approver.publicKey], maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120,
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const build = readCoordinatorBuild() ?? { version: '1.0.0-fixture', sourceRevision: hash('fixture coordinator').slice(0, 40) };
const trust = new TrustOperations(db, new Map([[target, scope]]), build);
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
    readState() { return { loaded, exercised }; },
    checkout(endpoint, path = '/checkout', operationSha256) {
      const expected = loaded.digest;
      return new Promise((resolve, reject) => {
        const check = request(endpoint.origin + path, {
          agent: false, ca: certificateAuthorities, rejectUnauthorized: true, signal: AbortSignal.timeout(3000),
          ...(operationSha256 && { headers: { 'x-trustspan-operation': operationSha256 } }),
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
            exercised = { digest: expected, stateAt: time(), ...(operationSha256 && { operationSha256 }) };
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

function savePacket(kind, value) {
  if (!process.env.TRUSTSPAN_PINNED_RELOAD_EVIDENCE) return;
  const sourceRevision = process.env.GITHUB_SHA;
  assert.match(sourceRevision, /^[a-f0-9]{40}$/, 'Set GITHUB_SHA to the source revision of the fixture');
  const evidence = seal({ schemaVersion: 1, kind, evidenceClass: 'fixture', sourceRevision, ...value }, coordinator.privateKey);
  writeFileSync(process.env.TRUSTSPAN_PINNED_RELOAD_EVIDENCE, JSON.stringify({ verification, evidence }, null, 2) + '\n');
}

async function exerciseCohort({ clients, bindings, replacement, previous, before, beforeImpact, topology, subject, externalPath }) {
  const checkedOrder = async (index, order, submitRuntime = true) => {
    const { targetSha256, workflow, version, path, policy, lane } = bindings[index];
    const operationSha256 = hash({ order, workflow, path, clock });
    assert.equal(await clients[index].checkout(replacement, '/checkout', operationSha256), responseBody);
    if (submitRuntime) clients[index].submit();
    const operation = { targetSha256, workflow, version, path, policy, lane, operationSha256 };
    const signer = [storefrontProbe, settlementProbe][index];
    trust.observe(target, workflowId, seal({ ...operation, schemaVersion: 1, kind: 'workflow-check', observedAt: time(),
      identitySha256: replacement.fingerprint, trust: 'accepted', operation: 'passed', detail: 'Checkout request accepted' }, signer.privateKey), clock);
    return operation;
  };
  const acknowledge = (operation, result) => trust.observeOutcome(target, workflowId, signWorkflowOutcome({ ...operation, ...outcomeRule,
    observedAt: time(), eventSha256: hash(operation.operationSha256 + result), result }, ledger.privateKey), clock);
  const plan = { schemaVersion: 2, workflow: workflowId, version: bindings[0].version, policy, consumer: bindings[0].consumer,
    previousDigest: previous.fingerprint, replacementDigest: replacement.fingerprint, requireCohortOutcomes: true };
  const health = () => trust.healthReport(target, workflowId, clock);
  const snapshot = () => ({ before, beforeImpact, after: trust.consumerReport(target, workflowId, clock).evidence,
    afterImpact: impactReport(trust, topology, target, subject, clock).evidence, workflowHealth: health() });
  time();
  const awaitingReload = snapshot();
  const stillLoaded = verifyReloadReview(plan, awaitingReload, scope);
  assert.equal(stillLoaded.consumerReadiness, 'held');
  assert.equal(stillLoaded.reloadMs, null);
  assert.ok(stillLoaded.consumerProgress.filter(row => row.id !== 'external-pin')
    .every(row => row.after.status === 'previous-material-observed'));
  clients.forEach(client => client.reload(replacement.fingerprint));
  acknowledge(await checkedOrder(0, 'storefront-order'), 'passed');
  const earlyOrder = await checkedOrder(1, 'early-settlement-order', false);
  const earlyUse = clients[1].readState().exercised;
  const first = await checkedOrder(1, 'failed-settlement-order');
  const earlyObservedAt = time();
  const delayedUse = signConsumerEvidence({ ...bindings[1], ...earlyUse, stage: 'exercised',
    observedAt: earlyObservedAt, validUntil: null }, settlement.privateKey);
  acknowledge(first, 'failed');
  const failed = snapshot();
  const order = await checkedOrder(1, 'pending-settlement-order');
  if (unknownPredecessor) {
    const unavailableRuntime = { targetSha256, workflow: workflowId, version: bindings[0].version, path: externalPath,
      policy, lane: 'live', operationSha256: hash('synthetic external checkout') };
    trust.observe(target, workflowId, seal({ ...unavailableRuntime, schemaVersion: 1, kind: 'workflow-check', observedAt: time(),
      identitySha256: replacement.fingerprint, trust: 'accepted', operation: 'passed', detail: 'External checkout accepted' },
    storefrontProbe.privateKey), clock);
    acknowledge(unavailableRuntime, 'passed');
  }
  const pending = snapshot();
  acknowledge(order, 'passed');
  const completed = health();
  const { payload: completedHealth } = openSignedEnvelope(completed, 'workflow-health', [scope.coordinator]);
  const settlementProbeCheck = pathChecks(completedHealth.paths.find(item => item.path.id === order.path))
    .find(check => check.operationSha256 === order.operationSha256);
  assert.equal(db.prepare('UPDATE trust_checks SET received_at=NULL WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?')
    .run(targetSha256, workflowId, order.version, order.path, settlementProbeCheck.observedAt).changes, 1);
  const unknownReceipt = health();
  const heldOnReceipt = verifyReloadReview(plan, { ...pending, workflowHealth: unknownReceipt }, scope);
  const settlementReceiptHold = heldOnReceipt.consumerProgress.find(row => row.id === 'settlement-pin');
  assert.equal(heldOnReceipt.consumerReadiness, 'held');
  assert.equal(settlementReceiptHold.after.status, 'replacement-verified');
  assert.equal(settlementReceiptHold.after.applicationOutcome.status, 'unverified');
  assert.equal(settlementReceiptHold.after.applicationOutcome.receiptHold.code, 'probe-receipt-time-unknown');
  assert.equal(settlementReceiptHold.after.applicationOutcome.receiptHold.probeReceivedAt, null);
  assert.equal(heldOnReceipt.consumerProgress.find(row => row.id === 'application-pin').after.applicationOutcome.status, 'passed');
  const expiresAt = clock + 120_000;
  const expiredHealth = trust.healthReport(target, workflowId, expiresAt);
  const expired = verifyReloadReview(plan, { ...pending, workflowHealth: expiredHealth }, scope, expiresAt);
  assert.equal(expired.consumerReadiness, 'held');
  assert.ok(expired.consumerProgress.every(row => row.after.applicationOutcome.status === 'unverified'));
  acknowledge(await checkedOrder(1, 'different-settlement-order', false), 'passed');
  const differentOrder = health();
  const states = [failed, pending, { ...pending, workflowHealth: completed }, { ...pending, workflowHealth: differentOrder }]
    .map(evidence => verifyReloadReview(plan, evidence, scope));
  assert.deepEqual(states.map(state => state.consumerReadiness), ['held', 'held', unknownPredecessor ? 'held' : 'verified', 'held']);
  assert.deepEqual(states.map(state => state.consumerProgress.find(row => row.id === 'settlement-pin').after.applicationOutcome.status),
    ['failed', 'unverified', 'passed', 'unverified']);
  assert.equal(states[2].consumerProgress.find(row => row.id === 'settlement-pin').after.applicationOutcome.proof.operationSha256,
    order.operationSha256);
  const loadedAt = Date.parse(settlementReceiptHold.after.replacementTiming.loadedAt);
  const predatesLoad = new Date(loadedAt - 1).toISOString();
  for (const [field, code] of [['probe', 'probe-receipt-outside-window'], ['application', 'application-receipt-outside-window']]) {
    const projection = structuredClone(completedHealth);
    const required = projection.paths.find(item => item.path.id === order.path);
    const check = pathChecks(required).find(item => item.operationSha256 === order.operationSha256);
    if (field === 'probe') {
      check.probeReceivedAt = predatesLoad;
      if (required.locations) required.probeReceivedAt = required.locations.find(item => item.status === required.status).probeReceivedAt;
    } else {
      check.outcome.receivedAt = predatesLoad;
    }
    const reviewed = verifyReloadReview(plan, { ...pending, workflowHealth: seal(projection, scope.privateKey) }, scope);
    assert.equal(reviewed.consumerReadiness, 'held');
    assert.equal(reviewed.consumerProgress.find(row => row.id === 'settlement-pin').after.applicationOutcome.receiptHold.code, code);
  }
  const retriedOrder = await checkedOrder(1, 'new-settlement-order');
  acknowledge(retriedOrder, 'passed');
  const receiptRecovery = snapshot();
  const freshProof = verifyReloadReview(plan, receiptRecovery, scope);
  assert.equal(freshProof.consumerReadiness, unknownPredecessor ? 'held' : 'verified');
  assert.equal(freshProof.consumerEnrollment, 'verified');
  const recoveryOutcome = freshProof.consumerProgress.find(row => row.id === 'settlement-pin').after.applicationOutcome;
  assert.equal(recoveryOutcome.status, 'passed');
  assert.equal(recoveryOutcome.proof.operationSha256, retriedOrder.operationSha256);
  assert.ok(recoveryOutcome.proof.probeReceivedAt && recoveryOutcome.proof.applicationReceivedAt);
  const completedSettlement = states[2].consumerProgress.find(row => row.id === 'settlement-pin').after.replacementTiming;
  const retrySettlement = freshProof.consumerProgress.find(row => row.id === 'settlement-pin').after.replacementTiming;
  assert.equal(retrySettlement.firstUseMs, completedSettlement.firstUseMs);
  assert.equal(retrySettlement.firstExercisedAt, completedSettlement.firstExercisedAt);
  assert.ok(retrySettlement.exercisedAt > retrySettlement.firstExercisedAt);
  const { payload: beforeReport } = openSignedEnvelope(before, 'trust-consumer-report', [scope.coordinator]);
  const { payload: invalidFirstUse } = openSignedEnvelope(receiptRecovery.after, 'trust-consumer-report', [scope.coordinator]);
  invalidFirstUse.consumers.find(row => row.rule.id === 'settlement-pin').firstUse =
    beforeReport.consumers.find(row => row.rule.id === 'settlement-pin').stages.exercised;
  const badEvidence = seal(invalidFirstUse, scope.privateKey);
  assert.throws(() => verifyTrustExport(badEvidence, 'trust-consumer-report', scope),
    /First-use receipt must cover the material exercised after the current load/);
  const earlierCutoff = clock;
  time();
  trust.observeConsumer(target, workflowId, delayedUse, clock);
  const lateUse = snapshot();
  const historical = trust.consumerReport(target, workflowId, earlierCutoff);
  const delayed = verifyReloadReview(plan, lateUse, scope);
  const delayedSettlement = delayed.consumerProgress.find(row => row.id === 'settlement-pin').after;
  const lateReport = openSignedEnvelope(lateUse.after, 'trust-consumer-report', [scope.coordinator]).payload;
  const lateRow = lateReport.consumers.find(row => row.rule.id === 'settlement-pin');
  assert.equal(lateRow.firstUse.event.operationSha256, earlyOrder.operationSha256);
  assert.ok(lateRow.firstUse.event.observedAt > historical.consumers.find(row => row.rule.id === 'settlement-pin').firstUse.event.observedAt);
  assert.ok(lateRow.firstUse.receivedAt > historical.at);
  assert.deepEqual(historical.evidence, receiptRecovery.after);
  assert.equal(delayedSettlement.replacementTiming.firstExercisedAt, earlyUse.stateAt);
  assert.ok(delayedSettlement.replacementTiming.firstUseMs < retrySettlement.firstUseMs);
  assert.equal(delayedSettlement.replacementTiming.exercisedAt, retrySettlement.exercisedAt);
  assert.equal(delayedSettlement.applicationOutcome.proof.operationSha256, retriedOrder.operationSha256);

  const badTiming = structuredClone(lateReport);
  const badRow = badTiming.consumers.find(row => row.rule.id === 'settlement-pin');
  badRow.stages.exercised = { ...lateRow.firstUse, status: 'observed' };
  badRow.firstUse = historical.consumers.find(row => row.rule.id === 'settlement-pin').firstUse;
  assert.throws(() => verifyTrustExport(seal(badTiming, scope.privateKey), 'trust-consumer-report', scope),
    /First use cannot follow the current exercised state/);

  const legacy = new DatabaseSync(':memory:');
  try {
    legacy.exec('CREATE TABLE trust_consumer_observations (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' consumer TEXT NOT NULL,stream TEXT NOT NULL,stage TEXT NOT NULL,observed_at TEXT NOT NULL,received_at TEXT NOT NULL,' +
      ' document TEXT NOT NULL,PRIMARY KEY(scope,workflow,version,consumer,stream,stage,observed_at))');
    const rows = db.prepare('SELECT scope,workflow,version,consumer,stream,stage,observed_at,received_at,document' +
      ' FROM trust_consumer_observations');
    const insert = legacy.prepare('INSERT INTO trust_consumer_observations VALUES (?,?,?,?,?,?,?,?,?)');
    for (const row of rows.iterate()) insert.run(...Object.values(row));
    const workflow = trust.workflow(target, workflowId);
    const migrated = new TrustConsumers(legacy);
    assert.deepEqual(migrated.assess(workflow, scope, policy, 'live', clock, lateReport.since, {}, true,
      { includeFirstUse: true }), lateReport.consumers);
    const reopened = new TrustConsumers(legacy);
    assert.deepEqual(reopened.assess(workflow, scope, policy, 'live', earlierCutoff, lateReport.since, {}, true,
      { includeFirstUse: true }), historical.consumers);
  } finally {
    legacy.close();
  }

  assert.deepEqual(verifyTrustExport(before, 'trust-consumer-report', scope).coordinatorBuild, build);
  const laterBuild = { ...build, sourceRevision: hash('updated fixture coordinator').slice(0, 40) };
  trust.coordinatorBuild = laterBuild;
  try {
    const upgraded = snapshot();
    const checked = verifyReloadReview(plan, upgraded, scope);
    assert.equal(checked.consumerReadiness, freshProof.consumerReadiness);
    assert.deepEqual(checked.coordinatorBuilds, { before: build, beforeImpact: build, after: laterBuild,
      afterImpact: laterBuild, workflowHealth: laterBuild });
    const { payload: invalidReport } = openSignedEnvelope(upgraded.after, 'trust-consumer-report', [scope.coordinator]);
    invalidReport.coordinatorBuild.sourceRevision = 'invalid';
    assert.throws(() => verifyReloadReview(plan, { ...upgraded, after: seal(invalidReport, scope.privateKey) }, scope),
      /Invalid coordinator source revision/);
    const { payload: invalidImpact } = openSignedEnvelope(upgraded.afterImpact, 'trust-impact', [scope.coordinator]);
    invalidImpact.coordinatorBuild = build;
    assert.throws(() => verifyReloadReview(plan, { ...upgraded, afterImpact: seal(invalidImpact, scope.privateKey) }, scope),
      /Impact and consumer evidence identify different coordinator builds/);
  } finally {
    trust.coordinatorBuild = build;
  }
  assert.equal(verifyReloadReview(plan, { ...pending, workflowHealth: unknownReceipt }, scope).consumerReadiness, 'held');

  let unknownOnlyImpact;
  let impactWithoutUnknownCoverage;
  let graphImpact;
  let missingConsumerEvidence;
  if (unknownPredecessor) {
    const unresolved = states[2].consumerProgress.find(row => row.id === 'external-pin');
    assert.equal(unresolved.previousImpact, 'unknown');
    assert.equal(unresolved.after.status, 'runtime-unknown');
    assert.equal(unresolved.supportGroup, 'external');
    const impact = openSignedEnvelope(pending.afterImpact, 'trust-impact', [scope.coordinator]).payload;
    assert.equal(verifyTrustExport(pending.afterImpact, 'trust-impact', scope).unknownConsumerCoverage, 1);
    const external = impact.gaps.filter(gap => gap.path.id === externalPath);
    assert.equal(external.length, 1, 'A healthy external checkout still needs a runtime consumer coverage gap');
    assert.equal(external[0].consumer.id, 'external-pin');
    assert.equal(external[0].supportGroup, 'external');
    const mislabeled = structuredClone(impact);
    mislabeled.gaps.find(gap => gap.consumer).consumer.load = 'observed';
    assert.throws(() => verifyTrustExport(seal(mislabeled, scope.privateKey), 'trust-impact', scope), /disagrees with signed stage receipts/);
    const omitted = { ...impact, gaps: impact.gaps.filter(gap => !gap.consumer) };
    assert.throws(() => verifyTrustExport(seal(omitted, scope.privateKey), 'trust-impact', scope), /Missing unknown consumer scope/);
    delete omitted.consumerCoverage;
    impactWithoutUnknownCoverage = seal(omitted, scope.privateKey);
    assert.equal(verifyTrustExport(impactWithoutUnknownCoverage, 'trust-impact', scope).unknownConsumerCoverage, undefined);
    assert.throws(() => verifyReloadReview(plan, { ...pending, afterImpact: impactWithoutUnknownCoverage }, scope),
      /Impact omitted Unknown coverage for the signed consumer external-pin/);
    const withoutExternalConsumer = document => {
      const { payload } = openSignedEnvelope(document, 'trust-consumer-report', [scope.coordinator]);
      payload.consumers = payload.consumers.filter(row => row.rule.id !== 'external-pin');
      return seal(payload, scope.privateKey);
    };
    const { payload: initialImpact } = openSignedEnvelope(beforeImpact, 'trust-impact', [scope.coordinator]);
    initialImpact.gaps = initialImpact.gaps.filter(gap => gap.consumer?.id !== 'external-pin');
    delete initialImpact.consumerCoverage;
    for (const row of initialImpact.workflows) {
      if (row.consumerEvidence) row.consumerEvidence = withoutExternalConsumer(row.consumerEvidence);
    }
    const incomplete = { before: withoutExternalConsumer(before), beforeImpact: seal(initialImpact, scope.privateKey),
      after: withoutExternalConsumer(pending.after), afterImpact: impactWithoutUnknownCoverage, workflowHealth: completed };
    const completeCurrent = { consumers: pending.after, workflowHealth: pending.workflowHealth };
    assert.equal(verifyCurrentConsumerReview(completeCurrent, scope).consumerEnrollment, 'verified');
    const incompleteCurrent = { ...completeCurrent, consumers: incomplete.after };
    missingConsumerEvidence = { reload: incomplete, current: incompleteCurrent };
    assert.equal(verifyTrustExport(incomplete.after, 'trust-consumer-report', scope).consumers, 2);
    assert.equal(verifyTrustExport(incomplete.beforeImpact, 'trust-impact', scope).unknownConsumerCoverage, undefined);
    assert.throws(() => verifyReloadReview(plan, incomplete, scope), /Consumer enrollment differs from signed workflow health/);
    assert.throws(() => verifyCurrentConsumerReview(incompleteCurrent, scope), /Consumer enrollment differs from signed workflow health/);
    const { consumerRulesSha256, ...olderHealth } = completedHealth;
    assert.match(consumerRulesSha256, /^[a-f0-9]{64}$/);
    const legacyReview = verifyReloadReview(plan, { ...incomplete, workflowHealth: seal(olderHealth, scope.privateKey) }, scope);
    assert.equal(legacyReview.consumerEnrollment, 'unknown');
    assert.equal(legacyReview.consumerReadiness, 'held');
    assert.ok(legacyReview.consumerProgress.every(row => row.after.applicationOutcome.status === 'passed'));
    assert.deepEqual(states[1].remainingGaps.find(gap => gap.consumer?.id === 'external-pin'),
      { path: externalPath, observer: null, reason: external[0].reason, consumer: external[0].consumer, supportGroup: 'external' });
    const wrongOwnerImpact = structuredClone(impact);
    const wrongOwnerGap = wrongOwnerImpact.gaps.find(gap => gap.consumer?.id === 'external-pin');
    wrongOwnerGap.supportGroup = 'different-team';
    wrongOwnerGap.reason = 'Consumer external-pin has unknown trust material · Support group different-team';
    const wrongOwnerEvidence = seal(wrongOwnerImpact, scope.privateKey);
    assert.equal(verifyTrustExport(wrongOwnerEvidence, 'trust-impact', scope).unknownConsumerCoverage, 1);
    assert.throws(() => verifyReloadReview(plan, { ...pending, afterImpact: wrongOwnerEvidence }, scope),
      /Unknown consumer coverage has a different support group from signed workflow health/);
    const inventoryCertificate = hash('certificate without an enrolled consumer');
    const inventory = { map: () => ({ ...topology.map(), certificates: [{ sha256: inventoryCertificate }] }) };
    unknownOnlyImpact = impactReport(trust, inventory, target, { ...subject, id: inventoryCertificate }, clock).evidence;
    const alone = verifyTrustExport(unknownOnlyImpact, 'trust-impact', scope);
    assert.equal(alone.workflows, 0);
    assert.equal(alone.unknownConsumerCoverage, 1);
    const returnsEntry = { id: 'entry:returns', name: 'Returns client' };
    const support = { id: 'returns-team', name: 'Returns support' };
    const returns = { id: 'returns-service', name: 'Returns service', ci: { id: 'returns-ci', support, owner: support } };
    const returnsPath = { id: hash({ from: returnsEntry.id, to: returns.id }), from: returnsEntry, to: returns, sources: ['configured-entry'] };
    const returnsWorkflow = { id: 'returns', name: 'Returns', entry: returns, edges: [returnsPath] };
    const view = topology.map(target);
    const workflows = [...view.workflows, returnsWorkflow];
    const discovered = trust.discover(target, { workflows, unmatched: [] }, clock);
    const { version } = trust.confirm(target, returnsWorkflow.id, 'fixture-operator', { snapshot: hash(discovered),
      requiredPaths: [returnsPath.id], successCriterion: 'Return recorded', maxAgeSeconds: 120,
      consumers: [{ id: 'returns-pin', path: returnsPath.id, vantage: null, store: 'certificate-pin', refresh: 'manual',
        issuer: null, distribution: null, runtime: null }] }, clock);
    trust.monitor(target, returnsWorkflow.id, 'fixture-operator', { version, policy }, clock);
    const typed = new TrustGraph(trust, { map: () => ({ ...view, workflows }) });
    const snapshot = typed.view(target, workflowId, clock);
    assert.equal(typed.view(target, workflowId, clock + 1, true).revision, snapshot.revision);
    const certificate = snapshot.nodes.find(node => node.kind === 'certificate' && node.ref === replacement.fingerprint);
    const query = { revision: snapshot.revision, subject: certificate.id, direction: 'consumers', action: 'revoke' };
    const local = typed.report(target, workflowId, query, clock);
    const localReview = verifyTrustExport(local.evidence, 'trust-graph-impact', scope);
    assert.equal(localReview.consumerCoverageGaps[0].consumer.id, 'external-pin');
    assert.deepEqual(localReview.coordinatorBuild, build);
    const { payload: changedLocal } = openSignedEnvelope(local.evidence, 'trust-graph-impact', [scope.coordinator]);
    changedLocal.coordinatorBuild = laterBuild;
    assert.throws(() => verifyTrustExport(seal(changedLocal, scope.privateKey), 'trust-graph-impact', scope),
      /Graph and consumer coverage identify different coordinator builds/);
    graphImpact = typed.report(target, workflowId, { ...query, scope: 'target' }, clock).evidence;
    const targetReview = verifyTrustExport(graphImpact, 'trust-target-graph-impact', scope);
    assert.equal(targetReview.matched, 1);
    assert.deepEqual(targetReview.coordinatorBuild, build);
    for (const key of ['records', 'coverageRecords']) {
      const { payload: mismatched } = openSignedEnvelope(graphImpact, 'trust-target-graph-impact', [scope.coordinator]);
      const graph = mismatched[key][0].graph;
      const { payload: report } = openSignedEnvelope(graph.consumerCoverageEvidence, 'trust-consumer-report', [scope.coordinator]);
      graph.consumerCoverageEvidence = seal({ ...report, coordinatorBuild: laterBuild }, scope.privateKey);
      assert.throws(() => verifyTrustExport(seal(mismatched, scope.privateKey), 'trust-target-graph-impact', scope),
        /Graph and consumer coverage identify different coordinator builds/);
    }
    const returnsGap = targetReview.coverageWorkflows.find(item => item.workflow === 'returns').gaps[0];
    assert.equal(returnsGap.consumer.id, 'returns-pin');
    assert.equal(returnsGap.owner.id, 'returns-team');
    const direct = (certificateSha256) => typed.report(target, null,
      { certificateSha256, scope: 'target', direction: 'consumers', action: 'revoke' }, clock).evidence;
    const directReview = verifyTrustExport(direct(replacement.fingerprint), 'trust-target-graph-impact', scope);
    assert.equal(directReview.matched, 1);
    assert.deepEqual(directReview.coverageWorkflows.find(item => item.workflow === 'returns').gaps.filter(item => item.consumer), [returnsGap]);
    const directUnknown = verifyTrustExport(direct(inventoryCertificate), 'trust-target-graph-impact', scope);
    assert.equal(directUnknown.matched, 0);
    assert.ok(directUnknown.coverageWorkflows.some(item => item.gaps.some(gap => gap.consumer?.id === 'returns-pin' &&
      gap.path === returnsPath.id && gap.owner.id === support.id)));
    const { payload: changed } = openSignedEnvelope(graphImpact, 'trust-target-graph-impact', [scope.coordinator]);
    changed.coverageRecords[0].graph.consumerCoverageEvidence = changed.records[0].graph.consumerCoverageEvidence;
    assert.throws(() => verifyTrustExport(seal(changed, scope.privateKey), 'trust-target-graph-impact', scope),
      /Consumer coverage differs from the signed graph workflow/);
  }
  savePacket('pinned-consumer-cohort-reload', { plan, awaitingReload, failed, pending, completed, differentOrder, expiredHealth,
    unknownReceipt, receiptRecovery, lateUse,
    ...(unknownPredecessor && { unknownConsumer: 'external-pin', unknownOnlyImpact, impactWithoutUnknownCoverage, graphImpact,
      missingConsumerEvidence }) });
  console.log(unknownPredecessor ? 'Held with Unknown exposure for an enrolled consumer after its peers verified replacement.' :
    'Verified signed checkout outcomes for both replacement consumers and held on another order.');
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
  const paths = [[edge, entry, 'configured-entry'], [entry, pinned, 'manual'], ...(!cohortOutcomes || unknownPredecessor ? [[entry, external, 'manual']] : [])]
    .map(([from, to, source]) => ({ id: hash({ from: from.id, to: to.id }), from, to, sources: [source] }));
  const tracked = (id, path, runtime, declaredDigest = previous.fingerprint) => ({ id, path, vantage: null,
    store: 'certificate-pin', refresh: 'manual', ...(declaredDigest && { declaredDigest }),
    issuer: runtime ? evidenceKeyId(issuer.publicKey) : null,
    distribution: runtime ? evidenceKeyId(distribution.publicKey) : null, runtime: runtime ? evidenceKeyId(runtime.publicKey) : null });
  const consumers = [
    tracked('application-pin', paths[0].id, storefront),
    tracked('settlement-pin', paths[1].id, settlement),
    ...(!cohortOutcomes || unknownPredecessor ? [tracked('external-pin', paths[2].id, null,
      unknownPredecessor ? null : previous.fingerprint)] : []),
  ];
  const discovery = trust.discover(target, { workflows: [{ id: workflowId, name: 'Checkout', entry, edges: paths }], unmatched: [] }, clock);
  const workflow = trust.confirm(target, workflowId, 'fixture-operator', { snapshot: hash(discovery),
    requiredPaths: paths.map(path => path.id), successCriterion: responseBody, maxAgeSeconds: 120, consumers,
    ...(cohortOutcomes && { outcomes: Object.fromEntries(paths.map(path => [path.id,
      { ...outcomeRule, signer: evidenceKeyId(ledger.publicKey) }])) }) }, clock);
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
  if (cohortOutcomes) {
    await exerciseCohort({ clients: [application, partner], bindings, replacement, previous, before, beforeImpact, topology, subject,
      externalPath: paths[2]?.id });
  } else {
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
    const withoutEnrollment = verifyReloadReview({ ...plan, schemaVersion: 2, requireCohortOutcomes: true },
      { ...evidence, workflowHealth: trust.healthReport(target, workflowId, clock) }, scope);
    assert.equal(withoutEnrollment.consumerProgress.find(row => row.id === 'application-pin').after.applicationOutcome.status, 'not-enrolled');
    assert.equal(withoutEnrollment.consumerReadiness, 'held');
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
    assert.equal(afterExpiry.assessedAt, new Date(expiry).toISOString());
    assert.equal(afterExpiry.distributionMs, null);
    assert.equal(afterExpiry.reloadMs, expiredPrimary.replacementTiming.reloadMs);
    assert.equal(afterExpiry.firstUseMs, expiredPrimary.replacementTiming.firstUseMs);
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
    savePacket('pinned-consumer-reload', { plan, evidence, expiryImpact });
    console.log('Verified a pinned client still exercising its previous certificate, fresh replacement use, and an unobserved partner.');
  }
} finally {
  await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
  db.close();
  rmSync(directory, { recursive: true, force: true });
}
