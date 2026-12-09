import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { readCoordinatorBuild } from '../../src/coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrolledTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { collectRuntimeConsumer, processConsumerResponder, runtimeConsumerEvents } from '../../src/trust-consumer-collector.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { currentImpactSubjects, impactReport } from '../../src/trust-impact.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { inspectTrustBundle } from '../../src/trust-bundles.mjs';
import { captureWorkflowCbom, cbomReference, inventoryCbom } from '../../src/trust-cbom.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { TrustGraph, traverseGraph } from '../../src/trust-graph.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';

const pemDirectory = mkdtempSync(join(tmpdir(), 'trustspan-process-'));
const socketPath = join(pemDirectory, 'state.sock');
const stamp = () => new Date().toISOString();
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const pem = name => readFileSync(join(pemDirectory, name + '.pem'));
const shell = args => execFileSync('openssl', args, { cwd: pemDirectory, stdio: 'pipe' });
function root(name) {
  shell(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=' + name,
    '-keyout', name + '-key.pem', '-out', name + '.pem']);
}
function certificate(name, issuer, extension) {
  shell(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + name,
    '-keyout', name + '-key.pem', '-out', name + '.csr']);
  writeFileSync(join(pemDirectory, name + '.ext'), extension + '\n');
  shell(['x509', '-req', '-days', '2', '-in', name + '.csr', '-CA', issuer + '.pem', '-CAkey', issuer + '-key.pem',
    '-CAcreateserial', '-extfile', name + '.ext', '-out', name + '.pem']);
}

const target = 'process-fixture';
const manifest = { schemaVersion: 1, targetId: target, environment: 'isolated-process', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('process runtime fixture') };
const binding = { targetSha256: enrolledTarget(manifest).targetSha256, workflow: 'checkout', version: hash('plan'), path: hash('checkout application'),
  policy: hash('test release policy'), lane: 'live', vantage: 'storefront', consumer: 'payment-verifier' };
const makeKey = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [issuer, distribution, runtime] = [makeKey(), makeKey(), makeKey()];
const rule = { id: binding.consumer, path: binding.path, vantage: binding.vantage, store: 'static-bundle', refresh: 'manual',
  issuer: evidenceKeyId(issuer.publicKey), distribution: evidenceKeyId(distribution.publicKey), runtime: evidenceKeyId(runtime.publicKey) };
const observer = makeKey();
const application = makeKey();
const outcome = { assertion: 'checkout-accepted', source: 'checkout-app', signer: evidenceKeyId(application.publicKey),
  provenance: 'application' };
const coordinator = makeKey();
const publicKey = key => key.publicKey.export({ format: 'pem', type: 'spki' });
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: publicKey(coordinator), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: binding.targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [publicKey(makeKey())],
  evidenceKeys: [issuer, distribution, runtime, observer, application].map(publicKey),
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const database = new DatabaseSync(':memory:');
const trust = new TrustOperations(database, new Map([[target, scope]]), readCoordinatorBuild());
const servers = [];
const start = stamp();
const group = { id: 'payments-support', name: 'Payments support' };
const externalGroup = { id: 'partner-support', name: 'Settlement partner support' };
const from = { id: 'entry:checkout', name: 'Storefront' };
const entry = { id: 'checkout', name: 'Payment verifier', ci: { id: 'checkout', support: group, owner: group } };
const partner = { id: 'settlement-partner', name: 'Settlement partner', ci: { id: 'settlement-partner', support: externalGroup, owner: externalGroup } };
binding.path = rule.path = hash({ from: from.id, to: entry.id });
const partnerPath = hash({ from: entry.id, to: partner.id });
const graph = trust.discover(target, { workflows: [{ id: binding.workflow, name: 'Checkout', entry,
  edges: [{ id: binding.path, from, to: entry, sources: ['configured-entry'] },
    { id: partnerPath, from: entry, to: partner, sources: ['manual'] }] }] }, Date.parse(start));
const topology = { map: () => ({ revision: hash(graph), certificates: [], corrections: [], services: [], workflows: graph.workflows }) };
const dependencies = new TrustGraph(trust, topology);
const traceCa = (fingerprint, now = Date.now()) => {
  const view = dependencies.view(target, binding.workflow, now);
  return dependencies.report(target, binding.workflow, { revision: view.revision, direction: 'consumers', action: 'revoke',
    subject: view.nodes.find(node => node.kind === 'certificate' && node.ref === fingerprint).id }, now);
};
let workflow;
let loaded;
let exercised = null;
const signed = (event, key = runtime) => signConsumerEvidence(event, key.privateKey);
const record = (event, key) => trust.observeConsumer(target, binding.workflow, signed(event, key));
const assess = expected => trust.consumers.assess(workflow, scope, binding.policy, 'live', Date.now(), start, { [rule.id]: expected }, true)
  .find(item => item.rule.id === rule.id);
const report = ready => {
  const result = trust.consumerReport(target, binding.workflow);
  assert.equal(verifyTrustExport(result.evidence, 'trust-consumer-report', scope).ready, ready);
  return result.evidence;
};
const bundleCheckpoint = (now = Date.now()) => {
  const inventory = inventoryCbom(trust, topology, target, now, undefined, [], true, { workflowId: binding.workflow });
  return captureWorkflowCbom(trust, target, binding.workflow, inventory, now);
};
const collect = async () => {
  const events = await collectRuntimeConsumer(binding, socketPath);
  trust.observeConsumerRuntime(target, binding.workflow, events.map(event => signed(event)));
  return events;
};
try {
  root('server-root');
  root('old-root');
  root('new-root');
  certificate('checkout', 'server-root', 'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1');
  certificate('old-client', 'old-root', 'extendedKeyUsage=clientAuth');
  certificate('new-client', 'new-root', 'extendedKeyUsage=clientAuth');
  const bundle = join(pemDirectory, 'checkout-trust.pem');
  const oldBundle = Buffer.concat([pem('old-root'), pem('server-root')]);
  const newBundle = Buffer.concat([pem('new-root'), pem('server-root')]);
  const oldDigest = digest(oldBundle);
  const oldCa = inspectTrustBundle(pem('old-root').toString('ascii')).members[0];
  const newCa = inspectTrustBundle(pem('new-root').toString('ascii')).members[0];
  assert.throws(() => inspectTrustBundle(pem('old-client').toString('ascii')), /end-entity/);
  assert.throws(() => inspectTrustBundle(oldBundle.toString('ascii') + pem('new-client-key').toString('ascii')), /only CA certificates/);
  writeFileSync(bundle, oldBundle);
  const partnerRule = { id: 'external-settlement', path: partnerPath, vantage: null, store: 'static-bundle', refresh: 'manual',
    declaredDigest: oldDigest, bundlePem: oldBundle.toString('ascii'), issuer: null, distribution: null, runtime: null };
  const confirmation = { snapshot: hash(graph),
    requiredPaths: [binding.path, partnerPath], successCriterion: 'Checkout accepted', maxAgeSeconds: 120, consumers: [rule, partnerRule],
    outcomes: { [binding.path]: outcome },
    vantages: { [binding.path]: [{ id: binding.vantage, signer: evidenceKeyId(observer.publicKey) }] } };
  workflow = trust.confirm(target, binding.workflow, 'fixture-operator', confirmation, Date.parse(start));
  const registered = workflow.consumers.find(item => item.id === partnerRule.id);
  assert.equal(registered.declaredBundle.digest, oldDigest);
  assert.doesNotMatch(JSON.stringify(workflow), /BEGIN CERTIFICATE/);
  const { bundlePem, ...partnerInput } = partnerRule;
  assert.throws(() => trust.confirm(target, binding.workflow, 'fixture-operator', { ...confirmation,
    consumers: [rule, { ...partnerInput, declaredBundle: { digest: oldDigest, members: [newCa] } }] }, Date.parse(start)),
  /Upload the exact PEM bytes/);
  binding.version = workflow.version;
  trust.monitor(target, binding.workflow, 'fixture-operator', { version: workflow.version, policy: binding.policy }, Date.parse(start));
  const identity = { key: pem('checkout-key'), cert: pem('checkout') };
  const seen = new WeakMap();
  const bundleState = bytes => ({ digest: digest(bytes), stateAt: stamp(), bundlePem: bytes.toString('ascii') });
  let applicationReceipt;
  const service = httpsServer({ ...identity, ca: readFileSync(bundle), requestCert: true, rejectUnauthorized: true },
    (incoming, response) => {
      if (incoming.method !== 'GET' || incoming.url !== '/checkout') {
        response.writeHead(404).end();
        return;
      }
      const effective = seen.get(incoming.socket);
      const operationSha256 = incoming.headers['x-trustspan-operation'];
      response.end('checkout accepted', () => {
        const stateAt = stamp();
        exercised = { ...effective, stateAt, ...(operationSha256 && { operationSha256 }) };
        if (operationSha256) {
          const { targetSha256, workflow, version, path, policy, lane, vantage } = binding;
          applicationReceipt = signWorkflowOutcome({ targetSha256, workflow, version, path, policy, lane, vantage,
            assertion: outcome.assertion, source: outcome.source, provenance: outcome.provenance, operationSha256,
            observedAt: stateAt, eventSha256: hash({ operationSha256, assertion: outcome.assertion }), result: 'passed' }, application.privateKey);
        }
      });
    });
  loaded = bundleState(readFileSync(bundle));
  assert.throws(() => runtimeConsumerEvents(binding, { loaded: { ...loaded, bundlePem: newBundle.toString('ascii') }, exercised }),
    /does not match the effective digest/);
  assert.throws(() => runtimeConsumerEvents(binding, { loaded: { ...loaded, operationSha256: hash('load') }, exercised }),
    /Unexpected or missing fields/);
  service.on('secureConnection', socket => seen.set(socket, loaded));
  service.listen(0, '127.0.0.1');
  servers.push(service);
  await once(service, 'listening');
  const stateService = httpServer(processConsumerResponder(binding, () => ({ loaded, exercised })));
  stateService.listen(socketPath);
  servers.push(stateService);
  await once(stateService, 'listening');
  chmodSync(socketPath, 0o600);
  const checkout = name => new Promise((resolve, reject) => {
    const connection = request({ hostname: '127.0.0.1', port: service.address().port, path: '/checkout',
      key: pem(name + '-key'), cert: pem(name), ca: pem('server-root'), agent: false, signal: AbortSignal.timeout(2000) }, response => {
      response.setEncoding('utf8');
      let body = '';
      response.on('data', chunk => { body += chunk; });
      response.on('end', () => resolve(body));
    });
    connection.on('error', reject);
    connection.end();
  });
  const signingKeyFile = join(pemDirectory, 'probe-key.pem');
  writeFileSync(signingKeyFile, observer.privateKey);
  async function probeCheckout(operationSha256) {
    const { consumer, ...probeBinding } = binding;
    const check = await runTrustProbe({ ...probeBinding, signingKeyFile,
      url: 'https://127.0.0.1:' + service.address().port + '/checkout', caFile: join(pemDirectory, 'server-root.pem'),
      clientCertFile: join(pemDirectory, 'new-client.pem'), clientKeyFile: join(pemDirectory, 'new-client-key.pem'),
      expectedStatus: 200, expectedBodySha256: digest('checkout accepted'), operationSha256, disallowedIdentities: [],
    });
    assert.equal(openSignedEnvelope(check, 'workflow-check', [observer.publicKey]).payload.operation, 'passed');
    trust.observe(target, binding.workflow, check);
    return check;
  }

  assert.equal(await checkout('old-client'), 'checkout accepted');
  const newDigest = digest(newBundle);
  for (const [stage, key] of [['issued', issuer], ['distributed', distribution]]) {
    const observedAt = stamp();
    if (stage === 'distributed') writeFileSync(bundle, newBundle);
    record({ ...binding, stage, digest: newDigest, stateAt: observedAt, observedAt, validUntil: null }, key);
  }
  assert.equal(digest(readFileSync(bundle)), newDigest);
  assert.equal(await checkout('old-client'), 'checkout accepted');
  await assert.rejects(checkout('new-client'));
  await collect();
  assert.equal(assess(newDigest).status, 'loaded-different-digest');
  assert.equal(assess(newDigest).stages.exercised.event.digest, oldDigest);
  const awaitingLoad = report(0);
  const beforeCbom = bundleCheckpoint();
  const partnerGap = { consumer: partnerRule.id, path: partnerPath, observer: null, load: 'source-unenrolled', use: 'source-unenrolled' };
  assert.deepEqual(verifyWorkflowCbomEvidence(beforeCbom, scope).consumerBundles, { verified: 2, current: 1, declaredOnly: 1, gaps: [partnerGap] });
  const portable = openSignedEnvelope(beforeCbom.inventory, 'trust-cbom', [scope.coordinator]).payload;
  const partnerRef = cbomReference(binding.targetSha256, 'path', { workflow: binding.workflow, path: partnerPath });
  const partnerBundle = portable.bom.services.find(service => service['bom-ref'] === partnerRef)
    .properties.find(item => item.name === 'trustspan:ca-bundle');
  const declared = JSON.parse(partnerBundle.value);
  assert.deepEqual(declared.sources, ['declared']);
  assert.equal(declared.current, false);
  partnerBundle.value = JSON.stringify({ ...declared, current: true });
  portable.bom.dependencies.push({ ref: partnerRef, dependsOn: [declared.ref] });
  assert.throws(() => verifyWorkflowCbomEvidence({ ...beforeCbom, inventory: seal(portable, scope.privateKey) }, scope),
    /CA bundle provenance differs from signed consumer evidence/);
  const { consumerEvidence, ...unsignedInventory } = openSignedEnvelope(beforeCbom.inventory, 'trust-cbom', [scope.coordinator]).payload;
  assert.throws(() => verifyWorkflowCbomEvidence({ ...beforeCbom, inventory: seal(unsignedInventory, scope.privateKey) }, scope),
    /missing signed workflow consumer evidence/);
  const consumerReport = openSignedEnvelope(consumerEvidence, 'trust-consumer-report', [scope.coordinator]).payload;
  consumerReport.consumers = consumerReport.consumers.filter(({ rule }) => rule.path !== partnerPath);
  const partnerService = unsignedInventory.bom.services.find(service => service['bom-ref'] === partnerRef);
  partnerService.properties = partnerService.properties.filter(item =>
    !['trustspan:ca-bundle', 'trustspan:workflow-declared-assets'].includes(item.name));
  const omitted = seal({ ...unsignedInventory, consumerEvidence: seal(consumerReport, scope.privateKey) }, scope.privateKey);
  assert.throws(() => verifyWorkflowCbomEvidence({ ...beforeCbom, inventory: omitted }, scope), /consumer enrollment differs from signed workflow health/);
  const subject = { kind: 'consumer-digest', id: oldDigest };
  const beforeImpact = impactReport(trust, topology, target, subject);
  assert.ok(currentImpactSubjects(trust, topology, target).some(item => item.id === oldDigest && item.kind === subject.kind));
  const impacted = beforeImpact.workflows[0].matches;
  const localImpact = impacted.find(match => match.path.id === binding.path);
  assert.equal(localImpact.confidence, 'consumer-observed');
  assert.equal(localImpact.owner.id, group.id);
  assert.deepEqual(localImpact.consumerAssociations[0].matching.map(item => item.stage), ['loaded', 'exercised']);
  const partnerImpact = impacted.find(match => match.path.id === partnerPath);
  assert.equal(partnerImpact.confidence, 'potential');
  assert.equal(partnerImpact.owner.id, externalGroup.id);
  assert.equal(partnerImpact.consumerAssociations[0].use, 'source-unenrolled');
  assert.ok(beforeImpact.gaps.some(gap => gap.path.id === partnerPath && gap.reason.includes('incomplete load or use')));
  assert.equal(verifyTrustExport(beforeImpact.evidence, 'trust-impact', scope).consumerObserved, 1);
  const caSubject = { kind: 'certificate', id: oldCa };
  const beforeCa = impactReport(trust, topology, target, caSubject);
  assert.equal(verifyTrustExport(beforeCa.evidence, 'trust-impact', scope).consumerObserved, 1);
  const caMatches = beforeCa.workflows[0].matches;
  assert.ok(caMatches.every(match => match.consumerAssociations[0].bundles.includes(oldDigest)));
  assert.ok(caMatches.find(match => match.path.id === partnerPath).consumerAssociations[0].declared);
  const beforeCaGraph = traceCa(oldCa);
  const consumerMatch = (report, node) => report.matches.find(match => match.node.kind === 'service' && match.node.ref === node.id);
  assert.deepEqual([consumerMatch(beforeCaGraph, entry).confidence, consumerMatch(beforeCaGraph, entry).owner.id], ['confirmed', group.id]);
  assert.deepEqual([consumerMatch(beforeCaGraph, partner).confidence, consumerMatch(beforeCaGraph, partner).owner.id], ['unknown', externalGroup.id]);
  assert.equal(verifyTrustExport(beforeCaGraph.evidence, 'trust-graph-impact', scope).rootAffected, true);
  const targetCaAt = Date.now();
  const caView = dependencies.view(target, binding.workflow, targetCaAt);
  const targetCa = dependencies.report(target, binding.workflow, { revision: caView.revision, subject: beforeCaGraph.subject.id,
    direction: 'consumers', action: 'revoke', scope: 'target' }, targetCaAt);
  const targetCaReview = verifyTrustExport(targetCa.evidence, 'trust-target-graph-impact', scope);
  assert.equal(targetCaReview.affectedWorkflows, 1);
  assert.ok(Array.isArray(targetCaReview.coverageWorkflows));
  const forgedGraph = openSignedEnvelope(beforeCaGraph.evidence, 'trust-graph-impact', [coordinator.publicKey]).payload;
  const memberEdge = forgedGraph.graph.edges.find(edge => edge.to === beforeCaGraph.subject.id &&
    edge.sources.some(source => source.kind === 'consumer'));
  const member = forgedGraph.graph.nodes.find(node => node.id === memberEdge.to);
  member.ref = newCa;
  member.id = hash({ kind: member.kind, ref: member.ref });
  memberEdge.to = member.id;
  memberEdge.id = hash({ from: memberEdge.from, to: memberEdge.to, relation: memberEdge.relation });
  memberEdge.sources = memberEdge.sources.filter(source => source.kind === 'consumer');
  const { revision, at, name, configuration, evidenceSources, documents, consumerCoverageEvidence, ...projection } = forgedGraph.graph;
  forgedGraph.input.subject = member.id;
  forgedGraph.input.revision = forgedGraph.graph.revision = hash(projection);
  forgedGraph.result = traverseGraph(forgedGraph.graph, forgedGraph.input);
  assert.throws(() => verifyTrustExport(seal(forgedGraph, coordinator.privateKey), 'trust-graph-impact', scope), /CA membership differs/);
  const inventory = inventoryCbom(trust, topology, target);
  const caComponent = inventory.bom.components.find(item => item.hashes?.[0]?.content === oldCa);
  const bundleComponent = inventory.bom.components.find(item => item.hashes?.[0]?.content === oldDigest);
  const bundleReference = bundleComponent['bom-ref'];
  assert.ok(inventory.bom.dependencies.some(link => link.ref === bundleReference && link.dependsOn.includes(caComponent['bom-ref'])));
  assert.equal(inventory.bom.dependencies.filter(link => link.dependsOn.includes(bundleReference)).length, 1);
  assert.equal(inventory.rows.filter(row => row.bundles?.some(item => item.digest === oldDigest && item.current)).length, 1);
  const tampered = openSignedEnvelope(beforeImpact.evidence, 'trust-impact', [coordinator.publicKey]).payload;
  tampered.workflows[0].matches.find(match => match.path.id === partnerPath).consumerAssociations[0].observed = true;
  assert.throws(() => verifyTrustExport(seal(tampered, coordinator.privateKey), 'trust-impact', scope), /disagree with stage receipts/);
  await assert.rejects(collectRuntimeConsumer({ ...binding, vantage: 'other-location' }, socketPath), /another enrollment/);

  const next = readFileSync(bundle);
  service.setSecureContext({ ...identity, ca: next });
  service.setTicketKeys(randomBytes(48));
  loaded = bundleState(next);
  await collect();
  assert.equal(assess(newDigest).status, 'exercised-different-digest');
  const awaitingUse = report(0);
  const loadedCbom = bundleCheckpoint();
  assert.deepEqual(verifyWorkflowCbomEvidence(loadedCbom, scope).consumerBundles, { verified: 3, current: 2, declaredOnly: 1, gaps: [partnerGap] });
  await assert.rejects(checkout('old-client'));
  const operationSha256 = randomBytes(32).toString('hex');
  const checkoutProbe = await probeCheckout(operationSha256);
  const events = await collect();
  assert.equal(events.find(event => event.stage === 'exercised').operationSha256, operationSha256);
  assert.equal(events.find(event => event.stage === 'loaded').operationSha256, undefined);
  assert.equal(assess(newDigest).status, 'ready');
  const ready = report(1);
  const afterImpact = impactReport(trust, topology, target, subject);
  assert.deepEqual(afterImpact.workflows[0].matches.map(match => match.path.id), [partnerPath]);
  assert.equal(verifyTrustExport(afterImpact.evidence, 'trust-impact', scope).consumerObserved, undefined);
  const reviewPlan = { schemaVersion: 1, workflow: binding.workflow, version: binding.version,
    policy: binding.policy, consumer: rule.id, previousDigest: oldDigest, replacementDigest: newDigest, requireWorkflowOutcome: true };
  const stageEvidence = { before: awaitingLoad, after: ready, beforeImpact: beforeImpact.evidence, afterImpact: afterImpact.evidence };
  assert.throws(() => verifyReloadReview(reviewPlan, stageEvidence, scope), /Supply signed workflow health/);
  assert.throws(() => verifyReloadReview(reviewPlan, { ...stageEvidence, workflowHealth: trust.healthReport(target, binding.workflow) }, scope),
    /fresh passing signed application outcome/);
  const confirmedReceipt = applicationReceipt;
  trust.observeOutcome(target, binding.workflow, confirmedReceipt);
  const workflowHealth = trust.healthReport(target, binding.workflow);
  const readyCbom = bundleCheckpoint();
  const readyBundles = verifyWorkflowCbomEvidence(readyCbom, scope);
  assert.deepEqual(readyBundles.consumerBundles, { verified: 2, current: 1, declaredOnly: 1, gaps: [partnerGap] });
  assert.equal(readyBundles.observedPairs, 1);
  const swappedMember = openSignedEnvelope(readyCbom.inventory, 'trust-cbom', [scope.coordinator]).payload;
  const oldBundleLink = swappedMember.bom.dependencies.find(link => link.ref === declared.ref);
  oldBundleLink.dependsOn.push(cbomReference(binding.targetSha256, 'certificate', newCa));
  assert.throws(() => verifyWorkflowCbomEvidence({ ...readyCbom, inventory: seal(swappedMember, scope.privateKey) }, scope),
    /CA bundle membership differs from signed consumer evidence/);
  swappedMember.consumerEvidence = consumerEvidence;
  assert.throws(() => verifyWorkflowCbomEvidence({ ...readyCbom, inventory: seal(swappedMember, scope.privateKey) }, scope),
    /consumer evidence have different capture times/);
  const reviewEvidence = { ...stageEvidence, workflowHealth };
  const verified = verifyReloadReview(reviewPlan, reviewEvidence, scope);
  const { payload: receiptHealth } = openSignedEnvelope(workflowHealth, 'workflow-health', [scope.coordinator]);
  const required = receiptHealth.paths.find(row => row.operationSha256 === operationSha256);
  const healthPath = required.locations?.find(row => row.operationSha256 === operationSha256) ?? required;
  assert.deepEqual(verified.workflowOutcome, { operationSha256, assertion: outcome.assertion, observedAt: exercised.stateAt,
    probeReceivedAt: healthPath.probeReceivedAt, applicationReceivedAt: healthPath.outcome.receivedAt,
    probeSha256: hash(checkoutProbe), outcomeSha256: hash(confirmedReceipt), useSha256: hash(assess(newDigest).stages.exercised.evidence) });
  assert.equal(verified.consumerReadiness, 'held');
  healthPath.probeReceivedAt = null;
  if (required.locations) required.probeReceivedAt = required.locations.find(row => row.status === required.status).probeReceivedAt;
  const unknownReceipt = seal(receiptHealth, coordinator.privateKey);
  const singleHold = verifyReloadReview(reviewPlan, { ...stageEvidence, workflowHealth: unknownReceipt }, scope);
  assert.equal(singleHold.consumerReadiness, 'held');
  assert.equal(singleHold.workflowOutcome, undefined);
  assert.equal(singleHold.workflowOutcomeHold.receiptHold.code, 'probe-receipt-time-unknown');
  assert.equal(singleHold.consumerProgress.find(row => row.id === rule.id).after.status, 'replacement-verified');
  await probeCheckout(randomBytes(32).toString('hex'));
  trust.observeOutcome(target, binding.workflow, applicationReceipt);
  assert.throws(() => verifyReloadReview(reviewPlan, { ...stageEvidence, workflowHealth: trust.healthReport(target, binding.workflow) }, scope),
    /signed workflow check refers to a different operation/);
  const incompleteImpact = openSignedEnvelope(afterImpact.evidence, 'trust-impact', [coordinator.publicKey]).payload;
  incompleteImpact.workflows = [];
  assert.throws(() => verifyReloadReview(reviewPlan, { ...reviewEvidence, afterImpact: seal(incompleteImpact, coordinator.privateKey) }, scope),
    /Impact associations disagree with the signed consumer checkpoint/);
  const afterCa = impactReport(trust, topology, target, caSubject);
  assert.deepEqual(afterCa.workflows[0].matches.map(match => match.path.id), [partnerPath]);
  assert.equal(verifyTrustExport(afterCa.evidence, 'trust-impact', scope).consumerObserved, undefined);
  const replacementCa = impactReport(trust, topology, target, { kind: 'certificate', id: newCa });
  assert.equal(verifyTrustExport(replacementCa.evidence, 'trust-impact', scope).consumerObserved, 1);
  const afterCaGraph = traceCa(oldCa);
  assert.ok(!afterCaGraph.matches.some(match => match.node.ref === binding.workflow + ':' + rule.id));
  assert.equal(consumerMatch(afterCaGraph, entry).confidence, 'unknown', 'The only remaining checkout route runs through the partner');
  assert.equal(consumerMatch(afterCaGraph, partner).confidence, 'unknown');
  const replacementCaGraph = traceCa(newCa);
  assert.equal(consumerMatch(replacementCaGraph, entry).confidence, 'confirmed');
  assert.equal(consumerMatch(replacementCaGraph, partner), undefined);
  const expiresAt = Date.parse(assess(newDigest).stages.loaded.event.observedAt) + workflow.maxAgeSeconds * 1000;
  const staleCaGraph = traceCa(newCa, expiresAt);
  assert.equal(consumerMatch(staleCaGraph, entry).confidence, 'unknown');
  assert.ok(staleCaGraph.gaps.some(gap => gap.source === rule.id && gap.reason === 'Effective loaded digest is unverified'));
  for (const report of [afterCaGraph, replacementCaGraph, staleCaGraph]) {
    assert.ok(verifyTrustExport(report.evidence, 'trust-graph-impact', scope, new Map(), expiresAt).affected > 0);
  }
  const missing = await collectRuntimeConsumer(binding, join(pemDirectory, 'missing.sock'));
  assert.ok(missing.every(event => event.digest === null && event.stateAt === null));
  assert.throws(() => trust.observeConsumerRuntime(target, binding.workflow, missing.map(event => signed(event, issuer))), /enrolled/);
  assert.throws(() => trust.observeConsumerRuntime(target, binding.workflow, missing.map((event, index) =>
    signed(index ? { ...event, vantage: 'other-location' } : event))), /share one enrollment/);
  assert.equal(assess(newDigest).status, 'ready');
  await new Promise((resolve, reject) => stateService.close(error => error ? reject(error) : resolve()));
  servers.pop();
  await delay(2);
  const unavailable = await collect();
  assert.ok(unavailable.every(event => event.digest === null && event.stateAt === null));
  assert.equal(assess(newDigest).status, 'loaded-unknown');
  const lostCollector = report(0);
  const unknownCbom = bundleCheckpoint();
  assert.deepEqual(verifyWorkflowCbomEvidence(unknownCbom, scope).consumerBundles, { verified: 1, current: 0, declaredOnly: 1, gaps: [
    partnerGap, { consumer: rule.id, path: binding.path, observer: binding.vantage, load: 'unknown', use: 'unknown' },
  ] });
  if (process.env.TRUSTSPAN_RELOAD_DRILL_EVIDENCE) {
    const sourceRevision = process.env.GITHUB_SHA;
    assert.match(sourceRevision, /^[a-f0-9]{40}$/, 'Set GITHUB_SHA to the source revision of the fixture');
    const evidence = seal({
      schemaVersion: 1, kind: 'process-reload-drill', evidenceClass: 'fixture', sourceRevision,
      process: 'Linux Node.js loopback mTLS checkout', workflow: binding.workflow, version: binding.version,
      policy: binding.policy, consumer: rule.id, partner: partnerRule.id, oldDigest, newDigest,
      states: { awaitingLoad, awaitingUse, ready, lostCollector },
      cbomBundles: { awaitingLoad: beforeCbom, awaitingUse: loadedCbom, ready: readyCbom, lostCollector: unknownCbom },
      impact: { before: beforeImpact.evidence, after: afterImpact.evidence },
      workflowHealth, unknownReceipt,
      caGraph: { before: beforeCaGraph.evidence, after: afterCaGraph.evidence, replacement: replacementCaGraph.evidence,
        stale: staleCaGraph.evidence },
    }, coordinator.privateKey);
    writeFileSync(process.env.TRUSTSPAN_RELOAD_DRILL_EVIDENCE, JSON.stringify({ verification, evidence }, null, 2) + '\n');
  }
  if (process.env.TRUSTSPAN_PROCESS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_PROCESS_EVIDENCE, JSON.stringify({
    scope: 'Loopback Linux Node.js mTLS application with manual verifier bundle reload and a private runtime socket',
    verification, awaitingLoad, awaitingUse, ready,
  }, null, 2) + '\n');
  if (process.env.TRUSTSPAN_CONSUMER_IMPACT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_CONSUMER_IMPACT_EVIDENCE, JSON.stringify({
    scope: 'Live loopback checkout verifier and a declared settlement partner without a runtime source',
    verification, before: beforeImpact.evidence, after: afterImpact.evidence,
  }, null, 2) + '\n');
  if (process.env.TRUSTSPAN_BUNDLE_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_BUNDLE_EVIDENCE, JSON.stringify({
    scope: 'Loopback checkout verifier with two CA certificates per bundle, plus a declared external settlement partner',
    verification, before: beforeCa.evidence, after: afterCa.evidence, replacement: replacementCa.evidence,
  }, null, 2) + '\n');
  console.log('Verified file delivery, manual TLS process reload, independent use, and unknown state when the collector is unavailable.');
} finally {
  for (const server of servers) await new Promise(resolve => server.close(resolve));
  database.close();
  rmSync(pemDirectory, { recursive: true, force: true });
}
