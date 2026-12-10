import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrollment } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { signConsumerEvidence } from '../src/trust-consumers.mjs';
import { signDecision } from '../src/trust-decisions.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { TrustGraph, signGraphSnapshot, traverseGraph, validateGraphSnapshot, graphSourceReceiptKind } from '../src/trust-graph.mjs';
import { approveGraphAdapterReview, verifyGraphAdapterReview, verifyGraphSourceIngestion, verifyGraphSourceLifecycle,
  verifyGraphSourceRecovery } from '../src/trust-graph-source-review.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustTopology } from '../src/trust-topology.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
  publicKeyEncoding: { format: 'pem', type: 'spki' } });
const collector = fileURLToPath(new URL('../src/trust-graph-collector.mjs', import.meta.url));
const example = fileURLToPath(new URL('../fixtures/graph-source.v1.json', import.meta.url));
const referenceSigner = fileURLToPath(new URL('../fixtures/sign-graph-source.mjs', import.meta.url));
const sample = JSON.parse(readFileSync(example, 'utf8'));
assert.deepEqual(JSON.parse(execFileSync(process.execPath, [collector, '--check', example], { encoding: 'utf8' })),
  { schemaVersion: 1, kind: 'trust-graph-source', source: 'mesh-east', coverage: 'complete', relationships: 1 });
assert.throws(() => validateGraphSnapshot({ ...sample, observedAt: '2026-02-30T12:00:00.000Z' }), /Invalid graph coverage or timestamp/);
assert.throws(() => validateGraphSnapshot({ ...sample, coverage: 'unavailable' }), /cannot attest to dependencies/);
assert.throws(() => validateGraphSnapshot({ ...sample, edges: [sample.edges[0], sample.edges[0]] }), /repeats a trust relationship/);
const [coordinator, observer, runtime, federation, inventory, approver] = Array.from({ length: 6 }, key);
assert.throws(() => signGraphSnapshot({ ...sample, schemaVersion: 2 }, runtime.privateKey), /Unsupported graph source schema version/);
assert.deepEqual(openSignedEnvelope(signGraphSnapshot(sample, runtime.privateKey), 'trust-graph-source',
  [createPublicKey(runtime.publicKey)]).payload, sample);
const target = 'east-graph';
const manifest = { schemaVersion: 1, targetId: target, environment: 'isolated-east', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('graph fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256, maxObservationAgeSeconds: 180,
  maxApprovalAgeSeconds: 180, approvalKeys: [approver.publicKey],
  evidenceKeys: [observer, runtime, federation, inventory].map(pair => pair.publicKey),
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, new Map([[target, scope]]));
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const graph = new TrustGraph(trust, topology);
trust.graph = graph;
const start = Date.now() - 190_000;
const at = offset => new Date(start + offset).toISOString();
const owner = { id: 'ops', name: 'Checkout support' };
const entry = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout', owner, support: owner } };
const browser = { id: 'entry:checkout', name: 'Checkout client' };
const path = { id: hash({ from: browser.id, to: entry.id }), from: browser, to: entry, sources: ['configured-entry'], lastSeen: null };
const returns = { id: 'returns-service', name: 'Returns service', ci: { id: 'returns', owner, support: owner } };
const returnsEntry = { id: 'entry:returns', name: 'Returns client' };
const returnsPath = { id: hash({ from: returnsEntry.id, to: returns.id }), from: returnsEntry, to: returns, sources: ['configured-entry'], lastSeen: null };
const discover = () => ({ workflows: [{ id: 'checkout', name: 'Checkout', entry, edges: [path] },
  { id: 'returns', name: 'Returns', entry: returns, edges: [returnsPath] }], unmatched: [] });
const emptyKey = hash('A public key before any workflows are confirmed');
const emptySearch = graph.report(target, null, { scope: 'target', direction: 'consumers', action: 'revoke', tlsServerKeySha256: emptyKey }, start);
const emptyReview = verifyTrustExport(emptySearch.evidence, 'trust-target-graph-impact', scope);
assert.equal(emptyReview.scanned, 0);
assert.equal(emptyReview.matched, 0);
assert.equal(emptyReview.subject.ref, emptyKey);
trust.discover(target, discover(), start);
const workflow = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
  successCriterion: 'Authorize and settle a payment', maxAgeSeconds: 180 }, start);
const policy = hash('graph candidate policy');
trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy }, start);
const load = () => graph.view(target, workflow.id, start + 10);
const endpoint = (kind, ref, name) => ({ kind, ref, name });
const edge = (from, to, relation) => ({ from, to, relation });
const gateway = endpoint('service', entry.id, entry.name);
const queue = endpoint('queue', 'settlement-jobs', 'Settlement queue');
const worker = endpoint('workload', 'settlement-worker', 'Settlement worker');
const identity = endpoint('service-account', 'payment-settlement', 'Settlement service account');
const client = endpoint('partner', 'partner-settlement', 'Settlement partner');
const issuer = endpoint('issuer', 'partner-federation', 'Partner federation issuer');
const signingKey = endpoint('credential', hash('federation signing key'), 'Federation signing key');
const replacement = endpoint('credential', hash('replacement signing key'), 'Replacement signing key');
const declaredReplacement = endpoint('credential', hash('declared signing key'), 'Declared signing key');
const artifact = endpoint('artifact', hash('settlement verifier artifact'), 'Settlement verifier artifact');
const rules = [['mesh-east', 'runtime', runtime, 60], ['verifier-east', 'runtime', federation, 180], ['deploy-manifest', 'configuration', inventory, 180]]
  .map(([id, kind, signer, maxAgeSeconds]) => ({ id, kind, signer: evidenceKeyId(signer.publicKey), maxAgeSeconds }));
const declarations = [edge(queue, client, 'publishes-to'), edge(client, issuer, 'federates-with'), edge(issuer, declaredReplacement, 'alternative')];
const second = trust.confirm(target, 'returns', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [returnsPath.id],
  successCriterion: 'Accept the return request', maxAgeSeconds: 180 }, start);
graph.configure(target, second.id, 'operator', { version: second.version, revision: null, sources: [],
  declared: [edge(endpoint('service', returns.id, returns.name), signingKey, 'trusts')] }, start);
let configuration = graph.configure(target, workflow.id, 'operator', { version: workflow.version, revision: null, sources: rules, declared: declarations }, start);
const observation = { schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256, workflow: workflow.id,
  version: workflow.version, path: path.id, policy, lane: 'live', observedAt: at(3), identitySha256: hash('old TLS'),
  trust: 'accepted', operation: 'passed', detail: 'Checkout completed', transport: { protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519', publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null,
    signatureOid: '1.2.840.113549.1.1.11' } };
assert.throws(() => trust.observe(target, workflow.id, seal(observation, runtime.privateKey), start + 3), /A graph source cannot sign/);
trust.observe(target, workflow.id, seal(observation, observer.privateKey), start + 3);
const sourceEvent = (source, edges, offset, coverage = 'complete') => ({
  targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version,
  enrollment: configuration.sources.find(rule => rule.id === source).enrollment, source, coverage, observedAt: at(offset), edges,
});
const mesh = [edge(gateway, queue, 'publishes-to'), edge(queue, worker, 'calls'), edge(worker, identity, 'acts-as'),
  edge(worker, queue, 'reads-from')];
const federated = [edge(identity, issuer, 'federates-with'), edge(issuer, signingKey, 'trusts'), edge(issuer, replacement, 'alternative')];
const send = (event, key, offset) => graph.observe(target, workflow.id, signGraphSnapshot(event, key.privateKey), start + offset);
const refreshMesh = (edges, offset, coverage) => {
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-graph-collector-'));
  const signingKeyFile = join(directory, 'collector-key.pem');
  const config = join(directory, 'collector.json');
  try {
    writeFileSync(signingKeyFile, runtime.privateKey, { mode: 0o600 });
    writeFileSync(config, JSON.stringify({ signingKeyFile, snapshot: sourceEvent('mesh-east', edges, offset, coverage) }), { mode: 0o600 });
    const document = JSON.parse(execFileSync(process.execPath, [collector, config], { encoding: 'utf8' }));
    return graph.observe(target, workflow.id, document, start + offset);
  } finally {
    rmSync(signingKeyFile, { force: true });
    rmSync(config, { force: true });
    rmdirSync(directory);
  }
};
assert.throws(() => send(sourceEvent('mesh-east', mesh, 4), federation, 4), /enrolled source or signer/);
assert.equal(refreshMesh(mesh, 4).applied, true);
assert.equal(send(sourceEvent('mesh-east', mesh, 4), runtime, 5).applied, false);
assert.throws(() => send(sourceEvent('mesh-east', [], 4), runtime, 5), /Conflicting graph source/);
send(sourceEvent('verifier-east', federated, 5), federation, 5);
send(sourceEvent('deploy-manifest', [edge(worker, artifact, 'runs'), mesh[0]], 6), inventory, 6);
const active = load();
assert.equal(active.edges.find(edge => edge.relation === 'publishes-to' && edge.sources.length === 2).sources.length, 2);
const entryNode = value => active.nodes.find(item => item.kind === value.kind && item.ref === value.ref);
const algorithmQueries = ['server-public-key:rsa:2048', 'certificate-signature:1.2.840.113549.1.1.11', 'key-establishment:X25519']
  .map(ref => {
    const subject = entryNode({ kind: 'algorithm', ref });
    const query = graph.report(target, workflow.id, { revision: active.revision, subject: subject.id,
      direction: 'consumers', action: 'change-policy' }, start + 10);
    assert.equal(query.subject.ref, ref);
    const verified = verifyTrustExport(query.evidence, 'trust-graph-impact', scope, new Map(), start + 10);
    assert.equal(verified.workflowDependency.confidence, 'confirmed');
    assert.deepEqual(verified.tlsAlgorithmGaps, []);
    return query.evidence;
  });
const search = { revision: active.revision, subject: entryNode(signingKey).id, direction: 'consumers', action: 'revoke' };
const study = graph.report(target, workflow.id, search, start + 10);
const forward = graph.report(target, workflow.id, { ...search, subject: active.root, direction: 'dependencies' }, start + 10);
assert.deepEqual(study.matches.find(match => match.node.id === active.root).route.length, 6);
assert.equal(study.rootAffected, true);
assert.equal(study.matches.find(match => match.node.id === active.root).confidence, 'confirmed');
assert.equal(study.matches.find(match => match.node.ref === client.ref).confidence, 'unknown');
assert.equal(study.alternatives[0].alternative.ref, replacement.ref);
assert.ok(study.gaps.some(item => item.reason === 'External dependencies are unverified'));
const verifiedStudy = verifyTrustExport(study.evidence, 'trust-graph-impact', scope, new Map(), start + 10);
assert.equal(verifiedStudy.rootAffected, true);
assert.deepEqual(verifiedStudy.matchesByConfidence, { confirmed: study.matches.filter(match => match.confidence === 'confirmed').length,
  potential: study.matches.filter(match => match.confidence === 'potential').length,
  unknown: study.matches.filter(match => match.confidence === 'unknown').length });
assert.ok(verifiedStudy.matchesByConfidence.unknown > 0);
assert.deepEqual(verifiedStudy.workflowDependency, { workflow: 'checkout', confidence: 'confirmed', owner,
  route: study.matches.find(match => match.node.id === active.root).route });
const [alternative] = verifiedStudy.observedAlternatives;
assert.equal(verifiedStudy.observedAlternatives.length, 1, 'An operator declaration is not runtime alternative evidence');
assert.equal(alternative.alternative.ref, replacement.ref);
assert.equal(alternative.consumer.ref, issuer.ref);
assert.deepEqual(alternative.owner, owner);
assert.equal(alternative.ownerSource, 'workflow');
assert.equal(alternative.consumerConfidence, 'confirmed');
assert.deepEqual(alternative.consumerRoute, study.matches.find(match => match.node.ref === issuer.ref).route);
const alternativeEdge = active.edges.find(edge => edge.id === alternative.edge);
assert.equal(alternativeEdge.relation, 'alternative');
assert.deepEqual(alternative.observations, [{ source: 'verifier-east', sourceKind: 'runtime', observedAt: at(5),
  evidenceSha256: alternativeEdge.sources[0].reference }]);
assert.deepEqual(verifiedStudy.queryMeasurement, study.queryMeasurement);
assert.equal(verifiedStudy.queryMeasurement.includedNodes, active.nodes.length);
assert.equal(verifiedStudy.queryMeasurement.includedEdges, active.edges.length);
assert.equal(verifiedStudy.queryMeasurement.sourceObservations, 3);
assert.equal(verifiedStudy.queryMeasurement.oldestSourceObservationMs, 6);
const targetStudy = graph.report(target, workflow.id, { ...search, scope: 'target' }, start + 10);
assert.deepEqual(targetStudy.workflows.map(item => [item.workflow, item.matches.find(match => match.node.ref === 'entry:' + item.workflow).confidence]),
  [['checkout', 'confirmed'], ['returns', 'potential']]);
const verifiedTarget = verifyTrustExport(targetStudy.evidence, 'trust-target-graph-impact', scope, new Map(), start + 10);
assert.equal(verifiedTarget.affectedWorkflows, 2);
assert.deepEqual(verifiedTarget.workflowDependencies.map(({ workflow, confidence, owner }) => [workflow, confidence, owner.id]),
  [['checkout', 'confirmed', 'ops'], ['returns', 'potential', 'ops']]);
assert.deepEqual(verifiedTarget.observedAlternatives, [{ workflow: 'checkout', revision: verifiedStudy.revision, ...alternative }]);
assert.deepEqual(verifiedTarget.queryMeasurement, targetStudy.queryMeasurement);
assert.equal(verifiedTarget.queryMeasurement.scannedWorkflows, 2);
assert.equal(verifiedTarget.queryMeasurement.includedEdges, targetStudy.workflows.reduce((count, workflow) => count + workflow.edges.length, 0));
const tamperedMeasurement = openSignedEnvelope(study.evidence, 'trust-graph-impact', [scope.coordinator]).payload;
tamperedMeasurement.queryMeasurement.includedNodes++;
assert.throws(() => verifyTrustExport(seal(tamperedMeasurement, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), start + 10),
  /Query measurement differs from the signed graph scope/);
const artifactStudy = graph.report(target, workflow.id, { ...search, subject: entryNode(artifact).id, action: 'rotate' }, start + 10);
assert.equal(artifactStudy.matches.find(match => match.node.id === active.root).confidence, 'potential');
const altered = openSignedEnvelope(study.evidence, 'trust-graph-impact', [scope.coordinator]).payload;
delete altered.graph.documents[altered.graph.edges.find(item => item.sources.some(source => source.name === 'mesh-east')).sources[0].reference];
assert.throws(() => verifyTrustExport(seal(altered, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), start + 10),
  /evidence document is missing/);
const omittedAlternative = openSignedEnvelope(study.evidence, 'trust-graph-impact', [scope.coordinator]).payload;
omittedAlternative.result.alternatives.length = 0;
assert.throws(() => verifyTrustExport(seal(omittedAlternative, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), start + 10),
  /Graph traversal differs/);
assert.throws(() => graph.configure(target, workflow.id, 'operator', { version: workflow.version, revision: null, sources: [], declared: [] }, start + 11),
  /changed; reload/);
configuration = graph.configure(target, workflow.id, 'operator', { version: workflow.version, revision: configuration.revision,
  sources: rules, declared: [...declarations, edge(worker, issuer, 'trusts')] }, start + 11);
assert.ok(graph.view(target, workflow.id, start + 11).sources.every(source => source.status === 'current'));
send(sourceEvent('deploy-manifest', [], 12), inventory, 12);
const reviewAt = offset => graph.report(target, workflow.id, {
  ...search, revision: graph.view(target, workflow.id, start + offset).revision,
}, start + offset);
const refreshed = graph.view(target, workflow.id, start + 13);
const afterRefresh = reviewAt(13);
assert.equal(refreshed.nodes.some(node => node.ref === artifact.ref), false);
assert.ok(refreshed.edges.some(edge => edge.relation === 'publishes-to' &&
  edge.sources.some(source => source.name === 'mesh-east' && source.status === 'observed')));
assert.equal(send(sourceEvent('mesh-east', [], 2), runtime, 13).applied, false);
assert.equal(refreshMesh([], 14, 'partial').applied, true);
trust.discover(target, discover(), start + 15);
const partial = graph.view(target, workflow.id, start + 16);
assert.throws(() => graph.report(target, workflow.id, search, start + 16), /graph changed/);
const after = graph.report(target, workflow.id, { ...search, revision: partial.revision }, start + 16);
assert.equal(after.matches.find(match => match.node.id === partial.root).confidence, 'unknown');
assert.equal(after.matches.find(match => match.node.ref === identity.ref).confidence, 'confirmed');
assert.equal(verifyTrustExport(after.evidence, 'trust-graph-impact', scope, new Map(), start + 16).rootAffected, true);
send(sourceEvent('mesh-east', mesh, 17), runtime, 17);
assert.equal(graph.view(target, workflow.id, start + 60_018).sources.find(source => source.id === 'mesh-east').status, 'stale');
const limitedDiscovery = discover();
limitedDiscovery.traceCoverage = { status: 'unknown', reason: 'empty' };
limitedDiscovery.workflows[0].edges = [{ ...path, sources: [...path.sources, 'trace'], lastSeen: at(17) }];
trust.discover(target, limitedDiscovery, start + 18);
const limited = graph.view(target, workflow.id, start + 19);
const trace = limited.edges.flatMap(item => item.sources).find(source => source.kind === 'trace');
assert.equal(trace.status, 'unknown', 'An earlier trace within its freshness window cannot resolve incomplete discovery');
const limitedReport = graph.report(target, workflow.id, { ...search, revision: limited.revision }, start + 19);
assert.ok(limitedReport.gaps.some(item => item.node === limited.root && item.source === 'dynatrace-traces'));
assert.equal(verifyTrustExport(limitedReport.evidence, 'trust-graph-impact', scope, new Map(), start + 19).rootAffected, true);
const stale = reviewAt(60_018);
assert.equal(stale.matches.find(match => match.node.id === active.root).confidence, 'unknown');
const staleSummary = verifyTrustExport(stale.evidence, 'trust-graph-impact', scope, new Map(), start + 60_018);
assert.equal(staleSummary.workflowDependency.confidence, 'unknown');
let ingestionReceipts;
let ingestionBundles;
let submittedRecovery;
let adapterEnvelopeEvidence;
const adapterDirectory = mkdtempSync(join(tmpdir(), 'trustspan-graph-adapter-'));
try {
  const signingKeyFile = join(adapterDirectory, 'adapter-key.pem');
  const snapshotFile = join(adapterDirectory, 'snapshot.json');
  writeFileSync(signingKeyFile, runtime.privateKey, { mode: 0o600 });
  const snapshot = { ...sourceEvent('mesh-east', mesh, 60_020), schemaVersion: 1, kind: 'trust-graph-source' };
  const signSnapshot = payload => {
    writeFileSync(snapshotFile, JSON.stringify(payload, null, 2) + '\n');
    return JSON.parse(execFileSync(process.execPath, [referenceSigner, snapshotFile, signingKeyFile], { encoding: 'utf8' }));
  };
  assert.throws(() => graph.observe(target, workflow.id, signSnapshot({ ...snapshot, enrollment: hash('old enrollment') }),
    start + 60_020), /enrollment|enrolled/);
  const current = signSnapshot(snapshot);
  adapterEnvelopeEvidence = { snapshot, document: current };
  const partialSnapshot = { ...snapshot, coverage: 'partial' };
  const unavailableSnapshot = { ...snapshot, coverage: 'unavailable', edges: [] };
  const wireCheck = fileURLToPath(new URL('../src/trust-graph-source-review.mjs', import.meta.url));
  const expectedFile = join(adapterDirectory, 'expected.json');
  const envelopeFile = join(adapterDirectory, 'signed.json');
  const publicKeyFile = join(adapterDirectory, 'adapter-public.pem');
  writeFileSync(publicKeyFile, runtime.publicKey);
  const verifyWire = () => execFileSync(process.execPath, [wireCheck, '--verify-envelope', expectedFile, envelopeFile, publicKeyFile],
    { encoding: 'utf8', stdio: 'pipe' });
  for (const [expected, envelope] of [[snapshot, current], [partialSnapshot, signSnapshot(partialSnapshot)],
    [unavailableSnapshot, signSnapshot(unavailableSnapshot)]]) {
    writeFileSync(expectedFile, JSON.stringify(expected));
    writeFileSync(envelopeFile, JSON.stringify(envelope));
    assert.deepEqual(JSON.parse(verifyWire()), { schemaVersion: 1, source: expected.source, signer: evidenceKeyId(runtime.publicKey),
      coverage: expected.coverage, relationships: expected.edges.length, snapshotSha256: hash(envelope) });
  }
  writeFileSync(expectedFile, JSON.stringify(snapshot));
  assert.throws(verifyWire, error => error.status === 2 && /differs from the expected input/.test(error.stderr));
  writeFileSync(envelopeFile, JSON.stringify(current));
  writeFileSync(publicKeyFile, observer.publicKey);
  assert.throws(verifyWire, error => error.status === 2 && /Untrusted signer/.test(error.stderr));
  submittedRecovery = current;
  const older = signSnapshot({ ...snapshot, observedAt: at(60_019), coverage: 'unavailable', edges: [] });
  const submitted = [current, current, older];
  const results = submitted.map((document, index) => graph.observe(target, workflow.id, document, start + 60_020 + index));
  assert.deepEqual(results.map(({ applied, disposition }) => [applied, disposition]),
    [[true, 'applied'], [false, 'duplicate'], [false, 'older']]);
  ingestionReceipts = results.map(result => result.receipt);
  ingestionBundles = results.map((result, index) => ({ ...result, submission: submitted[index] }));
  for (const [index, receipt] of ingestionReceipts.entries()) {
    const verified = verifyGraphSourceIngestion(ingestionBundles[index], scope);
    assert.equal(verified.receiptSha256, hash(receipt));
    assert.equal(verified.signer, evidenceKeyId(runtime.publicKey));
    assert.equal(verified.snapshotSha256, hash(submitted[index]));
    assert.equal(verified.currentSnapshotSha256, hash(current));
    assert.equal(verified.currentObservedAt, snapshot.observedAt);
  }
  const valid = verifyTrustExport(ingestionReceipts.at(-1), graphSourceReceiptKind, scope);
  assert.throws(() => verifyTrustExport(seal({ ...valid, disposition: 'applied' }, coordinator.privateKey), graphSourceReceiptKind, scope));
  assert.throws(() => verifyTrustExport(seal({ ...valid, targetSha256: hash('another target') }, coordinator.privateKey),
    graphSourceReceiptKind, scope));
} finally {
  rmSync(adapterDirectory, { recursive: true, force: true });
}
const restored = reviewAt(60_023);
assert.equal(restored.matches.find(match => match.node.id === active.root).confidence, 'confirmed');
const alternativeDeadline = 5 + 180_000;
const atLastCurrent = verifyTrustExport(reviewAt(alternativeDeadline - 1).evidence, 'trust-graph-impact', scope, new Map(),
  start + alternativeDeadline - 1);
assert.equal(atLastCurrent.observedAlternatives[0].alternative.ref, replacement.ref);
const afterAlternativeExpiry = reviewAt(alternativeDeadline);
const expiredAlternative = verifyTrustExport(afterAlternativeExpiry.evidence, 'trust-graph-impact', scope, new Map(), start + alternativeDeadline);
assert.deepEqual(expiredAlternative.observedAlternatives, []);
assert.ok(afterAlternativeExpiry.gaps.some(item => item.source === 'verifier-east' && item.reason === 'Graph source stale'));
const adapterCheckpoints = { baseline: limitedReport.evidence, expired: stale.evidence, restored: restored.evidence };
const ingestion = { receipt: ingestionReceipts[0], submission: submittedRecovery };
const adapterReview = verifyGraphSourceRecovery('mesh-east', { ...adapterCheckpoints, ingestion }, scope);
assert.deepEqual(verifyGraphSourceRecovery('mesh-east', { ...adapterCheckpoints, ingestion: ingestionBundles[0] }, scope), adapterReview);
assert.equal(adapterReview.sourceSigner, evidenceKeyId(runtime.publicKey));
assert.deepEqual(adapterReview.ingestion, { appliedAt: at(60_020), snapshotSha256: hash(submittedRecovery), receiptSha256: hash(ingestion.receipt) });
assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...adapterCheckpoints,
  ingestion: { ...ingestion, receipt: ingestionReceipts[1] } }, scope), /receipt that applied/);
const prematureReceipt = openSignedEnvelope(ingestion.receipt, graphSourceReceiptKind, [scope.coordinator]).payload;
const outsideRecovery = seal({ ...prematureReceipt, at: at(60_017) }, coordinator.privateKey);
assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...adapterCheckpoints,
  ingestion: { ...ingestion, receipt: outsideRecovery } }, scope), /outside the recovery checkpoints/);
const staleSource = openSignedEnvelope(stale.evidence, 'trust-graph-impact', [scope.coordinator]).payload.graph;
const priorSubmission = staleSource.documents[staleSource.evidenceSources.find(source => source.id === 'mesh-east').completeReceipt];
assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...adapterCheckpoints,
  ingestion: { ...ingestion, submission: priorSubmission } }, scope), /differs from its signed ingestion receipt/);
const entryRecovery = adapterReview.query.matches.find(match => match.ref === 'entry:checkout');
assert.deepEqual(entryRecovery.checkpoints.map(check => check.confidence), ['confirmed', 'unknown', 'confirmed']);
assert.equal(adapterReview.checkpoints[0].completeReceiptSha256, adapterReview.checkpoints[1].completeReceiptSha256);
assert.notEqual(adapterReview.checkpoints[1].completeReceiptSha256, adapterReview.checkpoints[2].completeReceiptSha256);
const unrelated = document => {
  const { payload } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
  const input = { ...payload.input, direction: 'dependencies' };
  return seal({ ...payload, input, result: traverseGraph(payload.graph, input) }, coordinator.privateKey);
};
assert.throws(() => verifyGraphSourceRecovery('mesh-east', {
  baseline: unrelated(limitedReport.evidence), expired: unrelated(stale.evidence), restored: unrelated(restored.evidence),
}, scope), /query must traverse a retained relationship/);
const [applied, duplicate, older] = ingestionBundles.map(({ receipt, submission }) => ({ receipt, submission }));
const lifecycle = { schemaVersion: 1, kind: 'graph-source-lifecycle', baseline: limitedReport.evidence, expired: stale.evidence,
  qualification: { schemaVersion: 1, kind: 'graph-source-qualification', evidenceClass: 'fixture', applied, duplicate, older, impact: restored.evidence } };
const lifecycleReview = verifyGraphSourceLifecycle(lifecycle, scope);
assert.deepEqual(lifecycleReview.recovery.query.matches, [entryRecovery]);
assert.equal(lifecycleReview.qualification.retainedSnapshotSha256, adapterReview.ingestion.snapshotSha256);
assert.throws(() => verifyGraphSourceLifecycle({ ...lifecycle, baseline: unrelated(lifecycle.baseline) }, scope),
  /Repeat the same graph query at every checkpoint/);
assert.throws(() => verifyGraphSourceLifecycle({ ...lifecycle, expired: restored.evidence }, scope),
  /Capture baseline, expiry, and refresh in order/);
const incompleteAt = start + 185_000;
const partialTlsObservedAt = new Date(incompleteAt - 5).toISOString();
const partialTlsProbe = seal({ ...observation, observedAt: partialTlsObservedAt,
  transport: { ...observation.transport, signatureOid: null, rsaBits: null, keyExchange: null } }, observer.privateKey);
trust.observe(target, workflow.id, partialTlsProbe, incompleteAt);
const beforeReceipt = graph.view(target, workflow.id, incompleteAt - 1);
assert.ok(!Object.hasOwn(beforeReceipt.workflowEvidenceReceiptTimes, hash(partialTlsProbe)));
const incomplete = graph.view(target, workflow.id, incompleteAt);
assert.equal(incomplete.workflowEvidenceReceiptTimes[hash(partialTlsProbe)], new Date(incompleteAt).toISOString());
const knownRsa = incomplete.nodes.find(node => node.ref === 'server-public-key:rsa');
const incompleteQuery = graph.report(target, workflow.id, { revision: incomplete.revision, subject: knownRsa.id,
  direction: 'consumers', action: 'change-policy', scope: 'target' }, incompleteAt);
const verifiedIncomplete = verifyTrustExport(incompleteQuery.evidence, 'trust-target-graph-impact', scope, new Map(), incompleteAt);
const [incompleteGap] = verifiedIncomplete.tlsAlgorithmGaps;
assert.equal(verifiedIncomplete.affectedWorkflows, 1);
assert.deepEqual(incompleteGap, { workflow: workflow.id, node: entryNode(gateway).id, source: 'TLS algorithms', path: path.id,
  vantage: null, evidenceSha256: hash(partialTlsProbe), reason: 'Unknown TLS key establishment, certificate signature algorithm, RSA modulus size' });
assert.deepEqual(incompleteQuery.workflows[0].gaps.find(item => item.source === 'TLS algorithms'), incomplete.tlsAlgorithmGaps[0]);
assert.ok(!incomplete.nodes.some(node => ['server-public-key:rsa:2048', 'key-establishment:X25519'].includes(node.ref)));
function editGraphQuery(document, edit) {
  const { payload } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
  edit(payload.graph);
  const { revision, at, name, configuration, evidenceSources, documents, ...projection } = payload.graph;
  payload.input.revision = payload.graph.revision = hash(projection);
  payload.result = traverseGraph(payload.graph, payload.input);
  delete payload.queryMeasurement;
  return seal(payload, coordinator.privateKey);
}
const partialTlsQuery = graph.report(target, workflow.id, { revision: incomplete.revision, subject: knownRsa.id,
  direction: 'consumers', action: 'change-policy' }, incompleteAt);
const lateReceipt = editGraphQuery(partialTlsQuery.evidence, edited => {
  edited.workflowEvidenceReceiptTimes[hash(partialTlsProbe)] = new Date(incompleteAt + 1).toISOString();
});
assert.throws(() => verifyTrustExport(lateReceipt, 'trust-graph-impact', scope, new Map(), incompleteAt),
  /Workflow evidence receipt is outside the graph cutoff/);
const omittedReceipt = editGraphQuery(partialTlsQuery.evidence, edited => {
  delete edited.workflowEvidenceReceiptTimes[hash(partialTlsProbe)];
});
assert.throws(() => verifyTrustExport(omittedReceipt, 'trust-graph-impact', scope, new Map(), incompleteAt),
  /Graph omitted workflow evidence receipt timing/);
const changeReceipt = db.prepare('UPDATE trust_checks SET received_at=? WHERE document=?');
assert.equal(changeReceipt.run(null, JSON.stringify(partialTlsProbe)).changes, 1);
const legacy = graph.view(target, workflow.id, incompleteAt);
assert.equal(legacy.workflowEvidenceReceiptTimes[hash(partialTlsProbe)], null);
const legacyImpact = graph.report(target, workflow.id, { revision: legacy.revision, subject: knownRsa.id,
  direction: 'consumers', action: 'change-policy', scope: 'target' }, incompleteAt);
const legacyReview = verifyTrustExport(legacyImpact.evidence, 'trust-target-graph-impact', scope, new Map(), incompleteAt);
assert.equal(legacyReview.workflowDependencies[0].confidence, 'unknown');
assert.equal(legacyReview.probeReceiptTimingGaps[0].evidenceSha256, hash(partialTlsProbe));
assert.ok(legacyReview.coverageWorkflows[0].gaps.some(gap => gap.reason === 'Probe receipt time is Unknown'));
assert.equal(changeReceipt.run(new Date(incompleteAt).toISOString(), JSON.stringify(partialTlsProbe)).changes, 1);

const omittedGap = editGraphQuery(partialTlsQuery.evidence, edited => {
  edited.tlsAlgorithmGaps = [];
  edited.gaps = edited.gaps.filter(gap => gap.source !== 'TLS algorithms');
});
assert.throws(() => verifyTrustExport(omittedGap, 'trust-graph-impact', scope, new Map(), incompleteAt),
  /TLS algorithm gaps differ from signed client observations/);
const omittedPath = editGraphQuery(partialTlsQuery.evidence, edited => {
  const calls = edited.edges.find(item => item.relation === 'calls' && item.sources.some(source => source.reference === hash(partialTlsProbe)));
  calls.sources = calls.sources.filter(source => source.kind !== 'probe');
  edited.tlsAlgorithmGaps = [];
  edited.gaps = edited.gaps.filter(gap => gap.source !== 'TLS algorithms');
});
assert.throws(() => verifyTrustExport(omittedPath, 'trust-graph-impact', scope, new Map(), incompleteAt),
  /Graph omitted the path of a signed client observation/);
const omittedAlgorithm = editGraphQuery(algorithmQueries[0], edited => {
  const signature = edited.nodes.find(node => node.ref === 'certificate-signature:1.2.840.113549.1.1.11').id;
  edited.edges = edited.edges.filter(item => item.to !== signature);
  edited.nodes = edited.nodes.filter(node => node.id !== signature);
});
assert.throws(() => verifyTrustExport(omittedAlgorithm, 'trust-graph-impact', scope, new Map(), start + 10),
  /Graph omitted a signed TLS algorithm observation/);
const targetAt = start + 188_000;
const returnsEndpoint = { hostname: 'returns.example.test', port: 443, requestTargetSha256: hash('/returns') };
const returnsWithTls = trust.confirm(target, second.id, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [returnsPath.id], successCriterion: 'Accept the return request', maxAgeSeconds: 180,
  vantages: { [returnsPath.id]: [{ id: 'west-client', signer: evidenceKeyId(observer.publicKey), endpoint: returnsEndpoint }] } }, targetAt);
trust.monitor(target, second.id, 'operator', { version: returnsWithTls.version, policy }, targetAt);
const checkoutCa = hash('Checkout trust anchor');
const alternateCa = hash('Independent returns trust anchor');
trust.observe(target, workflow.id, seal({ ...observation, observedAt: at(188_000),
  endpoint: { hostname: 'checkout.example.test', port: 443 }, transport: { ...observation.transport, trustAnchorSha256: checkoutCa },
}, observer.privateKey), targetAt);
function targetRsa(at) {
  const graphView = graph.view(target, workflow.id, at);
  const rsa = graphView.nodes.find(node => node.ref === 'server-public-key:rsa:2048');
  return graph.report(target, workflow.id, { revision: graphView.revision, subject: rsa.id,
    direction: 'consumers', action: 'change-policy', scope: 'target' }, at);
}
function certificateImpact(ref, now, id = workflow.id, queryScope = 'target') {
  const view = graph.view(target, id, now);
  const certificate = view.nodes.find(node => node.kind === 'certificate' && node.ref === ref);
  return graph.report(target, id, { revision: view.revision, subject: certificate.id,
    direction: 'consumers', action: 'revoke', scope: queryScope }, now);
}
const missingTls = targetRsa(targetAt);
const verifyTargetTls = (report, now = Date.now()) => verifyTrustExport(report.evidence, 'trust-target-graph-impact', scope, new Map(), now);
const verifiedMissingTls = verifyTargetTls(missingTls);
assert.equal(verifiedMissingTls.scanned, 2);
assert.equal(verifiedMissingTls.matched, 1);
assert.equal(verifiedMissingTls.affectedWorkflows, 1);
assert.equal(verifiedMissingTls.queryMeasurement.includedWorkflows, 2);
const [unobservedReturns] = verifiedMissingTls.coverageWorkflows;
assert.equal(unobservedReturns.workflow, second.id);
assert.deepEqual(unobservedReturns.owner, owner);
assert.deepEqual(unobservedReturns.gaps, [{ node: hash({ kind: 'service', ref: returns.id }), path: returnsPath.id,
  vantage: 'west-client', at: null, evidenceSha256: null, reason: 'No current accepted TLS observation' }]);
assert.deepEqual(missingTls.coverageWorkflows[0].gaps, unobservedReturns.gaps);
const algorithmImpact = (algorithmRef, now) => graph.report(target, null,
  { algorithmRef, direction: 'consumers', action: 'change-policy', scope: 'target' }, now);
const hybridRef = 'key-establishment:X25519MLKEM768';
const exactMissingAlgorithm = algorithmImpact(hybridRef, targetAt);
const missingAlgorithm = verifyTargetTls(exactMissingAlgorithm);
assert.equal(missingAlgorithm.matched, 0);
assert.equal(missingAlgorithm.subject.ref, hybridRef.toLowerCase());
assert.deepEqual(missingAlgorithm.coverageWorkflows[0].gaps, [{ ...unobservedReturns.gaps[0], owner, ownerSource: 'path' }]);
for (const invalid of ['ssh-key-establishment:two:parts', 'certificate-signature:bad.oid', 'server-public-key:rsa:0',
  'server-public-key:rsa:99999999', 'key-establishment:']) {
  assert.throws(() => algorithmImpact(invalid, targetAt), /supported algorithm reference/);
}
const missingCa = certificateImpact(checkoutCa, targetAt);
const missingCaReview = verifyTargetTls(missingCa);
assert.equal(missingCaReview.matched, 1);
assert.equal(missingCaReview.affectedWorkflows, 1);
const missingCertificate = role => ({ ...unobservedReturns, gaps: [{ ...unobservedReturns.gaps[0], owner, ownerSource: 'path',
  certificateRole: role }] });
const anchorRole = 'trust-anchor';
const leafRole = 'tls-server-certificate';
assert.deepEqual(missingCaReview.coverageWorkflows, [missingCertificate(anchorRole)]);
assert.deepEqual(missingCa.coverageWorkflows[0].gaps, missingCertificate(anchorRole).gaps);
const checkoutLeaf = observation.identitySha256;
const missingLeaf = certificateImpact(checkoutLeaf, targetAt);
const missingLeafReview = verifyTargetTls(missingLeaf);
assert.equal(missingLeafReview.affectedWorkflows, 1);
assert.deepEqual(missingLeafReview.coverageWorkflows, [missingCertificate(leafRole)]);
assert.deepEqual(missingLeaf.coverageWorkflows[0].gaps, missingCertificate(leafRole).gaps);
const oldCaPayload = openSignedEnvelope(missingCa.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
delete oldCaPayload.tlsCertificateRoles;
const { certificateRole, ...previousCaGap } = missingCertificate(anchorRole).gaps[0];
assert.equal(certificateRole, anchorRole);
assert.deepEqual(verifyTargetTls({ evidence: seal(oldCaPayload, coordinator.privateKey) }).coverageWorkflows,
  [{ ...unobservedReturns, gaps: [previousCaGap] }]);
delete oldCaPayload.includeTlsCertificateCoverage;
assert.deepEqual(verifyTargetTls({ evidence: seal(oldCaPayload, coordinator.privateKey) }).coverageWorkflows, [unobservedReturns]);
const removedCaCoverage = openSignedEnvelope(missingCa.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
removedCaCoverage.coverageRecords = [];
assert.throws(() => verifyTrustExport(seal(removedCaCoverage, coordinator.privateKey), 'trust-target-graph-impact', scope),
  /Query measurement differs from the signed graph scope/);
const coverageRemoved = openSignedEnvelope(missingTls.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
coverageRemoved.coverageRecords = [];
assert.throws(() => verifyTrustExport(seal(coverageRemoved, coordinator.privateKey), 'trust-target-graph-impact', scope),
  /Query measurement differs from the signed graph scope/);
const returnsProbe = { ...observation, workflow: second.id, version: returnsWithTls.version, path: returnsPath.id,
  identitySha256: hash('Different returns leaf'), vantage: 'west-client', endpoint: returnsEndpoint };
const returnsPartial = seal({ ...returnsProbe, observedAt: at(188_001), transport: { ...returnsProbe.transport, rsaBits: null } },
  observer.privateKey);
trust.observe(target, second.id, returnsPartial, targetAt + 1);
const unknownRsaSize = targetRsa(targetAt + 1);
assert.deepEqual(verifyTargetTls(unknownRsaSize).coverageWorkflows[0].gaps, [{ ...unobservedReturns.gaps[0],
  at: at(188_001), evidenceSha256: hash(returnsPartial), reason: 'The signed probe did not identify the selected TLS algorithm' }]);
trust.observe(target, second.id, seal({ ...returnsProbe, observedAt: at(188_002), transport: { ...returnsProbe.transport, rsaBits: 4096 } },
  observer.privateKey), targetAt + 2);
const observedDifferentTls = targetRsa(targetAt + 2);
assert.deepEqual(verifyTargetTls(observedDifferentTls).coverageWorkflows, []);
assert.equal(verifyTargetTls(observedDifferentTls).affectedWorkflows, 1);
const exactAbsentAlgorithm = algorithmImpact(hybridRef, targetAt + 2);
const absentAlgorithm = verifyTargetTls(exactAbsentAlgorithm);
assert.equal(absentAlgorithm.matched, 0);
assert.equal(absentAlgorithm.scanned, 2);
assert.equal(absentAlgorithm.truncated, false);
assert.deepEqual(absentAlgorithm.coverageWorkflows, []);
const exactRsaFamily = algorithmImpact('SERVER-PUBLIC-KEY:RSA', targetAt + 2);
const familyImpact = verifyTargetTls(exactRsaFamily);
assert.equal(familyImpact.affectedWorkflows, 2);
assert.deepEqual(familyImpact.coverageWorkflows, []);
const exactRsa2048 = algorithmImpact('server-public-key:rsa:2048', targetAt + 2);
assert.equal(verifyTargetTls(exactRsa2048).affectedWorkflows, 1);
const forgedAlgorithmNonmatch = openSignedEnvelope(exactAbsentAlgorithm.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
forgedAlgorithmNonmatch.input.algorithmRef = 'KEY-ESTABLISHMENT:X25519';
assert.throws(() => verifyTargetTls({ evidence: seal(forgedAlgorithmNonmatch, coordinator.privateKey) }), /classified as a nonmatch/);
const differentLeaf = certificateImpact(checkoutLeaf, targetAt + 2);
assert.deepEqual(verifyTargetTls(differentLeaf).coverageWorkflows, []);
assert.equal(verifyTargetTls(differentLeaf).affectedWorkflows, 1);
const expiredLeaf = certificateImpact(checkoutLeaf, targetAt + 180_003);
const staleLeafObserver = verifyTargetTls(expiredLeaf, targetAt + 180_003).coverageWorkflows.find(row => row.workflow === second.id).gaps[0];
assert.equal(staleLeafObserver.reason, 'No current accepted TLS observation');
assert.equal(staleLeafObserver.at, at(188_002));
const unknownCa = certificateImpact(checkoutCa, targetAt + 2);
const [unattributedReturns] = verifyTargetTls(unknownCa).coverageWorkflows;
assert.equal(unattributedReturns.workflow, second.id);
assert.equal(unattributedReturns.gaps[0].reason, 'The signed probe did not identify the TLS trust anchor');
assert.equal(unattributedReturns.gaps[0].at, at(188_002));
const returnedCa = (ca, offset) => trust.observe(target, second.id, seal({ ...returnsProbe,
  observedAt: at(offset), transport: { ...returnsProbe.transport, trustAnchorSha256: ca },
}, observer.privateKey), start + offset);
returnedCa(alternateCa, 188_003);
const differentCa = certificateImpact(checkoutCa, targetAt + 3);
assert.deepEqual(verifyTargetTls(differentCa).coverageWorkflows, []);
const expiredCa = certificateImpact(checkoutCa, targetAt + 180_004);
const expiredReturns = verifyTargetTls(expiredCa, targetAt + 180_004).coverageWorkflows.find(item => item.workflow === second.id);
assert.equal(expiredReturns.gaps[0].reason, 'No current accepted TLS observation');
assert.equal(expiredReturns.gaps[0].at, at(188_003));
returnedCa(checkoutCa, 188_004);
const matchingCa = certificateImpact(checkoutCa, targetAt + 4);
assert.deepEqual(verifyTargetTls(matchingCa).coverageWorkflows, []);
assert.equal(verifyTargetTls(matchingCa).affectedWorkflows, 2);
const matchingLeafProbe = seal({ ...returnsProbe, observedAt: at(188_005), identitySha256: checkoutLeaf }, observer.privateKey);
trust.observe(target, second.id, matchingLeafProbe, targetAt + 5);
assert.equal(changeReceipt.run(null, JSON.stringify(matchingLeafProbe)).changes, 1);
const unknownLeafReceipt = certificateImpact(checkoutLeaf, targetAt + 5);
const unknownLeafGap = verifyTargetTls(unknownLeafReceipt).coverageWorkflows[0].gaps[0];
assert.equal(unknownLeafGap.reason, 'Probe receipt time is Unknown');
assert.equal(unknownLeafGap.evidenceSha256, hash(matchingLeafProbe));
assert.equal(unknownLeafGap.vantage, 'west-client');
assert.deepEqual(unknownLeafGap.owner, owner);
assert.equal(changeReceipt.run(at(188_005), JSON.stringify(matchingLeafProbe)).changes, 1);
const matchingLeaf = certificateImpact(checkoutLeaf, targetAt + 5);
assert.equal(verifyTargetTls(matchingLeaf).affectedWorkflows, 2);
assert.deepEqual(verifyTargetTls(matchingLeaf).coverageWorkflows, []);
const returnsDirectory = { hostname: 'directory.returns.example.test', port: 3269, operation: 'ldaps-root-dse' };
const directoryEnrollment = trust.confirm(target, second.id, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [returnsPath.id], successCriterion: 'Read the directory root DSE', maxAgeSeconds: 180,
  vantages: { [returnsPath.id]: [{ id: 'west-client', signer: evidenceKeyId(observer.publicKey), endpoint: returnsDirectory }] },
}, targetAt + 6);
trust.monitor(target, second.id, 'operator', { version: directoryEnrollment.version, policy }, targetAt + 6);
const missingLdapsCa = certificateImpact(checkoutCa, targetAt + 6);
const missingLdapsLeaf = certificateImpact(checkoutLeaf, targetAt + 6);
assert.deepEqual(verifyTargetTls(missingLdapsCa).coverageWorkflows[0].gaps, missingCertificate(anchorRole).gaps);
assert.deepEqual(verifyTargetTls(missingLdapsLeaf).coverageWorkflows[0].gaps, missingCertificate(leafRole).gaps);
const certificateQuery = certificateSha256 => ({ certificateSha256, scope: 'target', direction: 'consumers', action: 'revoke' });
const exactCertificate = (digest, now) => graph.report(target, null, certificateQuery(digest), now);
const exactLdaps = exactCertificate(checkoutCa, targetAt + 6);
const ldapsFingerprintReview = verifyTargetTls(exactLdaps);
assert.equal(ldapsFingerprintReview.affectedWorkflows, 1);
assert.equal(ldapsFingerprintReview.subject.ref, checkoutCa);
assert.deepEqual(ldapsFingerprintReview.coverageWorkflows[0].gaps,
  [missingCertificate(anchorRole).gaps[0], missingCertificate(leafRole).gaps[0]]);

const returnsProcessorOwner = { id: 'returns-processor', name: 'Returns processor support' };
const returnsProcessor = { id: 'returns-processor', name: 'Returns processor',
  ci: { id: 'returns-processor', owner: returnsProcessorOwner, support: returnsProcessorOwner } };
const processingPath = { id: hash({ from: returns.id, to: returnsProcessor.id }), from: returns, to: returnsProcessor,
  sources: ['topology'], lastSeen: null };
const twoObserverDiscovery = discover();
twoObserverDiscovery.workflows.find(item => item.id === second.id).edges.push(processingPath);
trust.discover(target, twoObserverDiscovery, targetAt + 7);
const twoObservers = trust.confirm(target, second.id, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [returnsPath.id, processingPath.id], successCriterion: 'Accept the return request from either observer', maxAgeSeconds: 180,
  vantages: { [processingPath.id]: [{ id: 'west-client', signer: evidenceKeyId(observer.publicKey), endpoint: returnsEndpoint },
    { id: 'east-client', signer: evidenceKeyId(federation.publicKey), endpoint: returnsEndpoint }] },
}, targetAt + 7);
trust.monitor(target, second.id, 'operator', { version: twoObservers.version, policy }, targetAt + 7);
trust.observe(target, second.id, seal({ ...returnsProbe, version: twoObservers.version, path: processingPath.id, vantage: 'east-client',
  observedAt: at(188_008), identitySha256: checkoutLeaf, transport: { ...returnsProbe.transport, trustAnchorSha256: checkoutCa },
}, federation.privateKey), targetAt + 8);
const workflowLeaf = certificateImpact(checkoutLeaf, targetAt + 8, second.id, 'workflow');
const workflowCa = certificateImpact(checkoutCa, targetAt + 8, second.id, 'workflow');
for (const [report, role] of [[workflowLeaf, leafRole], [workflowCa, anchorRole]]) {
  const verified = verifyTrustExport(report.evidence, 'trust-graph-impact', scope);
  assert.equal(verified.rootAffected, true);
  assert.deepEqual(verified.workflowDependency.owner, owner);
  assert.deepEqual(verified.tlsCertificateCoverageGaps, [{ ...missingCertificate(role).gaps[0],
    node: hash({ kind: 'service', ref: returnsProcessor.id }), path: processingPath.id, owner: returnsProcessorOwner }]);
  assert.deepEqual(report.coverageWorkflows[0].gaps, verified.tlsCertificateCoverageGaps);
}

const bothRoles = [anchorRole, leafRole];
const westProbe = { ...returnsProbe, version: twoObservers.version, path: processingPath.id };
trust.observe(target, second.id, seal({ ...westProbe, observedAt: at(188_009) }, observer.privateKey), targetAt + 9);
// Checkout uses the certificate as a CA. The East client for Returns sees it as an endpoint identity.
trust.observe(target, second.id, seal({ ...westProbe, vantage: 'east-client', observedAt: at(188_010),
  identitySha256: checkoutCa, transport: { ...westProbe.transport, trustAnchorSha256: alternateCa },
}, federation.privateKey), targetAt + 10);
const crossRole = certificateImpact(checkoutCa, targetAt + 10);
const crossRoleFromLeaf = certificateImpact(checkoutCa, targetAt + 10, second.id);
const exactMixedRoles = exactCertificate(checkoutCa, targetAt + 10);
const mixedFingerprintReview = verifyTargetTls(exactMixedRoles);
assert.equal(mixedFingerprintReview.affectedWorkflows, 2);
assert.deepEqual(mixedFingerprintReview.tlsCertificateRoles, bothRoles);
assert.deepEqual(mixedFingerprintReview.coverageWorkflows[0].gaps.map(gap => [gap.certificateRole, gap.vantage, gap.owner.id]),
  [[anchorRole, 'west-client', returnsProcessorOwner.id]]);
assert.throws(() => graph.report(target, null, { ...certificateQuery(checkoutCa), tlsServerKeySha256: checkoutCa }, targetAt + 10),
  /Unexpected or missing fields/);
assert.throws(() => exactCertificate('invalid', targetAt + 10), /X\.509 certificate fingerprint/);
for (const report of [crossRole, crossRoleFromLeaf]) {
  const summary = verifyTargetTls(report);
  assert.equal(summary.affectedWorkflows, 2);
  assert.deepEqual(summary.tlsCertificateRoles, bothRoles);
  const [gap] = summary.coverageWorkflows.find(item => item.workflow === second.id).gaps;
  assert.equal(gap.vantage, 'west-client');
  assert.equal(gap.certificateRole, anchorRole);
  assert.deepEqual(gap.owner, returnsProcessorOwner);
  assert.equal(gap.reason, 'The signed probe did not identify the TLS trust anchor');
  assert.deepEqual(report.coverageWorkflows.map(item => item.gaps), summary.coverageWorkflows.map(item => item.gaps));
}
const invalidRoles = openSignedEnvelope(crossRole.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
invalidRoles.tlsCertificateRoles = [anchorRole];
assert.throws(() => verifyTargetTls({ evidence: seal(invalidRoles, coordinator.privateKey) }),
  /TLS certificate roles differ from the signed graph dependencies/);

trust.observe(target, second.id, seal({ ...westProbe, observedAt: at(188_011), identitySha256: checkoutCa,
  transport: { ...westProbe.transport, trustAnchorSha256: checkoutCa, keyExchange: 'x25519' },
}, observer.privateKey), targetAt + 11);
const sameWorkflowRoles = certificateImpact(checkoutCa, targetAt + 11, second.id, 'workflow');
const sameWorkflowReview = verifyTrustExport(sameWorkflowRoles.evidence, 'trust-graph-impact', scope);
assert.deepEqual(sameWorkflowReview.tlsCertificateRoles, bothRoles);
assert.deepEqual(sameWorkflowReview.tlsCertificateCoverageGaps, []);
assert.equal(verifyTargetTls(certificateImpact(checkoutCa, targetAt + 11)).coverageWorkflows.length, 0);
const sameAlgorithm = verifyTargetTls(algorithmImpact('KEY-ESTABLISHMENT:X25519', targetAt + 11));
assert.equal(sameAlgorithm.matched, 2);
assert.equal(sameAlgorithm.affectedWorkflows, 2);
assert.deepEqual(sameAlgorithm.coverageWorkflows, []);
const variantNodes = graph.view(target, second.id, targetAt + 11).nodes.filter(node =>
  node.kind === 'algorithm' && node.ref.toLowerCase() === 'key-establishment:x25519');
assert.deepEqual(variantNodes.map(node => node.ref).sort(), ['key-establishment:X25519', 'key-establishment:x25519']);
const absentCertificate = hash('Certificate absent from fixture workflows');
const exactNoCertificate = exactCertificate(absentCertificate, targetAt + 11);
const noCertificate = verifyTargetTls(exactNoCertificate);
assert.equal(noCertificate.matched, 0);
assert.equal(noCertificate.scanned, 2);
assert.equal(noCertificate.truncated, false);
assert.deepEqual(noCertificate.coverageWorkflows, []);
const misleadingCertificateReport = openSignedEnvelope(exactNoCertificate.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
misleadingCertificateReport.input.certificateSha256 = checkoutCa;
assert.throws(() => verifyTargetTls({ evidence: seal(misleadingCertificateReport, coordinator.privateKey) }),
  /Workflow mTLS coverage differs from the target certificate query/);
const mismarkedCertificateReport = openSignedEnvelope(exactCertificate(checkoutCa, targetAt + 11).evidence,
  'trust-target-graph-impact', [scope.coordinator]).payload;
const { graph: matchedGraph } = mismarkedCertificateReport.records.pop();
const coverageInput = { revision: matchedGraph.revision, subject: matchedGraph.root, direction: 'dependencies', action: 'revoke' };
mismarkedCertificateReport.coverageRecords.push({ graph: matchedGraph, input: coverageInput, result: traverseGraph(matchedGraph, coverageInput) });
assert.throws(() => verifyTargetTls({ evidence: seal(mismarkedCertificateReport, coordinator.privateKey) }), /classified as a nonmatch/);
const missingCertificateRecord = openSignedEnvelope(exactNoCertificate.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
missingCertificateRecord.coverageRecords.pop();
assert.throws(() => verifyTargetTls({ evidence: seal(missingCertificateRecord, coordinator.privateKey) }), /omitted a scanned workflow/);

// Re-enrolling a third observer without a probe leaves both roles Unknown on that path.
const pendingObserver = trust.confirm(target, second.id, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [returnsPath.id, processingPath.id], successCriterion: 'Accept the return request from each observer', maxAgeSeconds: 180,
  vantages: { [processingPath.id]: [...twoObservers.vantages[processingPath.id],
    { id: 'north-client', signer: evidenceKeyId(inventory.publicKey), endpoint: returnsEndpoint }] },
}, targetAt + 12);
trust.monitor(target, second.id, 'operator', { version: pendingObserver.version, policy }, targetAt + 12);
trust.observe(target, second.id, seal({ ...westProbe, version: pendingObserver.version, observedAt: at(188_013), identitySha256: checkoutCa,
  transport: { ...westProbe.transport, trustAnchorSha256: checkoutCa },
}, observer.privateKey), targetAt + 13);
const unknownBothRoles = certificateImpact(checkoutCa, targetAt + 13, second.id, 'workflow');
const unknownBothReview = verifyTrustExport(unknownBothRoles.evidence, 'trust-graph-impact', scope);
const northGaps = unknownBothReview.tlsCertificateCoverageGaps.filter(gap => gap.vantage === 'north-client');
assert.deepEqual(northGaps.map(gap => gap.certificateRole), bothRoles);
assert.ok(northGaps.every(gap => gap.owner.id === returnsProcessorOwner.id));
const exactUnknownCertificate = exactCertificate(absentCertificate, targetAt + 13);
const unknownCertificate = verifyTargetTls(exactUnknownCertificate);
assert.equal(unknownCertificate.matched, 0);
assert.deepEqual(unknownCertificate.coverageWorkflows[0].gaps.filter(gap => gap.vantage === 'north-client'), northGaps);
const previousRolePayload = openSignedEnvelope(unknownBothRoles.evidence, 'trust-graph-impact', [scope.coordinator]).payload;
delete previousRolePayload.tlsCertificateRoles;
const previousRoleReview = verifyTrustExport(seal(previousRolePayload, coordinator.privateKey), 'trust-graph-impact', scope);
assert.deepEqual(previousRoleReview.tlsCertificateCoverageGaps.filter(gap => gap.vantage === 'north-client'),
  northGaps.filter(gap => gap.certificateRole === anchorRole).map(({ certificateRole, ...gap }) => gap));

const delegated = 'delegated-checkout';
const delegatedEntry = { id: 'entry:' + delegated, name: 'Delegated checkout' };
const controlSupport = { id: 'control-support', name: 'Control support' };
const controlService = { id: 'ledger-control', name: 'Control ledger', ci: { ...returns.ci, owner: controlSupport, support: controlSupport } };
const delegatedPaths = [entry, controlService].map(to => ({ id: hash({ from: delegatedEntry.id, to: to.id }), from: delegatedEntry, to,
  sources: ['configured-entry'] }));
const [affectedPath, controlPath] = delegatedPaths;
const graphStart = 189_000;
const discovery = discover();
discovery.workflows.push({ id: delegated, name: 'Delegated checkout', entry, edges: delegatedPaths });
trust.discover(target, discovery, start + graphStart);
const sharedAgent = hash('shared delegated agent');
const principal = hash('approved checkout principal');
const controlPrincipal = hash('control checkout principal');
const delegatedRule = { profile: 'delegated-action', action: 'settle-order', source: 'settlement-verifier', signer: evidenceKeyId(federation.publicKey),
  issuerSha256: null, audienceSha256: null, retiredCredentialSha256: null, actorSha256: sharedAgent, principalSha256: principal };
const controlRule = { ...delegatedRule, principalSha256: controlPrincipal };
const rulesByPath = { [affectedPath.id]: delegatedRule, [controlPath.id]: controlRule };
const delegatedWorkflow = trust.confirm(target, delegated, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: delegatedPaths.map(item => item.id), successCriterion: 'Settle the delegated order', maxAgeSeconds: 60, decisions: rulesByPath }, start + graphStart);
const identityImpact = (subject, offset) => {
  const now = start + offset;
  const view = graph.view(target, delegated, now);
  const selected = view.nodes.find(node => node.ref === subject);
  assert.ok(selected, 'An enrolled identity must be visible before a current receipt is available');
  const query = graph.report(target, delegated, { revision: view.revision, subject: selected.id, direction: 'consumers', action: 'revoke' }, now);
  return { query, summary: verifyTrustExport(query.evidence, 'trust-graph-impact', scope, new Map(), now) };
};
const initialIdentities = identityImpact(principal, graphStart);
assert.equal(initialIdentities.summary.workflowDependency.confidence, 'unknown');
assert.equal(initialIdentities.summary.workflowDependency.owner.id, owner.id);
assert.ok(initialIdentities.query.gaps.some(gap => gap.source === 'delegated-identities' && gap.path === affectedPath.id));
assert.ok(!initialIdentities.query.matches.some(match => match.node.ref === controlService.id));
trust.monitor(target, delegated, 'operator', { version: delegatedWorkflow.version, policy }, start + graphStart);
function observeDelegation(path, principalSha256, offset) {
  const binding = { targetSha256: scope.selected.targetSha256, workflow: delegated, version: delegatedWorkflow.version, path: path.id,
    policy, lane: 'live', operationSha256: hash({ path: path.id, offset }), observedAt: at(offset) };
  trust.observe(target, delegated, seal({ ...binding, schemaVersion: 1, kind: 'workflow-check', identitySha256: hash('delegated test TLS'),
    trust: 'accepted', operation: 'passed', detail: 'Connected to the delegated gateway' }, observer.privateKey), start + offset);
  const { signer, retiredCredentialSha256, ...decision } = rulesByPath[path.id];
  trust.observeDecision(target, delegated, signDecision({ ...binding, ...decision, principalSha256, purpose: 'operation',
    result: 'accepted', reason: 'authorized', credentialSha256: hash('grant for ' + principalSha256), eventSha256: hash(binding) },
  federation.privateKey), start + offset);
}
observeDelegation(affectedPath, controlPrincipal, graphStart + 1);
observeDelegation(controlPath, controlPrincipal, graphStart + 2);
const misboundIdentities = identityImpact(principal, graphStart + 2);
assert.equal(misboundIdentities.summary.workflowDependency.confidence, 'unknown');
const controlIdentities = identityImpact(controlPrincipal, graphStart + 2);
assert.equal(controlIdentities.query.matches.find(match => match.node.ref === entry.id).confidence, 'unknown');
assert.equal(controlIdentities.query.matches.find(match => match.node.ref === controlService.id).confidence, 'confirmed');
assert.ok(controlIdentities.query.matches.some(match => match.node.kind === 'verifier' && match.confidence === 'confirmed' &&
  match.owner.id === controlSupport.id));
observeDelegation(affectedPath, principal, graphStart + 3);
const recoveredIdentities = identityImpact(principal, graphStart + 3);
assert.equal(recoveredIdentities.summary.workflowDependency.confidence, 'confirmed');
assert.ok(!recoveredIdentities.query.matches.some(match => match.node.ref === controlService.id));
const agentImpact = identityImpact(sharedAgent, graphStart + 3);
assert.ok([entry, controlService].every(service => agentImpact.query.matches.some(match => match.node.ref === service.id && match.confidence === 'confirmed')));
assert.equal(identityImpact(principal, graphStart + 60_003).summary.workflowDependency.confidence, 'unknown');
const omittedIdentity = editGraphQuery(recoveredIdentities.query.evidence, edited => {
  const link = edited.edges.find(edge => edge.to === recoveredIdentities.query.subject.id);
  link.sources = link.sources.filter(source => source.kind !== 'verifier');
});
assert.throws(() => verifyTrustExport(omittedIdentity, 'trust-graph-impact', scope, new Map(), start + graphStart + 3),
  /Graph omitted a signed delegated identity/);
const lookup = (field, digest, offset) => graph.report(target, null,
  { [field]: digest, scope: 'target', direction: 'consumers', action: 'revoke' }, start + offset);
const reviewLookup = (report, offset) => verifyTargetTls(report, start + offset);
const exactPinnedPrincipal = lookup('principalSha256', principal, graphStart + 3);
const pinnedPrincipal = reviewLookup(exactPinnedPrincipal, graphStart + 3);
assert.equal(pinnedPrincipal.subject.kind, 'service-account');
assert.equal(pinnedPrincipal.affectedWorkflows, 1);
assert.deepEqual(pinnedPrincipal.delegation[0].bindings.map(row => [row.path, row.owner.id, row.status, row.actorSha256, row.principalSha256]),
  [[affectedPath.id, owner.id, 'verified', sharedAgent, principal]]);
const expiredIdentity = lookup('principalSha256', principal, graphStart + 60_003);
const expiredPrincipal = reviewLookup(expiredIdentity, graphStart + 60_003);
assert.equal(expiredPrincipal.delegation[0].bindings[0].status, 'unknown');
assert.deepEqual(expiredPrincipal.coverageWorkflows[0].gaps.map(gap => [gap.path, gap.owner.id]), [[affectedPath.id, owner.id]]);
assert.throws(() => graph.report(target, null, { actorSha256: sharedAgent, principalSha256: principal,
  scope: 'target', direction: 'consumers', action: 'revoke' }, start + graphStart + 3), /Unexpected or missing fields/);

const { actorSha256: expectedAgent, principalSha256: expectedPrincipal, ...unpinnedRule } = delegatedRule;
const identityEnrollment = trust.confirm(target, 'returns', 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [returnsPath.id], successCriterion: 'Acknowledge a delegated return', maxAgeSeconds: 60,
  decisions: { [returnsPath.id]: unpinnedRule }, vantages: { [returnsPath.id]: [
    { id: 'returns-west', signer: evidenceKeyId(observer.publicKey) },
    { id: 'returns-east', signer: evidenceKeyId(inventory.publicKey) },
  ] } }, start + graphStart + 4);
trust.monitor(target, 'returns', 'operator', { version: identityEnrollment.version, policy }, start + graphStart + 4);
const absentIdentity = hash('Identity unused by the enrolled workflows');
const exactUnknownIdentity = lookup('principalSha256', absentIdentity, graphStart + 4);
const unknownIdentity = reviewLookup(exactUnknownIdentity, graphStart + 4);
assert.equal(unknownIdentity.matched, 0);
assert.equal(unknownIdentity.scanned, 3);
assert.deepEqual(unknownIdentity.coverageWorkflows.map(row => row.workflow), ['returns']);
assert.deepEqual(unknownIdentity.coverageWorkflows[0].gaps.map(gap => [gap.path, gap.vantage, gap.owner.id]),
  [[returnsPath.id, 'returns-east', owner.id], [returnsPath.id, 'returns-west', owner.id]]);

function observeReturnsDelegation(vantage, actorSha256, principalSha256, offset) {
  const binding = { targetSha256: scope.selected.targetSha256, workflow: 'returns', version: identityEnrollment.version,
    path: returnsPath.id, policy, lane: 'live', vantage, operationSha256: hash({ vantage, offset }), observedAt: at(offset) };
  const probe = seal({ ...binding, schemaVersion: 1, kind: 'workflow-check', identitySha256: hash('returns delegated TLS'),
    trust: 'accepted', operation: 'passed', detail: 'Connected to the returns service' }, vantage === 'returns-east' ? inventory.privateKey : observer.privateKey);
  const { signer, retiredCredentialSha256, ...decision } = unpinnedRule;
  const receipt = signDecision({ ...binding, ...decision, actorSha256, principalSha256, purpose: 'operation', result: 'accepted',
    reason: 'authorized', credentialSha256: hash('returns grant'), eventSha256: hash(binding) }, federation.privateKey);
  trust.observe(target, 'returns', probe, start + offset);
  trust.observeDecision(target, 'returns', receipt, start + offset);
  return { probe, receipt, operation: binding.operationSha256 };
}

const returnsWest = observeReturnsDelegation('returns-west', principal, expectedAgent, graphStart + 5);
const exactAgentRole = lookup('actorSha256', principal, graphStart + 5);
const agentRole = reviewLookup(exactAgentRole, graphStart + 5);
assert.deepEqual(agentRole.workflowDependencies.map(item => [item.workflow, item.confidence]), [['returns', 'confirmed']]);
assert.equal(agentRole.subject.ref, expectedPrincipal);
assert.deepEqual(agentRole.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['returns-east']);
const [westBinding] = agentRole.delegation[0].bindings;
assert.deepEqual([westBinding.actorSha256, westBinding.principalSha256], [principal, sharedAgent]);
assert.deepEqual([westBinding.evidenceSha256, westBinding.probeSha256, westBinding.operationSha256],
  [hash(returnsWest.receipt), hash(returnsWest.probe), returnsWest.operation]);
const exactPrincipalRole = lookup('principalSha256', principal, graphStart + 5);
const principalRole = reviewLookup(exactPrincipalRole, graphStart + 5);
assert.deepEqual(principalRole.workflowDependencies.map(item => [item.workflow, item.confidence]), [[delegated, 'confirmed']]);
assert.deepEqual(principalRole.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['returns-east']);
observeReturnsDelegation('returns-east', sharedAgent, controlPrincipal, graphStart + 6);
const exactAbsentIdentity = lookup('principalSha256', absentIdentity, graphStart + 6);
const absentIdentityReview = reviewLookup(exactAbsentIdentity, graphStart + 6);
assert.equal(absentIdentityReview.matched, 0);
assert.deepEqual(absentIdentityReview.coverageWorkflows, []);
const undisclosedScope = openSignedEnvelope(exactAbsentIdentity.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
delete undisclosedScope.coverageRecords.find(record => record.graph.workflow === 'returns').graph.delegatedEnrollments[returnsPath.id].locations;
assert.throws(() => reviewLookup({ evidence: seal(undisclosedScope, coordinator.privateKey) }, graphStart + 6), /requires enrolled observer scope/);

const adapterWorkflow = 'adapter-checkout';
const adapterOrigin = endpoint('service', 'entry:' + adapterWorkflow, 'Adapter checkout client');
const adapterPath = { ...path, from: { id: adapterOrigin.ref, name: adapterOrigin.name },
  id: hash({ from: adapterOrigin.ref, to: entry.id }) };
const adapterStart = Date.now() - 65_000;
const adapterAt = offset => new Date(adapterStart + offset).toISOString();
trust.discover(target, { workflows: [{ id: adapterWorkflow, name: 'Adapter checkout', entry, edges: [adapterPath] }], unmatched: [] }, adapterStart);
const assertion = { assertion: 'order-recorded', source: 'ledger', provenance: 'application' };
const adapterOrder = trust.confirm(target, adapterWorkflow, 'operator', { snapshot: hash(trust.snapshot(target)),
  requiredPaths: [adapterPath.id], successCriterion: 'Record the checkout order', maxAgeSeconds: 180,
  outcomes: { [adapterPath.id]: { ...assertion, signer: evidenceKeyId(inventory.publicKey) } } }, adapterStart);
trust.monitor(target, adapterWorkflow, 'operator', { version: adapterOrder.version, policy }, adapterStart);
const adapterConfig = graph.configure(target, adapterWorkflow, 'operator', { version: adapterOrder.version, revision: null,
  sources: [rules[0]], declared: [] }, adapterStart);
const [adapterSource] = adapterConfig.sources;
const bypassQueue = endpoint('queue', 'unrelated-orders', 'Unrelated order queue');
const adapterSnapshot = offset => signGraphSnapshot({
  ...sourceEvent('mesh-east', [edge(gateway, queue, 'publishes-to'), edge(adapterOrigin, bypassQueue, 'publishes-to')], 1),
  workflow: adapterWorkflow, version: adapterOrder.version, enrollment: adapterSource.enrollment, observedAt: adapterAt(offset),
}, runtime.privateKey);
const adapterBinding = { targetSha256: scope.selected.targetSha256, workflow: adapterWorkflow, version: adapterOrder.version,
  path: adapterPath.id, policy, lane: 'live' };
const recordOrder = (passing, offset) => {
  const operation = { ...adapterBinding, operationSha256: hash({ adapterWorkflow, offset }) };
  trust.observe(target, adapterWorkflow, seal({ ...operation, schemaVersion: 1, kind: 'workflow-check', observedAt: adapterAt(offset),
    identitySha256: passing ? observation.identitySha256 : null, trust: passing ? 'accepted' : 'rejected',
    operation: passing ? 'passed' : 'unverified', detail: passing ? 'Checkout accepted' : 'Checkout trust failed' },
  observer.privateKey), adapterStart + offset);
  return operation;
};
const recordAcknowledgment = (operation, offset) => trust.observeOutcome(target, adapterWorkflow, signWorkflowOutcome({
  ...operation, ...assertion, result: 'passed', eventSha256: hash(operation), observedAt: adapterAt(offset),
}, inventory.privateKey), adapterStart + offset);
const adapterQuery = (offset, ref = queue.ref) => {
  const now = adapterStart + offset;
  const view = graph.view(target, adapterWorkflow, now);
  const subject = view.nodes.find(node => node.ref === ref);
  return graph.report(target, adapterWorkflow, { revision: view.revision, subject: subject.id, direction: 'consumers', action: 'rotate' }, now).evidence;
};
const originalAdapter = adapterSnapshot(1);
graph.observe(target, adapterWorkflow, originalAdapter, adapterStart + 1);
recordAcknowledgment(recordOrder(true, 2), 3);
const incidentBaseline = adapterQuery(4);
const detachedBaseline = adapterQuery(4, bypassQueue.ref);
recordOrder(false, 5);
recordOrder(false, 6);
const currentIncident = verifyTrustExport(trust.healthReport(target, adapterWorkflow, adapterStart + 7), 'workflow-health', scope).incident;
assert.ok(currentIncident.open);
const incidentExpired = adapterQuery(60_002);
const detachedExpired = adapterQuery(60_002, bypassQueue.ref);
const declaredShortcut = graph.configure(target, adapterWorkflow, 'operator', { version: adapterOrder.version,
  revision: adapterConfig.revision, sources: [rules[0]], declared: [edge(adapterOrigin, queue, 'publishes-to')] }, adapterStart + 60_002);
const shortcutExpired = adapterQuery(60_002);
graph.configure(target, adapterWorkflow, 'operator', { version: adapterOrder.version,
  revision: declaredShortcut.revision, sources: [rules[0]], declared: [] }, adapterStart + 60_002);
const refreshedAdapter = adapterSnapshot(60_003);
const appliedAdapter = graph.observe(target, adapterWorkflow, refreshedAdapter, adapterStart + 60_003);
const duplicateAdapter = graph.observe(target, adapterWorkflow, refreshedAdapter, adapterStart + 60_004);
const olderAdapter = graph.observe(target, adapterWorkflow, originalAdapter, adapterStart + 60_005);
const incidentRestored = adapterQuery(60_006);
const verifiedOrder = recordOrder(true, 60_007);
const incidentExport = offset => trust.exportIncident(target, adapterWorkflow, currentIncident.id, adapterStart + offset);
const pendingIncident = incidentExport(60_008);
recordAcknowledgment(verifiedOrder, 60_009);
const incident = incidentExport(60_010);
const adapterIncidentLifecycle = { schemaVersion: 2, kind: 'graph-source-lifecycle', baseline: incidentBaseline, expired: incidentExpired, incident,
  qualification: { schemaVersion: 1, kind: 'graph-source-qualification', evidenceClass: 'fixture',
    applied: { receipt: appliedAdapter.receipt, submission: refreshedAdapter },
    duplicate: { receipt: duplicateAdapter.receipt, submission: refreshedAdapter },
    older: { receipt: olderAdapter.receipt, submission: originalAdapter }, impact: incidentRestored } };
const reviewedIncidentLifecycle = verifyGraphSourceLifecycle(adapterIncidentLifecycle, scope);
assert.equal(reviewedIncidentLifecycle.incident.recoveryReceiptTimingVerified, true);
assert.deepEqual(reviewedIncidentLifecycle.incident.outcomes.map(({ probeReceivedAt, outcomeReceivedAt }) =>
  [probeReceivedAt, outcomeReceivedAt]), [[adapterAt(60_007), adapterAt(60_009)]]);
const receiptCases = [
  { file: 'probe-received-before-refresh', field: 'probe', receivedAt: adapterAt(60_005), expected: /workflow probe receipt at or after the restored graph checkpoint/ },
  { file: 'probe-receipt-unknown', field: 'probe', receivedAt: null, expected: /workflow probe receipt at or after the restored graph checkpoint/ },
  { file: 'acknowledgment-received-before-refresh', field: 'outcome', receivedAt: adapterAt(60_005),
    expected: /application acknowledgment receipt at or after the restored graph checkpoint/ },
].map(({ file, field, receivedAt, expected }) => {
  const { payload: projection } = openSignedEnvelope(incident, 'trust-incident', [scope.coordinator]);
  const check = projection.checks.at(-1).paths.find(item => item.path.id === adapterPath.id);
  if (field === 'probe') check.probeReceivedAt = receivedAt;
  else check.outcome.receivedAt = receivedAt;
  const altered = seal(projection, coordinator.privateKey);
  assert.equal(verifyTrustExport(altered, 'trust-incident', scope).recoveryVerified, true);
  assert.throws(() => verifyGraphSourceLifecycle({ ...adapterIncidentLifecycle, incident: altered }, scope), expected);
  return { file, incident: altered, expected };
});
assert.throws(() => verifyGraphSourceLifecycle({ schemaVersion: 1, kind: 'graph-source-lifecycle', baseline: incidentBaseline,
  expired: shortcutExpired, qualification: adapterIncidentLifecycle.qualification }, scope),
  /Follow the qualified source relationship through expiry and restoration/);
const handoffDirectory = mkdtempSync(join(tmpdir(), 'trustspan-adapter-handoff-'));
try {
  const inputs = { verification, baseline: incidentBaseline, expired: incidentExpired, restored: incidentRestored,
    'applied-submission': refreshedAdapter, 'applied-response': appliedAdapter, 'duplicate-response': duplicateAdapter,
    'older-submission': originalAdapter, 'older-response': olderAdapter, incident };
  for (const [name, value] of Object.entries(inputs)) {
    writeFileSync(join(handoffDirectory, name + '.json'), JSON.stringify(value));
  }
  const reviewCli = fileURLToPath(new URL('../src/trust-graph-source-review.mjs', import.meta.url));
  const capture = () => execFileSync(process.execPath, [reviewCli, '--assemble-lifecycle', 'verification.json', 'fixture',
    ...Object.keys(inputs).slice(1).map(name => name + '.json')], { cwd: handoffDirectory, encoding: 'utf8', stdio: 'pipe' });
  assert.deepEqual(JSON.parse(capture()), adapterIncidentLifecycle);
  for (const [name, value, expected] of [
    ['incident', pendingIncident, /complete signed incident with verified opening and recovery/],
    ...receiptCases.map(({ incident, expected }) => ['incident', incident, expected]),
    ['duplicate-response', olderAdapter, /differs from its signed ingestion receipt/],
    ['expired', shortcutExpired, /Follow the qualified source relationship through expiry and restoration/],
  ]) {
    const pathname = join(handoffDirectory, name + '.json');
    writeFileSync(pathname, JSON.stringify(value));
    assert.throws(capture, error => error.status === 2 && error.stdout === '' && expected.test(error.stderr));
    writeFileSync(pathname, JSON.stringify(inputs[name]));
  }
} finally {
  rmSync(handoffDirectory, { recursive: true, force: true });
}
assert.deepEqual(reviewedIncidentLifecycle.recovery.query.matches[0].checkpoints.map(checkpoint => checkpoint.confidence),
  ['confirmed', 'unknown', 'potential']);
const adapterRecovered = verifyTrustExport(adapterQuery(60_011), 'trust-graph-impact', scope);
assert.equal(adapterRecovered.workflowDependency?.confidence, 'confirmed');
assert.equal(reviewedIncidentLifecycle.incident.id, currentIncident.id);
assert.deepEqual(reviewedIncidentLifecycle.incident.outcomes.map(outcome => [outcome.path, outcome.supportGroup, outcome.operationSha256]),
  [[adapterPath.id, owner.id, verifiedOrder.operationSha256]]);
assert.throws(() => verifyGraphSourceLifecycle({ ...adapterIncidentLifecycle, incident: pendingIncident }, scope),
  /complete signed incident with verified opening and recovery/);
assert.throws(() => verifyGraphSourceLifecycle({ ...adapterIncidentLifecycle, baseline: detachedBaseline, expired: detachedExpired,
  qualification: { ...adapterIncidentLifecycle.qualification, impact: adapterQuery(60_006, bypassQueue.ref) } }, scope),
  /expired adapter route must traverse an affected workflow path/);
assert.throws(() => verifyGraphSourceLifecycle({ ...adapterIncidentLifecycle,
  qualification: { ...adapterIncidentLifecycle.qualification, impact: adapterQuery(60_011) } }, scope),
  /Capture the source expiry and refresh while the incident is open/);
const adapterImplementation = readFileSync(new URL('../src/trust-graph.mjs', import.meta.url));
const findings = 'The checkout incident remained open across the adapter refresh. The signed order acknowledgment verified recovery.\n';
const reviewEvidence = { team: 'fixture-reviewers', implementation: adapterImplementation, findings: Buffer.from(findings) };
const signedAdapterReview = approveGraphAdapterReview(adapterIncidentLifecycle, reviewEvidence, scope, approver.privateKey);
const verifiedAdapterReview = verifyGraphAdapterReview(signedAdapterReview, adapterIncidentLifecycle, reviewEvidence, scope);
assert.equal(verifiedAdapterReview.recoveryReceiptsVerified, true);
assert.equal(verifiedAdapterReview.reviewer, evidenceKeyId(approver.publicKey));
assert.equal(verifiedAdapterReview.incident, currentIncident.id);
assert.equal(verifiedAdapterReview.evidenceClass, 'fixture');
for (const evidence of [
  { ...reviewEvidence, implementation: Buffer.from('another implementation') },
  { ...reviewEvidence, findings: Buffer.from('different findings') },
  { ...reviewEvidence, team: 'another-team' },
]) assert.throws(() => verifyGraphAdapterReview(signedAdapterReview, adapterIncidentLifecycle, evidence, scope),
  /differs from the lifecycle packet, team, implementation, or findings/);
const relabeled = { ...adapterIncidentLifecycle,
  qualification: { ...adapterIncidentLifecycle.qualification, evidenceClass: 'owned-staging' } };
assert.throws(() => verifyGraphAdapterReview(signedAdapterReview, relabeled, reviewEvidence, scope), /differs from the lifecycle packet/);
const adapterScope = { ...scope, trust: { ...scope.trust, approvalKeys: [createPublicKey(runtime.publicKey)] } };
assert.throws(() => approveGraphAdapterReview(adapterIncidentLifecycle, reviewEvidence, adapterScope, runtime.privateKey),
  /requires an independent approval key/);
assert.throws(() => approveGraphAdapterReview(adapterIncidentLifecycle, reviewEvidence, scope, approver.privateKey, adapterStart + 60_008),
  /after verified workflow recovery/);
const { payload: legacyClosingProof } = openSignedEnvelope(incident, 'trust-incident', [scope.coordinator]);
const closing = legacyClosingProof.checks.at(-1);
delete closing.probeReceiptCutoff;
delete closing.applicationCoverageBasis;
delete closing.verifierCoverageBasis;
delete closing.incidentCoverageBasis;
for (const path of closing.paths) {
  delete path.probeReceivedAt;
  for (const location of path.locations ?? []) delete location.probeReceivedAt;
}
const legacyLifecycle = { ...adapterIncidentLifecycle, incident: seal(legacyClosingProof, coordinator.privateKey) };
const legacyProof = verifyGraphSourceLifecycle(legacyLifecycle, scope);
assert.equal(legacyProof.incident.recoveryReceiptTimingVerified, undefined);
assert.throws(() => approveGraphAdapterReview(legacyLifecycle, reviewEvidence, scope, approver.privateKey),
  /requires recorded probe and application receipts/);
const { payload: legacyReviewClaim } = openSignedEnvelope(signedAdapterReview, 'trust-graph-adapter-review', scope.trust.approvalKeys);
delete legacyReviewClaim.recoveryReceiptsVerified;
const legacyAdapterReview = seal({ ...legacyReviewClaim, lifecycleSha256: legacyProof.lifecycleSha256 }, approver.privateKey);
assert.equal(verifyGraphAdapterReview(legacyAdapterReview, legacyLifecycle, reviewEvidence, scope).recoveryReceiptsVerified, undefined);

const keyOffset = Math.max(graphStart + 5, Date.now() - start - 50);
const verifyKeyTarget = report => verifyTargetTls(report, start + keyOffset + 5);
const sharedPeerKey = hash('Checkout and returns TLS server public key');
const keyFixture = {};
trust.discover(target, discover(), start + keyOffset);
for (const { id, requiredPath, endpoint, locations } of [
  { id: 'checkout', requiredPath: path, endpoint: { ...returnsEndpoint, hostname: 'checkout.example.test' },
    locations: [{ id: 'checkout-client', signer: evidenceKeyId(observer.publicKey) }] },
  { id: 'returns', requiredPath: returnsPath, endpoint: returnsEndpoint,
    locations: [{ id: 'west-client', signer: evidenceKeyId(observer.publicKey) }, { id: 'east-client', signer: evidenceKeyId(federation.publicKey) }] },
]) {
  const enrolled = trust.confirm(target, id, 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [requiredPath.id],
    successCriterion: 'Acknowledge the operation', maxAgeSeconds: 180, decisions: {},
    vantages: { [requiredPath.id]: locations.map(item => ({ ...item, endpoint })) } },
  start + keyOffset);
  trust.monitor(target, id, 'operator', { version: enrolled.version, policy }, start + keyOffset);
  keyFixture[id] = { ...observation, workflow: id, version: enrolled.version, path: requiredPath.id, vantage: locations[0].id, endpoint };
}
function recordPeerKey(id, offset, publicKeySha256, identitySha256, vantage = keyFixture[id].vantage, signer = observer.privateKey) {
  const probe = seal({ ...keyFixture[id], observedAt: at(keyOffset + offset), identitySha256, vantage,
    transport: { ...observation.transport, ...(publicKeySha256 && { publicKeySha256 }) } }, signer);
  trust.observe(target, id, probe, start + keyOffset + offset);
  return probe;
}
function peerKeyImpact(id, offset, queryScope = 'target') {
  const now = start + keyOffset + offset;
  const view = graph.view(target, id, now);
  const key = view.nodes.find(node => node.kind === 'credential' && node.ref === sharedPeerKey);
  return graph.report(target, id, { revision: view.revision, subject: key.id, direction: 'consumers', action: 'revoke', scope: queryScope }, now);
}
recordPeerKey('checkout', 1, sharedPeerKey, checkoutLeaf);
const pendingPeerKey = peerKeyImpact('checkout', 1);
const pendingKeyResult = verifyKeyTarget(pendingPeerKey);
assert.equal(pendingPeerKey.coverageProtocol, 'tls-server-key');
assert.equal(pendingKeyResult.coverageProtocol, pendingPeerKey.coverageProtocol);
assert.equal(pendingKeyResult.affectedWorkflows, 1);
assert.deepEqual(pendingKeyResult.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['east-client', 'west-client']);
recordPeerKey('returns', 2, null, returnsProbe.identitySha256);
const missingPeerKey = peerKeyImpact('checkout', 2);
const westKeyGap = verifyKeyTarget(missingPeerKey).coverageWorkflows[0].gaps.find(gap => gap.vantage === 'west-client');
assert.equal(westKeyGap.reason, 'The signed probe did not identify the TLS server public key');
assert.equal(westKeyGap.owner.id, owner.id);
const reissuedLeaf = hash('Reissued returns leaf with the same TLS server public key');
const matchingPeerProbe = recordPeerKey('returns', 3, sharedPeerKey, reissuedLeaf);
const matchingPeerKey = peerKeyImpact('checkout', 3);
assert.equal(verifyKeyTarget(matchingPeerKey).affectedWorkflows, 2);
const scopedKey = peerKeyImpact('returns', 3, 'workflow');
assert.equal(scopedKey.coverageProtocol, 'tls-server-key');
const scopedKeyResult = verifyTrustExport(scopedKey.evidence, 'trust-graph-impact', scope, new Map(), start + keyOffset + 5);
assert.equal(scopedKeyResult.workflowDependency.confidence, 'confirmed');
assert.deepEqual(scopedKeyResult.tlsServerKeyCoverageGaps.map(gap => gap.vantage), ['east-client']);
assert.equal(changeReceipt.run(null, JSON.stringify(matchingPeerProbe)).changes, 1);
const unknownKeyReceipt = peerKeyImpact('checkout', 3);
assert.equal(verifyKeyTarget(unknownKeyReceipt).coverageWorkflows[0].gaps.find(gap => gap.vantage === 'west-client').reason,
  'Probe receipt time is Unknown');
assert.equal(changeReceipt.run(at(keyOffset + 3), JSON.stringify(matchingPeerProbe)).changes, 1);
const exactKeyQuery = { scope: 'target', direction: 'consumers', action: 'revoke', tlsServerKeySha256: sharedPeerKey };
const exactKeyImpact = (offset, input = exactKeyQuery) => graph.report(target, null, input, start + keyOffset + offset);
const exactMatch = exactKeyImpact(3);
const knownKey = verifyKeyTarget(exactMatch);
assert.equal(knownKey.subject.ref, sharedPeerKey);
assert.equal(knownKey.affectedWorkflows, 2);
assert.deepEqual(knownKey.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['east-client']);
const absentKey = hash('A public key no fixture uses');
const exactUnknown = exactKeyImpact(3, { ...exactKeyQuery, tlsServerKeySha256: absentKey });
const beforeCoverage = verifyKeyTarget(exactUnknown);
assert.equal(beforeCoverage.matched, 0);
assert.deepEqual(beforeCoverage.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['east-client']);
recordPeerKey('returns', 4, hash('Unrelated TLS server public key'), reissuedLeaf);
recordPeerKey('returns', 5, hash('Independent observer TLS key'), returnsProbe.identitySha256, 'east-client', federation.privateKey);
const differentPeerKey = peerKeyImpact('checkout', 5);
assert.equal(verifyKeyTarget(differentPeerKey).affectedWorkflows, 1);
assert.deepEqual(verifyKeyTarget(differentPeerKey).coverageWorkflows, []);
const exactAbsence = exactKeyImpact(5, { ...exactKeyQuery, tlsServerKeySha256: absentKey });
const verifiedAbsence = verifyKeyTarget(exactAbsence);
assert.equal(verifiedAbsence.subject.ref, absentKey);
assert.equal(verifiedAbsence.matched, 0);
assert.equal(verifiedAbsence.scanned, 4);
assert.equal(verifiedAbsence.truncated, false);
assert.deepEqual(verifiedAbsence.coverageWorkflows, []);
assert.throws(() => exactKeyImpact(5, { ...exactKeyQuery, tlsServerKeySha256: 'invalid' }), /SHA-256/);
assert.throws(() => exactKeyImpact(5, { ...exactKeyQuery, revision: hash('extra field') }), /Unknown fields|Unexpected|fields|keys/i);
assert.throws(() => graph.report(target, 'checkout', exactKeyQuery, start + keyOffset + 5), /without choosing a workflow/);
function editExactKeyReport(edit) {
  const { payload } = openSignedEnvelope(exactAbsence.evidence, 'trust-target-graph-impact', [scope.coordinator]);
  edit(payload);
  return seal(payload, coordinator.privateKey);
}
const omittedNonmatch = editExactKeyReport(edited => edited.coverageRecords.pop());
assert.throws(() => verifyKeyTarget({ evidence: omittedNonmatch }), /omitted a scanned workflow/);
const misclassifiedMatch = editExactKeyReport(edited => { edited.input.tlsServerKeySha256 = sharedPeerKey; });
assert.throws(() => verifyKeyTarget({ evidence: misclassifiedMatch }), /classified as a nonmatch/);
const currentKeyGraph = graph.view(target, 'checkout', start + keyOffset + 5);
const keyDependencies = graph.report(target, 'checkout', { revision: currentKeyGraph.revision,
  subject: currentKeyGraph.root, direction: 'dependencies', action: 'revoke' }, start + keyOffset + 5);
const omittedPeerKey = editGraphQuery(keyDependencies.evidence, edited => {
  const key = edited.nodes.find(node => node.ref === sharedPeerKey);
  edited.edges = edited.edges.filter(edge => edge.to !== key.id);
  edited.nodes = edited.nodes.filter(node => node.id !== key.id);
});
assert.throws(() => verifyTrustExport(omittedPeerKey, 'trust-graph-impact', scope, new Map(), start + keyOffset + 5), /Graph omitted a signed TLS server public key/);
const hybridNow = start + keyOffset + 6;
trust.observe(target, 'returns', seal({ ...keyFixture.returns, observedAt: new Date(hybridNow).toISOString(), identitySha256: reissuedLeaf,
  transport: { ...observation.transport, keyExchange: 'x25519mlkem768' },
}, observer.privateKey), hybridNow);
const exactKnownAlgorithm = algorithmImpact(hybridRef, hybridNow);
const knownAlgorithm = verifyTargetTls(exactKnownAlgorithm, hybridNow);
assert.deepEqual(knownAlgorithm.workflowDependencies.map(item => [item.workflow, item.confidence]), [['returns', 'confirmed']]);
assert.deepEqual(knownAlgorithm.coverageWorkflows, []);

if (process.env.TRUSTSPAN_GRAPH_LIFECYCLE_EVIDENCE) {
  const directory = process.env.TRUSTSPAN_GRAPH_LIFECYCLE_EVIDENCE;
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'verification.json'), JSON.stringify(verification, null, 2) + '\n');
  writeFileSync(join(directory, 'lifecycle.json'), JSON.stringify(lifecycle, null, 2) + '\n');
  writeFileSync(join(directory, 'incident-lifecycle.json'), JSON.stringify(adapterIncidentLifecycle, null, 2) + '\n');
  writeFileSync(join(directory, 'adapter-review.json'), JSON.stringify(signedAdapterReview, null, 2) + '\n');
  writeFileSync(join(directory, 'adapter-snapshot.json'), JSON.stringify(adapterEnvelopeEvidence.snapshot, null, 2) + '\n');
  writeFileSync(join(directory, 'adapter-envelope.json'), JSON.stringify(adapterEnvelopeEvidence.document, null, 2) + '\n');
  writeFileSync(join(directory, 'adapter-public.pem'), runtime.publicKey);
  for (const { file, incident } of receiptCases) {
    writeFileSync(join(directory, file + '.json'), JSON.stringify({ ...adapterIncidentLifecycle, incident }, null, 2) + '\n');
  }
  writeFileSync(join(directory, 'findings.txt'), findings);
}
if (process.env.TRUSTSPAN_GRAPH_SOURCE_EVIDENCE) {
  const sourceRevision = process.env.GITHUB_SHA;
  assert.match(sourceRevision, /^[a-f0-9]{40}$/, 'Set GITHUB_SHA to the source revision of the fixture');
  const evidence = seal({ schemaVersion: 1, kind: 'graph-source-refresh', evidenceClass: 'fixture', sourceRevision,
    study: study.evidence, forward: forward.evidence, acrossWorkflows: targetStudy.evidence,
    afterRefresh: afterRefresh.evidence, partial: after.evidence, beforeExpiry: limitedReport.evidence,
    afterAlternativeExpiry: afterAlternativeExpiry.evidence,
    stale: stale.evidence, restored: restored.evidence, ingestionReceipts, submittedRecovery, ingestionBundles,
  }, coordinator.privateKey);
  writeFileSync(process.env.TRUSTSPAN_GRAPH_SOURCE_EVIDENCE, JSON.stringify({ verification, evidence }, null, 2) + '\n');
}
const policyDatabase = new DatabaseSync(':memory:');
const policyTrust = new TrustOperations(policyDatabase, new Map([[target, scope]]));
const policyTopology = new TrustTopology(policyTrust, () => null);
policyTrust.topology = policyTopology;
const policyGraph = new TrustGraph(policyTrust, policyTopology);
policyTrust.graph = policyGraph;
policyTrust.discover(target, discover(), start);
const settlementRule = { source: 'settlement', assertion: 'order-settled', signer: evidenceKeyId(runtime.publicKey), provenance: 'application' };
const policyCheckout = policyTrust.confirm(target, 'checkout', 'operator', { snapshot: hash(policyTrust.snapshot(target)), requiredPaths: [path.id],
  successCriterion: 'Payment settled', maxAgeSeconds: 60, outcomes: { [path.id]: settlementRule } }, start);
const policyReturns = policyTrust.confirm(target, 'returns', 'operator', { snapshot: hash(policyTrust.snapshot(target)), requiredPaths: [returnsPath.id],
  successCriterion: 'Return accepted', maxAgeSeconds: 60 }, start);
const searchPolicy = (policySha256, offset) => policyGraph.report(target, null,
  { scope: 'target', direction: 'consumers', action: 'change-policy', policySha256 }, start + offset).evidence;
const reviewPolicy = document => verifyTrustExport(document, 'trust-target-graph-impact', scope);
policyTrust.monitor(target, 'checkout', 'operator', { version: policyCheckout.version, policy }, start);
const order = hash('policy fixture order');
const policyProbe = { ...observation, version: policyCheckout.version, operationSha256: order };
policyTrust.observe(target, 'checkout', seal(policyProbe, observer.privateKey), start + 3);
const pendingPolicy = searchPolicy(policy, 4);
const pendingPolicyReview = reviewPolicy(pendingPolicy);
assert.deepEqual([pendingPolicyReview.scanned, pendingPolicyReview.matched, pendingPolicyReview.affectedWorkflows], [2, 1, 1]);
assert.deepEqual(pendingPolicyReview.workflowDependencies.map(item => [item.workflow, item.confidence, item.owner.id]),
  [['checkout', 'potential', 'ops']]);
assert.deepEqual(pendingPolicyReview.policyEvaluations.map(item => [item.workflow, item.status, item.evaluatedPairs, item.coveredPairs]),
  [['checkout', 'unverified', 1, 0]]);
assert.deepEqual(pendingPolicyReview.coverageWorkflows.map(item => [item.workflow, item.gaps[0].reason]),
  [['checkout', 'Workflow outcome lacks complete current evidence under this policy'],
    ['returns', 'No active monitoring policy is recorded']]);

const { source: settlementSource, assertion: settlementAssertion, provenance: settlementProvenance } = settlementRule;
policyTrust.observeOutcome(target, 'checkout', signWorkflowOutcome({ targetSha256: policyProbe.targetSha256,
  workflow: 'checkout', version: policyCheckout.version, path: path.id, policy, lane: 'live', operationSha256: order,
  source: settlementSource, assertion: settlementAssertion, provenance: settlementProvenance,
  result: 'passed', eventSha256: hash('policy fixture receipt'), observedAt: at(5) }, runtime.privateKey), start + 6);
policyTrust.monitor(target, 'returns', 'operator', { version: policyReturns.version, policy }, start + 6);
const confirmedPolicy = searchPolicy(policy, 7);
const confirmedPolicyReview = reviewPolicy(confirmedPolicy);
assert.deepEqual(confirmedPolicyReview.policyEvaluations.map(item => [item.workflow, item.status, item.evaluatedPairs, item.coveredPairs]),
  [['checkout', 'healthy', 1, 1], ['returns', 'unverified', 0, 0]]);
assert.deepEqual(confirmedPolicyReview.coverageWorkflows[0].gaps.map(gap => [gap.path, gap.owner.id, gap.reason]),
  [[returnsPath.id, owner.id, 'No current signed policy evaluation']]);

const expiredPolicy = searchPolicy(policy, 60_003);
assert.deepEqual(reviewPolicy(expiredPolicy).coverageWorkflows.map(item => [item.workflow, item.gaps[0].reason]),
  [['checkout', 'The signed policy evaluation has expired'], ['returns', 'No current signed policy evaluation']]);
const successorPolicy = hash('replaced monitoring policy');
for (const enrolled of [policyCheckout, policyReturns]) {
  policyTrust.monitor(target, enrolled.id, 'operator', { version: enrolled.version, policy: successorPolicy }, start + 60_004);
}
const replacedPolicy = searchPolicy(policy, 60_005);
const replacedPolicyReview = reviewPolicy(replacedPolicy);
assert.deepEqual([replacedPolicyReview.scanned, replacedPolicyReview.matched, replacedPolicyReview.truncated], [2, 0, false]);
assert.deepEqual(replacedPolicyReview.coverageWorkflows, []);

const changedPolicy = openSignedEnvelope(confirmedPolicy, 'trust-target-graph-impact', [scope.coordinator]).payload;
const changedRecord = changedPolicy.records[0];
const changedGraph = changedRecord.graph;
const { payload: healthAtWrongTime } = openSignedEnvelope(changedGraph.documents[changedGraph.policyLookup.evidenceSha256],
  'workflow-health', [scope.coordinator]);
healthAtWrongTime.at = at(8);
const alternateHealth = seal(healthAtWrongTime, coordinator.privateKey);
delete changedGraph.documents[changedGraph.policyLookup.evidenceSha256];
changedGraph.policyLookup.evidenceSha256 = hash(alternateHealth);
changedGraph.documents[hash(alternateHealth)] = alternateHealth;
changedGraph.edges.find(edge => edge.relation === 'evaluates-under').sources[0].reference = hash(alternateHealth);
const { revision: oldPolicyRevision, at: policyAt, name: policyGraphName, configuration: policyConfig,
  evidenceSources: policySources, documents: policyDocuments, ...policyProjection } = changedGraph;
changedRecord.input.revision = changedGraph.revision = hash(policyProjection);
changedRecord.result = traverseGraph(changedGraph, changedRecord.input);
assert.throws(() => reviewPolicy(seal(changedPolicy, coordinator.privateKey)), /Workflow health differs from the signed policy monitoring session/);
policyDatabase.close();

const materialDatabase = new DatabaseSync(':memory:');
const materialTrust = new TrustOperations(materialDatabase, new Map([[target, scope]]));
const materialTopology = new TrustTopology(materialTrust, () => null);
materialTrust.topology = materialTopology;
const materialGraph = new TrustGraph(materialTrust, materialTopology);
materialTrust.graph = materialGraph;
materialTrust.discover(target, discover(), start);
const oldPin = hash('declared and exercised public-key pin');
const newPin = hash('loaded replacement public-key pin');
const otherBundle = hash('returns CA bundle');
const leafPin = hash('declared leaf pin');
const storeRule = { vantage: null, refresh: 'manual', issuer: null, distribution: null, runtime: evidenceKeyId(runtime.publicKey) };
const materialCheckout = materialTrust.confirm(target, 'checkout', 'operator', {
  snapshot: hash(materialTrust.snapshot(target)), requiredPaths: [path.id], successCriterion: 'Payment settled', maxAgeSeconds: 60,
  consumers: [{ ...storeRule, id: 'checkout-pin', path: path.id, store: 'public-key-pin', declaredDigest: oldPin },
    { ...storeRule, id: 'checkout-leaf', path: path.id, store: 'certificate-pin', declaredDigest: leafPin }],
}, start);
const materialReturns = materialTrust.confirm(target, 'returns', 'operator', {
  snapshot: hash(materialTrust.snapshot(target)), requiredPaths: [returnsPath.id], successCriterion: 'Return accepted', maxAgeSeconds: 60,
  consumers: [{ ...storeRule, id: 'returns-bundle', path: returnsPath.id, store: 'static-bundle' }],
}, start);
const searchMaterial = (consumerDigestSha256, offset) => materialGraph.report(target, null,
  { scope: 'target', direction: 'consumers', action: 'rotate', consumerDigestSha256 }, start + offset).evidence;
const reviewMaterial = document => verifyTrustExport(document, 'trust-target-graph-impact', scope);
const declarationOnly = searchMaterial(oldPin, 1);
const declaredMaterial = reviewMaterial(declarationOnly);
assert.equal(declaredMaterial.coverageProtocol, 'consumer-material');
assert.deepEqual(declaredMaterial.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
  [['checkout', 'ops', 'potential']]);
assert.deepEqual(declaredMaterial.coverageWorkflows.map(item => [item.workflow, item.gaps[0].consumer.id]),
  [['checkout', 'checkout-pin'], ['returns', 'returns-bundle']]);
const leafDeclaration = materialGraph.report(target, null,
  { scope: 'target', direction: 'consumers', action: 'revoke', certificateSha256: leafPin }, start + 1);
assert.equal(reviewMaterial(leafDeclaration.evidence).matched, 1, 'A manual certificate pin belongs in the certificate query');
assert.equal(reviewMaterial(searchMaterial(leafPin, 1)).matched, 0, 'The trust-store digest query scopes out certificate pins');

for (const enrolled of [materialCheckout, materialReturns]) {
  materialTrust.monitor(target, enrolled.id, 'operator', { version: enrolled.version, policy }, start + 2);
}
function attestStore(enrolled, path, consumer, stage, digest, offset) {
  const document = signConsumerEvidence({ targetSha256: scope.selected.targetSha256, workflow: enrolled.id, version: enrolled.version,
    path, policy, lane: 'live', vantage: null, consumer, stage, digest, observedAt: at(offset), stateAt: at(offset), validUntil: null },
  runtime.privateKey);
  materialTrust.observeConsumer(target, enrolled.id, document, start + offset);
}
attestStore(materialCheckout, path.id, 'checkout-pin', 'loaded', newPin, 3);
attestStore(materialCheckout, path.id, 'checkout-pin', 'exercised', oldPin, 4);
attestStore(materialReturns, returnsPath.id, 'returns-bundle', 'loaded', otherBundle, 3);
attestStore(materialReturns, returnsPath.id, 'returns-bundle', 'exercised', otherBundle, 4);

const exercisedMaterial = searchMaterial(oldPin, 5);
const loadedMaterial = searchMaterial(newPin, 5);
const bundleMaterial = searchMaterial(otherBundle, 5);
for (const [report, fingerprint, sourceKind] of [
  [exercisedMaterial, oldPin, 'consumer-exercised'], [loadedMaterial, newPin, 'consumer'],
]) {
  const summary = reviewMaterial(report);
  assert.deepEqual(summary.workflowDependencies.map(row => row.workflow), ['checkout']);
  assert.deepEqual(summary.coverageWorkflows.map(row => [row.workflow, row.gaps[0].reason]),
    [['checkout', 'Loaded and exercised digests differ']]);
  const { payload } = openSignedEnvelope(report, 'trust-target-graph-impact', [scope.coordinator]);
  const { graph: storedGraph } = payload.records[0];
  const material = storedGraph.nodes.find(node => node.kind === 'credential' && node.ref === fingerprint);
  assert.ok(storedGraph.edges.some(edge => edge.to === material.id && edge.sources.some(source => source.kind === sourceKind &&
    source.status === 'observed' && source.reference)), 'The exact search retains the effective stage receipt');
}
assert.deepEqual(reviewMaterial(bundleMaterial).workflowDependencies.map(row => row.workflow), ['returns']);
const unknownMaterial = searchMaterial(hash('unseen consumer digest'), 5);
assert.equal(reviewMaterial(unknownMaterial).matched, 0);
assert.deepEqual(reviewMaterial(unknownMaterial).coverageWorkflows.map(row => row.workflow), ['checkout']);

attestStore(materialCheckout, path.id, 'checkout-pin', 'exercised', newPin, 6);
const expiredMaterial = searchMaterial(newPin, 60_006);
assert.ok(reviewMaterial(expiredMaterial).coverageWorkflows.some(row => row.workflow === 'checkout' &&
  row.gaps.some(gap => gap.consumer.load === 'stale' && gap.consumer.use === 'stale')));
const currentMaterial = searchMaterial(newPin, 7);
assert.deepEqual(reviewMaterial(currentMaterial).coverageWorkflows, []);
const { payload: omittedUse } = openSignedEnvelope(currentMaterial, 'trust-target-graph-impact', [scope.coordinator]);
const materialRecord = omittedUse.records[0];
const materialSnapshot = materialRecord.graph;
materialSnapshot.edges = materialSnapshot.edges.filter(edge => !edge.sources.some(source => source.kind === 'consumer-exercised'));
const { revision: priorMaterialRevision, at: materialAt, name: materialName, configuration: materialSettings,
  evidenceSources: materialSources, documents: materialDocuments, consumerCoverageEvidence: materialCoverage,
  ...materialProjection } = materialSnapshot;
materialSnapshot.revision = materialRecord.input.revision = hash(materialProjection);
materialRecord.result = traverseGraph(materialSnapshot, materialRecord.input);
assert.throws(() => reviewMaterial(seal(omittedUse, coordinator.privateKey)), /Graph omitted required consumer material evidence/);
materialDatabase.close();

if (process.env.TRUSTSPAN_GRAPH_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_GRAPH_EVIDENCE, JSON.stringify({
  scope: 'Synthetic checkout service, queue, workload identity, federation verifier and partner graph',
  evidenceClass: 'fixture', sourceRevision: process.env.GITHUB_SHA ?? null, verification,
  study: study.evidence, acrossWorkflows: targetStudy.evidence, partialSource: after.evidence,
  algorithmQueries, incompleteTls: incompleteQuery.evidence,
  missingTls: missingTls.evidence, unknownRsaSize: unknownRsaSize.evidence, observedDifferentTls: observedDifferentTls.evidence,
  delegatedIdentityLookup: { pinned: exactPinnedPrincipal.evidence, unknown: exactUnknownIdentity.evidence,
    agent: exactAgentRole.evidence, principal: exactPrincipalRole.evidence, absent: exactAbsentIdentity.evidence },
  exactAlgorithmLookup: { unknown: exactMissingAlgorithm.evidence, absent: exactAbsentAlgorithm.evidence,
    rsaFamily: exactRsaFamily.evidence, rsa2048: exactRsa2048.evidence, known: exactKnownAlgorithm.evidence },
  missingCa: missingCa.evidence, unknownCa: unknownCa.evidence, differentCa: differentCa.evidence,
  matchingCa: matchingCa.evidence, missingLdapsCa: missingLdapsCa.evidence,
  missingLeaf: missingLeaf.evidence, missingLdapsLeaf: missingLdapsLeaf.evidence, differentLeaf: differentLeaf.evidence,
  matchingLeaf: matchingLeaf.evidence, unknownLeafReceipt: unknownLeafReceipt.evidence, workflowLeaf: workflowLeaf.evidence,
  crossRole: crossRole.evidence, crossRoleFromLeaf: crossRoleFromLeaf.evidence,
  sameWorkflowRoles: sameWorkflowRoles.evidence, unknownBothRoles: unknownBothRoles.evidence,
  policyLookup: { pending: pendingPolicy, confirmed: confirmedPolicy, expired: expiredPolicy, replaced: replacedPolicy },
  consumerMaterialLookup: { declarationOnly, exercised: exercisedMaterial, loaded: loadedMaterial, bundle: bundleMaterial,
    unresolved: unknownMaterial, current: currentMaterial, expired: expiredMaterial },
  exactCertificateLookup: { mixedRoles: exactMixedRoles.evidence, ldapsUnknown: exactLdaps.evidence,
    noMatch: exactNoCertificate.evidence, noMatchWithUnknown: exactUnknownCertificate.evidence },
  tlsServerKeyImpact: { pending: pendingPeerKey.evidence, missing: missingPeerKey.evidence, matching: matchingPeerKey.evidence,
    scoped: scopedKey.evidence, unknownReceipt: unknownKeyReceipt.evidence, different: differentPeerKey.evidence,
    exactLookup: { matching: exactMatch.evidence, unknown: exactUnknown.evidence, absent: exactAbsence.evidence } },
}, null, 2) + '\n');
db.close();
console.log('Verified typed trust relationships, scoped authorities, cycle-safe impact, alternative keys, external coverage gaps, distinct TLS algorithm uses, and source refresh.');
