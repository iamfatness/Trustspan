import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape } from '../../src/release-state.mjs';
import { inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { TrustGraph, signGraphSnapshot } from '../../src/trust-graph.mjs';
import { approveAlternativeRehearsal, verifyAlternativeRehearsal } from '../../src/trust-graph-alternative-review.mjs';
import { impactReport } from '../../src/trust-impact.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const fixtureKind = 'https-trust-anchor-fixture';
const verify = (document, kind, scope) => verifyTrustExport(document, kind, scope);
const opened = (document, kind, scope) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;

function review({ verification, evidence }, revision) {
  const scope = verificationScope(verification);
  const packet = opened(evidence, fixtureKind, scope);
  requireShape(packet, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'legacyAnchor', 'newAnchor',
    'serverCertificate', 'rotation', 'pending', 'revocation', 'verifiedRevocation', 'retiredLeaf', 'graph', 'impact', 'inventory', 'health']);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.evidenceClass, 'fixture');
  assert.equal(packet.sourceRevision, revision);
  const { rotation, pending, revocation, graph, impact, inventory, health, legacyAnchor, newAnchor, serverCertificate } = packet;
  assert.equal(verifyAlternativeRehearsal(pending, scope).checks[0].reason, 'application-unverified');
  const replacement = verifyAlternativeRehearsal(rotation, scope);
  assert.equal(replacement.status, 'verified');
  assert.equal(replacement.subject.ref, legacyAnchor);
  assert.equal(replacement.checks[0].role, 'tls-trust-anchor');
  assert.equal(replacement.checks[0].alternative.ref, newAnchor);
  assert.equal(replacement.checks[0].previousTrust, 'unverified');
  const retirement = verifyAlternativeRehearsal(revocation, scope);
  assert.equal(retirement.status, 'held');
  assert.equal(retirement.checks[0].reason, 'retired-material-rejection-unverified');
  assert.equal(retirement.checks[0].owner.id, 'order-support');
  const confirmed = verifyAlternativeRehearsal(packet.verifiedRevocation, scope);
  assert.equal(confirmed.status, 'verified');
  assert.equal(confirmed.checks[0].role, 'tls-trust-anchor');
  assert.equal(confirmed.checks[0].previousTrust, 'rejected');
  const rehearsal = opened(packet.verifiedRevocation.rehearsal, 'workflow-rehearsal', scope);
  const control = rehearsal.paths[0].locations[0].retirement;
  assert.equal(control.identitySha256, legacyAnchor);
  assert.equal(control.anchorControl.candidateAnchorSha256, newAnchor);
  assert.equal(control.anchorControl.leafSha256, packet.retiredLeaf);
  assert.notEqual(control.anchorControl.leafSha256, serverCertificate);

  const graphSummary = verify(graph, 'trust-graph-impact', scope);
  const graphPayload = opened(graph, 'trust-graph-impact', scope);
  assert.equal(graphPayload.result.subject.ref, newAnchor);
  assert.ok(graphSummary.matchesByConfidence.confirmed > 0);
  const anchorEdge = graphPayload.graph.edges.find(edge => edge.to === graphPayload.result.subject.id && edge.relation === 'trusts');
  assert.ok(anchorEdge.sources.some(source => source.kind === 'probe' && source.status === 'observed' && source.fromRef === 'entry:checkout'));
  assert.equal(verify(impact, 'trust-impact', scope).observed, 1);
  const match = opened(impact, 'trust-impact', scope).workflows[0].matches[0];
  assert.equal(match.certificateRole, 'trust-anchor');
  assert.equal(match.owner.id, 'order-support');
  const cbom = verifyCbomCoverage(inventory, health, scope);
  assert.equal(cbom.pairs[0].certificateSha256, serverCertificate);
  assert.equal(cbom.pairs[0].transport.trustAnchorSha256, newAnchor);
  assert.notEqual(newAnchor, serverCertificate);
}

const key = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const digest = cert => new X509Certificate(readFileSync(cert)).fingerprint256.replaceAll(':', '').toLowerCase();

function certificate(directory, name, parent, extensions) {
  const key = join(directory, name + '.key');
  const cert = join(directory, name + '.pem');
  const request = join(directory, name + '.csr');
  const openssl = args => execFileSync('openssl', args, { stdio: 'ignore' });
  if (parent) {
    const extfile = join(directory, name + '.ext');
    writeFileSync(extfile, extensions);
    openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + name,
      '-keyout', key, '-out', request]);
    openssl(['x509', '-req', '-in', request, '-CA', parent.cert, '-CAkey', parent.key, '-CAcreateserial', '-days', '1',
      '-extfile', extfile, '-out', cert]);
  } else {
    openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1', '-subj', '/CN=' + name,
      '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-keyout', key, '-out', cert]);
  }
  return { key, cert, sha256: digest(cert) };
}

async function generate(revision) {
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-https-anchor-'));
  const servers = [];
  const db = new DatabaseSync(':memory:');
    const received = new Set();
  const retiredRequests = [];
  const material = (pair, issuer) => ({ key: readFileSync(pair.key),
    cert: issuer ? Buffer.concat([readFileSync(pair.cert), readFileSync(issuer.cert)]) : readFileSync(pair.cert) });
  async function serve(pair, { requests, issuer, rotate } = {}) {
    const server = createServer(material(pair, issuer), (request, response) => {
      received.add(request.headers['x-trustspan-operation']);
      requests?.push(request.headers['x-trustspan-operation']);
      response.end('transport succeeded');
    });
    if (rotate) server.on('connection', () => {
      rotate.connections++;
      if (rotate.connections === 1) server.setSecureContext(material(rotate.replacement));
    });
    servers.push(server);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return 'https://127.0.0.1:' + server.address().port + '/checkout';
  }
  try {
    const [coordinator, approver, observer, source, application] = Array.from({ length: 5 }, key);
    const root = certificate(directory, 'fixture-root');
    const ca = 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n';
    const leaf = 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n';
    const legacy = certificate(directory, 'legacy', root, ca);
    const successor = certificate(directory, 'successor', root, ca);
    const legacyLeaf = certificate(directory, 'legacy-checkout', legacy, leaf);
    const successorLeaf = certificate(directory, 'successor-checkout', successor, leaf);
    const legacyUrl = await serve(legacyLeaf, { requests: retiredRequests });
    const successorUrl = await serve(successorLeaf);
    const signingKeyFile = join(directory, 'observer.pem');
    writeFileSync(signingKeyFile, observer.privateKey);
    const mixed = join(directory, 'multiple-anchors.pem');
    writeFileSync(mixed, Buffer.concat([readFileSync(legacy.cert), readFileSync(successor.cert)]));

    const policy = hash('approved successor policy');
    const manifest = { schemaVersion: 1, targetId: 'https-anchor-fixture', environment: 'fixture-checkout',
      topology: 'operator-runner', profile: 'gateway-tls', policySha256: hash('fixture live policy') };
    const { targetId } = manifest;
    const { targetSha256 } = target(manifest);
    const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
      trust: { schemaVersion: 1, environment: manifest.environment, targetSha256, maxObservationAgeSeconds: 120,
        maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey], evidenceKeys: [observer, source, application].map(pair => pair.publicKey) } };
    const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
    const trust = new TrustOperations(db, new Map([[targetId, scope]]));
    const topology = new TrustTopology(trust, () => null);
    trust.topology = topology;
    const graph = new TrustGraph(trust, topology);
    const start = Date.now();
    const workflow = 'checkout';
    const owner = { id: 'order-support', name: 'Order support' };
    const from = { id: 'entry:' + workflow, name: 'Order client' };
    const to = { id: 'order-api', name: 'Order API', ci: { id: 'checkout-ci', owner, support: owner } };
    const path = hash({ from: from.id, to: to.id });
    const snapshot = trust.discover(targetId, { workflows: [{ id: workflow, name: 'Checkout', entry: to,
      edges: [{ id: path, from, to, sources: ['configured-entry'] }] }], services: [from, to], unmatched: [] }, start);
    const outcome = { assertion: 'order-acknowledged', source: 'checkout-ledger', provenance: 'application' };
    const vantage = 'order-client';
    const { version } = trust.confirm(targetId, workflow, 'operator', { snapshot: hash(snapshot), requiredPaths: [path],
      successCriterion: 'Accept and acknowledge the fixture order', maxAgeSeconds: 60,
      vantages: { [path]: [{ id: vantage, signer: evidenceKeyId(observer.publicKey) }] },
      outcomes: { [path]: { ...outcome, signer: evidenceKeyId(application.publicKey) } },
    }, start);
    trust.monitor(targetId, workflow, 'operator', { version, policy: manifest.policySha256 }, start);
    const configured = graph.configure(targetId, workflow, 'operator', { version, revision: null,
      sources: [{ id: 'checkout-runtime', kind: 'runtime', signer: evidenceKeyId(source.publicKey), maxAgeSeconds: 60 }],
      declared: [] }, start);
    graph.observe(targetId, workflow, signGraphSnapshot({ targetSha256, workflow, version, enrollment: configured.sources[0].enrollment,
      source: 'checkout-runtime', observedAt: new Date(start).toISOString(), coverage: 'complete',
      edges: [{ from: { kind: 'service', ref: from.id, name: from.name },
        to: { kind: 'certificate', ref: successor.sha256, name: 'Successor CA' }, relation: 'alternative' }],
    }, source.privateKey), start);

    const config = { targetSha256, workflow, version, path, vantage, signingKeyFile, disallowedIdentities: [],
      expectedStatus: 200, lane: 'live', policy: manifest.policySha256, url: legacyUrl, caFile: legacy.cert, trustAnchorSha256: legacy.sha256,
      operationSha256: hash('baseline order') };
    const observerKey = createPublicKey(observer.publicKey);
    async function record(input) {
      const document = await runTrustProbe(input);
      trust.observe(targetId, workflow, document, Date.now());
      return document;
    }
    function acknowledge(input) {
      const { operationSha256, lane, policy } = input;
      assert.ok(received.has(operationSha256), 'Application ledger only acknowledges a received operation');
      const now = Date.now();
      trust.observeOutcome(targetId, workflow, signWorkflowOutcome({ targetSha256, workflow, version, path, vantage, lane, policy,
        operationSha256, ...outcome, eventSha256: hash({ operationSha256, assertion: outcome.assertion }),
        observedAt: new Date(now).toISOString(), result: 'passed' }, application.privateKey), now);
    }
    const { payload: baselineProbe } = openSignedEnvelope(await record(config), 'workflow-check', [observerKey]);
    assert.equal(baselineProbe.transport.trustAnchorSha256, legacy.sha256);
    acknowledge(config);

    function study(anchor, action, now) {
      const view = graph.view(targetId, workflow, now);
      const node = view.nodes.find(node => node.kind === 'certificate' && node.ref === anchor);
      return graph.report(targetId, workflow, { revision: view.revision, subject: node.id, direction: 'consumers', action }, now);
    }
    const approvedAt = Date.now();
    const rotate = study(legacy.sha256, 'rotate', approvedAt);
    const revoke = study(legacy.sha256, 'revoke', approvedAt);
    assert.equal(rotate.alternatives.length, 1);
    const operationSha256 = hash('approved synthetic replacement order');
    const since = new Date(approvedAt + 1).toISOString();
    const plan = { schemaVersion: 1, evidenceClass: 'fixture', policy, from: since, to: new Date(approvedAt + 55_000).toISOString(),
      checks: [{ edge: rotate.alternatives[0].edge, path, observer: vantage, operationSha256 }] };
    const approvals = [rotate, revoke].map(impact => approveAlternativeRehearsal(plan, impact.evidence, scope, approver.privateKey, approvedAt));
    const retirementOperation = hash('approved synthetic CA retirement order');
    const retirementPlan = { ...plan, checks: [{ ...plan.checks[0], operationSha256: retirementOperation }] };
    const retirementApproval = approveAlternativeRehearsal(retirementPlan, revoke.evidence, scope, approver.privateKey, approvedAt);
    const candidate = { ...config, url: successorUrl, caFile: successor.cert, trustAnchorSha256: successor.sha256,
      policy, lane: 'rehearsal', operationSha256, expectedIdentity: successorLeaf.sha256 };
    await assert.rejects(runTrustProbe({ ...candidate, caFile: mixed }), /only the pinned TLS CA/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: legacy.cert }), /only the pinned TLS CA/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: successorLeaf.cert, trustAnchorSha256: successorLeaf.sha256 }), /end-entity/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: undefined }), /Supply the pinned TLS CA/);
    async function read(input) {
      return openSignedEnvelope(await runTrustProbe(input), 'workflow-check', [observerKey]).payload;
    }
    const wrong = await read({ ...candidate, caFile: legacy.cert, trustAnchorSha256: legacy.sha256 });
    assert.equal(wrong.trust, 'rejected');
    assert.equal(wrong.transport, undefined);
    const disallowed = await read({ ...candidate, operationSha256: hash('disallowed order'), disallowedIdentities: [successor.sha256] });
    assert.equal(disallowed.trust, 'disallowed');
    assert.equal(disallowed.transport.trustAnchorSha256, undefined);
    const failed = await read({ ...candidate, operationSha256: hash('failed order'), expectedStatus: 201 });
    assert.equal(failed.operation, 'failed');
    assert.equal(failed.transport.trustAnchorSha256, successor.sha256);
    await delay(2);
    assert.ok(!received.has(candidate.operationSha256));
    await record(candidate);
    function packet(index, approval = approvals[index], now = Date.now()) {
      const initial = [rotate, revoke][index];
      return { approval, impact: initial.evidence, rehearsal: trust.rehearse(targetId, workflow, policy, since, now),
        currentImpact: study(legacy.sha256, ['rotate', 'revoke'][index], now).evidence };
    }
    const pending = packet(0);
    acknowledge(candidate);
    const rotation = packet(0);
    const revocation = packet(1);

    const retiredChallenge = { url: legacyUrl, identitySha256: legacy.sha256, caFile: legacy.cert };
    await assert.rejects(runTrustProbe({ ...candidate, retiredChallenge: { url: legacyUrl, identitySha256: successor.sha256,
      caFile: successor.cert } }), /different pinned CAs/);
    const unknown = await read({ ...candidate, operationSha256: hash('unknown retired peer'),
      retiredChallenge: { ...retiredChallenge, url: successorUrl } });
    assert.equal(unknown.retirement.outcome, 'unverified');
    assert.equal(unknown.retirement.anchorControl, undefined);
    const endpointRotation = { replacement: successorLeaf, connections: 0 };
    const rotatedEndpoint = await serve(legacyLeaf, { rotate: endpointRotation });
    const changedPeer = await read({ ...candidate, operationSha256: hash('changed retired peer'),
      retiredChallenge: { ...retiredChallenge, url: rotatedEndpoint } });
    assert.equal(changedPeer.retirement.outcome, 'unverified', 'Both retired control handshakes must present the same leaf');
    assert.equal(changedPeer.retirement.anchorControl, undefined);
    assert.equal(endpointRotation.connections, 2);
    const rootCandidateUrl = await serve(successorLeaf, { issuer: successor });
    const rootTrustedLegacyUrl = await serve(legacyLeaf, { issuer: legacy });
    const stillAccepted = await read({ ...candidate, url: rootCandidateUrl, caFile: root.cert, trustAnchorSha256: root.sha256,
      operationSha256: hash('retired peer still accepted'), retiredChallenge: { ...retiredChallenge, url: rootTrustedLegacyUrl } });
    assert.equal(stillAccepted.retirement.outcome, 'accepted', 'An overlapping surviving CA still accepts the retired leaf');
    assert.equal(stillAccepted.retirement.anchorControl.leafSha256, legacyLeaf.sha256);
    const retirementInput = { ...candidate, operationSha256: retirementOperation, retiredChallenge };
    assert.ok(!received.has(retirementOperation));
    const retiredDocument = await record(retirementInput);
    acknowledge(retirementInput);
    const verifiedRevocation = packet(1, retirementApproval);
    const { payload: mismatchedControl } = openSignedEnvelope(retiredDocument, 'workflow-check', [observerKey]);
    mismatchedControl.retirement.anchorControl.candidateAnchorSha256 = root.sha256;
    assert.throws(() => trust.observe(targetId, workflow, seal(mismatchedControl, observer.privateKey), Date.now()), /distinct current and retired anchors/);
    assert.deepEqual(retiredRequests, [config.operationSha256], 'The retired endpoint must receive only the baseline HTTP operation');

    const live = { ...candidate, lane: 'live', policy: config.policy, operationSha256: hash('replacement live order') };
    const liveDocument = await record(live);
    const caSubject = { kind: 'certificate', id: successor.sha256 };
    const pendingImpact = impactReport(trust, topology, targetId, caSubject, Date.now());
    assert.equal(pendingImpact.workflows[0].matches[0].confidence, 'observed');
    assert.notEqual(pendingImpact.workflows[0].matches[0].status, 'healthy');
    acknowledge(live);
    const now = Date.now();
    const health = trust.healthReport(targetId, workflow, now);
    const { bom, mtlsReceipts } = inventoryCbom(trust, topology, targetId, now, undefined, [], true, { workflowId: workflow });
    const inventory = signCbom(bom, scope, mtlsReceipts, undefined, { workflowHealthSha256: hash(health) });
    const { payload: invalid } = openSignedEnvelope(liveDocument, 'workflow-check', [observerKey]);
    invalid.trust = 'disallowed';
    assert.throws(() => trust.observe(targetId, workflow, seal(invalid, observer.privateKey), now), /accepted HTTPS observation/);
    const impact = impactReport(trust, topology, targetId, caSubject, now).evidence;
    const changedImpact = opened(impact, 'trust-impact', scope);
    changedImpact.subject.id = legacy.sha256;
    assert.throws(() => verify(seal(changedImpact, scope.privateKey), 'trust-impact', scope), /strictly equal/);
    const mismatched = structuredClone(bom);
    mismatched.services[0].properties.find(item => item.name === 'trustspan:tls-trust-anchor').value = 'urn:wrong';
    assert.throws(() => verifyCbomCoverage(signCbom(mismatched, scope, mtlsReceipts), health, scope), /trust anchor differs from signed health/);
    const caImpact = study(successor.sha256, 'rotate', now);
    const changedGraph = opened(caImpact.evidence, 'trust-graph-impact', scope);
    const caEdge = changedGraph.graph.edges.find(edge => edge.to === changedGraph.result.subject.id && edge.relation === 'trusts');
    caEdge.sources[0].fromRef = to.id;
    assert.throws(() => verify(seal(changedGraph, scope.privateKey), 'trust-graph-impact', scope));
    const evidence = seal({ schemaVersion: 1, kind: fixtureKind, evidenceClass: 'fixture', sourceRevision: revision,
      newAnchor: successor.sha256, legacyAnchor: legacy.sha256, serverCertificate: successorLeaf.sha256, retiredLeaf: legacyLeaf.sha256,
      rotation, pending, revocation, verifiedRevocation, graph: caImpact.evidence, impact, health, inventory }, scope.privateKey);
    return { verification, evidence };
  } finally {
    await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

const [mode, filename, revision] = process.argv.slice(2);
if (mode === '--verify') {
  assert.match(revision, /^[a-f0-9]{40}$/);
  review(JSON.parse(readFileSync(filename, 'utf8')), revision);
} else {
  assert.ok(mode === undefined || mode === '--generate');
  const sourceRevision = revision ?? '0'.repeat(40);
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  const packet = await generate(sourceRevision);
  review(packet, sourceRevision);
  if (filename) writeFileSync(filename, JSON.stringify(packet) + '\n');
}
console.log('Verified HTTPS trust anchor, directed client impact, scoped CBOM, same-order recovery, and authenticated CA retirement.');
