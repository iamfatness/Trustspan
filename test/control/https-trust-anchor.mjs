import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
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
import { cbomReference, cbomTlsComponents, cbomTlsServerKey, inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { importCbomDeclarations } from '../../src/trust-cbom-import.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { TrustGraph, signGraphSnapshot } from '../../src/trust-graph.mjs';
import { approveAlternativeRehearsal, retiredCaControlBinding, verifyAlternativeRehearsal } from '../../src/trust-graph-alternative-review.mjs';
import { impactReport } from '../../src/trust-impact.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const fixtureKind = 'https-trust-anchor-fixture';
const verify = (document, kind, scope) => verifyTrustExport(document, kind, scope);
const opened = (document, kind, scope) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;

function review({ verification, evidence }, revision, { requireRsaInventory = false, requireServerKey = false, requireCbomImport = false } = {}) {
  const scope = verificationScope(verification);
  const packet = opened(evidence, fixtureKind, scope);
  requireShape(packet, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'legacyAnchor', 'newAnchor',
    'serverCertificate', 'rotation', 'pending', 'revocation', 'verifiedRevocation', 'retiredLeaf', 'graph', 'impact', 'inventory', 'health',
    'endpoint', 'transition', 'unapprovedControl', 'wrongControlEndpoint', 'wrongControlLeaf',
    ...(Object.hasOwn(packet, 'rsaInventory') ? ['rsaInventory'] : []), ...(Object.hasOwn(packet, 'untimedKeyInventory') ? ['untimedKeyInventory'] : []),
    ...(Object.hasOwn(packet, 'importedCbom') ? ['importedCbom'] : [])]);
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
  assert.deepEqual(confirmed.checks[0].retiredCaControl,
    { endpointSha256: control.anchorControl.endpointSha256, leafSha256: packet.retiredLeaf });
  assert.equal(verifyAlternativeRehearsal(packet.unapprovedControl, scope).checks[0].reason, 'retired-ca-control-unapproved');
  for (const [attempt, field] of [[packet.wrongControlEndpoint, 'endpointSha256'], [packet.wrongControlLeaf, 'leafSha256']]) {
    const verdict = verifyAlternativeRehearsal(attempt, scope);
    assert.equal(verdict.status, 'held');
    const mismatched = opened(attempt.rehearsal, 'workflow-rehearsal', scope).paths[0].locations[0].retirement;
    assert.equal(mismatched.outcome, 'rejected', 'The observer must really have rejected the alternate control');
    assert.notEqual(mismatched.anchorControl[field], verdict.checks[0].retiredCaControl[field]);
    assert.equal(verdict.checks[0].reason, 'retired-ca-control-mismatch');
  }

  const graphSummary = verify(graph, 'trust-graph-impact', scope);
  const graphPayload = opened(graph, 'trust-graph-impact', scope);
  assert.equal(graphPayload.result.subject.ref, newAnchor);
  assert.deepEqual(Object.values(graphPayload.graph.requiredHttpsLocations)[0][0].endpoint, packet.endpoint);
  assert.ok(graphSummary.matchesByConfidence.confirmed > 0);
  const anchorEdge = graphPayload.graph.edges.find(edge => edge.to === graphPayload.result.subject.id && edge.relation === 'trusts');
  assert.ok(anchorEdge.sources.some(source => source.kind === 'probe' && source.status === 'observed' && source.fromRef === 'entry:checkout'));
  assert.equal(verify(impact, 'trust-impact', scope).observed, 1);
  const match = opened(impact, 'trust-impact', scope).workflows[0].matches[0];
  assert.equal(match.certificateRole, 'trust-anchor');
  assert.equal(match.owner.id, 'order-support');
  assert.deepEqual(match.httpsLocation.endpoint, packet.endpoint);
  const transition = opened(packet.transition, 'trust-transition', scope);
  verifyTransitionCoverage(packet.transition, health, scope);
  assert.deepEqual(transition.cohorts[0].httpsEndpoint, packet.endpoint);
  const cbom = verifyCbomCoverage(inventory, health, scope);
  assert.equal(cbom.pairs[0].certificateSha256, serverCertificate);
  assert.equal(cbom.pairs[0].transport.trustAnchorSha256, newAnchor);
  assert.notEqual(newAnchor, serverCertificate);
  if (requireCbomImport) assert.ok(packet.importedCbom, 'Candidate evidence must include the imported CycloneDX declaration');
  if (packet.importedCbom) {
    const { input, impact } = packet.importedCbom;
    const declarations = importCbomDeclarations([input], new Set([cbom.pairs[0].path]));
    assert.deepEqual(declarations, opened(health, 'workflow-health', scope).cbomDeclarations);
    const [imported] = cbom.pairs[0].cbomDeclarations;
    assert.equal(imported.bomSha256, hash(input.bom));
    assert.equal(imported.references.length, 2);
    const importedImpact = verify(impact, 'trust-graph-impact', scope);
    assert.equal(importedImpact.workflowDependency.confidence, 'potential');
    const signed = opened(impact, 'trust-graph-impact', scope);
    assert.ok(signed.graph.edges.find(edge => edge.to === signed.result.subject.id && edge.relation === 'trusts')
      ?.sources.some(source => source.kind === 'cbom-import' && source.status === 'declared' && source.bomSha256 === imported.bomSha256));
  }
  if (requireServerKey) assert.ok(packet.untimedKeyInventory, 'Candidate evidence must include the unknown HTTPS server key checkpoint');
  if (packet.untimedKeyInventory) {
    assert.equal(cbom.observedServerKeyPairs, 1);
    assert.equal(cbom.pairs[0].tlsServerKeyRef, cbomReference(cbom.targetSha256, 'tls-server-key', cbom.pairs[0].transport.publicKeySha256));
    const { inventory, health } = packet.untimedKeyInventory;
    const unknown = verifyCbomCoverage(inventory, health, scope);
    assert.equal(unknown.unknownServerKeyPairs, 1);
    assert.equal(unknown.pairs[0].tlsServerKeyRef, undefined);
    assert.equal(unknown.pairs[0].probeReceipt.timing, 'unknown');
    assert.equal(unknown.pairs[0].supportGroup, 'order-support');
  }
  if (requireRsaInventory) assert.ok(packet.rsaInventory, 'Candidate evidence must include observed RSA TLS inventory');
  if (packet.rsaInventory) {
    const observed = verifyCbomCoverage(packet.rsaInventory.inventory, packet.rsaInventory.health, scope);
    assert.equal(observed.workflowHealthBound, true);
    assert.equal(observed.observedPairs, 1);
    const pair = observed.pairs[0];
    assert.equal(pair.supportGroup, 'order-support');
    assert.equal(pair.certificateSha256, packet.rsaInventory.leaf);
    assert.equal(pair.transport.trustAnchorSha256, newAnchor);
    assert.equal(pair.transport.publicKeyAlgorithm, 'rsa');
    assert.equal(pair.transport.rsaBits, 2048);
    assert.equal(pair.transport.signatureOid, '1.2.840.10045.4.3.2');
    assert.equal(pair.transport.keyExchange?.toLowerCase(), 'x25519');
    if (requireServerKey) {
      assert.equal(pair.tlsServerKeyRef, cbomReference(observed.targetSha256, 'tls-server-key', pair.transport.publicKeySha256));
      assert.notEqual(pair.tlsServerKeyRef, cbom.pairs[0].tlsServerKeyRef);
    }
  }
}

const key = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const digest = cert => new X509Certificate(readFileSync(cert)).fingerprint256.replaceAll(':', '').toLowerCase();
const keyDigest = cert => createHash('sha256').update(new X509Certificate(readFileSync(cert)).publicKey.export({ type: 'spki', format: 'der' }))
  .digest('hex');

function certificate(directory, name, parent, extensions, keyType = 'ec') {
  const key = join(directory, name + '.key');
  const cert = join(directory, name + '.pem');
  const request = join(directory, name + '.csr');
  const openssl = args => execFileSync('openssl', args, { stdio: 'ignore' });
  if (parent) {
    const extfile = join(directory, name + '.ext');
    writeFileSync(extfile, extensions);
    const keyOptions = keyType === 'rsa' ? ['rsa:2048'] : ['ec', '-pkeyopt', 'ec_paramgen_curve:P-256'];
    openssl(['req', '-new', '-newkey', ...keyOptions, '-noenc', '-subj', '/CN=' + name,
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
    const leaf = 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n';
    const legacy = certificate(directory, 'legacy', root, ca);
    const successor = certificate(directory, 'successor', root, ca);
    const legacyLeaf = certificate(directory, 'legacy-checkout', legacy, leaf);
    const unapprovedLeaf = certificate(directory, 'other-legacy-checkout', legacy, leaf);
    const successorLeaf = certificate(directory, 'successor-checkout', successor, leaf);
    const activeUrl = new URL(await serve(legacyLeaf));
    const activeServer = servers.at(-1);
    activeUrl.searchParams.set('lane', 'fixture');
    const legacyUrl = await serve(legacyLeaf, { requests: retiredRequests });
    const retiredServer = servers.at(-1);
    const mirrorUrl = await serve(legacyLeaf, { requests: retiredRequests });
    const lookalikeUrl = new URL(await serve(successorLeaf));
    lookalikeUrl.search = activeUrl.search;
    const endpoint = { hostname: activeUrl.hostname, port: Number(activeUrl.port),
      requestTargetSha256: createHash('sha256').update(activeUrl.pathname + activeUrl.search).digest('hex') };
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
    const input = { path, componentRefs: ['previous-leaf', 'successor-key'],
      bom: { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [
        { type: 'cryptographic-asset', name: 'Previous X.509 certificate', 'bom-ref': 'previous-leaf',
          cryptoProperties: { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } },
          hashes: [{ alg: 'SHA-256', content: legacyLeaf.sha256.toUpperCase() }] },
        { type: 'cryptographic-asset', name: 'Successor public key', 'bom-ref': 'successor-key',
          cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
          hashes: [{ alg: 'SHA-256', content: keyDigest(successorLeaf.cert) }] },
        { type: 'application', name: 'Unrelated application', 'bom-ref': 'unrelated-app' },
      ] } };
    const confirmation = { snapshot: hash(snapshot), requiredPaths: [path],
      successCriterion: 'Accept and acknowledge the fixture order', maxAgeSeconds: 60,
      vantages: { [path]: [{ id: vantage, signer: evidenceKeyId(observer.publicKey), endpoint }] },
      outcomes: { [path]: { ...outcome, signer: evidenceKeyId(application.publicKey) } },
    };
    const confirm = cbomImports => trust.confirm(targetId, workflow, 'operator', { ...confirmation, cbomImports }, start);
    assert.throws(() => confirm([{ ...input, path: hash('outside the workflow') }]), /outside required workflow paths/);
    assert.throws(() => confirm([{ ...input, componentRefs: ['unrelated-app'] }]), /Select a cryptographic asset/);
    const { version, cbomDeclarations } = confirm([input]);
    assert.equal(cbomDeclarations[0].assets.length, 2);
    assert.equal(trust.confirm(targetId, workflow, 'operator', confirmation, start).version, version);
    trust.monitor(targetId, workflow, 'operator', { version, policy: manifest.policySha256 }, start);
    const configured = graph.configure(targetId, workflow, 'operator', { version, revision: null,
      sources: [{ id: 'checkout-runtime', kind: 'runtime', signer: evidenceKeyId(source.publicKey), maxAgeSeconds: 60 }],
      declared: [] }, start);
    graph.observe(targetId, workflow, signGraphSnapshot({ targetSha256, workflow, version, enrollment: configured.sources[0].enrollment,
      source: 'checkout-runtime', observedAt: new Date(start).toISOString(), coverage: 'complete',
      edges: [{ from: { kind: 'service', ref: from.id, name: from.name },
        to: { kind: 'certificate', ref: successor.sha256, name: 'Successor CA' }, relation: 'alternative' }],
    }, source.privateKey), start);

    const config = { targetSha256, workflow, version, path, vantage, signingKeyFile, disallowedIdentities: [], bindEndpoint: true,
      expectedStatus: 200, lane: 'live', policy: manifest.policySha256, url: activeUrl.href, caFile: legacy.cert, trustAnchorSha256: legacy.sha256,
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
    assert.deepEqual(baselineProbe.endpoint, endpoint);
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
    const controlFile = join(directory, 'retired-ca-endpoint.json');
    writeFileSync(controlFile, JSON.stringify({ url: legacyUrl }));
    const retiredCaControl = JSON.parse(execFileSync(process.execPath, [
      'src/trust-graph-alternative-review.mjs', 'retired-ca-control', controlFile, legacyLeaf.cert,
    ], { encoding: 'utf8' }));
    assert.deepEqual(retiredCaControl, retiredCaControlBinding({ url: legacyUrl }, readFileSync(legacyLeaf.cert)));
    const retirementOperation = hash('approved synthetic CA retirement order');
    const mirrorOperation = hash('synthetic CA retirement order using another control endpoint');
    const wrongLeafOperation = hash('synthetic CA retirement order using another control leaf');
    const retirementPlan = operation => ({ ...plan, checks: [{ ...plan.checks[0], operationSha256: operation, retiredCaControl }] });
    const approveRetirement = operation => approveAlternativeRehearsal(retirementPlan(operation), revoke.evidence, scope, approver.privateKey, approvedAt);
    const [retirementApproval, mirrorApproval, wrongLeafApproval] = [retirementOperation, mirrorOperation, wrongLeafOperation].map(approveRetirement);
    const unapproved = approveAlternativeRehearsal({ ...plan, checks: [{ ...plan.checks[0], operationSha256: retirementOperation }] },
      revoke.evidence, scope, approver.privateKey, approvedAt);
    const wrongBaseline = retirementPlan(retirementOperation);
    wrongBaseline.checks[0].observer = 'unrelated-observer';
    assert.throws(() => approveAlternativeRehearsal(wrongBaseline, revoke.evidence, scope, approver.privateKey, approvedAt),
      /same path and observer in the baseline graph/);
    activeServer.setSecureContext(material(successorLeaf));
    const candidate = { ...config, caFile: successor.cert, trustAnchorSha256: successor.sha256,
      policy, lane: 'rehearsal', operationSha256, expectedIdentity: successorLeaf.sha256 };
    await assert.rejects(runTrustProbe({ ...candidate, caFile: mixed }), /only the pinned TLS CA/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: legacy.cert }), /only the pinned TLS CA/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: successorLeaf.cert, trustAnchorSha256: successorLeaf.sha256 }), /end-entity/);
    await assert.rejects(runTrustProbe({ ...candidate, caFile: undefined }), /Supply the pinned TLS CA/);
    async function read(input) {
      return openSignedEnvelope(await runTrustProbe(input), 'workflow-check', [observerKey]).payload;
    }
    const otherHost = new URL(activeUrl);
    otherHost.hostname = 'localhost';
    for (const url of [otherHost, lookalikeUrl, new URL('/health' + activeUrl.search, activeUrl), new URL('?lane=other', activeUrl)]) {
      const outside = await runTrustProbe({ ...candidate, url: url.href, operationSha256: hash(url.href) });
      const { payload } = openSignedEnvelope(outside, 'workflow-check', [observerKey]);
      assert.equal(payload.operation, 'passed', 'A lookalike HTTPS endpoint also returns a passing transport result');
      assert.throws(() => trust.observe(targetId, workflow, outside, Date.now()), /enrolled HTTPS endpoint and request target/);
    }
    const unbound = await runTrustProbe({ ...candidate, bindEndpoint: false, operationSha256: hash('unbound request') });
    assert.throws(() => trust.observe(targetId, workflow, unbound, Date.now()), /enrolled HTTPS endpoint and request target/);
    const wrongOperation = await read({ ...candidate, operationSha256: hash('management request'), operation: 'wsman-identify' });
    assert.equal(wrongOperation.endpoint.operation, 'wsman-identify');
    assert.throws(() => trust.observe(targetId, workflow, seal(wrongOperation, observer.privateKey), Date.now()),
      /enrolled HTTPS endpoint and request target/);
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
      retiredChallenge: { ...retiredChallenge, url: activeUrl.href } });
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
    const unapprovedControl = { ...verifiedRevocation, approval: unapproved };
    const { payload: mismatchedControl } = openSignedEnvelope(retiredDocument, 'workflow-check', [observerKey]);
    mismatchedControl.retirement.anchorControl.candidateAnchorSha256 = root.sha256;
    assert.throws(() => trust.observe(targetId, workflow, seal(mismatchedControl, observer.privateKey), Date.now()), /distinct current and retired anchors/);
    const mirror = { ...retirementInput, operationSha256: mirrorOperation, retiredChallenge: { ...retiredChallenge, url: mirrorUrl } };
    await record(mirror);
    acknowledge(mirror);
    const wrongControlEndpoint = packet(1, mirrorApproval);
    retiredServer.setSecureContext(material(unapprovedLeaf));
    const changedLeaf = { ...retirementInput, operationSha256: wrongLeafOperation };
    await record(changedLeaf);
    acknowledge(changedLeaf);
    const wrongControlLeaf = packet(1, wrongLeafApproval);
    assert.deepEqual(retiredRequests, [], 'The dedicated retired endpoint must receive no HTTP operation');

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
    const liveCheck = opened(health, 'workflow-health', scope).paths[0].locations[0];
    const currentCoverage = verifyCbomCoverage(inventory, health, scope);
    assert.deepEqual(currentCoverage.pairs[0].probeReceipt, { timing: 'known', probeSha256: hash(liveDocument),
      observedAt: liveCheck.observedAt, receivedAt: liveCheck.probeReceivedAt });
    const wrongReceipt = structuredClone(bom);
    const receiptProperty = wrongReceipt.services[0].properties.find(item => item.name === 'trustspan:workflow-probe-receipt');
    const receipt = JSON.parse(receiptProperty.value);
    receipt.receivedAt = new Date(Date.parse(receipt.observedAt) - 1).toISOString();
    receiptProperty.value = JSON.stringify(receipt);
    assert.throws(() => verifyCbomCoverage(signCbom(wrongReceipt, scope, mtlsReceipts, undefined,
      { workflowHealthSha256: hash(health) }), health, scope), /CBOM probe receipt differs from signed workflow health/);
    assert.equal(liveCheck.transport.publicKeyAlgorithm, 'ec');
    assert.equal(liveCheck.transport.publicKeySha256, keyDigest(successorLeaf.cert));
    const cbomView = graph.view(targetId, workflow, now);
    const declaredLeaf = cbomView.nodes.find(item => item.kind === 'certificate' && item.ref === legacyLeaf.sha256);
    const declarationImpact = graph.report(targetId, workflow, { revision: cbomView.revision, subject: declaredLeaf.id, direction: 'consumers',
      action: 'revoke' }, now).evidence;
    const misplacedImport = structuredClone(bom);
    const importProperty = misplacedImport.services[0].properties.find(item => item.name === 'trustspan:cyclonedx-declaration');
    const alteredSource = JSON.parse(importProperty.value);
    alteredSource.bomSha256 = hash('different import source');
    importProperty.value = JSON.stringify(alteredSource);
    assert.throws(() => verifyCbomCoverage(signCbom(misplacedImport, scope, mtlsReceipts), health, scope),
      /CycloneDX imports differ from signed workflow health/);
    const promotedImport = structuredClone(bom);
    promotedImport.dependencies.find(item => item.ref === promotedImport.services[0]['bom-ref']).dependsOn.push(alteredSource.references[0]);
    assert.throws(() => verifyCbomCoverage(signCbom(promotedImport, scope, mtlsReceipts), health, scope),
      /Imported CycloneDX declarations cannot be runtime dependencies/);
    const badKeyBom = structuredClone(bom);
    const expectedKey = currentCoverage.pairs[0].tlsServerKeyRef;
    const wrongKey = cbomTlsServerKey(scope.selected.targetSha256, endpoint, { publicKeySha256: hash('different HTTPS key') });
    const keyIndex = badKeyBom.components.findIndex(component => component['bom-ref'] === expectedKey);
    assert.ok(keyIndex >= 0, 'The HTTPS key must be a separate CycloneDX asset');
    badKeyBom.components[keyIndex] = wrongKey.component;
    badKeyBom.services[0].properties.find(property => property.name === 'trustspan:tls-server-key').value = wrongKey.reference;
    const pathUse = badKeyBom.dependencies.find(dependency => dependency.ref === badKeyBom.services[0]['bom-ref']);
    pathUse.dependsOn = pathUse.dependsOn.map(ref => ref === expectedKey ? wrongKey.reference : ref);
    const wrongKeyInventory = signCbom(badKeyBom, scope, mtlsReceipts, undefined, { workflowHealthSha256: hash(health) });
    assert.equal(verify(wrongKeyInventory, 'trust-cbom', scope).covered, 1);
    assert.throws(() => verifyCbomCoverage(wrongKeyInventory, health, scope), /CBOM TLS server key differs from signed health/);
    const addRsaClaim = candidateBom => {
      const { assets } = cbomTlsComponents(scope.selected.targetSha256, { ...liveCheck.transport, publicKeyAlgorithm: 'rsa', rsaBits: 2048, curve: null });
      const rsa = assets.find(component => component.properties?.some(property => property.name === 'trustspan:use' && property.value === 'server-public-key'));
      candidateBom.components.push(rsa);
      const ref = candidateBom.services[0]['bom-ref'];
      const use = candidateBom.dependencies.find(link => link.ref === ref);
      if (use) use.dependsOn.push(rsa['bom-ref']);
      else candidateBom.dependencies.push({ ref, dependsOn: [rsa['bom-ref']] });
    };
    const extraRsaClaim = structuredClone(bom);
    addRsaClaim(extraRsaClaim);
    assert.throws(() => verifyCbomCoverage(signCbom(extraRsaClaim, scope, mtlsReceipts, undefined,
      { workflowHealthSha256: hash(health) }), health, scope), /CBOM path has unexpected TLS algorithm dependencies/);
    const wrongPathStatus = structuredClone(bom);
    wrongPathStatus.services[0].properties.find(item => item.name === 'trustspan:path-status').value = 'broken';
    assert.throws(() => verifyCbomCoverage(signCbom(wrongPathStatus, scope, mtlsReceipts, undefined,
      { workflowHealthSha256: hash(health) }), health, scope), /CBOM path status differs from bound workflow health/);
    const updateReceipt = db.prepare('UPDATE trust_checks SET received_at=? WHERE document=?');
    assert.equal(updateReceipt.run(null, JSON.stringify(liveDocument)).changes, 1);
    let untimedKeyInventory;
    try {
      const legacyHealth = trust.healthReport(targetId, workflow, now);
      assert.equal(verify(legacyHealth, 'workflow-health', scope).status, 'healthy');
      const legacyBom = inventoryCbom(trust, topology, targetId, now, undefined, [], true, { workflowId: workflow });
      const legacyInventory = signCbom(legacyBom.bom, scope, legacyBom.mtlsReceipts, undefined, { workflowHealthSha256: hash(legacyHealth) });
      const legacyCoverage = verifyCbomCoverage(legacyInventory, legacyHealth, scope);
      assert.equal(legacyCoverage.pairs[0].tlsCoverage, 'unknown');
      assert.equal(legacyCoverage.pairs[0].tlsTrustAnchorCoverage, 'unknown');
      assert.equal(legacyCoverage.pairs[0].probeReceipt.timing, 'unknown');
      assert.equal(legacyCoverage.unknownProbeReceiptPairs, 1);
      untimedKeyInventory = { inventory: legacyInventory, health: legacyHealth };
      addRsaClaim(legacyBom.bom);
      assert.throws(() => verifyCbomCoverage(signCbom(legacyBom.bom, scope, legacyBom.mtlsReceipts, undefined,
        { workflowHealthSha256: hash(legacyHealth) }), legacyHealth, scope), /CBOM claims TLS algorithms without a current observation/);
    } finally {
      updateReceipt.run(liveCheck.probeReceivedAt, JSON.stringify(liveDocument));
    }
    const { payload: invalid } = openSignedEnvelope(liveDocument, 'workflow-check', [observerKey]);
    invalid.trust = 'disallowed';
    assert.throws(() => trust.observe(targetId, workflow, seal(invalid, observer.privateKey), now), /accepted HTTPS observation/);
    const impact = impactReport(trust, topology, targetId, caSubject, now).evidence;
    const changedEnrollment = opened(impact, 'trust-impact', scope);
    delete changedEnrollment.workflows[0].matches[0].httpsLocation;
    assert.throws(() => verify(seal(changedEnrollment, scope.privateKey), 'trust-impact', scope), /enrolled HTTPS observer and endpoint/);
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
    const unpinnedGraph = opened(caImpact.evidence, 'trust-graph-impact', scope);
    delete unpinnedGraph.graph.requiredHttpsLocations;
    const { revision: oldRevision, at, name, configuration, evidenceSources, documents, ...projection } = unpinnedGraph.graph;
    unpinnedGraph.graph.revision = unpinnedGraph.input.revision = hash(projection);
    assert.throws(() => verify(seal(unpinnedGraph, scope.privateKey), 'trust-graph-impact', scope), /enrolled HTTPS observer and endpoint/);
    const transition = transitionReport(trust, targetId, { workflow, purpose: 'tls-key-establishment', lane: 'live', policy: null,
      from: new Date(start - 1).toISOString(), to: new Date(now).toISOString(),
      selections: { legacy: ['x25519'], successor: ['mlkem768'], hybrid: ['x25519mlkem768'] }, includeReceipts: true }, now).evidence;
    const changedTransition = opened(transition, 'trust-transition', scope);
    changedTransition.cohorts[0].httpsEndpoint.requestTargetSha256 = hash('other transition path');
    assert.throws(() => verify(seal(changedTransition, scope.privateKey), 'trust-transition', scope), /enrolled HTTPS endpoint and request target/);
    const otherEndpointTransition = opened(transition, 'trust-transition', scope);
    const otherEndpoint = { ...endpoint, requestTargetSha256: hash('another order endpoint') };
    const otherCohort = otherEndpointTransition.cohorts[0];
    otherCohort.httpsEndpoint = otherEndpoint;
    for (const sample of otherCohort.samples) {
      const receipts = otherEndpointTransition.probeReceipts;
      const original = receipts[sample.observationSha256];
      delete receipts[sample.observationSha256];
      const { payload } = openSignedEnvelope(original, 'workflow-check', [observerKey]);
      const receipt = seal({ ...payload, endpoint: otherEndpoint }, observer.privateKey);
      sample.observationSha256 = hash(receipt);
      receipts[sample.observationSha256] = receipt;
    }
    const otherReport = seal(otherEndpointTransition, scope.privateKey);
    assert.equal(verify(otherReport, 'trust-transition', scope).probeReceiptsVerified, otherCohort.samples.length);
    assert.throws(() => verifyTransitionCoverage(otherReport, health, scope), /HTTPS endpoint differs from the signed workflow/);
    const later = now + 2;
    const empty = transitionReport(trust, targetId, { workflow, purpose: 'tls-key-establishment', lane: 'live', policy: null,
      from: new Date(now + 1).toISOString(), to: new Date(later).toISOString(),
      selections: otherEndpointTransition.selections, includeReceipts: true }, later).evidence;
    const emptyPayload = opened(empty, 'trust-transition', scope);
    const laterHealth = trust.healthReport(targetId, workflow, later);
    assert.equal(verifyTransitionCoverage(empty, laterHealth, scope, later).totals.attempts, 0);
    delete emptyPayload.cohorts[0].httpsEndpoint;
    const missingEndpoint = seal(emptyPayload, scope.privateKey);
    assert.equal(verifyTrustExport(missingEndpoint, 'trust-transition', scope, new Map(), later).totals.attempts, 0);
    assert.throws(() => verifyTransitionCoverage(missingEndpoint, laterHealth, scope, later),
      /HTTPS endpoint differs from the signed workflow/);
    const rsaLeaf = certificate(directory, 'rsa-checkout', successor, leaf, 'rsa');
    activeServer.setSecureContext({ ...material(rsaLeaf), ecdhCurve: 'X25519' });
    const rsaOrder = { ...live, expectedIdentity: rsaLeaf.sha256, operationSha256: hash('checkout under the RSA server key') };
    await record(rsaOrder);
    acknowledge(rsaOrder);
    const rsaAt = Date.now();
    const rsaHealth = trust.healthReport(targetId, workflow, rsaAt);
    assert.equal(opened(rsaHealth, 'workflow-health', scope).paths[0].locations[0].transport.publicKeySha256, keyDigest(rsaLeaf.cert));
    const rsa = inventoryCbom(trust, topology, targetId, rsaAt, undefined, [], true, { workflowId: workflow });
    const rsaInventory = { health: rsaHealth, leaf: rsaLeaf.sha256, inventory: signCbom(rsa.bom, scope, rsa.mtlsReceipts, undefined,
      { workflowHealthSha256: hash(rsaHealth) }) };
    const removed = trust.confirm(targetId, workflow, 'operator', { ...confirmation, cbomImports: [] }, rsaAt + 1);
    assert.notEqual(removed.version, version);
    assert.equal(removed.cbomDeclarations, undefined);
    const evidence = seal({ schemaVersion: 1, kind: fixtureKind, evidenceClass: 'fixture', sourceRevision: revision,
      newAnchor: successor.sha256, legacyAnchor: legacy.sha256, serverCertificate: successorLeaf.sha256, retiredLeaf: legacyLeaf.sha256,
      rotation, pending, revocation, verifiedRevocation, graph: caImpact.evidence, impact, health, inventory, endpoint, transition,
      unapprovedControl, wrongControlEndpoint, wrongControlLeaf, rsaInventory, untimedKeyInventory,
      importedCbom: { input, impact: declarationImpact } }, scope.privateKey);
    return { verification, evidence };
  } finally {
    await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

const [mode, filename, revision, ...options] = process.argv.slice(2);
assert.ok(!options.length || mode === '--verify' &&
  options.every(option => ['--require-rsa-inventory', '--require-server-key-inventory', '--require-cbom-import'].includes(option)));
if (mode === '--verify') {
  assert.match(revision, /^[a-f0-9]{40}$/);
  review(JSON.parse(readFileSync(filename, 'utf8')), revision, {
    requireRsaInventory: options.includes('--require-rsa-inventory'), requireServerKey: options.includes('--require-server-key-inventory'),
    requireCbomImport: options.includes('--require-cbom-import'),
  });
} else {
  assert.ok(mode === undefined || mode === '--generate');
  const sourceRevision = revision ?? '0'.repeat(40);
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  const packet = await generate(sourceRevision);
  review(packet, sourceRevision, { requireServerKey: true, requireCbomImport: true });
  if (filename) writeFileSync(filename, JSON.stringify(packet) + '\n');
}
console.log('Verified HTTPS trust anchor, directed client impact, scoped CBOM, same-order recovery, and authenticated CA retirement.');
