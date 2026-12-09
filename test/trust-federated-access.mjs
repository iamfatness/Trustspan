import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { calculateJwkThumbprint, createLocalJWKSet, SignJWT } from 'jose';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrollmentTarget } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { cbomReference, inventoryCbom, signCbom } from '../src/trust-cbom.mjs';
import { verifyCbomCoverage } from '../src/trust-cbom-coverage.mjs';
import { createFederatedAccessVerifier } from '../src/trust-federated-access.mjs';
import { verifyFederatedCache } from '../src/trust-federated-cache.mjs';
import { TrustGraph } from '../src/trust-graph.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustTopology } from '../src/trust-topology.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const evidenceKey = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [probe, gateway, application, coordinator, approver] = Array.from({ length: 5 }, evidenceKey);
const signingKey = kid => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' } };
};
const retired = signingKey('old');
const next = signingKey('new');
const controlKey = signingKey('control');
const legacyPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const legacyKey = { privateKey: legacyPair.privateKey,
  jwk: { ...legacyPair.publicKey.export({ format: 'jwk' }), kid: 'legacy-control', alg: 'RS256', use: 'sig' } };
const fingerprint = async key => Buffer.from(await calculateJwkThumbprint(key.jwk), 'base64url').toString('hex');
const [retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256] =
  await Promise.all([retired, next, controlKey].map(fingerprint));
const currentKeySet = createLocalJWKSet({ keys: [retired.jwk, next.jwk] });
let gatewayKeySet = currentKeySet;
const issuer = 'https://idp.example/oidc';
const audience = 'urn:checkout';
const target = 'checkout';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner', profile: 'gateway-tls',
  policySha256: hash('Federated checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null,
  coordinatorKey: coordinator.publicKey.export({ type: 'spki', format: 'pem' }),
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollmentTarget(manifest).targetSha256,
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60,
    evidenceKeys: [probe.publicKey, gateway.publicKey, application.publicKey].map(key => key.export({ type: 'spki', format: 'pem' })),
    approvalKeys: [approver.publicKey.export({ type: 'spki', format: 'pem' })] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const now = Date.now();
const seconds = Math.floor(now / 1000);
let clock = now;
const issue = (key, changes = {}, typ = 'at+jwt', kid = key.jwk.kid) => new SignJWT({
  iss: issuer, aud: audience, sub: 'fixture-workload', client_id: 'fixture-client', jti: 'fixture-issuance',
  iat: seconds - 3, exp: seconds + 300, scope: 'orders:submit', ...changes,
}).setProtectedHeader({ alg: key.jwk.alg, typ, kid }).sign(key.privateKey);
const date = () => new Date(clock).toISOString();
const db = new DatabaseSync(':memory:');
let service;
try {
  const trust = new TrustOperations(db, new Map([[target, scope]]));
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  trust.graph = new TrustGraph(trust, topology);
  const owner = { id: 'payments', name: 'Payments' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment service', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  const controlService = { id: 'control-service', name: 'Control order service', ci: { id: 'control-ci', owner, support: owner } };
  const controlPath = { id: hash({ from: to.id, to: controlService.id }), from: to, to: controlService, sources: ['manual'] };
  const returnsOwner = { id: 'returns-operations', name: 'Returns operations' };
  const returnsEntry = { id: 'entry:returns', name: 'Returns' };
  const returnsService = { id: 'returns-service', name: 'Returns service',
    ci: { id: 'returns-ci', owner: returnsOwner, support: returnsOwner } };
  const returnsPath = { id: hash({ from: returnsEntry.id, to: returnsService.id }), from: returnsEntry,
    to: returnsService, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path, controlPath] },
    { id: 'returns', name: 'Returns', entry: returnsService, edges: [returnsPath] }], unmatched: [] }, now);
  const rule = { profile: 'federated-session', action: 'submit-order', source: 'payments-gateway', signer: evidenceKeyId(gateway.publicKey),
    issuerSha256: hash(issuer), audienceSha256: hash(audience), retiredCredentialSha256 };
  const controlRule = { ...rule, source: 'control-gateway', retiredCredentialSha256: null };
  const outcome = { assertion: 'order-recorded', source: 'order-ledger', signer: evidenceKeyId(application.publicKey), provenance: 'application' };
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id, controlPath.id],
    maxAgeSeconds: 60, successCriterion: 'Order accepted', decisions: { [path.id]: rule, [controlPath.id]: controlRule },
    outcomes: { [path.id]: outcome, [controlPath.id]: outcome } }, now);
  const policy = hash('checkout policy');
  trust.monitor(target, target, 'operator', { version, policy }, now);
  const returnsRule = { ...controlRule, source: 'returns-gateway' };
  const returnsObserver = { id: 'returns-west', signer: evidenceKeyId(probe.publicKey) };
  const returnsVersion = trust.confirm(target, 'returns', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [returnsPath.id],
    maxAgeSeconds: 60, successCriterion: 'Return accepted', decisions: { [returnsPath.id]: returnsRule },
    vantages: { [returnsPath.id]: [returnsObserver] } }, now).version;
  trust.monitor(target, 'returns', 'operator', { version: returnsVersion, policy }, now);
  const transitionEnd = now + 200;
  const transitionFrom = new Date(now).toISOString();
  const transitionTo = new Date(transitionEnd).toISOString();
  const selections = { legacy: ['rs256'], successor: ['es256'], hybrid: [] };
  const purpose = 'federation-token-signature';
  const criteria = { schemaVersion: 1, purpose, acceptedSelections: ['es256'], minimumAdoptionPercent: 60, minimumAttemptsPerCohort: 4 };
  const signatureTransitionApproval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture', workflow: target, version,
    policy, monitoringSince: transitionFrom, from: transitionFrom, to: transitionTo, selections, criteria,
  }, scope, approver.privateKey, now);
  const enrollment = { targetSha256: scope.selected.targetSha256, workflow: target, version, policy, path: path.id, lane: 'live' };
  const controlEnrollment = { ...enrollment, path: controlPath.id };
  const makeVerifier = (binding, config, keySet, algorithm = 'ES256') =>
    createFederatedAccessVerifier({ oidc: { issuer, audience, jwksURL: 'https://idp.example/keys', algorithm },
      binding: { ...binding, source: config.source, action: config.action }, requiredScopes: ['orders:submit'],
      maxLifetimeSeconds: 600, retiredCredentialSha256: config.retiredCredentialSha256 }, gateway.privateKey, { keySet, now: () => ++clock });
  const gatewayResolver = (...args) => gatewayKeySet(...args);
  gatewayResolver.jwks = () => gatewayKeySet.jwks();
  const verifier = makeVerifier(enrollment, rule, gatewayResolver);
  const controlVerifier = makeVerifier(controlEnrollment, controlRule, createLocalJWKSet({ keys: [controlKey.jwk] }));
  const legacyVerifier = makeVerifier(controlEnrollment, controlRule, createLocalJWKSet({ keys: [legacyKey.jwk] }), 'RS256');
  const verdict = async (token, operation, purpose) => {
    const result = await verifier('Bearer ' + token, hash(operation), purpose);
    const { payload } = openSignedEnvelope(result.evidence, 'workflow-verifier', [gateway.publicKey]);
    assert.ok(!JSON.stringify(payload).includes('fixture-workload') && !JSON.stringify(payload).includes(token));
    return { ...result, payload };
  };
  const observe = (operation, response, body, binding) => {
    ++clock;
    trust.observe(target, binding.workflow, seal({ schemaVersion: 1, kind: 'workflow-check', ...binding,
      observedAt: date(), identitySha256: hash('gateway fixture'), trust: 'accepted',
      operation: response.ok && body === 'Order accepted' ? 'passed' : 'failed',
      detail: response.ok ? 'Fixture checkout returned the expected result' : 'Gateway rejected the fixture checkout',
      operationSha256: hash(operation) }, probe.privateKey), clock);
  };
  const health = () => trust.view(target, clock).workflows[0];
  const snapshot = () => trust.healthReport(target, target, clock);
  const inventory = () => {
    const { bom, mtlsReceipts } = inventoryCbom(trust, topology, target, clock, undefined, [], true);
    return signCbom(bom, scope, mtlsReceipts);
  };
  const unsupported = await verdict(await issue(signingKey('missing')), 'unknown-key');
  assert.equal(unsupported.payload.result, 'unverified');
  assert.equal(unsupported.authorized, false);
  const tokenConfusion = await verdict(await issue(next, {}, 'JWT'), 'jwt-type');
  assert.equal(tokenConfusion.authorized, false);
  const wrongKey = await verdict(await issue(retired, {}, 'at+jwt', next.jwk.kid), 'wrong-signing-key');
  assert.equal(wrongKey.payload.reason, 'invalid-signature');
  assert.equal(wrongKey.payload.tokenSignatureAlgorithm, null);
  assert.equal(unsupported.payload.tokenSignatureAlgorithm, null);
  assert.notEqual(wrongKey.payload.credentialSha256, retiredCredentialSha256);
  for (const [label, claims, reason] of [
    ['cross-audience', { aud: [audience, 'urn:other'] }, 'audience-mismatch'],
    ['expired', { exp: seconds - 1 }, 'expired'],
    ['lifetime', { exp: seconds + 900 }, 'policy-denied'],
    ['scope', { scope: 'orders:read' }, 'scope-denied'],
  ]) {
    const denied = await verdict(await issue(next, claims), label);
    assert.equal(denied.authorized, false);
    assert.equal(denied.payload.reason, reason);
    assert.equal(denied.payload.tokenSignatureAlgorithm, 'ES256');
  }
  const acceptedOrders = new Set();
  service = createServer(async (request, response) => {
    try {
      const operation = request.headers['x-trustspan-operation'];
      const check = request.url === '/legacy-control' ? legacyVerifier : request.url === '/control' ? controlVerifier : verifier;
      const { authorized, evidence } = await check(request.headers.authorization, operation);
      trust.observeDecision(target, target, evidence, clock);
      if (!authorized) return response.writeHead(403).end('Authorization denied');
      acceptedOrders.add(operation);
      return response.writeHead(200).end('Order accepted');
    } catch {
      return response.writeHead(500).end('Fixture gateway unavailable');
    }
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  const acknowledge = (operation, binding) => {
    const operationSha256 = hash(operation);
    ++clock;
    trust.observeOutcome(target, target, signWorkflowOutcome({ ...binding, source: outcome.source, assertion: outcome.assertion,
      provenance: outcome.provenance, operationSha256, eventSha256: hash('ledger:' + operation), observedAt: date(),
      result: acceptedOrders.has(operationSha256) ? 'passed' : 'failed' }, application.privateKey), clock);
  };
  const submit = async (key, operation, expectedStatus, { control = false, legacy = false, withAcknowledgment = true } = {}) => {
    const binding = control ? controlEnrollment : enrollment;
    const route = legacy ? '/legacy-control' : control ? '/control' : '/checkout';
    const response = await fetch('http://127.0.0.1:' + service.address().port + route, { method: 'POST', headers: {
      authorization: 'Bearer ' + await issue(key), 'x-trustspan-operation': hash(operation),
    } });
    assert.equal(response.status, expectedStatus);
    observe(operation, response, await response.text(), binding);
    if (withAcknowledgment) acknowledge(operation, binding);
  };
  const negativeControl = async operation => {
    const control = await verdict(await issue(retired), operation, 'retirement');
    assert.equal(control.authorized, false);
    assert.equal(control.payload.credentialSha256, retiredCredentialSha256);
    trust.observeDecision(target, target, control.evidence, clock);
  };
  await submit(next, 'initial-payment', 200);
  await negativeControl('initial-payment');
  await submit(controlKey, 'control-before-refresh', 200, { control: true });
  assert.equal(health().health.state, 'healthy');
  const baseline = snapshot();
  gatewayKeySet = createLocalJWKSet({ keys: [retired.jwk] });
  const staleCacheEvidence = await verifier.cacheObservation();
  await submit(next, 'failed-payment', 403);
  assert.ok(!acceptedOrders.has(hash('failed-payment')));
  assert.ok(health().incident.open);
  await submit(controlKey, 'control-during-refresh', 200, { control: true });
  const stale = snapshot();
  const staleCbom = inventory();
  const staleCoverage = verifyCbomCoverage(staleCbom, stale, scope, clock);
  const operationDecision = (coverage, path) => coverage.pairs.find(pair => pair.path === path).verifiers.find(item => item.purpose === 'operation');
  assert.equal(operationDecision(staleCoverage, path.id).tokenSignatureCoverage, 'unknown');
  const observedControlSignature = operationDecision(staleCoverage, controlPath.id);
  assert.equal(observedControlSignature.tokenSignatureCoverage, 'observed');
  assert.equal(observedControlSignature.tokenSignatureAlgorithm, 'ES256');
  const overclaimed = openSignedEnvelope(staleCbom, 'trust-cbom', [coordinator.publicKey]).payload;
  const affectedPathRef = cbomReference(scope.selected.targetSha256, 'path', { workflow: target, path: path.id });
  const affectedPathDependency = overclaimed.bom.dependencies.find(item => item.ref === affectedPathRef);
  if (affectedPathDependency) affectedPathDependency.dependsOn.push(observedControlSignature.tokenSignatureRef);
  else overclaimed.bom.dependencies.push({ ref: affectedPathRef, dependsOn: [observedControlSignature.tokenSignatureRef] });
  assert.throws(() => verifyCbomCoverage(seal(overclaimed, coordinator.privateKey), stale, scope, clock),
    /CBOM token signature dependencies differ from signed health/);
  const staleGraph = trust.graph.view(target, target, clock);
  assert.ok(staleGraph.gaps.some(gap => gap.source === rule.source && gap.reason === 'Token signing algorithm is unverified'));
  const tokenSignature = staleGraph.nodes.find(node => node.kind === 'algorithm' && node.ref === 'token-signature:ES256');
  assert.ok(tokenSignature, 'The working control continues to expose the verified signature algorithm');
  const affectedVerifier = staleGraph.nodes.find(node => node.kind === 'verifier' && node.ref === rule.source);
  assert.ok(!staleGraph.edges.some(edge => edge.from === affectedVerifier.id && edge.to === tokenSignature.id));
  const query = { subject: tokenSignature.id, action: 'rotate', direction: 'consumers', revision: staleGraph.revision };
  const staleSignatureImpact = trust.graph.report(target, target, query, clock).evidence;
  assert.ok(verifyTrustExport(staleSignatureImpact, 'trust-graph-impact', scope, new Map(), clock).rootAffected);
  const targetSignatureQuery = () => {
    const current = trust.graph.view(target, target, clock);
    return trust.graph.report(target, target, { ...query, revision: current.revision, scope: 'target' }, clock);
  };
  const staleTargetSignature = targetSignatureQuery();
  assert.equal(staleTargetSignature.coverageProtocol, 'token-signature');
  const staleTargetReview = verifyTrustExport(staleTargetSignature.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(staleTargetReview.scanned, 2);
  assert.equal(staleTargetReview.matched, 1);
  const checkoutSignatureGap = staleTargetReview.coverageWorkflows.find(item => item.workflow === target).gaps[0];
  assert.equal(checkoutSignatureGap.path, path.id);
  assert.equal(checkoutSignatureGap.evidenceSha256, hash(health().health.paths.find(item => item.path.id === path.id).decisions[0].evidence));
  const returnsGap = staleTargetReview.coverageWorkflows.find(item => item.workflow === 'returns').gaps[0];
  assert.equal(returnsGap.path, returnsPath.id);
  assert.equal(returnsGap.vantage, returnsObserver.id);
  assert.deepEqual(returnsGap.owner, returnsOwner);
  assert.equal(returnsGap.evidenceSha256, null);
  const forgedTargetSignature = openSignedEnvelope(staleTargetSignature.evidence, 'trust-target-graph-impact', [coordinator.publicKey]).payload;
  assert.equal(forgedTargetSignature.coverageRecords.length, 1);
  const forged = forgedTargetSignature.coverageRecords[0];
  forged.graph.tokenSignatureEnrollments = {};
  const { revision: oldRevision, at: graphAt, name: graphName, configuration, evidenceSources, documents, ...projection } = forged.graph;
  forged.graph.revision = forged.input.revision = hash(projection);
  assert.throws(() => verifyTrustExport(seal(forgedTargetSignature, coordinator.privateKey), 'trust-target-graph-impact', scope, new Map(), clock),
    /Coverage-only workflow must have an unresolved observation/);
  const staleCache = verifyFederatedCache(staleCacheEvidence, stale, scope, clock);
  assert.deepEqual(staleCache.credentials, [retiredCredentialSha256]);
  const badSigner = seal(openSignedEnvelope(staleCacheEvidence, 'workflow-federated-cache', [gateway.publicKey]).payload, probe.privateKey);
  assert.throws(() => verifyFederatedCache(badSigner, stale, scope, clock), /signed by a different verifier/);
  ++clock;
  gatewayKeySet = currentKeySet;
  const refreshedCacheEvidence = await verifier.cacheObservation();
  await submit(next, 'restored-payment', 200, { withAcknowledgment: false });
  assert.ok(acceptedOrders.has(hash('restored-payment')));
  const awaitingOutcome = snapshot();
  const refreshedCache = verifyFederatedCache(refreshedCacheEvidence, awaitingOutcome, scope, clock);
  assert.deepEqual(refreshedCache.credentials, [retiredCredentialSha256, successorCredentialSha256].sort());
  assert.throws(() => verifyFederatedCache(refreshedCacheEvidence, stale, scope, clock), /outside the signed health checkpoint/);
  assert.ok(health().incident.open);
  acknowledge('restored-payment', enrollment);
  assert.ok(health().incident.open);
  const awaitingRetirement = snapshot();
  await negativeControl('restored-payment');
  const recovered = health().incident;
  assert.equal(recovered.open, false);
  const report = trust.exportIncident(target, target, recovered.id, clock);
  const recoveredHealth = snapshot();
  const recoveredCbom = inventory();
  assert.equal(operationDecision(verifyCbomCoverage(recoveredCbom, recoveredHealth, scope, clock), path.id).tokenSignatureAlgorithm, 'ES256');
  assert.equal(verifyTrustExport(report, 'trust-incident', scope, new Map(), clock).recoveryVerified, true);
  const recoveredGraph = trust.graph.view(target, target, clock);
  const signatureEdge = recoveredGraph.edges.find(edge => edge.from === affectedVerifier.id && edge.to === tokenSignature.id);
  assert.ok(signatureEdge?.sources.some(source => source.kind === 'verifier' && source.status === 'observed'));
  const recoveredSignatureImpact = trust.graph.report(target, target, { ...query, revision: recoveredGraph.revision }, clock).evidence;
  assert.ok(verifyTrustExport(recoveredSignatureImpact, 'trust-graph-impact', scope, new Map(), clock).rootAffected);
  const returnsBinding = { ...enrollment, workflow: 'returns', version: returnsVersion, path: returnsPath.id, vantage: returnsObserver.id };
  const returnsVerifier = makeVerifier(returnsBinding, returnsRule, createLocalJWKSet({ keys: [legacyKey.jwk] }), 'RS256');
  const returnsDecision = await returnsVerifier('Bearer ' + await issue(legacyKey), hash('fixture-return'), 'operation');
  assert.ok(returnsDecision.authorized);
  trust.observeDecision(target, 'returns', returnsDecision.evidence, clock);
  observe('fixture-return', { ok: true }, 'Order accepted', returnsBinding);
  const resolvedTargetSignature = targetSignatureQuery();
  const resolvedTargetReview = verifyTrustExport(resolvedTargetSignature.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(resolvedTargetReview.matched, 1);
  assert.deepEqual(resolvedTargetReview.coverageWorkflows, []);
  const returnsGraph = trust.graph.view(target, 'returns', clock);
  const differentSignature = returnsGraph.nodes.find(node => node.kind === 'algorithm' && node.ref === 'token-signature:RS256');
  const returnsImpact = trust.graph.report(target, 'returns', { ...query, revision: returnsGraph.revision, subject: differentSignature.id }, clock);
  assert.ok(verifyTrustExport(returnsImpact.evidence, 'trust-graph-impact', scope, new Map(), clock).rootAffected);
  await submit(next, 'second-successor-payment', 200);
  await negativeControl('second-successor-payment');
  await submit(legacyKey, 'legacy-algorithm-control', 200, { control: true, legacy: true });
  await submit(legacyKey, 'second-legacy-algorithm-control', 200, { control: true, legacy: true });
  assert.ok(clock <= transitionEnd);
  clock = transitionEnd;
  const signatureTransitionHealth = snapshot();
  const transition = transitionReport(trust, target, { workflow: target, purpose, lane: 'live',
    policy, from: transitionFrom, to: transitionTo, selections: { ...selections, legacy: ['RS256'] }, includeReceipts: true }, clock);
  const summary = verifyTrustExport(transition.evidence, 'trust-transition', scope, new Map(), clock);
  assert.deepEqual(summary.totals, { attempts: 8, legacy: 2, successor: 5, hybrid: 0, other: 0, unknown: 1,
    succeeded: 7, failed: 0, inconclusive: 1 });
  assert.equal(summary.verifierReceiptsVerified, 7);
  const readiness = verifyApprovedTransitionCoverage(transition.evidence, signatureTransitionHealth, signatureTransitionApproval, scope, clock).readiness;
  assert.equal(readiness.status, 'hold');
  assert.equal(readiness.aggregate.meetsTarget, true);
  assert.deepEqual(readiness.cohorts.find(cohort => cohort.path === controlPath.id).reasons, ['below-adoption-target']);
  const invalidTransition = openSignedEnvelope(transition.evidence, 'trust-transition', [coordinator.publicKey]).payload;
  invalidTransition.cohorts.find(cohort => cohort.path === controlPath.id).samples.find(sample => sample.selection === 'rs256').selection = 'es256';
  assert.throws(() => verifyTrustExport(seal(invalidTransition, coordinator.privateKey), 'trust-transition', scope, new Map(), clock),
    /Transition selection differs from the signed verifier receipt/);
  if (process.env.TRUSTSPAN_FEDERATED_ACCESS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_FEDERATED_ACCESS_EVIDENCE,
    JSON.stringify({ source: 'Local access token issuer and loopback checkout gateway', verification, verifiedAt: date(), report }, null, 2) + '\n');
  if (process.env.TRUSTSPAN_FEDERATED_REFRESH_EVIDENCE) {
    const sourceRevision = process.env.GITHUB_SHA;
    assert.match(sourceRevision, /^[a-f0-9]{40}$/);
    const evidence = seal({ schemaVersion: 1, kind: 'federated-verifier-refresh', evidenceClass: 'fixture',
      sourceRevision, version, policy, workflow: target, affected: path.id, control: controlPath.id,
      retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256,
      staleCache: { at: staleCache.observedAt, credentials: [retiredCredentialSha256] },
      refreshedCache: { at: refreshedCache.observedAt, credentials: [retiredCredentialSha256, successorCredentialSha256] },
      staleCacheEvidence, refreshedCacheEvidence,
      baseline, stale, awaitingOutcome, awaitingRetirement, recovered: report, staleSignatureImpact, recoveredSignatureImpact,
      targetSignatureImpact: { stale: staleTargetSignature.evidence, resolved: resolvedTargetSignature.evidence,
        alternate: returnsImpact.evidence, alternatePath: returnsPath.id, alternateObserver: returnsObserver.id },
      staleCbom, recoveredCbom, recoveredHealth, signatureTransition: transition.evidence, signatureTransitionApproval, signatureTransitionHealth,
    }, coordinator.privateKey);
    writeFileSync(process.env.TRUSTSPAN_FEDERATED_REFRESH_EVIDENCE, JSON.stringify({ verification, evidence }, null, 2) + '\n');
  }
  clock += 61_000;
  const expiredCoverage = verifyCbomCoverage(inventory(), snapshot(), scope, clock);
  assert.ok(expiredCoverage.pairs.every(pair => operationDecision(expiredCoverage, pair.path).tokenSignatureCoverage === 'unknown'));
  const expiredSignatureReview = verifyTrustExport(targetSignatureQuery().evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  const expiredAlternate = expiredSignatureReview.coverageWorkflows.find(item => item.workflow === 'returns').gaps[0];
  assert.equal(expiredAlternate.evidenceSha256, hash(returnsDecision.evidence));
  assert.equal(expiredAlternate.reason, 'No current accepted token signature observation');
  console.log('Verified a stale federated verifier, scoped CBOM and algorithm impact, a healthy control, and signed order recovery.');
} finally {
  if (service) await new Promise(resolve => service.close(resolve));
  db.close();
}
