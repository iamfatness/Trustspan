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
import { signDecision } from '../src/trust-decisions.mjs';
import { createFederatedAccessVerifier } from '../src/trust-federated-access.mjs';
import { verifyFederatedCache } from '../src/trust-federated-cache.mjs';
import { federatedVerifierRef, traverseGraph, TrustGraph } from '../src/trust-graph.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { TrustTopology } from '../src/trust-topology.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { transitionReport } from '../src/trust-transitions.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyWorkflowCoverage } from '../src/trust-workflow-coverage.mjs';

const evidenceKey = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [probe, gateway, application, coordinator, approver, runtime] = Array.from({ length: 6 }, evidenceKey);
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
const controlIssuer = 'https://control-idp.example/oidc';
const audience = 'urn:checkout';
const target = 'checkout';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner', profile: 'gateway-tls',
  policySha256: hash('Federated checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null,
  coordinatorKey: coordinator.publicKey.export({ type: 'spki', format: 'pem' }),
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollmentTarget(manifest).targetSha256,
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60,
    evidenceKeys: [probe.publicKey, gateway.publicKey, application.publicKey, runtime.publicKey].map(key => key.export({ type: 'spki', format: 'pem' })),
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
  const settlementEntry = { id: 'entry:settlement', name: 'Settlement' };
  const settlementService = { id: 'settlement-service', name: 'Settlement service',
    ci: { id: 'settlement-ci', owner, support: owner } };
  const settlementPath = { id: hash({ from: settlementEntry.id, to: settlementService.id }), from: settlementEntry,
    to: settlementService, sources: ['configured-entry'] };
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path, controlPath] },
    { id: 'returns', name: 'Returns', entry: returnsService, edges: [returnsPath] },
    { id: 'settlement', name: 'Settlement', entry: settlementService, edges: [settlementPath] }], unmatched: [] }, now);
  const rule = { profile: 'federated-session', action: 'submit-order', source: 'payments-gateway', signer: evidenceKeyId(gateway.publicKey),
    issuerSha256: hash(issuer), audienceSha256: hash(audience), retiredCredentialSha256 };
  const controlRule = { ...rule, issuerSha256: hash(controlIssuer), retiredCredentialSha256: null };
  const outcome = { assertion: 'order-recorded', source: 'order-ledger', signer: evidenceKeyId(application.publicKey), provenance: 'application' };
  const telemetrySource = 'payments-runtime';
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id, controlPath.id],
    maxAgeSeconds: 60, successCriterion: 'Order accepted', decisions: { [path.id]: rule, [controlPath.id]: controlRule },
    outcomes: { [path.id]: outcome, [controlPath.id]: outcome }, telemetry: [{ source: telemetrySource, path: path.id, vantage: null,
      profile: 'federation', signer: evidenceKeyId(runtime.publicKey), heartbeatSeconds: 30, windowSeconds: 60,
      minSamples: 1, maxFailurePercent: 0, allowedAlgorithms: ['es256'], maxLifetimeSeconds: 180 }] }, now);
  const policy = hash('checkout policy');
  trust.monitor(target, target, 'operator', { version, policy }, now);
  const returnsRule = { ...rule, source: 'returns-gateway' };
  const returnsObserver = { id: 'returns-west', signer: evidenceKeyId(probe.publicKey) };
  const returnsVersion = trust.confirm(target, 'returns', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [returnsPath.id],
    maxAgeSeconds: 60, successCriterion: 'Return accepted', decisions: { [returnsPath.id]: returnsRule },
    vantages: { [returnsPath.id]: [returnsObserver] } }, now).version;
  trust.monitor(target, 'returns', 'operator', { version: returnsVersion, policy }, now);
  const issuerReport = (selectedIssuer, queryScope = 'target') => {
    const graph = trust.graph.view(target, target, clock);
    const subject = graph.nodes.find(node => node.kind === 'issuer' && node.ref === hash(selectedIssuer));
    assert.ok(subject, 'The configured issuer should be available before any accepted operation');
    return trust.graph.report(target, target, { subject: subject.id, action: 'revoke', direction: 'consumers',
      scope: queryScope, revision: graph.revision }, clock);
  };
  const initialIssuer = issuerReport(issuer);
  const initialIssuerReview = verifyTrustExport(initialIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(initialIssuerReview.coverageProtocol, 'federated-issuer');
  assert.deepEqual(initialIssuerReview.workflowDependencies.map(item => item.confidence), ['unknown', 'unknown']);
  assert.deepEqual(initialIssuerReview.coverageWorkflows.map(item => item.gaps[0].path), [path.id, returnsPath.id]);
  assert.ok(initialIssuerReview.coverageWorkflows.every(item => item.gaps[0].evidenceSha256 === null));
  const exactFederationQuery = (field, claim) => ({ [field]: hash(claim), direction: 'consumers', action: 'revoke', scope: 'target' });
  const exactFederation = (field, claim) => trust.graph.report(target, null, exactFederationQuery(field, claim), clock).evidence;
  const verifyExactFederation = evidence => verifyTrustExport(evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  const exactIssuerConfigured = exactFederation('issuerSha256', issuer);
  const configuredLookup = verifyExactFederation(exactIssuerConfigured);
  assert.equal(configuredLookup.subject.ref, hash(issuer));
  assert.deepEqual(configuredLookup.workflowDependencies, initialIssuerReview.workflowDependencies);
  assert.deepEqual(configuredLookup.coverageWorkflows, initialIssuerReview.coverageWorkflows);
  assert.deepEqual(openSignedEnvelope(exactIssuerConfigured, 'trust-target-graph-impact', [scope.coordinator]).payload.input,
    exactFederationQuery('issuerSha256', issuer));
  const unrelatedIssuer = issuer + '/';
  const issuerVariant = verifyExactFederation(exactFederation('issuerSha256', unrelatedIssuer));
  assert.equal(issuerVariant.matched, 0);
  assert.deepEqual(issuerVariant.coverageWorkflows, []);
  assert.throws(() => trust.graph.report(target, null, { ...exactFederationQuery('issuerSha256', issuer), issuerSha256: issuer }, clock),
    /Federated issuer fingerprint/);
  assert.throws(() => trust.graph.report(target, null,
    { ...exactFederationQuery('issuerSha256', issuer), audienceSha256: hash(audience) }, clock), /Unexpected or missing fields/);
  const audienceReport = (selectedAudience = audience, queryScope = 'target') => {
    const graph = trust.graph.view(target, target, clock);
    const subject = graph.nodes.find(node => node.kind === 'audience' && node.ref === hash(selectedAudience));
    assert.ok(subject, 'An enrolled or observed audience should be available in the graph');
    return trust.graph.report(target, target, { subject: subject.id, action: 'change-policy', direction: 'consumers',
      scope: queryScope, revision: graph.revision }, clock).evidence;
  };
  const initialAudience = audienceReport();
  const initialAudienceReview = verifyTrustExport(initialAudience, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(initialAudienceReview.coverageProtocol, 'federated-audience');
  assert.equal(initialAudienceReview.matched, 2);
  const enrolledBindings = initialAudienceReview.federation.flatMap(workflow => workflow.bindings);
  assert.equal(enrolledBindings.length, 3);
  assert.ok(enrolledBindings.every(binding => binding.status === 'unknown' && binding.enrolledAudienceSha256 === hash(audience)));
  const exactAudienceConfigured = exactFederation('audienceSha256', audience);
  const exactAudience = verifyExactFederation(exactAudienceConfigured);
  assert.equal(exactAudience.subject.ref, hash(audience));
  assert.deepEqual(exactAudience.coverageWorkflows, initialAudienceReview.coverageWorkflows);
  assert.deepEqual(exactAudience.federation, initialAudienceReview.federation);
  assert.equal(enrolledBindings.find(binding => binding.path === controlPath.id).enrolledIssuerSha256, hash(controlIssuer));
  const retirementReport = (queryScope = 'target') => {
    const graph = trust.graph.view(target, target, clock);
    const subject = graph.nodes.find(node => node.kind === 'credential' && node.ref === retiredCredentialSha256);
    assert.ok(subject, 'The enrolled retired credential should be searchable before an operation');
    return trust.graph.report(target, target, { subject: subject.id, action: 'revoke', direction: 'consumers',
      scope: queryScope, revision: graph.revision }, clock).evidence;
  };
  const configuredRetirement = retirementReport();
  const configuredRetirementReview = verifyTrustExport(configuredRetirement, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(configuredRetirementReview.matched, 2);
  const configuredChecks = configuredRetirementReview.retirementControls[0].checks;
  assert.deepEqual(configuredChecks.map(check => [check.path, check.status, check.evidenceSha256]), [[path.id, 'unknown', null]]);
  const [returnsCheck] = configuredRetirementReview.retirementControls.find(workflow => workflow.workflow === 'returns').checks;
  assert.equal(returnsCheck.path, returnsPath.id);
  assert.equal(returnsCheck.vantage, returnsObserver.id);
  assert.equal(returnsCheck.owner.id, returnsOwner.id);
  assert.equal(returnsCheck.status, 'unknown');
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
  const verifierConfig = (binding, config, algorithm, issuerUrl) => ({ oidc: { issuer: issuerUrl, audience,
    jwksURL: new URL('/keys', issuerUrl).href, algorithm }, binding: { ...binding, source: config.source, action: config.action },
    requiredScopes: ['orders:submit'], maxLifetimeSeconds: 600, retiredCredentialSha256: config.retiredCredentialSha256 });
  const makeVerifier = (binding, config, keySet, algorithm = 'ES256', issuerUrl = issuer) =>
    createFederatedAccessVerifier(verifierConfig(binding, config, algorithm, issuerUrl), gateway.privateKey, { keySet, now: () => ++clock });
  const gatewayResolver = (...args) => gatewayKeySet(...args);
  gatewayResolver.jwks = () => gatewayKeySet.jwks();
  const enrolledGateway = { ...verifierConfig(enrollment, rule, 'ES256', issuer), telemetrySource };
  assert.throws(() => createFederatedAccessVerifier(enrolledGateway, gateway.privateKey, { keySet: gatewayResolver,
    telemetrySigningKey: gateway.privateKey }), /requires a separate Ed25519 signing key/);
  const verifier = createFederatedAccessVerifier(enrolledGateway, gateway.privateKey, { keySet: gatewayResolver, now: () => ++clock,
    telemetrySigningKey: runtime.privateKey });
  const heartbeat = verifier.telemetryHeartbeat();
  assert.deepEqual(openSignedEnvelope(heartbeat, 'workflow-telemetry', [runtime.publicKey]).payload.events, []);
  trust.observeTelemetry(target, target, heartbeat, clock);
  const controlVerifier = makeVerifier(controlEnrollment, controlRule, createLocalJWKSet({ keys: [controlKey.jwk] }), 'ES256', controlIssuer);
  const legacyVerifier = makeVerifier(controlEnrollment, controlRule, createLocalJWKSet({ keys: [legacyKey.jwk] }), 'RS256', controlIssuer);
  const verdict = async (token, operation, purpose) => {
    const result = await verifier('Bearer ' + token, hash(operation), purpose);
    const { payload } = openSignedEnvelope(result.evidence, 'workflow-verifier', [gateway.publicKey]);
    assert.ok(!JSON.stringify(payload).includes('fixture-workload') && !JSON.stringify(payload).includes(token));
    if (result.telemetry) {
      const { payload: batch } = openSignedEnvelope(result.telemetry, 'workflow-telemetry', [runtime.publicKey]);
      assert.ok(!JSON.stringify(batch).includes('fixture-workload') && !JSON.stringify(batch).includes(token));
      assert.equal(batch.events[0].operationSha256, hash(operation));
      return { ...result, payload, telemetryEvent: batch.events[0] };
    }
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
  assert.equal(wrongKey.telemetryEvent.algorithm, null);
  assert.equal(wrongKey.telemetryEvent.lifetimeSeconds, null);
  assert.equal(wrongKey.telemetryEvent.reason, 'invalid-signature');
  assert.equal(unsupported.payload.tokenSignatureAlgorithm, null);
  assert.equal(unsupported.telemetryEvent.outcome, 'unknown');
  const retiredAttempt = await verdict(await issue(retired), 'retired-key-attempt');
  assert.equal(retiredAttempt.authorized, false);
  assert.equal(retiredAttempt.telemetryEvent.reason, 'retired-credential');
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
      const { authorized, evidence, telemetry } = await check(request.headers.authorization, operation);
      trust.observeDecision(target, target, evidence, clock);
      if (telemetry) trust.observeTelemetry(target, target, telemetry, clock);
      if (!authorized) return response.writeHead(403).end('Authorization denied');
      acceptedOrders.add(operation);
      return response.writeHead(200).end('Order accepted');
    } catch {
      return response.writeHead(500).end('Fixture gateway unavailable');
    }
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  const acknowledge = (operation, binding, receiptDelay = 0) => {
    const operationSha256 = hash(operation);
    ++clock;
    const receipt = signWorkflowOutcome({ ...binding, source: outcome.source, assertion: outcome.assertion,
      provenance: outcome.provenance, operationSha256, eventSha256: hash('ledger:' + operation), observedAt: date(),
      result: acceptedOrders.has(operationSha256) ? 'passed' : 'failed' }, application.privateKey);
    clock += receiptDelay;
    trust.observeOutcome(target, target, receipt, clock);
  };
  const submit = async (key, operation, expectedStatus, { control = false, legacy = false, withAcknowledgment = true } = {}) => {
    const binding = control ? controlEnrollment : enrollment;
    const route = legacy ? '/legacy-control' : control ? '/control' : '/checkout';
    const response = await fetch('http://127.0.0.1:' + service.address().port + route, { method: 'POST', headers: {
      authorization: 'Bearer ' + await issue(key, { iss: control ? controlIssuer : issuer }), 'x-trustspan-operation': hash(operation),
    } });
    assert.equal(response.status, expectedStatus);
    observe(operation, response, await response.text(), binding);
    if (withAcknowledgment) acknowledge(operation, binding);
  };
  const negativeControl = async operation => {
    const control = await verdict(await issue(retired), operation, 'retirement');
    assert.equal(control.authorized, false);
    assert.equal(control.payload.credentialSha256, retiredCredentialSha256);
    assert.equal(control.telemetry, undefined);
    trust.observeDecision(target, target, control.evidence, clock);
  };
  await submit(next, 'initial-payment', 200);
  await negativeControl('initial-payment');
  await submit(controlKey, 'control-before-refresh', 200, { control: true });
  assert.equal(health().health.state, 'healthy');
  const baseline = snapshot();
  const runtimeReport = () => trust.runtimeReport(target, target, clock, { includeWindowReceipts: true });
  const baselineTelemetry = runtimeReport();
  const baselineSource = baselineTelemetry.sources.find(row => row.rule.source === telemetrySource);
  assert.equal(baselineSource.status, 'degraded');
  assert.deepEqual(baselineSource.counts, { passed: 0, failed: 1, unknown: 0 });
  const [drift] = baselineSource.recent;
  assert.equal(drift.event.algorithm, 'es256');
  assert.equal(drift.event.lifetimeSeconds, 303);
  const linked = verifyTrustExport(baselineTelemetry.evidence, 'trust-runtime-report', scope, new Map(), clock);
  assert.equal(linked.operationLinks[0].operationSha256, hash('initial-payment'));
  assert.equal(linked.operationLinks[0].verifierResult, 'accepted');
  assert.equal(linked.operationLinks[0].outcomeResult, 'passed');
  gatewayKeySet = createLocalJWKSet({ keys: [retired.jwk] });
  const staleCacheEvidence = await verifier.cacheObservation();
  const acceptedCache = trust.observeFederatedCache(target, target, staleCacheEvidence, clock);
  await submit(next, 'failed-payment', 403);
  assert.ok(!acceptedOrders.has(hash('failed-payment')));
  assert.ok(health().incident.open);
  await submit(controlKey, 'control-during-refresh', 200, { control: true });
  const stale = snapshot();
  const cacheReport = () => trust.federatedCacheReport(target, target, clock).evidence;
  const checkCacheReport = document => verifyTrustExport(document, 'trust-federated-cache-report', scope, new Map(), clock);
  const staleCacheReport = cacheReport();
  const staleCoordinatorCache = checkCacheReport(staleCacheReport);
  const affectedCache = report => report.sources.find(item => item.path === path.id);
  assert.deepEqual(affectedCache(staleCoordinatorCache).credentials, [retiredCredentialSha256]);
  assert.equal(affectedCache(staleCoordinatorCache).retiredCredential.cache, 'present');
  assert.equal(affectedCache(staleCoordinatorCache).businessOutcome, 'failed');
  const credentialLookup = (federatedCredentialSha256, cutoff = clock) => trust.graph.report(target, undefined,
    { scope: 'target', direction: 'consumers', action: 'revoke', federatedCredentialSha256 }, cutoff).evidence;
  const reviewCredential = (document, cutoff = clock) => verifyTrustExport(document, 'trust-target-graph-impact', scope, new Map(), cutoff);
  const affectedCredential = result => result.federatedCredentials.find(workflow => workflow.workflow === target)
    .bindings.find(row => row.path === path.id);
  const staleCredentialReport = credentialLookup(retiredCredentialSha256);
  const staleCredential = reviewCredential(staleCredentialReport);
  assert.deepEqual(staleCredential.workflowDependencies.map(item => item.workflow).sort(), [target, 'returns']);
  assert.equal(staleCredential.coverageProtocol, 'federated-credential');
  const staleRow = affectedCredential(staleCredential);
  assert.deepEqual([staleRow.cache, staleRow.accepted, staleRow.declaredRetired, staleRow.businessOutcome],
    ['present', 'unknown', true, 'failed']);
  assert.equal(staleRow.cacheEvidenceSha256, hash(staleCacheEvidence));
  const unknownCredentialReport = credentialLookup(hash('unseen federated signing key'));
  const unknownCredential = reviewCredential(unknownCredentialReport);
  assert.equal(unknownCredential.matched, 0);
  assert.ok(unknownCredential.coverageWorkflows.some(row => row.workflow === 'returns'));
  assert.equal(affectedCredential(unknownCredential).cache, 'absent');
  assert.equal(staleCoordinatorCache.sources.find(item => item.path === controlPath.id).status, 'unobserved');
  assert.deepEqual(trust.observeFederatedCache(target, target, staleCacheEvidence, clock + 1), acceptedCache,
    'Retry keeps the first coordinator receipt time');
  const mismatchedCacheReport = openSignedEnvelope(staleCacheReport, 'trust-federated-cache-report', [scope.coordinator]).payload;
  mismatchedCacheReport.sources.find(item => item.path === path.id).receivedAt = new Date(clock + 1).toISOString();
  assert.throws(() => checkCacheReport(seal(mismatchedCacheReport, coordinator.privateKey)),
    /Cache receipt falls outside the signed health checkpoint/);
  const staleTelemetry = runtimeReport();
  const staleSource = staleTelemetry.sources.find(row => row.rule.source === telemetrySource);
  const unverifiedAttempt = staleSource.recent.find(item => item.event.operationSha256 === hash('failed-payment'));
  assert.deepEqual([unverifiedAttempt.event.outcome, unverifiedAttempt.event.algorithm, unverifiedAttempt.event.lifetimeSeconds], ['unknown', null, null]);
  assert.equal(verifyTrustExport(staleTelemetry.evidence, 'trust-runtime-report', scope, new Map(), clock).sourcesWithReceipts, 1);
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
  const affectedVerifier = staleGraph.nodes.find(node => node.kind === 'verifier' && node.ref === federatedVerifierRef(rule.source, path.id));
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
  const directAlgorithm = algorithmRef => trust.graph.report(target, null,
    { algorithmRef, direction: 'consumers', action: 'change-policy', scope: 'target' }, clock).evidence;
  const exactStaleToken = directAlgorithm('token-signature:es256');
  const staleToken = verifyTrustExport(exactStaleToken, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(staleToken.subject.ref, 'token-signature:es256');
  assert.deepEqual(staleToken.coverageWorkflows, staleTargetReview.coverageWorkflows);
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
  forged.graph.federatedEnrollments = {};
  const { revision: oldRevision, at: graphAt, name: graphName, configuration, evidenceSources, documents, ...projection } = forged.graph;
  forged.graph.revision = forged.input.revision = hash(projection);
  assert.throws(() => verifyTrustExport(seal(forgedTargetSignature, coordinator.privateKey), 'trust-target-graph-impact', scope, new Map(), clock),
    /Audience evidence requires path-scoped federation enrollment/);
  const staleIssuer = issuerReport(issuer);
  const staleIssuerReview = verifyTrustExport(staleIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.deepEqual(staleIssuerReview.workflowDependencies.map(item => item.confidence), ['unknown', 'unknown']);
  assert.deepEqual(staleIssuerReview.coverageWorkflows.map(item => item.gaps[0].path), [path.id, returnsPath.id]);
  const checkoutIssuer = issuerReport(issuer, 'workflow');
  const checkoutIssuerReview = verifyTrustExport(checkoutIssuer.evidence, 'trust-graph-impact', scope, new Map(), clock);
  assert.equal(checkoutIssuerReview.issuerCoverageGaps[0].evidenceSha256, checkoutSignatureGap.evidenceSha256);
  const forgedIssuerImpact = openSignedEnvelope(checkoutIssuer.evidence, 'trust-graph-impact', [coordinator.publicKey]).payload;
  const forgedIssuerEdge = forgedIssuerImpact.graph.edges.find(edge => edge.to === forgedIssuerImpact.input.subject &&
    edge.sources.some(source => source.kind === 'federated-enrollment'));
  forgedIssuerEdge.sources.find(source => source.kind === 'federated-enrollment').path = controlPath.id;
  const { revision: issuerRevision, at: issuerAt, name: issuerName, configuration: issuerConfig,
    evidenceSources: issuerSources, documents: issuerDocuments, ...issuerProjection } = forgedIssuerImpact.graph;
  forgedIssuerImpact.graph.revision = forgedIssuerImpact.input.revision = hash(issuerProjection);
  assert.throws(() => verifyTrustExport(seal(forgedIssuerImpact, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), clock),
    /Issuer or audience relationship differs from its enrolled verifier path/);
  const controlIssuerImpact = issuerReport(controlIssuer);
  const controlIssuerReview = verifyTrustExport(controlIssuerImpact.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.deepEqual(controlIssuerReview.workflowDependencies.map(item => item.confidence), ['confirmed']);
  assert.deepEqual(controlIssuerReview.coverageWorkflows, []);
  assert.ok(!controlIssuerImpact.workflows[0].matches.some(item => item.node.id === affectedVerifier.id));
  const staleAudience = audienceReport();
  const staleAudienceReview = verifyTrustExport(staleAudience, 'trust-target-graph-impact', scope, new Map(), clock);
  const staleAudienceBindings = staleAudienceReview.federation.flatMap(workflow => workflow.bindings);
  const [healthyAudience] = staleAudienceBindings.filter(binding => binding.status === 'verified');
  assert.equal(staleAudienceBindings.filter(binding => binding.status === 'verified').length, 1);
  assert.equal(healthyAudience.path, controlPath.id);
  assert.equal(healthyAudience.issuerSha256, hash(controlIssuer));
  assert.equal(healthyAudience.audienceSha256, hash(audience));
  assert.equal(staleAudienceBindings.find(binding => binding.path === path.id).issuerSha256, null);
  const staleCache = verifyFederatedCache(staleCacheEvidence, stale, scope, clock);
  assert.deepEqual(staleCache.credentials, [retiredCredentialSha256]);
  const badSigner = seal(openSignedEnvelope(staleCacheEvidence, 'workflow-federated-cache', [gateway.publicKey]).payload, probe.privateKey);
  assert.throws(() => verifyFederatedCache(badSigner, stale, scope, clock), /signed by a different verifier/);
  assert.throws(() => trust.observeFederatedCache(target, target, badSigner, clock), /signed by a different verifier/);
  ++clock;
  gatewayKeySet = currentKeySet;
  const refreshedCacheEvidence = await verifier.cacheObservation();
  await submit(next, 'restored-payment', 200, { withAcknowledgment: false });
  assert.ok(acceptedOrders.has(hash('restored-payment')));
  const awaitingOutcome = snapshot();
  trust.observeFederatedCache(target, target, refreshedCacheEvidence, clock + 1);
  assert.deepEqual(affectedCache(checkCacheReport(cacheReport())).credentials, [retiredCredentialSha256],
    'A cache snapshot received after the cutoff cannot replace current evidence');
  const pendingCacheReport = trust.federatedCacheReport(target, target, clock + 1).evidence;
  const pendingCoordinatorCache = checkCacheReport(pendingCacheReport);
  assert.deepEqual(affectedCache(pendingCoordinatorCache).credentials, [retiredCredentialSha256, successorCredentialSha256].sort());
  assert.equal(affectedCache(pendingCoordinatorCache).businessOutcome, 'missing');
  const pendingCredentialReport = credentialLookup(successorCredentialSha256, clock + 1);
  const pendingCredential = affectedCredential(reviewCredential(pendingCredentialReport, clock + 1));
  assert.deepEqual([pendingCredential.cache, pendingCredential.accepted, pendingCredential.businessOutcome],
    ['present', 'matched', 'missing']);
  assert.equal(pendingCredential.decisionOperationSha256, hash('restored-payment'));
  const refreshedCache = verifyFederatedCache(refreshedCacheEvidence, awaitingOutcome, scope, clock);
  assert.deepEqual(refreshedCache.credentials, [retiredCredentialSha256, successorCredentialSha256].sort());
  assert.throws(() => verifyFederatedCache(refreshedCacheEvidence, stale, scope, clock), /outside the signed health checkpoint/);
  assert.ok(health().incident.open);
  const awaitingIssuer = issuerReport(issuer);
  const awaitingIssuerReview = verifyTrustExport(awaitingIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.deepEqual(awaitingIssuerReview.workflowDependencies.map(item => item.confidence), ['confirmed', 'unknown']);
  assert.deepEqual(awaitingIssuerReview.coverageWorkflows.map(item => item.workflow), ['returns']);
  const awaitingAudience = audienceReport();
  const awaitingAudienceReview = verifyTrustExport(awaitingAudience, 'trust-target-graph-impact', scope, new Map(), clock);
  const acceptedScope = awaitingAudienceReview.federation[0].bindings.find(binding => binding.path === path.id);
  assert.equal(acceptedScope.status, 'verified');
  assert.equal(acceptedScope.issuerSha256, hash(issuer));
  assert.equal(acceptedScope.operationSha256, hash('restored-payment'));
  assert.ok(health().incident.open);
  const outcomeReceiptDelay = 5;
  acknowledge('restored-payment', enrollment, outcomeReceiptDelay);
  assert.ok(health().incident.open);
  const awaitingRetirement = snapshot();
  const priorCutoff = new Date(clock - outcomeReceiptDelay).toISOString();
  const priorCoverage = verifyWorkflowCoverage(awaitingRetirement, scope, clock, { windowEnd: priorCutoff });
  const priorOutcome = priorCoverage.pairs.find(pair => pair.path === path.id).receipts.find(receipt => receipt.kind === 'application-outcome');
  assert.equal(priorOutcome.observedAt, priorCutoff);
  assert.equal(priorOutcome.receiptTiming, 'after-cutoff');
  assert.equal(priorOutcome.freshness, 'future');
  const waitingRetiredCredential = retirementReport();
  const waitingRetiredReview = verifyTrustExport(waitingRetiredCredential, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(waitingRetiredReview.retirementControls[0].checks[0].status, 'unknown');
  await negativeControl('restored-payment');
  const recovered = health().incident;
  assert.equal(recovered.open, false);
  const report = trust.exportIncident(target, target, recovered.id, clock);
  const recoveredCacheReport = cacheReport();
  assert.equal(affectedCache(checkCacheReport(recoveredCacheReport)).retirementDecision, 'rejected');
  assert.equal(affectedCache(checkCacheReport(recoveredCacheReport)).retiredCredential.cache, 'present');
  const recoveredCredentialReport = credentialLookup(retiredCredentialSha256);
  const recoveredCredential = affectedCredential(reviewCredential(recoveredCredentialReport));
  assert.deepEqual([recoveredCredential.cache, recoveredCredential.accepted, recoveredCredential.retirement, recoveredCredential.businessOutcome],
    ['present', 'different-key', 'rejected', 'passed']);
  const { payload: falsifiedCache } = openSignedEnvelope(recoveredCredentialReport, 'trust-target-graph-impact', [scope.coordinator]);
  const record = falsifiedCache.records[0];
  record.graph.edges.find(edge => edge.sources.some(source => source.kind === 'federated-cache')).sources
    .find(source => source.kind === 'federated-cache').receivedAt = new Date(clock + 1).toISOString();
  const { revision: previousCacheGraph, at: cacheGraphAt, name: cacheGraphName, configuration: cacheConfiguration,
    evidenceSources: cacheSourceState, documents: cacheDocuments, ...cacheGraphProjection } = record.graph;
  record.graph.revision = record.input.revision = hash(cacheGraphProjection);
  record.result = traverseGraph(record.graph, record.input);
  assert.throws(() => reviewCredential(seal(falsifiedCache, coordinator.privateKey)), /Cache relationship differs from signed evidence/);
  const recoveredHealth = snapshot();
  const rejectedRetiredCredential = retirementReport();
  const rejectedRetiredReview = verifyTrustExport(rejectedRetiredCredential, 'trust-target-graph-impact', scope, new Map(), clock);
  const [retiredRejection] = rejectedRetiredReview.retirementControls[0].checks;
  assert.equal(retiredRejection.status, 'rejected');
  assert.equal(rejectedRetiredReview.retirementControls.find(workflow => workflow.workflow === 'returns').checks[0].status, 'unknown');
  const closure = health().health.paths.find(item => item.path.id === path.id);
  assert.equal(retiredRejection.evidenceSha256, hash(closure.decisions.find(record => record.purpose === 'retirement').evidence));
  assert.equal(retiredRejection.probeSha256, hash(closure.evidence));
  const forgedRetirement = openSignedEnvelope(retirementReport('workflow'), 'trust-graph-impact', [coordinator.publicKey]).payload;
  const wrongOperation = forgedRetirement.graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'probe' && source.path === controlPath.id);
  const forgedControl = forgedRetirement.graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'retired-credential-check');
  forgedControl.probe = wrongOperation.reference;
  const {
    revision: retiredRevision, at: retiredAt, name: retiredName, configuration: retiredConfig, evidenceSources: retiredSources,
    documents: retiredDocuments, ...retiredProjection
  } = forgedRetirement.graph;
  forgedRetirement.graph.revision = forgedRetirement.input.revision = hash(retiredProjection);
  assert.throws(() => verifyTrustExport(seal(forgedRetirement, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), clock),
    /Credential control differs from its probe operationSha256/);
  const recoveredCbom = inventory();
  assert.equal(operationDecision(verifyCbomCoverage(recoveredCbom, recoveredHealth, scope, clock), path.id).tokenSignatureAlgorithm, 'ES256');
  const recoveryProbe = openSignedEnvelope(recoveredHealth, 'workflow-health', [scope.coordinator]).payload.paths
    .find(item => item.path.id === path.id);
  const updateReceipt = db.prepare('UPDATE trust_checks SET received_at=? WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?');
  const probeRecord = [scope.selected.targetSha256, target, enrollment.version, path.id, recoveryProbe.observedAt];
  assert.equal(updateReceipt.run(null, ...probeRecord).changes, 1);
  const migratedCoverage = verifyCbomCoverage(inventory(), snapshot(), scope, clock);
  assert.equal(migratedCoverage.pairs.find(item => item.path === path.id).probeReceipt.timing, 'unknown');
  const untimedSignature = operationDecision(migratedCoverage, path.id);
  assert.equal(untimedSignature.tokenSignatureCoverage, 'unknown');
  assert.equal(untimedSignature.runtimeUse, false);
  assert.equal(updateReceipt.run(recoveryProbe.probeReceivedAt, ...probeRecord).changes, 1);
  assert.equal(verifyTrustExport(report, 'trust-incident', scope, new Map(), clock).recoveryVerified, true);
  const recoveredGraph = trust.graph.view(target, target, clock);
  const signatureEdge = recoveredGraph.edges.find(edge => edge.from === affectedVerifier.id && edge.to === tokenSignature.id);
  assert.ok(signatureEdge?.sources.some(source => source.kind === 'verifier' && source.status === 'observed'));
  const recoveredSignatureImpact = trust.graph.report(target, target, { ...query, revision: recoveredGraph.revision }, clock).evidence;
  assert.ok(verifyTrustExport(recoveredSignatureImpact, 'trust-graph-impact', scope, new Map(), clock).rootAffected);
  const { payload: lateDecisionGraph } = openSignedEnvelope(recoveredSignatureImpact, 'trust-graph-impact', [scope.coordinator]);
  const verifierSource = signatureEdge.sources.find(source => source.kind === 'verifier');
  assert.ok(lateDecisionGraph.graph.workflowEvidenceReceiptTimes[verifierSource.reference] <= lateDecisionGraph.at);
  lateDecisionGraph.graph.workflowEvidenceReceiptTimes[verifierSource.reference] = new Date(clock + 1).toISOString();
  const { revision: originalGraphRevision, at: originalGraphAt, name: originalGraphName, configuration: originalGraphConfig,
    evidenceSources: originalGraphSources, documents: originalGraphProofs, ...lateDecisionProjection } = lateDecisionGraph.graph;
  lateDecisionGraph.graph.revision = lateDecisionGraph.input.revision = hash(lateDecisionProjection);
  assert.throws(() => verifyTrustExport(seal(lateDecisionGraph, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), clock),
    /Workflow evidence receipt is outside the graph cutoff/);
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
  const exactResolvedToken = directAlgorithm('token-signature:ES256');
  const resolvedToken = verifyTrustExport(exactResolvedToken, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(resolvedToken.matched, 1);
  assert.equal(resolvedToken.affectedWorkflows, 1);
  assert.deepEqual(resolvedToken.coverageWorkflows, []);
  const returnsGraph = trust.graph.view(target, 'returns', clock);
  const differentSignature = returnsGraph.nodes.find(node => node.kind === 'algorithm' && node.ref === 'token-signature:RS256');
  const returnsImpact = trust.graph.report(target, 'returns', { ...query, revision: returnsGraph.revision, subject: differentSignature.id }, clock);
  assert.ok(verifyTrustExport(returnsImpact.evidence, 'trust-graph-impact', scope, new Map(), clock).rootAffected);
  const resolvedIssuer = issuerReport(issuer);
  const resolvedIssuerReview = verifyTrustExport(resolvedIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.deepEqual(resolvedIssuerReview.workflowDependencies.map(item => item.confidence), ['confirmed', 'confirmed']);
  assert.deepEqual(resolvedIssuerReview.coverageWorkflows, []);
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
  assert.equal(summary.verifierReceiptsVerified, 8);
  assert.deepEqual(summary.verifierOutcomes, { authorized: 7, 'source-unavailable': 1 });
  const readiness = verifyApprovedTransitionCoverage(transition.evidence, signatureTransitionHealth, signatureTransitionApproval, scope, clock).readiness;
  assert.equal(readiness.status, 'hold');
  assert.equal(readiness.aggregate.meetsTarget, true);
  assert.deepEqual(readiness.cohorts.find(cohort => cohort.path === controlPath.id).reasons, ['below-adoption-target']);
  const invalidTransition = openSignedEnvelope(transition.evidence, 'trust-transition', [coordinator.publicKey]).payload;
  invalidTransition.cohorts.find(cohort => cohort.path === controlPath.id).samples.find(sample => sample.selection === 'rs256').selection = 'es256';
  assert.throws(() => verifyTrustExport(seal(invalidTransition, coordinator.privateKey), 'trust-transition', scope, new Map(), clock),
    /Transition selection differs from the signed verifier receipt/);
  const settlementRule = { ...controlRule, source: 'settlement-gateway', issuerSha256: null };
  const settlementVersion = trust.confirm(target, 'settlement', 'operator', { snapshot: hash(trust.snapshot(target)),
    requiredPaths: [settlementPath.id], maxAgeSeconds: 60, successCriterion: 'Settlement accepted',
    decisions: { [settlementPath.id]: settlementRule } }, clock).version;
  trust.monitor(target, 'settlement', 'operator', { version: settlementVersion, policy }, clock);
  const unpinnedIssuer = issuerReport(issuer);
  const unpinnedIssuerReview = verifyTrustExport(unpinnedIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(unpinnedIssuerReview.scanned, 3);
  assert.equal(unpinnedIssuerReview.matched, 2);
  assert.deepEqual(unpinnedIssuerReview.coverageWorkflows.map(item => item.workflow), ['settlement']);
  assert.equal(unpinnedIssuerReview.coverageWorkflows[0].gaps[0].path, settlementPath.id);
  const exactIssuerUnknown = exactFederation('issuerSha256', unrelatedIssuer);
  const unknownLookup = verifyExactFederation(exactIssuerUnknown);
  assert.equal(unknownLookup.matched, 0);
  assert.deepEqual(unknownLookup.coverageWorkflows.map(item => item.workflow), ['settlement']);
  assert.equal(unknownLookup.coverageWorkflows[0].gaps[0].owner.id, owner.id);
  const falseNonmatch = openSignedEnvelope(exactIssuerUnknown, 'trust-target-graph-impact', [scope.coordinator]).payload;
  falseNonmatch.input.issuerSha256 = hash(issuer);
  assert.throws(() => verifyExactFederation(seal(falseNonmatch, coordinator.privateKey)), /classified as a nonmatch/);
  const settlementBinding = { ...enrollment, workflow: 'settlement', version: settlementVersion, path: settlementPath.id };
  const settlementVerifier = makeVerifier(settlementBinding, settlementRule, createLocalJWKSet({ keys: [controlKey.jwk] }), 'ES256', controlIssuer);
  const settlementDecision = await settlementVerifier('Bearer ' + await issue(controlKey, { iss: controlIssuer }), hash('fixture-settlement'), 'operation');
  assert.ok(settlementDecision.authorized);
  trust.observeDecision(target, 'settlement', settlementDecision.evidence, clock);
  observe('fixture-settlement', { ok: true }, 'Order accepted', settlementBinding);
  const differentiatedIssuer = issuerReport(issuer);
  const differentiatedReview = verifyTrustExport(differentiatedIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(differentiatedReview.scanned, 3);
  assert.equal(differentiatedReview.matched, 2);
  assert.deepEqual(differentiatedReview.coverageWorkflows, []);
  const exactIssuerResolved = exactFederation('issuerSha256', unrelatedIssuer);
  const resolvedLookup = verifyExactFederation(exactIssuerResolved);
  assert.equal(resolvedLookup.matched, 0);
  assert.equal(resolvedLookup.scanned, 3);
  assert.equal(resolvedLookup.truncated, false);
  assert.deepEqual(resolvedLookup.coverageWorkflows, []);
  const exactIssuerRecovered = exactFederation('issuerSha256', issuer);
  const recoveredLookup = verifyExactFederation(exactIssuerRecovered);
  assert.deepEqual(recoveredLookup.workflowDependencies, differentiatedReview.workflowDependencies);
  assert.deepEqual(recoveredLookup.federation, differentiatedReview.federation);
  const settlementIssuer = issuerReport(controlIssuer);
  assert.ok(verifyTrustExport(settlementIssuer.evidence, 'trust-target-graph-impact', scope, new Map(), clock)
    .workflowDependencies.some(item => item.workflow === 'settlement' && item.confidence === 'confirmed'));
  const wrongAudience = 'urn:another-application';
  const wrongAudienceOperation = 'fixture-wrong-audience';
  const outside = await verdict(await issue(next, { aud: wrongAudience }), wrongAudienceOperation, 'operation');
  assert.equal(outside.authorized, false);
  assert.equal(outside.payload.reason, 'audience-mismatch');
  trust.observeDecision(target, target, outside.evidence, clock);
  observe(wrongAudienceOperation, { ok: false }, 'Authorization denied', enrollment);
  const rejectedAudienceHealth = snapshot();
  const rejectedAudience = audienceReport(wrongAudience, 'workflow');
  const rejectedAudienceReview = verifyTrustExport(rejectedAudience, 'trust-graph-impact', scope, new Map(), clock);
  const [rejectedScope] = rejectedAudienceReview.federation[0].bindings;
  assert.equal(rejectedScope.status, 'unknown');
  assert.equal(rejectedScope.issuerSha256, null);
  assert.equal(rejectedScope.evidenceSha256, hash(outside.evidence));
  const forgedAudience = openSignedEnvelope(rejectedAudience, 'trust-graph-impact', [coordinator.publicKey]).payload;
  const attributed = forgedAudience.graph.edges.find(edge => edge.relation === 'accepts-audience' &&
    edge.to === forgedAudience.input.subject && edge.sources.some(source => source.kind === 'verifier'));
  attributed.sources.find(source => source.kind === 'verifier').status = 'observed';
  const { revision: audienceRevision, at: audienceAt, name: audienceName, configuration: audienceConfig,
    evidenceSources: audienceSources, documents: audienceDocuments, ...audienceProjection } = forgedAudience.graph;
  forgedAudience.graph.revision = forgedAudience.input.revision = hash(audienceProjection);
  assert.throws(() => verifyTrustExport(seal(forgedAudience, coordinator.privateKey), 'trust-graph-impact', scope, new Map(), clock),
    /Verifier coverage differs from the signed decision/);
  await submit(next, 'retirement-policy-violation', 200);
  ++clock;
  const failedControl = signDecision({ ...enrollment, source: rule.source, profile: rule.profile, action: rule.action,
    operationSha256: hash('retirement-policy-violation'), eventSha256: hash('fixture unexpected predecessor acceptance'),
    observedAt: date(), purpose: 'retirement', result: 'accepted', reason: 'authorized',
    credentialSha256: retiredCredentialSha256, issuerSha256: rule.issuerSha256, audienceSha256: rule.audienceSha256 }, gateway.privateKey);
  trust.observeDecision(target, target, failedControl, clock);
  const acceptedRetiredCredential = retirementReport();
  const acceptedRetiredReview = verifyTrustExport(acceptedRetiredCredential, 'trust-target-graph-impact', scope, new Map(), clock);
  const [retiredAcceptance] = acceptedRetiredReview.retirementControls[0].checks;
  assert.equal(retiredAcceptance.status, 'still-accepted');
  assert.equal(retiredAcceptance.evidenceSha256, hash(failedControl));
  assert.ok(health().incident.open);
  const stillAcceptedHealth = snapshot();
  const outcomeWindowStart = date();
  observe('missing-verifier-decision', { ok: false }, 'Verifier result unavailable', enrollment);
  const badSignature = await verdict(await issue(retired, {}, 'at+jwt', next.jwk.kid), 'unverified-signature-attempt', 'operation');
  assert.equal(badSignature.payload.reason, 'invalid-signature');
  trust.observeDecision(target, target, badSignature.evidence, clock);
  observe('unverified-signature-attempt', { ok: false }, 'Authorization denied', enrollment);
  const delayedOperation = 'late-verifier-receipt';
  gatewayKeySet = createLocalJWKSet({ keys: [retired.jwk] });
  const unavailable = await verdict(await issue(next), delayedOperation, 'operation');
  assert.equal(unavailable.payload.reason, 'source-unavailable');
  trust.observeDecision(target, target, unavailable.evidence, clock);
  observe(delayedOperation, { ok: false }, 'Waiting on the verifier', enrollment);
  gatewayKeySet = currentKeySet;
  const arrived = await verdict(await issue(next), delayedOperation, 'operation');
  assert.ok(arrived.authorized);
  const historicalCutoff = date();
  trust.observeDecision(target, target, arrived.evidence, ++clock);
  const outcomeReport = (to, detailsPurpose = purpose, choices = selections) => transitionReport(trust, target, {
    workflow: target, purpose: detailsPurpose, lane: 'live', policy, from: outcomeWindowStart, to, selections: choices, includeReceipts: true,
  }, clock);
  const historicalOutcomes = outcomeReport(historicalCutoff);
  const currentOutcomes = outcomeReport(date());
  const credentialOutcomes = outcomeReport(date(), 'federation-credential',
    { legacy: [retiredCredentialSha256], successor: [successorCredentialSha256], hybrid: [] });
  const checkedHistoricalOutcomes = verifyTrustExport(historicalOutcomes.evidence, 'trust-transition', scope, new Map(), clock);
  const checkedCurrentOutcomes = verifyTrustExport(currentOutcomes.evidence, 'trust-transition', scope, new Map(), clock);
  assert.deepEqual(checkedHistoricalOutcomes.verifierOutcomes, { 'source-unavailable': 1, 'invalid-signature': 1, 'missing-decision': 1 });
  assert.deepEqual(checkedCurrentOutcomes.verifierOutcomes, { authorized: 1, 'invalid-signature': 1, 'missing-decision': 1 });
  assert.equal(checkedHistoricalOutcomes.totals.inconclusive, 2);
  assert.equal(checkedCurrentOutcomes.totals.succeeded, 1);
  const credentialManifest = openSignedEnvelope(credentialOutcomes.evidence, 'trust-transition', [coordinator.publicKey]).payload;
  assert.equal(credentialManifest.cohorts.find(cohort => cohort.path === path.id).samples.find(item =>
    item.verifierOutcome === 'invalid-signature').selection, null);
  assert.equal(verifyTrustExport(credentialOutcomes.evidence, 'trust-transition', scope, new Map(), clock).totals.unknown, 2);
  const forgedWindow = openSignedEnvelope(historicalOutcomes.evidence, 'trust-transition', [coordinator.publicKey]).payload;
  const forgedSample = forgedWindow.cohorts.find(cohort => cohort.path === path.id).samples.find(item => item.verifierOutcome === 'source-unavailable');
  forgedSample.verifierReceivedAt = date();
  assert.throws(() => verifyTrustExport(seal(forgedWindow, coordinator.privateKey), 'trust-transition', scope, new Map(), clock),
    /Verifier decision arrived outside the transition window/);
  const relabeled = openSignedEnvelope(historicalOutcomes.evidence, 'trust-transition', [coordinator.publicKey]).payload;
  relabeled.cohorts.find(cohort => cohort.path === path.id).samples.find(item =>
    item.verifierOutcome === 'source-unavailable').verifierOutcome = 'challenge-inconclusive';
  assert.throws(() => verifyTrustExport(seal(relabeled, coordinator.privateKey), 'trust-transition', scope, new Map(), clock),
    /Transition outcome differs from the signed verifier receipt/);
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
      coordinatorCacheReports: { stale: staleCacheReport, pending: pendingCacheReport, recovered: recoveredCacheReport },
      federatedCredentialLookup: { stale: staleCredentialReport, pending: pendingCredentialReport,
        recovered: recoveredCredentialReport, unknown: unknownCredentialReport },
      runtimeTelemetry: { baseline: baselineTelemetry.evidence, stale: staleTelemetry.evidence, source: telemetrySource },
      baseline, stale, awaitingOutcome, awaitingRetirement, recovered: report, staleSignatureImpact, recoveredSignatureImpact,
      targetSignatureImpact: { stale: staleTargetSignature.evidence, resolved: resolvedTargetSignature.evidence,
        alternate: returnsImpact.evidence, alternatePath: returnsPath.id, alternateObserver: returnsObserver.id },
      exactTokenAlgorithmLookup: { stale: exactStaleToken, resolved: exactResolvedToken },
      issuerImpact: { configured: initialIssuer.evidence, stale: staleIssuer.evidence, control: controlIssuerImpact.evidence,
        awaitingOutcome: awaitingIssuer.evidence, confirmed: resolvedIssuer.evidence, returnsPath: returnsPath.id, returnsObserver: returnsObserver.id,
        unpinned: unpinnedIssuer.evidence, differentiated: differentiatedIssuer.evidence, settlement: settlementIssuer.evidence },
      federationLookup: { configured: exactIssuerConfigured, recovered: exactIssuerRecovered, unknown: exactIssuerUnknown,
        absent: exactIssuerResolved, audience: exactAudienceConfigured },
      retiredCredentialImpact: { configured: configuredRetirement, waiting: waitingRetiredCredential,
        rejected: rejectedRetiredCredential, stillAccepted: acceptedRetiredCredential, stillAcceptedHealth,
        returnsPath: returnsPath.id, returnsObserver: returnsObserver.id },
      audienceImpact: { configured: initialAudience, stale: staleAudience, awaitingOutcome: awaitingAudience,
        rejected: rejectedAudience, rejectedHealth: rejectedAudienceHealth, rejectedAudienceSha256: hash(wrongAudience) },
      verifierTransitionOutcomes: { historical: historicalOutcomes.evidence, current: currentOutcomes.evidence,
        credential: credentialOutcomes.evidence, operationSha256: hash(delayedOperation), historicalCutoff, receiptAt: date() },
      staleCbom, recoveredCbom, recoveredHealth, signatureTransition: transition.evidence, signatureTransitionApproval, signatureTransitionHealth,
    }, coordinator.privateKey);
    writeFileSync(process.env.TRUSTSPAN_FEDERATED_REFRESH_EVIDENCE, JSON.stringify({ verification, evidence }, null, 2) + '\n');
  }
  clock += 61_000;
  assert.equal(runtimeReport().sources.find(row => row.rule.source === telemetrySource).status, 'stale');
  const expiredCoverage = verifyCbomCoverage(inventory(), snapshot(), scope, clock);
  assert.ok(expiredCoverage.pairs.every(pair => operationDecision(expiredCoverage, pair.path).tokenSignatureCoverage === 'unknown'));
  const expiredSignatureReview = verifyTrustExport(targetSignatureQuery().evidence, 'trust-target-graph-impact', scope, new Map(), clock);
  const expiredAlternate = expiredSignatureReview.coverageWorkflows.find(item => item.workflow === 'returns').gaps[0];
  assert.equal(expiredAlternate.evidenceSha256, hash(returnsDecision.evidence));
  assert.equal(expiredAlternate.reason, 'No current accepted token signature observation');
  const expiredRetirement = verifyTrustExport(retirementReport(), 'trust-target-graph-impact', scope, new Map(), clock);
  assert.equal(expiredRetirement.retirementControls[0].checks[0].status, 'unknown');
  const expiredCache = trust.federatedCacheReport(target, target, clock);
  assert.equal(affectedCache(expiredCache).status, 'stale');
  assert.equal(affectedCache(expiredCache).credentials, null);
  assert.equal(affectedCache(expiredCache).retiredCredential.cache, 'unknown');
  console.log('Verified a stale federated verifier, scoped CBOM and algorithm impact, a healthy control, and signed order recovery.');
} finally {
  if (service) await new Promise(resolve => service.close(resolve));
  db.close();
}
