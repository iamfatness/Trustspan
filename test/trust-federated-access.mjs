import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { calculateJwkThumbprint, createLocalJWKSet, SignJWT } from 'jose';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrollmentTarget } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { createFederatedAccessVerifier } from '../src/trust-federated-access.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const evidenceKey = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [probe, gateway, coordinator] = Array.from({ length: 3 }, evidenceKey);
const signingKey = kid => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' } };
};
const retired = signingKey('old');
const next = signingKey('new');
const keySet = createLocalJWKSet({ keys: [retired.jwk, next.jwk] });
const retiredCredentialSha256 = Buffer.from(await calculateJwkThumbprint(retired.jwk), 'base64url').toString('hex');
const issuer = 'https://idp.example/oidc';
const audience = 'urn:checkout';
const target = 'checkout';
const manifest = { schemaVersion: 1, targetId: target, environment: 'stage', topology: 'operator-runner', profile: 'gateway-tls',
  policySha256: hash('Federated checkout fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null,
  coordinatorKey: coordinator.publicKey.export({ type: 'spki', format: 'pem' }),
  trust: { schemaVersion: 1, environment: 'stage', targetSha256: enrollmentTarget(manifest).targetSha256,
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60,
    evidenceKeys: [probe.publicKey, gateway.publicKey].map(key => key.export({ type: 'spki', format: 'pem' })),
    approvalKeys: [evidenceKey().publicKey.export({ type: 'spki', format: 'pem' })] } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const now = Date.now();
const seconds = Math.floor(now / 1000);
let clock = now;
const issue = (key, changes = {}, typ = 'at+jwt', kid = key.jwk.kid) => new SignJWT({
  iss: issuer, aud: audience, sub: 'fixture-workload', client_id: 'fixture-client', jti: 'fixture-issuance',
  iat: seconds - 3, exp: seconds + 300, scope: 'orders:submit', ...changes,
}).setProtectedHeader({ alg: 'ES256', typ, kid }).sign(key.privateKey);
const date = () => new Date(clock).toISOString();
const db = new DatabaseSync(':memory:');
let service;
try {
  const trust = new TrustOperations(db, new Map([[target, scope]]));
  const owner = { id: 'payments', name: 'Payments' };
  const from = { id: 'entry:checkout', name: 'Checkout' };
  const to = { id: 'payment-service', name: 'Payment service', ci: { id: 'payment-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  const graph = trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }] }, now);
  const rule = { profile: 'federated-session', action: 'submit-order', source: 'payments-gateway', signer: evidenceKeyId(gateway.publicKey),
    issuerSha256: hash(issuer), audienceSha256: hash(audience), retiredCredentialSha256 };
  const { version } = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(graph), requiredPaths: [path.id],
    maxAgeSeconds: 60, successCriterion: 'Order accepted', decisions: { [path.id]: rule } }, now);
  const policy = hash('checkout policy');
  trust.monitor(target, target, 'operator', { version, policy }, now);
  const enrollment = { targetSha256: scope.selected.targetSha256, workflow: target, version, policy, path: path.id, lane: 'live' };
  const verifier = createFederatedAccessVerifier({ oidc: { issuer, audience, jwksURL: 'https://idp.example/keys', algorithm: 'ES256' },
    binding: { ...enrollment, source: rule.source, action: rule.action }, requiredScopes: ['orders:submit'],
    maxLifetimeSeconds: 600, retiredCredentialSha256 }, gateway.privateKey, { keySet, now: () => ++clock });
  const verdict = async (token, operation, purpose) => {
    const result = await verifier('Bearer ' + token, hash(operation), purpose);
    const { payload } = openSignedEnvelope(result.evidence, 'workflow-verifier', [gateway.publicKey]);
    assert.ok(!JSON.stringify(payload).includes('fixture-workload') && !JSON.stringify(payload).includes(token));
    return { ...result, payload };
  };
  const observe = (operation, response, body) => {
    ++clock;
    trust.observe(target, target, seal({ schemaVersion: 1, kind: 'workflow-check', ...enrollment,
      observedAt: date(), identitySha256: hash('gateway fixture'), trust: 'accepted',
      operation: response.ok && body === 'Order accepted' ? 'passed' : 'failed',
      detail: response.ok ? 'Fixture checkout returned the expected result' : 'Gateway rejected the fixture checkout',
      operationSha256: hash(operation) }, probe.privateKey), clock);
  };
  const health = () => trust.view(target, clock).workflows[0];
  const unsupported = await verdict(await issue(signingKey('missing')), 'unknown-key');
  assert.equal(unsupported.payload.result, 'unverified');
  assert.equal(unsupported.authorized, false);
  const tokenConfusion = await verdict(await issue(next, {}, 'JWT'), 'jwt-type');
  assert.equal(tokenConfusion.authorized, false);
  const wrongKey = await verdict(await issue(retired, {}, 'at+jwt', next.jwk.kid), 'wrong-signing-key');
  assert.equal(wrongKey.payload.reason, 'invalid-signature');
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
  }
  const acceptedOrders = [];
  service = createServer(async (request, response) => {
    try {
      const operation = request.headers['x-trustspan-operation'];
      const { authorized, evidence } = await verifier(request.headers.authorization, operation);
      trust.observeDecision(target, target, evidence, clock);
      if (!authorized) return response.writeHead(403).end('Authorization denied');
      acceptedOrders.push(operation);
      return response.writeHead(200).end('Order accepted');
    } catch {
      return response.writeHead(500).end('Fixture gateway unavailable');
    }
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  const submit = async (key, operation, expectedStatus) => {
    const response = await fetch('http://127.0.0.1:' + service.address().port + '/checkout', { method: 'POST', headers: {
      authorization: 'Bearer ' + await issue(key), 'x-trustspan-operation': hash(operation),
    } });
    assert.equal(response.status, expectedStatus);
    observe(operation, response, await response.text());
  };
  await submit(retired, 'failed-payment', 403);
  assert.deepEqual(acceptedOrders, []);
  assert.ok(health().incident.open);
  await submit(next, 'restored-payment', 200);
  assert.deepEqual(acceptedOrders, [hash('restored-payment')]);
  assert.ok(health().incident.open);
  const control = await verdict(await issue(retired), 'restored-payment', 'retirement');
  assert.equal(control.authorized, false);
  assert.equal(control.payload.credentialSha256, retiredCredentialSha256);
  trust.observeDecision(target, target, control.evidence, clock);
  const recovered = health().incident;
  assert.equal(recovered.open, false);
  const report = trust.exportIncident(target, target, recovered.id, clock);
  assert.equal(verifyTrustExport(report, 'trust-incident', scope, new Map(), clock).recoveryVerified, true);
  if (process.env.TRUSTSPAN_FEDERATED_ACCESS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_FEDERATED_ACCESS_EVIDENCE,
    JSON.stringify({ source: 'Local access token issuer and loopback checkout gateway', verification, verifiedAt: date(), report }, null, 2) + '\n');
  console.log('Verified federated access token rejection, signed recovery, and correlated predecessor denial.');
} finally {
  if (service) await new Promise(resolve => service.close(resolve));
  db.close();
}
