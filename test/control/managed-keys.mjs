import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { calculateJwkThumbprint } from 'jose';
import { digest, evidenceKeyId, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { inventoryCbom } from '../../src/trust-cbom.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { ManagedKeys } from '../../src/trust-managed-keys.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const pair = () => generateKeyPairSync('ed25519');
const pem = key => key.export({ format: 'pem', type: 'spki' });
const secret = key => key.export({ format: 'pem', type: 'pkcs8' });
const [coordinator, observer, verifier, approver, oldKey, newKey] = Array.from({ length: 6 }, pair);
const fingerprint = key => digest(key.export({ format: 'der', type: 'spki' }));
const vaultEd25519 = key => Buffer.from(key.export({ format: 'jwk' }).x, 'base64url').toString('base64');
const thumbprint = async key => Buffer.from(await calculateJwkThumbprint(key.export({ format: 'jwk' })), 'base64url').toString('hex');
const manifest = { schemaVersion: 1, targetId: 'key-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('managed key release fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: pem(coordinator.publicKey), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [pem(approver.publicKey)], evidenceKeys: [pem(observer.publicKey), pem(verifier.publicKey)],
} };
const scope = { ...verificationScope(verification), privateKey: secret(coordinator.privateKey) };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
try {
  const trust = new TrustOperations(db, targets);
  const origin = 'https://vault.fixture.invalid';
  const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64), allowedOrigins: origin });
  const owner = { id: 'payments-ops', name: 'Payments operations' };
  const from = { id: 'entry:checkout', name: 'Checkout client' };
  const to = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  const workflowId = 'checkout';
  const policy = hash('checkout webhook policy');
  trust.discover(target, { workflows: [{ id: workflowId, name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const issuerSha256 = hash('checkout webhook issuer');
  const audienceSha256 = hash('checkout webhook audience');
  const oldFingerprint = fingerprint(oldKey.publicKey);
  const successorThumbprint = await thumbprint(newKey.publicKey);
  const workflow = trust.confirm(target, workflowId, 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Accept a signed payment event', maxAgeSeconds: 100, decisions: { [path.id]: {
      profile: 'signed-webhook', action: 'accept-payment', source: 'payments-verifier', signer: evidenceKeyId(pem(verifier.publicKey)),
      issuerSha256, audienceSha256, retiredCredentialSha256: oldFingerprint,
    } } });
  trust.monitor(target, workflowId, 'operator', { version: workflow.version, policy });
  let latest = 1;
  let minimum = 1;
  let unavailable = false;
  let rebound = false;
  let wrongKeyName = false;
  let calls = 0;
  const collector = new ManagedKeys(trust, setup, () => true, async (url, request) => {
    calls++;
    assert.equal(url.href, origin + '/v1/keys-transit/keys/payments');
    assert.equal(request.headers['x-vault-token'], 'read-payments');
    assert.equal(request.headers['x-vault-namespace'], 'production/payments');
    assert.equal(request.redirect, 'error');
    assert.equal(request.method ?? 'GET', 'GET');
    if (unavailable) return new Response(null, { status: 403 });
    return Response.json({ data: { name: wrongKeyName ? 'other' : 'payments', type: 'ed25519', supports_signing: true,
      supports_encryption: false, min_available_version: 0, min_decryption_version: minimum, min_encryption_version: 0,
      latest_version: latest, deletion_allowed: false, derived: false,
      keys: { ...(minimum === 1 && { 1: { public_key: vaultEd25519(rebound ? newKey.publicKey : oldKey.publicKey) } }),
        ...(latest === 2 && { 2: { public_key: vaultEd25519(newKey.publicKey) } }) },
    }, auth: { client_token: 'private-response-token' } });
  });
  const configuration = { label: 'Payment event signing', origin, namespace: 'production/payments', scope: 'keys-transit',
    name: 'payments', intervalMinutes: 1, bindings: [{ workflow: workflowId, path: path.id }] };
  const connection = { id: 'payment-events', revision: null, token: 'read-payments', configuration };
  assert.throws(() => collector.configure(target, 'admin', { ...connection, configuration: { ...configuration, origin: 'https://unlisted.fixture.invalid' } }),
    /allowlisted/);
  assert.throws(() => collector.configure(target, 'admin', { ...connection, configuration: { ...configuration,
    bindings: [{ workflow: 'different-workflow', path: path.id }] } }), /outside the target/);
  collector.configure(target, 'admin', connection);
  assert.throws(() => collector.configure(target, 'admin', { ...connection, id: 'duplicate' }), /already enrolled/);
  const inventory = (now = Date.now()) => collector.view(target, now).sources[0];
  assert.equal(inventory().coverage, 'unverified');
  assert.equal(inventory().matches[0].client, 'unverified');
  await Promise.all([collector.refresh(target, connection.id), collector.refresh(target, connection.id)]);
  assert.equal(calls, 1);
  assert.equal(inventory().observation.versions[0].fingerprint, oldFingerprint);
  assert.equal(inventory().matches[0].basis, 'declared');
  assert.equal(inventory(Date.now() + 121000).coverage, 'stale');

  const base = { targetSha256: scope.selected.targetSha256, workflow: workflowId, version: workflow.version,
    path: path.id, policy, lane: 'live' };
  const webhook = (event, signingKey, trustedKey, credentialSha256, purpose, now) => {
    const message = Buffer.from(JSON.stringify(event));
    const signature = sign(null, message, signingKey.privateKey);
    assert.equal(verify(null, message, signingKey.publicKey, signature), true);
    const accepted = verify(null, message, trustedKey.publicKey, signature);
    const operationSha256 = hash(event);
    if (purpose === 'operation') trust.observe(target, workflowId, seal({ ...base, schemaVersion: 1, kind: 'workflow-check',
      observedAt: new Date(now).toISOString(), operationSha256, identitySha256: hash('TLS checkout'), trust: 'accepted',
      operation: 'passed', detail: 'Checkout gateway received a signed webhook' }, secret(observer.privateKey)), now);
    trust.observeDecision(target, workflowId, signDecision({ ...base, observedAt: new Date(now).toISOString(), operationSha256,
      eventSha256: hash({ event, purpose }), profile: 'signed-webhook', action: 'accept-payment', source: 'payments-verifier', purpose,
      result: accepted ? 'accepted' : 'denied', reason: accepted ? 'authorized' : purpose === 'retirement' ? 'retired-credential' : 'invalid-signature',
      credentialSha256, issuerSha256, audienceSha256 }, secret(verifier.privateKey)), now);
    return accepted;
  };
  const first = Date.now() + 10;
  const oldEvent = { payment: 'first' };
  assert.equal(webhook(oldEvent, oldKey, oldKey, oldFingerprint, 'operation', first), true);
  assert.equal(inventory(first).matches[0].basis, 'signed-verifier');
  assert.equal(inventory(first).matches[0].version, 1);
  assert.equal(inventory(first).matches[0].client, 'policy-violation');
  const incident = trust.view(target, first).workflows[0].incident;
  assert.equal(incident.open, true);
  latest = 2;
  await collector.refresh(target, connection.id);
  assert.equal(inventory(first).observation.latest, 2);
  assert.equal(inventory(first).matches[0].version, 1);
  const rotatedWithOldClient = inventory(first);
  minimum = 2;
  await collector.refresh(target, connection.id);
  assert.ok(inventory(first).observation.versions.some(item => item.fingerprint === oldFingerprint && item.retained));
  const second = first + 10;
  const newEvent = { payment: 'successor' };
  assert.equal(webhook(newEvent, newKey, newKey, successorThumbprint, 'operation', second), true);
  assert.equal(webhook(newEvent, oldKey, newKey, oldFingerprint, 'retirement', second), false);
  assert.equal(inventory(second).matches[0].version, 2);
  assert.equal(inventory(second).matches[0].client, 'accepted');
  assert.equal(trust.view(target, second).workflows[0].health.state, 'healthy');
  const recovered = inventory(second);
  const recoveryReport = trust.exportIncident(target, workflowId, incident.id, second);
  assert.equal(verifyTrustExport(recoveryReport, 'trust-incident', scope, new Map(), second).recoveryVerified, true);
  const portable = now => inventoryCbom(trust, { map: () => ({ certificates: [] }) }, target, now, undefined, collector.view(target, now).sources);
  const inventoryExport = portable(second);
  const keys = inventoryExport.bom.components.filter(item => item['bom-ref'].includes(':managed-key:'));
  assert.equal(keys.length, 2);
  assert.equal(inventoryExport.coverage.managedKeySourcesCurrent, 1);
  assert.ok(inventoryExport.bom.dependencies.some(item => item.dependsOn.includes(keys[0]['bom-ref'])));
  assert.doesNotMatch(JSON.stringify(inventoryExport.bom), /production\/payments|https:\/\/vault.fixture.invalid|Payment event signing|read-payments/);

  unavailable = true;
  await collector.refresh(target, connection.id);
  await collector.refresh(target, connection.id);
  assert.equal(inventory(second).coverage, 'stale');
  assert.match(inventory(second).error, /HTTP 403/);
  assert.equal(inventory(second).observation.latest, 2);
  assert.equal(portable(second).coverage.managedKeySourcesCurrent, 0);
  assert.ok(portable(second).bom.dependencies.every(item => item.dependsOn.every(ref => !ref.includes(':managed-key:'))));
  unavailable = false;
  wrongKeyName = true;
  await collector.refresh(target, connection.id);
  assert.equal(inventory(second).coverage, 'stale');
  wrongKeyName = false;
  await collector.refresh(target, connection.id);
  assert.equal(inventory(second).coverage, 'current');
  minimum = 1;
  rebound = true;
  await collector.refresh(target, connection.id);
  assert.equal(inventory(second).coverage, 'stale');
  assert.equal(inventory(second).observation.minVerify, 2);
  const notices = db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.kind') LIKE 'managed-key-%' ORDER BY rowid")
    .all().map(row => JSON.parse(row.document));
  assert.deepEqual(notices.map(item => item.kind), [
    'managed-key-version-changed', 'managed-key-verification-floor-changed', 'managed-key-coverage-lost',
    'managed-key-coverage-restored', 'managed-key-coverage-lost',
  ]);
  assert.ok(notices.every(item => item.workflow === workflowId && item.recipients.includes(owner.id)));
  const cards = [];
  const routes = [{ id: 'payments-team', type: 'teams', group: owner.id, url: 'https://teams.fixture.invalid/checkout' }];
  for (let round = 0; round < 10; round++) await trust.deliver(target, { routes }, async (url, request) => {
    assert.equal(url.href, routes[0].url);
    cards.push(JSON.parse(request.body));
    return new Response(null, { status: 200 });
  }, second + 1000);
  assert.ok(cards.some(item => item.attachments[0].content.body[0].text.includes('managed-key-verification-floor-changed')));
  assert.ok(cards.some(item => item.attachments[0].content.body[0].text.includes('trust-incident-recovered')));
  assert.doesNotMatch(JSON.stringify([collector.view(target, second), notices]), /read-payments|private-response-token|PRIVATE KEY/);
  assert.throws(() => collector.configure(target, 'admin', { ...connection, revision: 'wrong' }), /changed/);
  const saved = inventory(second);
  collector.configure(target, 'admin', { ...connection, revision: saved.revision, token: '', configuration: { ...configuration, bindings: [] } });
  assert.deepEqual(inventory(second).bindings, []);
  assert.equal(inventory(second).observation.latest, 2);
  collector.configure(target, 'admin', { id: connection.id, revision: inventory(second).revision, configuration: null, token: '' });
  assert.deepEqual(collector.view(target).sources, []);
  if (process.env.TRUSTSPAN_MANAGED_KEY_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_MANAGED_KEY_EVIDENCE, JSON.stringify({
    source: 'Synthetic Vault and Teams responses, real Ed25519 webhook signature verification', verification,
    rotatedWithOldClient, recovered, recoveryReport, notifications: notices, bom: inventoryExport.bom,
  }, null, 2) + '\n');
  console.log('Verified scoped Transit key collection, exact-key verifier links, manual corrections, retired version retention, and owner-routed changes.');
} finally {
  db.close();
}
