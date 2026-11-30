import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { calculateJwkThumbprint } from 'jose';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { inventoryCbom } from '../../src/trust-cbom.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { ManagedKeys } from '../../src/trust-managed-keys.mjs';
import { ManagedKeyActions, managedKeyApproval } from '../../src/trust-managed-key-actions.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const pair = () => generateKeyPairSync('ed25519');
const pem = key => key.export({ format: 'pem', type: 'spki' });
const secret = key => key.export({ format: 'pem', type: 'pkcs8' });
const [coordinator, observer, westObserver, verifier, approver, oldKey, newKey] = Array.from({ length: 7 }, pair);
const fingerprint = key => digest(key.export({ format: 'der', type: 'spki' }));
const vaultEd25519 = key => Buffer.from(key.export({ format: 'jwk' }).x, 'base64url').toString('base64');
const thumbprint = async key => Buffer.from(await calculateJwkThumbprint(key.export({ format: 'jwk' })), 'base64url').toString('hex');
const manifest = { schemaVersion: 1, targetId: 'key-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('managed key release fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: pem(coordinator.publicKey), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [pem(approver.publicKey)], evidenceKeys: [pem(observer.publicKey), pem(westObserver.publicKey), pem(verifier.publicKey)],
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
    successCriterion: 'Accept a signed payment event', maxAgeSeconds: 100,
    vantages: { [path.id]: [{ id: 'east', signer: evidenceKeyId(pem(observer.publicKey)) },
      { id: 'west', signer: evidenceKeyId(pem(westObserver.publicKey)) }] }, decisions: { [path.id]: {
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
  let rotateCalls = 0;
  let retireCalls = 0;
  let signFloor = 0;
  let pauseReadback = false;
  let denyAction = false;
  const born = new Date(Date.now() - 10_000).toISOString();
  let rotatedAt;
  const fetcher = async (url, request) => {
    calls++;
    assert.equal(request.headers['x-vault-namespace'], 'production/payments');
    assert.equal(request.redirect, 'error');
    const base = origin + '/v1/keys-transit/keys/payments';
    if (request.method === 'POST') {
      assert.equal(request.headers['x-vault-token'], 'write-payments');
      if (denyAction) return new Response(null, { status: 403 });
      if (url.href === base + '/rotate') {
        assert.deepEqual(JSON.parse(request.body), {});
        rotateCalls++;
        latest = 2;
        rotatedAt = new Date().toISOString();
        pauseReadback = true;
        throw new Error('Fixture disconnect after Vault created a version');
      }
      assert.equal(url.href, base + '/config');
      assert.deepEqual(JSON.parse(request.body), { min_decryption_version: 2, min_encryption_version: 2 });
      retireCalls++;
      minimum = 2;
      signFloor = 2;
      return new Response(null, { status: 204 });
    }
    assert.equal(url.href, base);
    assert.equal(request.headers['x-vault-token'], 'read-payments');
    assert.equal(request.method ?? 'GET', 'GET');
    if (pauseReadback) {
      pauseReadback = false;
      return new Response(null, { status: 503 });
    }
    if (unavailable) return new Response(null, { status: 403 });
    return Response.json({ data: { name: wrongKeyName ? 'other' : 'payments', type: 'ed25519', supports_signing: true,
      supports_encryption: false, min_available_version: 0, min_decryption_version: minimum, min_encryption_version: signFloor,
      latest_version: latest, deletion_allowed: false, derived: false, auto_rotate_period: 0,
      keys: { ...(minimum === 1 && { 1: { public_key: vaultEd25519(rebound ? newKey.publicKey : oldKey.publicKey), creation_time: born } }),
        ...(latest === 2 && { 2: { public_key: vaultEd25519(newKey.publicKey), creation_time: rotatedAt } }) },
    }, auth: { client_token: 'private-response-token' } });
  };
  const collector = new ManagedKeys(trust, setup, () => true, fetcher);
  const actions = new ManagedKeyActions(trust, setup, collector, () => true, fetcher);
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
  const webhook = (event, signingKey, trustedKey, credentialSha256, purpose, now, vantage = 'east') => {
    const message = Buffer.from(JSON.stringify(event));
    const signature = sign(null, message, signingKey.privateKey);
    assert.equal(verify(null, message, signingKey.publicKey, signature), true);
    const accepted = verify(null, message, trustedKey.publicKey, signature);
    const operationSha256 = hash(event);
    if (purpose === 'operation') trust.observe(target, workflowId, seal({ ...base, schemaVersion: 1, kind: 'workflow-check', vantage,
      observedAt: new Date(now).toISOString(), operationSha256, identitySha256: hash('TLS checkout'), trust: 'accepted',
      operation: 'passed', detail: 'Checkout gateway received a signed webhook' }, secret((vantage === 'west' ? westObserver : observer).privateKey)), now);
    trust.observeDecision(target, workflowId, signDecision({ ...base, vantage, observedAt: new Date(now).toISOString(), operationSha256,
      eventSha256: hash({ event, purpose, vantage }), profile: 'signed-webhook', action: 'accept-payment', source: 'payments-verifier', purpose,
      result: accepted ? 'accepted' : 'denied', reason: accepted ? 'authorized' : purpose === 'retirement' ? 'retired-credential' : 'invalid-signature',
      credentialSha256, issuerSha256, audienceSha256 }, secret(verifier.privateKey)), now);
    return accepted;
  };
  const first = Date.now() + 10;
  const oldEvent = { payment: 'first' };
  assert.equal(webhook(oldEvent, oldKey, oldKey, oldFingerprint, 'operation', first), true);
  assert.equal(webhook(oldEvent, oldKey, oldKey, oldFingerprint, 'operation', first, 'west'), true);
  assert.equal(inventory(first).matches[0].basis, 'signed-verifier');
  assert.equal(inventory(first).matches[0].version, 1);
  assert.equal(inventory(first).matches[0].client, 'policy-violation');
  const incident = trust.view(target, first).workflows[0].incident;
  assert.equal(incident.open, true);
  const access = { source: connection.id, sourceRevision: inventory().revision, revision: null,
    token: 'write-payments', configuration: { rotate: true, retire: true } };
  const operator = { id: 'key-operator', role: 'operator' };
  const independent = { id: 'key-reviewer', role: 'approver', approvalKeyId: evidenceKeyId(pem(approver.publicKey)) };
  const signed = request => seal(managedKeyApproval(request.proposal, new Date().toISOString()), secret(approver.privateKey));
  const rotation = { source: connection.id, action: 'rotate', reason: 'Rotate the checkout webhook signing key' };
  const retirement = { source: connection.id, action: 'retire', reason: 'Retire the previously approved checkout key version' };
  await assert.rejects(actions.propose(target, operator, rotation), /Enroll action access/);
  assert.throws(() => actions.configure(target, 'admin', { ...access, token: 'read-payments' }), /separate Vault/);
  actions.configure(target, 'admin', access);
  const rotateRequest = await actions.propose(target, operator, rotation);
  const rotationId = rotateRequest.proposal.id;
  assert.deepEqual(rotateRequest.proposal.impact.map(item => item.vantage).sort(), ['east', 'west']);
  await assert.rejects(actions.propose(target, operator, { ...rotation, reason: 'A second request while one is open' }), /open action/);
  await assert.rejects(actions.execute(target, rotationId, operator), /Independent approval/);
  assert.throws(() => actions.approve(target, rotationId, { ...independent, id: operator.id }, signed(rotateRequest)), /independent/);
  const approvalDir = mkdtempSync(join(tmpdir(), 'trustspan-key-review-'));
  const proposalFile = join(approvalDir, 'proposal.json');
  const keyFile = join(approvalDir, 'approver.pem');
  writeFileSync(proposalFile, JSON.stringify(rotateRequest.proposal));
  writeFileSync(keyFile, secret(approver.privateKey));
  try {
    const approval = execFileSync(process.execPath, ['src/trust-key-approve.mjs', proposalFile, keyFile], { encoding: 'utf8' });
    actions.approve(target, rotationId, independent, JSON.parse(approval));
  } finally {
    unlinkSync(proposalFile);
    unlinkSync(keyFile);
    rmdirSync(approvalDir);
  }
  rebound = true;
  await assert.rejects(actions.execute(target, rotationId, operator), /versions changed/);
  rebound = false;
  const otherGroup = { id: 'other-team', name: 'Other team' };
  const moved = { ...to, ci: { ...to.ci, support: otherGroup } };
  const rediscover = entry => trust.discover(target, { workflows: [{ id: workflowId, name: 'Checkout', entry, edges: [{ ...path, to: entry }] }], unmatched: [] });
  rediscover(moved);
  await assert.rejects(actions.execute(target, rotationId, operator), /owners changed/);
  assert.equal(rotateCalls, 0);
  rediscover(to);
  const attempts = await Promise.allSettled([actions.execute(target, rotationId, operator), actions.execute(target, rotationId, operator)]);
  assert.ok(attempts.some(item => item.status === 'fulfilled' && item.value.status === 'uncertain'));
  assert.equal(rotateCalls, 1);
  assert.equal((await actions.execute(target, rotationId, operator)).status, 'uncertain');
  const unconfirmed = actions.report(target, rotationId);
  assert.equal(verifyTrustExport(unconfirmed.evidence, 'managed-key-action-report', scope).client, 'unverified');
  const readback = await actions.reconcile(target, rotationId, operator);
  assert.equal(readback.status, 'provider-observed');
  assert.equal(readback.acknowledged, false);
  assert.equal(actions.report(target, rotationId).client, 'unverified');
  await collector.refresh(target, connection.id);
  const rotatedWithOldClient = inventory(Math.max(first, Date.now()));
  assert.equal(rotatedWithOldClient.observation.latest, 2);
  assert.equal(rotatedWithOldClient.matches[0].version, 1);
  await assert.rejects(actions.propose(target, operator, retirement), /fresh successful operation/);
  await delay(15);
  const preparedAt = Date.now();
  const preparedEvent = { payment: 'successor-rehearsed-live' };
  assert.equal(webhook(preparedEvent, newKey, newKey, successorThumbprint, 'operation', preparedAt), true);
  assert.equal(actions.report(target, rotationId).client, 'unverified');
  await assert.rejects(actions.propose(target, operator, retirement), /Every affected verifier/);
  assert.equal(webhook(preparedEvent, newKey, newKey, successorThumbprint, 'operation', preparedAt, 'west'), true);
  assert.equal(actions.report(target, rotationId).client, 'verified');
  const retireRequest = await actions.propose(target, operator, retirement);
  const retirementId = retireRequest.proposal.id;
  assert.throws(() => actions.approve(target, retirementId, independent, signed(rotateRequest)), /another managed key action/);
  actions.approve(target, retirementId, independent, signed(retireRequest));
  await delay(5);
  assert.equal(webhook({ payment: 'stale-client-regression' }, oldKey, oldKey, oldFingerprint, 'operation', Date.now()), true);
  await assert.rejects(actions.execute(target, retirementId, operator), /proof changed/);
  assert.equal(retireCalls, 0);
  await delay(5);
  assert.equal(webhook({ payment: 'successor-restored-before-write' }, newKey, newKey, successorThumbprint, 'operation', Date.now()), true);
  assert.equal((await actions.execute(target, retirementId, operator)).status, 'provider-observed');
  assert.equal(retireCalls, 1);
  assert.equal(actions.report(target, retirementId).client, 'unverified');
  await collector.refresh(target, connection.id);
  assert.ok(inventory().observation.versions.some(item => item.fingerprint === oldFingerprint && item.retained));
  await delay(5);
  const second = Date.now();
  const newEvent = { payment: 'successor' };
  assert.equal(webhook(newEvent, newKey, newKey, successorThumbprint, 'operation', second), true);
  assert.equal(webhook(newEvent, oldKey, newKey, oldFingerprint, 'retirement', second), false);
  assert.equal(webhook(newEvent, newKey, newKey, successorThumbprint, 'operation', second, 'west'), true);
  assert.equal(actions.report(target, retirementId, second).client, 'unverified');
  assert.equal(webhook(newEvent, oldKey, newKey, oldFingerprint, 'retirement', second, 'west'), false);
  assert.equal(inventory(second).matches[0].version, 2);
  assert.equal(inventory(second).matches[0].client, 'accepted');
  assert.equal(trust.view(target, second).workflows[0].health.state, 'healthy');
  const recovered = inventory(second);
  const recoveryReport = trust.exportIncident(target, workflowId, incident.id, second);
  assert.equal(verifyTrustExport(recoveryReport, 'trust-incident', scope, new Map(), second).recoveryVerified, true);
  const rotationReport = actions.report(target, rotationId, second);
  const retirementReport = actions.report(target, retirementId, second);
  for (const report of [rotationReport, retirementReport]) {
    assert.equal(report.client, 'verified');
    assert.equal(verifyTrustExport(report.evidence, 'managed-key-action-report', scope, new Map(), second).client, 'verified');
  }
  const altered = openSignedEnvelope(retirementReport.evidence, 'managed-key-action-report', [scope.coordinator]).payload;
  altered.preparation = [];
  assert.throws(() => verifyTrustExport(seal(altered, scope.privateKey), 'managed-key-action-report', scope), /admission proof/);
  assert.doesNotMatch(JSON.stringify([rotationReport, retirementReport]), /write-payments|read-payments|private-response-token|PRIVATE KEY/);
  denyAction = true;
  const denied = await actions.propose(target, operator, { ...rotation, reason: 'Prove that an authorization denial yields no change' });
  actions.approve(target, denied.proposal.id, independent, signed(denied));
  assert.equal((await actions.execute(target, denied.proposal.id, operator)).status, 'provider-rejected');
  assert.equal((await actions.execute(target, denied.proposal.id, operator)).status, 'provider-rejected');
  assert.equal(verifyTrustExport(actions.report(target, denied.proposal.id).evidence, 'managed-key-action-report', scope).client, 'unverified');
  assert.equal(rotateCalls, 1);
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
  if (process.env.TRUSTSPAN_MANAGED_KEY_ACTION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_MANAGED_KEY_ACTION_EVIDENCE, JSON.stringify({
    source: 'Synthetic Vault and Teams responses, real Ed25519 webhook signature verification', verification,
    responseLost: unconfirmed.evidence, rotation: rotationReport.evidence, retirement: retirementReport.evidence,
  }, null, 2) + '\n');
  console.log('Verified Transit collection, independent rotation and retirement approval, read-back with one write, successor admission and exact-key negative control.');
} finally {
  db.close();
}
