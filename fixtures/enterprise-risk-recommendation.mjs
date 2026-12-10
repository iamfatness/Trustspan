import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign as signBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { readCoordinatorBuild } from '../src/coordinator-build.mjs';
import { approvalFor, digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { snapshotDatabase } from '../src/release-backup.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { TrustGraph } from '../src/trust-graph.mjs';
import { signDecision } from '../src/trust-decisions.mjs';
import { createSignedWebhookVerifier } from '../src/trust-webhook-verifier.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { profileEvidenceRetention, verifyEvidenceRetention } from '../src/trust-retention.mjs';
import { cirgAdvisory, RiskRecommendations } from '../src/trust-risk.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';
import { incidentDestinationFingerprint } from '../src/trust-notification-status.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const now = Date.parse('2026-11-30T23:55:00.000Z');
const date = value => new Date(value).toISOString();
const observer = key();
const signatureVerifier = key();
const approver = key();
const coordinator = key();
const targetId = 'risk-fixture';
const manifest = { schemaVersion: 1, targetId, environment: 'risk-fixture-loopback', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('risk policy') };
const argo = { context: 'risk-fixture', namespace: 'argocd', application: 'risk-fixture', project: 'fixture',
  repoURL: 'https://example.invalid/risk-fixture', path: 'fixture', destinationNamespace: 'risk-fixture' };
const verification = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
    evidenceKeys: [observer.publicKey, signatureVerifier.publicKey], approvalKeys: [approver.publicKey], maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
const scope = verificationScope(verification);
const location = mkdtempSync(join(tmpdir(), 'trustspan-risk-'));
const targets = new Map([[targetId, { ...scope, privateKey: coordinator.privateKey }]]);
const database = join(location, 'risk.sqlite');
const store = new ReleaseStore(database, targets);
const build = readCoordinatorBuild() ?? {
  version: JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version,
  sourceRevision: process.env.GITHUB_SHA ?? 'c'.repeat(40),
};
const trust = new TrustOperations(store.db, targets, build);
const graph = new TrustGraph(trust, null, store);
const audit = [];
const risk = new RiskRecommendations(trust, graph, (...record) => audit.push(record));
const rollout = new TrustRollouts(store, trust);
const policy = hash('business check policy');
const owner = { id: 'payments', name: 'Payments support' };
const operator = { id: 'operator', targets: [targetId] };

async function verifyApi(cirg, notification, signingNotices) {
  const keyFile = join(location, 'coordinator.pem');
  writeFileSync(keyFile, coordinator.privateKey, { mode: 0o600 });
  const config = join(location, 'coordinator.json');
  const tokens = Object.fromEntries(['operator', 'reviewer', 'collector'].map(role => [role, randomBytes(32).toString('hex')]));
  writeFileSync(config, JSON.stringify({ schemaVersion: 1, targets: [{ argo, verification, coordinatorKeyPath: keyFile }],
    principals: Object.entries(tokens).map(([role, token]) => ({
      id: role, role, targets: [targetId], tokenSha256: digest(token), approvalKeyId: null,
    })) }), { mode: 0o600 });
  const server = spawn(process.execPath, [fileURLToPath(new URL('../src/release-server.mjs', import.meta.url)), config, database], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      KUBECONFIG: join(location, 'no-real-kubeconfig'), TRUSTSPAN_INTEGRATIONS_CONFIG: '', TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '' },
  });
  const closed = once(server, 'close');
  let output = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', data => { output = (output + data).slice(-2000); });
  try {
    const deadline = Date.now() + 8000;
    let port;
    do {
      if (server.exitCode !== null || server.signalCode !== null) throw new Error('Risk API fixture did not start: ' + output);
      port = /listening on port (\d+)/.exec(output)?.[1];
      if (!port) await delay(25);
    } while (!port && Date.now() < deadline);
    assert.ok(port, 'Risk API fixture did not report a port');
    const request = (role, suffix = '', document) => fetch('http://127.0.0.1:' + port + '/api/v1/trust-settings/' +
      targetId + '/risk-advisories' + suffix, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(document && { 'content-type': 'application/json' }) },
      ...(document && { method: 'POST', body: JSON.stringify(document) }), signal: AbortSignal.timeout(5000),
    });
    const review = await request('reviewer');
    assert.equal(review.status, 200);
    assert.equal(Object.hasOwn(await review.json(), 'reviewTemplate'), false);
    assert.equal((await request('reviewer', '?operation=review', cirg.advisory)).status, 403);
    const listing = await request('operator');
    assert.equal(listing.status, 200);
    const response = await listing.json();
    assert.equal(response.reviewTemplate.id, cirg.advisory.id);
    assert.equal(response.reviewed.find(row => row.advisory.id === cirg.advisory.id).revision, cirg.revision);
    const recommendations = await request('reviewer', '?advisory=' + cirg.advisory.id);
    assert.equal(recommendations.status, 200, output);
    assert.equal((await recommendations.json()).reviewer, operator.id);
    const evidence = await request('reviewer', '?notification=' + notification);
    assert.equal(evidence.status, 200);
    assert.equal(verifyRiskNotification(await evidence.json(), scope).notification, notification);
    assert.equal((await request('reviewer', '?notification=' + 'f'.repeat(64))).status, 409);
    assert.equal((await request('collector', '?notification=' + notification)).status, 403);
    for (const { id, workflow, purpose } of signingNotices) {
      const response = await request('reviewer', '?notification=' + id);
      assert.equal(response.status, 200);
      const verified = verifyRiskNotification(await response.json(), scope);
      assert.deepEqual([verified.workflow, verified.status, verified.delivery.dispatches[0].matches[0].purpose],
        [workflow, 'delivered', purpose]);
    }
  } finally {
    if (server.exitCode === null && server.signalCode === null) server.kill();
    await closed;
  }
}

try {
  const drafts = [
    ['checkout', 'Customer checkout', 'Authorize a checkout payment'],
    ['declared-signing', 'Document signing', 'Complete document signing'],
    ['legacy-gateway', 'Legacy gateway', 'Complete a gateway request'],
  ].map(([id, name, operation], index) => {
    const ci = { id: 'ci-' + id, name: id, support: owner, owner, criticality: index === 1 ? 'Low' : '1 - Critical' };
    const entry = { id: 'service-' + id, name: id, ci };
    const from = { id: 'entry:' + id, name: 'Customer' };
    const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
    return { id, name, operation, entry, edges: [path] };
  });
  trust.discover(targetId, { workflows: drafts, services: drafts.map(row => row.entry), unmatched: [] }, now);
  const snapshot = hash(trust.snapshot(targetId));
  const workflows = drafts.map(draft => {
    const workflow = trust.confirm(targetId, draft.id, operator.id, {
      snapshot, requiredPaths: [draft.edges[0].id], maxAgeSeconds: 300, successCriterion: draft.operation,
    }, now);
    trust.monitor(targetId, workflow.id, operator.id, { version: workflow.version, policy }, now);
    return workflow;
  });
  const [checkout, declared, legacy] = workflows;
  graph.configure(targetId, declared.id, operator.id, { version: declared.version, revision: null, sources: [], declared: [{
    from: { kind: 'service', ref: declared.entry.id, name: 'Declared signing service' },
    to: { kind: 'algorithm', ref: 'certificate-signature:2.16.840.1.101.3.4.3.19', name: 'ML-DSA-87' }, relation: 'uses-algorithm',
  }] }, now);
  function observe(workflow, transport, activePolicy = policy, at = now + 1, operation = 'passed') {
    trust.observe(targetId, workflow.id, seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: workflow.id, version: workflow.version, path: workflow.paths[0].id, policy: activePolicy, lane: 'live',
      observedAt: date(at), identitySha256: hash(workflow.id + ' TLS leaf'), trust: 'accepted', operation,
      detail: 'Fixture workflow outcome', transport }, observer.privateKey), at);
  }
  observe(checkout, { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519MLKEM768',
    publicKeyAlgorithm: 'ml-dsa', rsaBits: null, curve: null, signatureOid: '2.16.840.1.101.3.4.3.18' });
  const legacyTransport = { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519',
    publicKeyAlgorithm: 'rsa', rsaBits: 1024, curve: null, signatureOid: '1.2.840.113549.1.1.11' };
  observe(legacy, legacyTransport);

  const cirg = risk.review(targetId, operator.id, cirgAdvisory(), now + 2);
  assert.throws(() => risk.review(targetId, operator.id, { ...cirgAdvisory(), disposition: 'actionable', urgency: 'urgent' }, now + 2), /monitoring advisory/);
  const cirgReport = risk.report(targetId, cirg.advisory.id, 0, now + 3);
  const [observed, declaration] = cirgReport.results;
  assert.equal(observed.workflow, checkout.id);
  assert.equal(observed.priority.confidence, 'observed');
  assert.equal(observed.priority.score, 243);
  assert.deepEqual(observed.checks.filter(row => row.state === 'observed').map(row => [row.algorithm, row.parameter, row.purpose]),
    [['ML-KEM', '768', 'key-establishment'], ['ML-DSA', '65', 'certificate-signature']]);
  assert.ok(observed.checks.some(row => row.state === 'coverage-gap' && row.detail === 'Parameter unverified'));
  assert.match(observed.action, /Continue the post-quantum migration and check replacement readiness/);
  assert.equal(observed.emergencyActive, false);
  assert.equal(declaration.workflow, declared.id);
  assert.equal(declaration.priority.confidence, 'declared');
  assert.equal(declaration.declarations[0].parameter, '87');
  assert.throws(() => risk.notify(targetId, operator.id, {
    advisory: cirg.advisory.id, revision: cirg.revision, workflow: checkout.id,
  }, now + 3), /actionable/);
  assert.equal(store.db.prepare('SELECT count(*) AS count FROM trust_notifications').get().count, 0);

  const actionable = risk.review(targetId, operator.id, {
    id: 'fixture-legacy-rsa', title: 'Fixture policy retirement of a 1024-bit TLS server key',
    source: 'https://example.invalid/fixture-policy', publishedOn: '2026-11-30', disposition: 'actionable', urgency: 'urgent',
    rationale: 'The approved fixture policy retires the exact legacy RSA key size on the server-authentication path.',
    selectors: [{ algorithm: 'RSA', parameters: ['1024'], purpose: 'server-public-key' }],
    action: 'Rehearse the replacement and request independent approval.',
    verification: ['Verify a fresh signed checkout succeeds with the new key.', 'Verify the old key is rejected.'],
  }, now + 4);
  const recommendation = risk.report(targetId, actionable.advisory.id, 0, now + 5).results[0];
  assert.equal(recommendation.workflow, legacy.id);
  assert.equal(recommendation.owner.id, owner.id);
  assert.equal(recommendation.canNotify, true);
  const request = { advisory: actionable.advisory.id, revision: actionable.revision, workflow: legacy.id };
  const historicalId = hash({ scope: scope.selected.targetSha256, revision: actionable.revision, workflow: legacy.id, recipients: [owner.id] });
  const historicalDecision = { ...request, id: historicalId, recommendation: { workflow: legacy.id, version: legacy.version } };
  store.db.prepare('INSERT INTO trust_risk_decisions VALUES (?,?,?)')
    .run(scope.selected.targetSha256, historicalId, JSON.stringify(historicalDecision));
  store.db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,sent_at,document) VALUES (?,?,?,?,?)')
    .run(historicalId, scope.selected.targetSha256, now + 4, date(now + 4), JSON.stringify({ workflow: legacy.id }));
  assert.equal(risk.report(targetId, actionable.advisory.id, 0, now + 5).results[0].notification, undefined);
  const notification = risk.notify(targetId, operator.id, { ...request, notificationId: recommendation.notificationId }, now + 5);
  assert.notEqual(notification.id, historicalId);
  assert.deepEqual(risk.notify(targetId, operator.id, request, now + 6), notification);
  assert.throws(() => risk.notificationEvidence(targetId, historicalId, now + 6), /predates signed workflow capture/);
  const queuedProof = risk.notificationEvidence(targetId, notification.id, now + 6);
  assert.equal(verifyRiskNotification(queuedProof, scope, now + 6).status, 'pending');
  const sends = [];
  const routes = { routes: [{ id: 'owner', group: owner.id, type: 'webhook', url: 'https://owner.example.invalid/risk' },
    { id: 'other', group: 'unrelated', type: 'webhook', url: 'https://other.example.invalid/risk' }] };
  await trust.deliver(targetId, routes, async (url, options) => {
    sends.push({ host: url.hostname, body: JSON.parse(options.body) });
    return new Response(null, { status: 204 });
  }, now + 7);
  assert.deepEqual(sends.map(item => [item.host, item.body.kind, item.body.workflow]),
    [['owner.example.invalid', 'trust-risk-recommendation', legacy.id]]);
  const deliveredProof = risk.notificationEvidence(targetId, notification.id, now + 7);
  const verified = verifyRiskNotification(deliveredProof, scope, now + 7);
  assert.equal(verified.status, 'delivered');
  assert.deepEqual(verified.recipients, [owner]);
  assert.equal(verified.workflowHealth, 'healthy');
  assert.equal(verified.matches[0].parameter, '1024');
  assert.deepEqual(verified.delivery.routes.map(route => [route.name, route.status]), [['owner', 'delivered']]);
  assert.deepEqual(verified.delivery.recipientGroupsConfirmed, [owner.id]);
  assert.deepEqual(verified.delivery.recipientGroupsUnverified, []);
  assert.equal(verified.delivery.dispatches[0].at, date(now + 7));
  assert.equal(verified.delivery.acceptedDestinations[0].endpointSha256, incidentDestinationFingerprint(routes.routes[0].url));
  const reSign = update => {
    const { payload } = openSignedEnvelope(deliveredProof, 'trust-risk-notification', [scope.coordinator]);
    update(payload);
    return seal(payload, coordinator.privateKey);
  };
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.decision.recommendation.recipients = []; }), scope, now + 7),
    /recipients differ/);
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.delivery.routes = []; }), scope, now + 7),
    /route acceptance/);
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.delivery.acceptedDestinations[0].group = 'unrelated'; }), scope, now + 7),
    /unapproved support group/);
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.delivery.acceptedDestinations[0].dispatchSha256 = hash('unavailable proof'); }),
    scope, now + 7), /missing its signed dispatch evidence/);
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.decision.policy = hash('different policy'); }), scope, now + 7));
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.targetSha256 = hash('another target'); }), scope, now + 7));
  const evidenceFile = join(location, 'risk-notification.json');
  const scopeFile = join(location, 'verification.json');
  writeFileSync(evidenceFile, JSON.stringify(deliveredProof));
  writeFileSync(scopeFile, JSON.stringify(verification));
  const verifier = fileURLToPath(new URL('../src/trust-risk-evidence.mjs', import.meta.url));
  assert.equal(JSON.parse(execFileSync(process.execPath, [verifier, evidenceFile, scopeFile], { encoding: 'utf8' })).status, 'delivered');
  assert.deepEqual(audit.map(row => row[2]), ['review-risk-advisory', 'review-risk-advisory', 'notify-risk-owner']);
  assert.throws(() => risk.notify(targetId, operator.id, request, now + 300_002), /fresh signed match/);

  const candidateGit = 'b'.repeat(40);
  const baselineGit = 'a'.repeat(40);
  const sample = (phase, revision) => {
    const challenge = nonce();
    const raw = { schemaVersion: 1, targetSha256: scope.selected.targetSha256, challenge, revision,
      checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
    return seal(measurement(raw, scope.selected, challenge, revision, date(now + 8), candidateGit, phase), observer.privateKey);
  };
  const append = (action, data, id = null, actor = operator.id) => store.append({
    target: targetId, actor, action, data, id, now: now + 8, idempotency: hash(nonce()),
  });
  const baseline = sample('baseline', 'a'.repeat(64));
  const { releaseId } = append('propose', { baseline, candidate: sample('promotion', 'b'.repeat(64)), baselineGit, candidateGit,
    sourceCommit: candidateGit, expectedRevision: 'b'.repeat(64) });
  const wave = { version: legacy.version, policy, since: date(now), waves: [releaseId], retiredIdentity: null };
  assert.throws(() => rollout.create(targetId, legacy.id, operator, wave, now + 8), /independently approved/);
  const baselineApproval = seal(approvalFor(baseline, scope.selected, scope.trust, now + 8), approver.privateKey);
  const approval = seal(approvalRequest(store.read(releaseId).state, date(now + 8)), approver.privateKey);
  assert.throws(() => append('approve', { baselineApproval, approval }, releaseId), /cannot approve/);
  append('approve', { baselineApproval, approval }, releaseId, 'independent-reviewer');
  assert.equal(rollout.create(targetId, legacy.id, operator, wave, now + 8).workflowId, legacy.id);
  assert.equal(store.read(releaseId).state.status, 'approved');
  assert.equal(risk.report(targetId, actionable.advisory.id, 0, now + 9).results[0].notification, 'Delivered');
  const otherPolicy = hash('replacement monitoring policy');
  trust.monitor(targetId, legacy.id, operator.id, { version: legacy.version, policy: otherPolicy }, now + 10);
  assert.throws(() => risk.notify(targetId, operator.id, request, now + 11), /fresh signed match/);
  observe(legacy, legacyTransport, otherPolicy, now + 12);
  const changedPolicy = risk.report(targetId, actionable.advisory.id, 0, now + 13).results[0];
  assert.equal(changedPolicy.notification, undefined);
  assert.throws(() => risk.notify(targetId, operator.id, { ...request, notificationId: notification.id }, now + 13),
    /Recommendation changed/);
  const policyNotification = risk.notify(targetId, operator.id, { ...request, notificationId: changedPolicy.notificationId }, now + 13);
  assert.equal(policyNotification.policy, otherPolicy);
  assert.equal(policyNotification.monitoringSince, date(now + 10));
  assert.equal(risk.report(targetId, actionable.advisory.id, 0, now + 13).results[0].notification, 'Queued');
  await trust.deliver(targetId, routes, async (url, options) => {
    assert.equal(url.hostname, 'owner.example.invalid');
    const event = JSON.parse(options.body);
    assert.equal(event.id, policyNotification.id);
    assert.equal(event.policy, otherPolicy);
    assert.equal(event.workflowRevision, legacy.version);
    return new Response(null, { status: 204 });
  }, now + 14);
  assert.equal(risk.report(targetId, actionable.advisory.id, 0, now + 14).results[0].notification, 'Delivered');

  trust.monitor(targetId, legacy.id, operator.id, { version: legacy.version, policy }, now + 15);
  observe(legacy, legacyTransport, policy, now + 16);
  const restarted = risk.report(targetId, actionable.advisory.id, 0, now + 17).results[0];
  assert.notEqual(restarted.notificationId, notification.id, 'Returning to a policy starts a new monitoring session');
  assert.equal(restarted.notification, undefined);
  const revised = trust.confirm(targetId, legacy.id, operator.id, { snapshot, requiredPaths: [legacy.paths[0].id],
    maxAgeSeconds: legacy.maxAgeSeconds, successCriterion: 'Complete a gateway request and confirm its acknowledgment' }, now + 18);
  observe(revised, legacyTransport, policy, now + 19);
  const changedRevision = risk.report(targetId, actionable.advisory.id, 0, now + 20).results[0];
  assert.notEqual(changedRevision.notificationId, restarted.notificationId);
  assert.equal(changedRevision.notification, undefined);
  const revisionNotice = risk.notify(targetId, operator.id, { ...request, notificationId: changedRevision.notificationId }, now + 20);
  assert.equal(revisionNotice.workflowRevision, revised.version);
  const gatewaySupport = { id: 'gateway', name: 'Gateway support' };
  const services = drafts.map(row => row.id === legacy.id ? { ...row.entry, ci: { ...row.entry.ci, support: gatewaySupport } } : row.entry);
  trust.discover(targetId, { workflows: drafts.map((row, index) => ({ ...row, entry: services[index],
    edges: row.edges.map(edge => ({ ...edge, to: services[index] })) })), services, unmatched: [] }, now + 21);
  const reassigned = risk.report(targetId, actionable.advisory.id, 0, now + 22).results[0];
  assert.equal(reassigned.version, revised.version, 'Updated discovery routing does not change the signed workflow revision');
  assert.notEqual(reassigned.notificationId, revisionNotice.id);
  assert.deepEqual(reassigned.recipients, [gatewaySupport]);
  assert.equal(reassigned.notification, undefined);
  assert.throws(() => risk.notify(targetId, operator.id, { ...request, notificationId: revisionNotice.id }, now + 22),
    /Recommendation changed/);
  const nextRoutes = { routes: [...routes.routes,
    { id: 'gateway', group: gatewaySupport.id, type: 'webhook', url: 'https://gateway.example.invalid/risk' }] };
  const attempts = [];
  const send = async (url, options) => {
    attempts.push({ host: url.hostname, event: JSON.parse(options.body) });
    return new Response(null, { status: 204 });
  };
  observe(revised, legacyTransport, policy, now + 23, 'failed');
  observe(revised, legacyTransport, policy, now + 24, 'failed');
  await trust.deliver(targetId, nextRoutes, send, now + 24);
  assert.deepEqual(attempts.map(({ host, event }) => [host, event.kind]),
    [['gateway.example.invalid', 'trust-incident-opened']], 'An advisory hold must leave incident routing available');
  const formerRouteProof = risk.notificationEvidence(targetId, revisionNotice.id, now + 24);
  const held = verifyRiskNotification(formerRouteProof, scope, now + 24);
  assert.equal(held.status, 'held');
  assert.equal(held.delivery.hold.reason, 'routing-changed');
  assert.equal(held.delivery.routes.length, 0);
  const heldDocument = openSignedEnvelope(formerRouteProof, 'trust-risk-notification', [scope.coordinator]).payload;
  heldDocument.delivery.hold.reason = 'fresh-match-required';
  assert.throws(() => verifyRiskNotification(seal(heldDocument, coordinator.privateKey), scope, now + 24), /does not match/);

  const rerouted = risk.notify(targetId, operator.id, { ...request, notificationId: reassigned.notificationId }, now + 25);
  await trust.deliver(targetId, nextRoutes, send, now + 26);
  assert.deepEqual(attempts.slice(1).map(({ host, event }) => [host, event.id]), [['gateway.example.invalid', rerouted.id]]);
  const reroutedProof = risk.notificationEvidence(targetId, rerouted.id, now + 26);
  assert.equal(verifyRiskNotification(reroutedProof, scope, now + 26).status, 'delivered');

  trust.monitor(targetId, revised.id, operator.id, { version: revised.version, policy: otherPolicy }, now + 27);
  function retainWithReceipt(at, receivedAt) {
    observe(revised, legacyTransport, otherPolicy, at);
    assert.equal(store.db.prepare('UPDATE trust_checks SET received_at=? WHERE scope=? AND workflow=? AND version=? AND path=? AND observed_at=?')
      .run(receivedAt, scope.selected.targetSha256, revised.id, revised.version, revised.paths[0].id, date(at)).changes, 1);
  }
  retainWithReceipt(now + 28, date(now + 26));
  const early = risk.report(targetId, actionable.advisory.id, 0, now + 29).results.find(row => row.workflow === revised.id);
  assert.equal(early.canNotify, false);
  assert.equal(early.checks[0].probeReceiptStatus, 'outside-window');
  retainWithReceipt(now + 29, null);
  const unknown = risk.report(targetId, actionable.advisory.id, 0, now + 29).results.find(row => row.workflow === revised.id);
  assert.equal(unknown.canNotify, false);
  assert.deepEqual(unknown.recipients, []);
  assert.equal(unknown.checks[0].state, 'coverage-gap');
  assert.equal(unknown.checks[0].probeReceiptStatus, 'unknown');
  assert.throws(() => risk.notify(targetId, operator.id, request, now + 29), /fresh signed match/);

  observe(revised, legacyTransport, otherPolicy, now + 30);
  const delayed = risk.notify(targetId, operator.id, request, now + 31);
  retainWithReceipt(now + 32, null);
  await trust.deliver(targetId, nextRoutes, send, now + 33);
  assert.ok(!attempts.some(({ event }) => event.id === delayed.id));
  const unknownReceiptProof = risk.notificationEvidence(targetId, delayed.id, now + 33);
  const receiptHold = verifyRiskNotification(unknownReceiptProof, scope, now + 33);
  assert.equal(receiptHold.status, 'held');
  assert.equal(receiptHold.delivery.hold.reason, 'fresh-match-required');
  assert.equal(receiptHold.delivery.hold.probeReceiptsChecked, true);
  assert.equal(receiptHold.delivery.hold.receiptGaps[0].probeReceiptStatus, 'unknown');
  assert.equal(receiptHold.delivery.hold.receiptGaps[0].probeReceivedAt, null);

  observe(revised, legacyTransport, otherPolicy, now + 34);
  const expired = now + 34 + revised.maxAgeSeconds * 1000;
  await trust.deliver(targetId, nextRoutes, send, expired);
  assert.deepEqual(attempts.filter(({ event }) => event.kind === 'trust-risk-recommendation')
    .map(({ event }) => event.id), [rerouted.id]);
  const expiredProof = risk.notificationEvidence(targetId, delayed.id, expired);
  assert.equal(verifyRiskNotification(expiredProof, scope, expired).delivery.hold.reason, 'fresh-match-required');
  const changedPolicyProof = risk.notificationEvidence(targetId, revisionNotice.id, expired);
  assert.equal(verifyRiskNotification(changedPolicyProof, scope, expired).delivery.hold.reason, 'workflow-changed');
  const retry = expired + 60_000;
  observe(revised, legacyTransport, otherPolicy, retry - 1);
  const sharedRoute = { id: 'shared-review', type: 'webhook', url: 'https://review.example.invalid/risk' };
  const retryRoutes = { routes: [...nextRoutes.routes, sharedRoute] };
  await trust.deliver(targetId, retryRoutes, async (url, options) => {
    if (url.hostname === 'review.example.invalid') return new Response(null, { status: 503 });
    return send(url, options);
  }, retry);
  const partialProof = risk.notificationEvidence(targetId, delayed.id, retry);
  const partial = verifyRiskNotification(partialProof, scope, retry);
  assert.equal(partial.status, 'pending');
  assert.equal(partial.delivery.acceptedDestinations.length, 1);
  assert.equal(partial.delivery.acceptedDestinations[0].route, 'gateway');
  assert.equal(partial.delivery.dispatches[0].matches[0].observedAt, date(retry - 1));
  const settledAt = retry + 30_000;
  observe(revised, legacyTransport, otherPolicy, settledAt - 1);
  await trust.deliver(targetId, retryRoutes, send, settledAt);
  assert.deepEqual(attempts.slice(2).filter(({ event }) => event.kind === 'trust-risk-recommendation').map(({ host, event }) => [host, event.id]),
    [['gateway.example.invalid', delayed.id], ['review.example.invalid', delayed.id]]);
  const retryProof = risk.notificationEvidence(targetId, delayed.id, settledAt);
  const retried = verifyRiskNotification(retryProof, scope, settledAt);
  assert.equal(retried.status, 'delivered');
  assert.deepEqual(retried.delivery.recipientGroupsConfirmed, [gatewaySupport.id]);
  assert.equal(retried.delivery.acceptedDestinations.find(row => row.route === 'shared-review').group, null);
  assert.deepEqual(retried.delivery.dispatches.map(item => item.at).sort(), [date(retry), date(settledAt)]);
  assert.deepEqual(retried.delivery.dispatches.map(item => item.matches[0].observedAt).sort(), [date(retry - 1), date(settledAt - 1)]);
  assert.equal(retried.approvalProbeReceiptsVerified, true);
  assert.ok(retried.delivery.dispatches.every(item => item.probeReceiptsVerified &&
    item.matches.every(check => check.probeReceiptStatus === 'verified')));
  assert.deepEqual(risk.notify(targetId, operator.id, request, settledAt), delayed);
  const { payload: receiptMissing } = openSignedEnvelope(retryProof, 'trust-risk-notification', [scope.coordinator]);
  const missingReceipt = receiptMissing.delivery.acceptedDestinations[0];
  const { payload: receiptMissingHealth } = openSignedEnvelope(receiptMissing.delivery.dispatchProofs[missingReceipt.dispatchSha256],
    'workflow-health', [scope.coordinator]);
  receiptMissingHealth.paths[0].probeReceivedAt = null;
  const unverifiableDispatch = seal(receiptMissingHealth, coordinator.privateKey);
  delete receiptMissing.delivery.dispatchProofs[missingReceipt.dispatchSha256];
  missingReceipt.dispatchSha256 = hash(unverifiableDispatch);
  receiptMissing.delivery.dispatchProofs[missingReceipt.dispatchSha256] = unverifiableDispatch;
  assert.throws(() => verifyRiskNotification(seal(receiptMissing, coordinator.privateKey), scope, settledAt),
    /dispatch requires a fresh match/);

  const { payload: alteredRetry } = openSignedEnvelope(retryProof, 'trust-risk-notification', [scope.coordinator]);
  const { payload: expiredExport } = openSignedEnvelope(expiredProof, 'trust-risk-notification', [scope.coordinator]);
  const { payload: staleHealth } = openSignedEnvelope(expiredExport.delivery.hold.workflowHealth, 'workflow-health', [scope.coordinator]);
  const priorReceipt = alteredRetry.delivery.acceptedDestinations.find(row => row.group === gatewaySupport.id);
  const staleDispatch = seal({ ...staleHealth, at: priorReceipt.attemptedAt }, coordinator.privateKey);
  delete alteredRetry.delivery.dispatchProofs[priorReceipt.dispatchSha256];
  priorReceipt.dispatchSha256 = hash(staleDispatch);
  alteredRetry.delivery.dispatchProofs[priorReceipt.dispatchSha256] = staleDispatch;
  assert.throws(() => verifyRiskNotification(seal(alteredRetry, coordinator.privateKey), scope, settledAt),
    /dispatch requires a fresh match/);

  const historical = verifyRiskNotification(risk.notificationEvidence(targetId, notification.id, now + 23), scope, now + 23);
  assert.equal(historical.workflowRevision, legacy.version);
  assert.deepEqual(historical.recipients, [owner]);
  const snapshotFile = join(location, 'advisory-footprint.sqlite');
  const backup = await snapshotDatabase(database, snapshotFile);
  const footprintAt = date(settledAt);
  const footprint = await profileEvidenceRetention({ snapshot: snapshotFile, sha256: backup.sha256, before: footprintAt },
    targets.get(targetId), settledAt);
  const storedAdvisories = verifyEvidenceRetention(footprint, scope, settledAt).counts['advisory-decisions'].all;
  assert.equal(storedAdvisories.records, 6);
  assert.ok(storedAdvisories.bytes > 0);
  const signatureStart = settledAt + 1;
  const signatureCases = [
    { id: 'artifact-publisher', profile: 'artifact-signature', purpose: 'artifact-signature', field: 'artifactSignatureAlgorithm',
      algorithm: 'Ed25519', team: { id: 'artifact-support', name: 'Artifact support' } },
    { id: 'federated-checkout', profile: 'federated-session', purpose: 'token-signature', field: 'tokenSignatureAlgorithm',
      algorithm: 'RS256', team: { id: 'identity-support', name: 'Identity support' } },
    { id: 'order-webhook', profile: 'signed-webhook', purpose: 'webhook-signature', field: 'webhookSignatureAlgorithm',
      algorithm: 'Ed25519', team: { id: 'webhook-support', name: 'Webhook support' } },
  ].map(item => {
    const entry = { id: 'service-' + item.id, name: item.id, ci: { id: 'ci-' + item.id, name: item.id,
      owner: item.team, support: item.team, criticality: 'High' } };
    const from = { id: 'entry:' + item.id, name: 'Customer' };
    const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
    return { ...item, draft: { id: item.id, name: item.id, entry, edges: [path] } };
  });
  const previous = trust.rawDiscovery(targetId);
  const signingSnapshot = trust.discover(targetId, { ...previous, workflows: [...previous.workflows, ...signatureCases.map(item => item.draft)],
    services: [...previous.services, ...signatureCases.map(item => item.draft.entry)] }, signatureStart);
  const signatureEvidence = {};
  const signingNotices = [];
  const signingRoutes = { routes: signatureCases.map(item => ({ id: item.team.id, group: item.team.id, type: 'webhook',
    url: 'https://' + item.team.id + '.example.invalid/risk' })) };
  for (const item of signatureCases) {
    const { id, profile, purpose, field, algorithm, team, draft } = item;
    const path = draft.edges[0].id;
    const source = id + '-verifier';
    const action = 'verify-transaction';
    const webhook = profile === 'signed-webhook';
    const endpointId = 'order-hook';
    const issuerSha256 = webhook ? hash('Fixture webhook publisher') : null;
    const audienceSha256 = webhook ? hash(endpointId) : null;
    const rule = { profile, source, action, signer: evidenceKeyId(signatureVerifier.publicKey),
      issuerSha256, audienceSha256, retiredCredentialSha256: null };
    const enrollment = trust.confirm(targetId, id, operator.id, { snapshot: hash(signingSnapshot), requiredPaths: [path],
      maxAgeSeconds: 300, successCriterion: 'Complete the signed fixture transaction', decisions: { [path]: rule } }, signatureStart);
    const { version } = enrollment;
    trust.monitor(targetId, id, operator.id, { version, policy }, signatureStart);
    const current = risk.review(targetId, operator.id, { ...actionable.advisory, id: id + '-signature-policy',
      title: 'Fixture signature algorithm policy', selectors: [{ purpose, algorithm: algorithm.toUpperCase(), parameters: [] }] }, signatureStart);
    const recommendation = at => risk.report(targetId, current.advisory.id, 0, at).results;
    const request = { advisory: current.advisory.id, revision: current.revision, workflow: id };
    const binding = { targetSha256: scope.selected.targetSha256, workflow: id, version, path, policy, lane: 'live' };
    const publisher = webhook ? key() : null;
    let webhookObservedAt;
    const verifyWebhook = webhook && createSignedWebhookVerifier({ binding: { ...binding, source, action }, endpointId,
      issuerSha256, activeKeys: [publisher.publicKey], retiredKeys: [], maxSkewSeconds: 5, telemetrySource: 'webhook-runtime' },
      { decisionKey: signatureVerifier.privateKey, telemetryKey: key().privateKey, acceptDelivery: async () => 'accepted',
        now: () => webhookObservedAt });

    async function submitDecision(probe, algorithm, at, result = 'accepted') {
      if (verifyWebhook && (algorithm || result === 'denied')) {
        webhookObservedAt = Date.parse(probe.observedAt);
        const timestamp = String(Math.floor(webhookObservedAt / 1000));
        const messageId = 'order-' + probe.operationSha256;
        const body = Buffer.from('{"order":"received"}');
        const signedBody = Buffer.concat([Buffer.from(endpointId + '.' + messageId + '.' + timestamp + '.'), body]);
        const signature = 'v2a,' + signBytes(null, Buffer.from(digest(signedBody), 'hex'), publisher.privateKey).toString('base64');
        const { authorized, evidence } = await verifyWebhook({ headers: { 'webhook-id': messageId, 'webhook-timestamp': timestamp,
          'webhook-signature': signature }, body: result === 'accepted' ? body : Buffer.from('{"order":"changed"}'),
        operationSha256: probe.operationSha256 });
        assert.equal(authorized, result === 'accepted');
        const { payload } = openSignedEnvelope(evidence, 'workflow-verifier', scope.trust.evidenceKeys);
        assert.equal(payload.webhookSignatureAlgorithm, algorithm ?? undefined);
        trust.observeDecision(targetId, id, evidence, at);
        return evidence;
      }
      const event = { ...binding, profile, source, action, purpose: 'operation', operationSha256: probe.operationSha256,
        eventSha256: hash({ operation: probe.operationSha256, result }), observedAt: probe.observedAt, result,
        reason: result === 'accepted' ? 'authorized' : 'policy-denied', credentialSha256: hash(id + ' signing key'),
        issuerSha256, audienceSha256, ...(profile === 'artifact-signature' && { artifactSha256: hash(id + ' artifact') }),
        ...(algorithm && { [field]: algorithm }) };
      const evidence = signDecision(event, signatureVerifier.privateKey);
      trust.observeDecision(targetId, id, evidence, at);
      return evidence;
    }
    function probe(at) {
      const event = { ...binding, schemaVersion: 1, kind: 'workflow-check', observedAt: date(at),
        operationSha256: hash(id + ':' + at), trust: 'accepted', operation: 'passed', identitySha256: hash(id + ' TLS leaf'),
        detail: 'Fixture transaction probe' };
      trust.observe(targetId, id, seal(event, observer.privateKey), at);
      return event;
    }

    const at = signatureStart + signatureCases.indexOf(item) * 80_000;
    await submitDecision(probe(at + 1), null, at + 1);
    const [legacySignature] = recommendation(at + 1);
    assert.equal(legacySignature.checks[0].verifierReceiptStatus, 'verified');
    assert.equal(legacySignature.checks[0].state, 'coverage-gap');
    assert.equal(legacySignature.canNotify, false);
    await submitDecision(probe(at + 2), null, at + 2, 'denied');
    const [deniedSignature] = recommendation(at + 2);
    assert.equal(deniedSignature.canNotify, false);
    assert.equal(deniedSignature.checks[0].verifierStatus, 'denied');
    assert.throws(() => risk.notify(targetId, operator.id, request, at + 2), /fresh signed match/);
    const previousDecision = await submitDecision(probe(at + 3), algorithm, at + 3);
    const [match] = recommendation(at + 3);
    assert.ok(match.canNotify);
    assert.deepEqual(match.recipients, [team]);
    assert.equal(match.checks[0].verifierReceiptSha256, hash(previousDecision));
    const queued = risk.notify(targetId, operator.id, request, at + 3);
    const next = probe(at + 4);
    const deliveries = [];
    const sendSigning = async (url, options) => {
      const event = JSON.parse(options.body);
      if (event.kind === 'trust-risk-recommendation') deliveries.push({ host: url.hostname, id: event.id });
      return new Response(null, { status: 204 });
    };
    await trust.deliver(targetId, signingRoutes, sendSigning, at + 5);
    assert.deepEqual(deliveries, []);
    const held = risk.notificationEvidence(targetId, queued.id, at + 5);
    const hold = verifyRiskNotification(held, scope, at + 5).delivery.hold;
    assert.equal(hold.reason, 'fresh-match-required');
    assert.deepEqual(hold.verifierReceiptGaps.map(row => [row.path, row.owner.id, row.probeReceiptStatus, row.verifierReceiptStatus]),
      [[path, team.id, 'verified', 'missing']]);
    const freshDecision = await submitDecision(next, algorithm, at + 8);
    const dispatchAt = at + 60_005;
    await trust.deliver(targetId, signingRoutes, sendSigning, dispatchAt);
    assert.deepEqual(deliveries, [{ host: team.id + '.example.invalid', id: queued.id }]);
    const delivered = risk.notificationEvidence(targetId, queued.id, dispatchAt);
    const verified = verifyRiskNotification(delivered, scope, dispatchAt);
    assert.equal(verified.status, 'delivered');
    assert.deepEqual(verified.delivery.recipientGroupsConfirmed, [team.id]);
    assert.equal(verified.delivery.dispatches[0].matches[0].verifierReceiptSha256, hash(freshDecision));
    signingNotices.push({ id: queued.id, workflow: id, purpose });
    signatureEvidence[id + '-advisory-held.json'] = held;
    signatureEvidence[id + '-advisory-delivered.json'] = delivered;
  }

  await verifyApi(cirg, notification.id, signingNotices);
  if (process.env.TRUSTSPAN_CIRG_DEMO_REPORT) {
    const { advisory, total, results } = cirgReport;
    writeFileSync(process.env.TRUSTSPAN_CIRG_DEMO_REPORT, JSON.stringify({
      schemaVersion: 1, data: 'synthetic', advisory, total, results,
    }, null, 2) + '\n');
  }
  if (process.env.TRUSTSPAN_RISK_FIXTURE_DIR) {
    const output = process.env.TRUSTSPAN_RISK_FIXTURE_DIR;
    mkdirSync(output, { recursive: true });
    for (const [name, document] of Object.entries({ 'pending.json': queuedProof, 'delivered.json': deliveredProof,
      'former-route-held.json': formerRouteProof, 'rerouted.json': reroutedProof, 'expired-match-held.json': expiredProof,
      'unknown-receipt-held.json': unknownReceiptProof, 'retry-partial.json': partialProof,
      'retry-delivered.json': retryProof, 'verification.json': verification, ...signatureEvidence })) {
      writeFileSync(join(output, name), JSON.stringify(document, null, 2) + '\n');
    }
  }
  console.log('Verified CIRG exposure, independently approved rollout, and signed advisory routing with reassignment and freshness holds.');
} finally {
  store.close();
  rmSync(location, { recursive: true, force: true });
}
