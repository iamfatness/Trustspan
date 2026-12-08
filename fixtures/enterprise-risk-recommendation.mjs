import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { approvalFor, digest, measurement, nonce, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { TrustGraph } from '../src/trust-graph.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { cirgAdvisory, RiskRecommendations } from '../src/trust-risk.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';
import { TrustRollouts } from '../src/trust-rollouts.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const now = Date.parse('2026-11-30T23:55:00.000Z');
const date = value => new Date(value).toISOString();
const observer = key();
const approver = key();
const coordinator = key();
const targetId = 'risk-fixture';
const manifest = { schemaVersion: 1, targetId, environment: 'risk-fixture-loopback', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('risk policy') };
const argo = { context: 'risk-fixture', namespace: 'argocd', application: 'risk-fixture', project: 'fixture',
  repoURL: 'https://example.invalid/risk-fixture', path: 'fixture', destinationNamespace: 'risk-fixture' };
const verification = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
    evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey], maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
const scope = verificationScope(verification);
const location = mkdtempSync(join(tmpdir(), 'trustspan-risk-'));
const targets = new Map([[targetId, { ...scope, privateKey: coordinator.privateKey }]]);
const database = join(location, 'risk.sqlite');
const store = new ReleaseStore(database, targets);
const trust = new TrustOperations(store.db, targets);
const graph = new TrustGraph(trust, null, store);
const audit = [];
const risk = new RiskRecommendations(trust, graph, (...record) => audit.push(record));
const rollout = new TrustRollouts(store, trust);
const policy = hash('business check policy');
const owner = { id: 'payments', name: 'Payments support' };
const operator = { id: 'operator', targets: [targetId] };

async function verifyApi(cirg, notification) {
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
  function observe(workflow, transport, activePolicy = policy, at = now + 1) {
    trust.observe(targetId, workflow.id, seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      workflow: workflow.id, version: workflow.version, path: workflow.paths[0].id, policy: activePolicy, lane: 'live',
      observedAt: date(at), identitySha256: hash(workflow.id + ' TLS leaf'), trust: 'accepted', operation: 'passed',
      detail: 'Fixture workflow completed', transport }, observer.privateKey), at);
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
  const reSign = update => {
    const { payload } = openSignedEnvelope(deliveredProof, 'trust-risk-notification', [scope.coordinator]);
    update(payload);
    return seal(payload, coordinator.privateKey);
  };
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.decision.recommendation.recipients = []; }), scope, now + 7),
    /recipients differ/);
  assert.throws(() => verifyRiskNotification(reSign(payload => { payload.delivery.routes = []; }), scope, now + 7),
    /route acceptance/);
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
  await verifyApi(cirg, notification.id);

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
  const historical = verifyRiskNotification(risk.notificationEvidence(targetId, notification.id, now + 23), scope, now + 23);
  assert.equal(historical.workflowRevision, legacy.version);
  assert.deepEqual(historical.recipients, [owner]);
  if (process.env.TRUSTSPAN_CIRG_DEMO_REPORT) {
    const { advisory, total, results } = cirgReport;
    writeFileSync(process.env.TRUSTSPAN_CIRG_DEMO_REPORT, JSON.stringify({
      schemaVersion: 1, data: 'synthetic', advisory, total, results,
    }, null, 2) + '\n');
  }
  if (process.env.TRUSTSPAN_RISK_FIXTURE_DIR) {
    const output = process.env.TRUSTSPAN_RISK_FIXTURE_DIR;
    mkdirSync(output, { recursive: true });
    for (const [name, document] of Object.entries({ 'pending.json': queuedProof, 'delivered.json': deliveredProof, 'verification.json': verification })) {
      writeFileSync(join(output, name), JSON.stringify(document, null, 2) + '\n');
    }
  }
  console.log('Verified CIRG exposure, independently approved rollout, and signed advisory routing with pending and delivered results.');
} finally {
  store.close();
  rmSync(location, { recursive: true, force: true });
}
