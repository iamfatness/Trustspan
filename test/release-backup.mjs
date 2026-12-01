import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { approvalFor, digest, measurement, nonce, openSignedEnvelope, seal, target } from '../src/operator-evidence.mjs';
import { restoreDatabase, snapshotDatabase, verifySnapshot } from '../src/release-backup.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { approvalRequest, hash } from '../src/release-state.mjs';
import { approveRestoration, restorationRequest, resumeRestoration } from '../src/release-restore.mjs';
import { ReleaseStore } from '../src/release-store.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';

const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = keys();
const approver = keys();
const coordinator = keys();
const manifest = { schemaVersion: 1, environment: 'staging', targetId: 'stage-east', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('test-policy') };
const selected = target(manifest);
const argo = { context: 'kind-test', namespace: 'argocd', application: 'stage-east', project: 'staging',
  repoURL: 'http://git.fixture.svc/repo.git', path: 'stage-east', destinationNamespace: 'stage-east' };
const verification = { manifest, mode: 'deploy', deploymentBinding: hash(argo), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256, maxObservationAgeSeconds: 60,
  maxApprovalAgeSeconds: 60, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey],
} };
const scope = verificationScope(verification);
const root = mkdtempSync(join(tmpdir(), 'trustspan-backup-'));
const database = join(root, 'working.sqlite');
const destination = join(root, 'snapshot.sqlite');
const targets = new Map([[manifest.targetId, { ...scope, argo, privateKey: coordinator.privateKey }]]);
const store = new ReleaseStore(database, targets);
let primaryClosed = false;
const sourceCommit = 'b'.repeat(40);
const at = new Date().toISOString();
const proof = (phase, revision, time = at) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, time, sourceCommit, phase), observer.privateKey);
};

try {
  const revision = 'b'.repeat(64);
  const proposal = { sourceCommit, baselineGit: 'a'.repeat(40), candidateGit: sourceCommit, expectedRevision: revision,
    baseline: proof('baseline', 'a'.repeat(64)), candidate: proof('promotion', revision) };
  const append = (action, data, id = null, actor = 'operator') => store.append({
    target: manifest.targetId, actor, action, data, id, idempotency: hash(nonce()),
  });
  const { releaseId: id } = append('propose', proposal);
  const snapshot = await snapshotDatabase(database, destination);
  assert.equal(snapshot.releases, 1);
  assert.equal(snapshot.activeReleases, 1);
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  await assert.rejects(snapshotDatabase(database, destination), { code: 'EEXIST' });
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  const heldFile = join(root, 'held.sqlite');
  await restoreDatabase(destination, snapshot.sha256, heldFile);
  const held = new ReleaseStore(heldFile, targets);
  try {
    assert.equal(held.list()[0].status, 'awaiting-approval');
    assert.deepEqual(held.pending(), []);
    assert.throws(() => held.append({ target: manifest.targetId, actor: 'operator', action: 'propose', data: proposal,
      idempotency: hash(nonce()) }), /reconcile-only/);
    await assert.rejects(restorationRequest(held, manifest.targetId, proposal.baseline), /active releases/);
  } finally {
    held.close();
  }

  const accepted = Date.now();
  const baselineApproval = seal(approvalFor(proposal.baseline, scope.selected, scope.trust, accepted), approver.privateKey);
  const approval = seal(approvalRequest(store.read(id).state, new Date(accepted).toISOString()), approver.privateKey);
  append('approve', { baselineApproval, approval }, id, 'reviewer');
  append('promote', {}, id);
  const intent = store.read(id).state.intent;
  append('receipt', { operationId: intent.operationId, requestedGit: sourceCommit,
    observedGit: sourceCommit, outcome: 'applied' }, id, 'deployment-worker');
  append('observe', { observation: proof('deployment', revision, new Date().toISOString()) }, id);
  append('complete', {}, id);
  const targetId = manifest.targetId;
  const trust = new TrustOperations(store.db, targets);
  const paymentTeam = { id: 'payments', name: 'Payments support' };
  const entry = { id: 'SERVICE-checkout', name: 'Checkout gateway', ci: { id: 'checkout', owner: paymentTeam, support: paymentTeam } };
  const from = { id: 'entry:checkout', name: 'Customer', ci: entry.ci };
  const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
  trust.discover(targetId, { workflows: [{ id: 'checkout', name: 'Checkout', entry, edges: [path] }], services: [entry], unmatched: [] });
  const monitoringAt = Date.now();
  const workflow = trust.confirm(targetId, 'checkout', 'operator', { snapshot: hash(trust.snapshot(targetId)),
    requiredPaths: [path.id], successCriterion: 'Authorize payment', maxAgeSeconds: 300 }, monitoringAt);
  const policy = hash('checkout monitor policy');
  trust.monitor(targetId, workflow.id, 'operator', { version: workflow.version, policy }, monitoringAt);
  const signedCheck = (timestamp, passing) => seal({
    schemaVersion: 1, kind: 'workflow-check', targetSha256: selected.targetSha256, workflow: workflow.id,
    version: workflow.version, path: path.id, policy, lane: 'live', observedAt: new Date(timestamp).toISOString(),
    identitySha256: passing ? hash('checkout certificate') : null, trust: passing ? 'accepted' : 'rejected',
    operation: passing ? 'passed' : 'unverified', detail: passing ? 'Payment authorized' : 'TLS certificate rejected',
  }, observer.privateKey);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 1, true), monitoringAt + 1);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 2, false), monitoringAt + 2);
  trust.observe(targetId, workflow.id, signedCheck(monitoringAt + 3, false), monitoringAt + 3);
  const opened = trust.incidentInbox([targetId], { target: '', state: 'open', owner: '', search: 'checkout', offset: 0 }).incidents[0];
  assert.ok(opened);
  const ack = { incident: opened.id, request: randomUUID(), type: 'acknowledged', note: '' };
  const mitigation = { incident: opened.id, request: randomUUID(), type: 'mitigation', note: 'Pinned a verified replacement for checkout.' };
  trust.respond(targetId, workflow.id, 'operator', ack, monitoringAt + 4);
  trust.respond(targetId, workflow.id, 'operator', mitigation, monitoringAt + 5);
  const routes = { routes: ['helpdesk', 'on-call', 'operations-webhook'].map(id => ({ id, type: 'webhook', group: paymentTeam.id,
    url: 'https://' + id + '.example/notifications' })) };
  const deliveries = [];
  const receipts = new Map();
  let onCallUnavailable = true;
  const receiver = async (url, options) => {
    const { kind } = JSON.parse(options.body);
    const id = options.headers['idempotency-key'];
    const destination = url.hostname;
    deliveries.push({ destination, kind, id });
    if (destination === 'on-call.example' && onCallUnavailable) return new Response(null, { status: 503 });
    const prior = receipts.get(id);
    if (prior) {
      assert.deepEqual(prior, { destination, kind, body: options.body });
    } else {
      receipts.set(id, { destination, kind, body: options.body });
      if (destination === 'operations-webhook.example' && kind === 'trust-incident-opened') {
        throw new TypeError('The receiver accepted the notification, then the connection closed before its response');
      }
    }
    return new Response(null, { status: 204 });
  };
  assert.equal(trust.incidentResponse(targetId, workflow.id, opened.id, monitoringAt + 5).response.notification.events, undefined);
  await trust.deliver(targetId, routes, receiver, monitoringAt + 6);
  const beforeRestore = trust.incidentResponse(targetId, workflow.id, opened.id, monitoringAt + 7).response.notification;
  assert.equal(beforeRestore.status, 'retrying');
  assert.equal(beforeRestore.events[0].kind, 'trust-incident-opened');
  assert.deepEqual(beforeRestore.events[0].routes.map(item => [item.name, item.kind, item.status, item.attempts]), [
    ['helpdesk', 'webhook', 'delivered', 1],
    ['on-call', 'webhook', 'destination-rejected', 1],
    ['operations-webhook', 'webhook', 'confirmation-missing', 1],
  ]);
  assert.equal(beforeRestore.events[0].routes[0].deliveredAt, new Date(monitoringAt + 6).toISOString());
  assert.doesNotMatch(JSON.stringify(beforeRestore), /https:\/\/|tokenEnv|connection closed/);
  assert.equal(deliveries.length, 3);
  assert.equal(receipts.size, 2);
  const originalOpening = new Map(deliveries.map(item => [item.destination, item.id]));

  const settled = join(root, 'settled.sqlite');
  const restoredFile = join(root, 'restored.sqlite');
  const settledProof = await snapshotDatabase(database, settled);
  store.close();
  primaryClosed = true;
  const restore = await restoreDatabase(settled, settledProof.sha256, restoredFile);
  const restored = new ReleaseStore(restoredFile, targets);
  const token = randomBytes(32).toString('hex');
  const keyPath = join(root, 'coordinator.pem');
  const configPath = join(root, 'coordinator.json');
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1, targets: [{ verification, coordinatorKeyPath: keyPath, argo }],
    principals: [{ id: 'operator', role: 'operator', targets: [targetId], tokenSha256: digest(token), approvalKeyId: null }],
  }), { mode: 0o600 });
  const server = spawn(process.execPath, [fileURLToPath(new URL('../src/release-server.mjs', import.meta.url)), configPath, restoredFile], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: '', TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '' },
  });
  const serverClosed = once(server, 'close');
  let output = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-2000); });
  try {
    const deadline = Date.now() + 10_000;
    let port;
    do {
      assert.equal(server.exitCode, null, output);
      port = /listening on port (\d+)/.exec(output)?.[1];
      if (!port) await delay(50);
    } while (!port && Date.now() < deadline);
    assert.ok(port, 'Standby failed to start: ' + output);
    const api = async (route, input, status = 200) => {
      const response = await fetch('http://127.0.0.1:' + port + route, {
        headers: { authorization: 'Bearer ' + token, ...(input && { 'content-type': 'application/json' }) },
        ...(input && { method: 'POST', body: JSON.stringify(input) }), signal: AbortSignal.timeout(5000),
      });
      const payload = await response.json();
      assert.equal(response.status, status, payload.error);
      return payload;
    };
    const workflowPath = '/api/v1/trust-workflows/' + targetId + '/' + workflow.id;
    const incidentPath = workflowPath + '/incident';
    const reportPath = incidentPath + '?id=' + opened.id;
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    const heldIncident = await api(reportPath);
    assert.equal(heldIncident.response.reconcileOnly, true);
    assert.equal(heldIncident.response.windowsRollbacks, undefined);
    assert.deepEqual(heldIncident.actions.map(action => [action.type, action.note]),
      [['acknowledged', ''], ['mitigation', mitigation.note]]);
    assert.deepEqual(heldIncident.response.notification, JSON.parse(JSON.stringify(beforeRestore)));
    const exportPath = incidentPath + '-export?id=' + opened.id;
    const exported = openSignedEnvelope(await api(exportPath), 'trust-incident', [scope.coordinator]).payload;
    assert.deepEqual(exported.events, heldIncident.events);
    assert.deepEqual(exported.actions, heldIncident.actions);
    assert.match((await api(incidentPath, { ...mitigation, request: randomUUID() }, 409)).error, /reconcile-only/);
    assert.match((await api(incidentPath + '-rollback', {}, 409)).error, /reconcile-only/);
    const recoveryCheck = signedCheck(Date.now(), true);
    assert.match((await api(workflowPath + '/check', recoveryCheck, 409)).error, /reconcile-only/);
    assert.deepEqual((await api(reportPath)).events, heldIncident.events);
    const observation = proof('deployment', revision, new Date().toISOString());
    const app = { metadata: { name: argo.application, namespace: argo.namespace,
      annotations: { 'trustspan.iamfatness.us/operation': intent.operationId } },
      spec: { project: argo.project, destination: { namespace: argo.destinationNamespace, server: 'https://kubernetes.default.svc' },
        source: { repoURL: argo.repoURL, path: argo.path, targetRevision: intent.git } },
      status: { sync: { status: 'Synced', revision: intent.git }, operationState: { phase: 'Succeeded',
        operation: { info: [{ name: 'trustspan-operation', value: intent.operationId }] }, syncResult: { revision: intent.git } } } };
    const read = () => app;
    const target = manifest.targetId;
    const request = await restorationRequest(restored, target, observation, { read });
    const confirmation = approveRestoration(request, approver.privateKey);
    const observerApproval = approveRestoration(request, observer.privateKey);
    await assert.rejects(resumeRestoration(restored, [{ target, observation, approval: observerApproval }], { read }), /Untrusted signer/);
    const evidence = [{ target, observation, approval: confirmation }];
    const old = app.status.sync.revision;
    app.status.sync.revision = 'e'.repeat(40);
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /observed Git revision differs/);
    assert.equal(restored.restoration().reconciled_at, null);
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    app.status.sync.revision = old;
    const result = await resumeRestoration(restored, evidence, { read });
    assert.equal(result.holdId, restore.holdId);
    assert.equal(result.status, 'ready');
    assert.equal(restored.restoration().reconciled_at, result.reconciledAt);
    assert.deepEqual(await api('/health'), { status: 'ready' });
    const standby = new TrustOperations(restored.db, targets);
    await api(incidentPath, ack);
    await api(incidentPath, mitigation);
    assert.deepEqual((await api(reportPath)).actions, heldIncident.actions);
    await api(workflowPath + '/check', recoveryCheck);
    const waiting = standby.incidentResponse(targetId, workflow.id, opened.id, monitoringAt + 30_008).response.notification;
    assert.equal(waiting.status, 'queued');
    assert.equal(waiting.waitingForEarlierAlert, true);
    assert.deepEqual(waiting.events, beforeRestore.events);
    onCallUnavailable = false;
    await standby.deliver(targetId, routes, receiver, monitoringAt + 30_009);
    const openingRetries = deliveries.slice(3);
    assert.deepEqual(openingRetries.map(item => item.destination).sort(),
      ['on-call.example', 'operations-webhook.example']);
    for (const retry of openingRetries) assert.equal(retry.id, originalOpening.get(retry.destination));
    assert.equal(receipts.size, 3, 'A lost response must not create a duplicate receiver record');
    await standby.deliver(targetId, routes, receiver, monitoringAt + 30_010);
    await standby.deliver(targetId, routes, receiver, monitoringAt + 30_012);
    await standby.deliver(targetId, routes, receiver, monitoringAt + 30_013);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-opened' && item.destination === 'helpdesk.example').length, 1);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-recovered').length, 3);
    for (const destination of originalOpening.keys()) {
      assert.deepEqual([...receipts.values()].filter(item => item.destination === destination).map(item => item.kind),
        ['trust-incident-opened', 'trust-incident-recovered']);
    }
    const closed = await api(reportPath);
    assert.equal(closed.response.reconcileOnly, false);
    assert.deepEqual(closed.events.slice(0, -1), heldIncident.events);
    assert.equal(closed.events.at(-1).open, false);
    assert.equal(closed.response.requirements[0].status, 'verified');
    assert.equal(closed.response.notification.status, 'delivered');
    const [opening, recovery] = closed.response.notification.events;
    assert.equal(recovery.kind, 'trust-incident-recovered');
    assert.ok([...opening.routes, ...recovery.routes].every(item => item.status === 'delivered'));
    assert.deepEqual(opening.routes.map(item => item.attempts), [1, 2, 2]);
    assert.deepEqual(recovery.routes.map(item => item.attempts), [1, 1, 1]);
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /No restoration/);
  } finally {
    if (server.exitCode === null && server.signalCode === null) server.kill();
    await serverClosed;
    restored.close();
  }

  const damaged = readFileSync(destination);
  damaged[0] ^= 1;
  writeFileSync(destination, damaged);
  await assert.rejects(verifySnapshot(destination, snapshot.sha256), /digest differs/);
  console.log('The standby HTTP API served incident history during the restore hold and rejected writes until independent reconciliation. After resume, replays preserved the original response actions. Each idempotent destination recorded one opening alert and one verified recovery.');
} finally {
  if (!primaryClosed) store.close();
  rmSync(root, { recursive: true, force: true });
}
