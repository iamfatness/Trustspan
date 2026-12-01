import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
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
const kubeconfig = join(root, 'kubeconfig.json');
writeFileSync(kubeconfig, JSON.stringify({ apiVersion: 'v1', kind: 'Config', clusters: [], contexts: [], users: [] }), { mode: 0o600 });
const database = join(root, 'working.sqlite');
const destination = join(root, 'snapshot.sqlite');
const targets = new Map([[manifest.targetId, { ...scope, argo, privateKey: coordinator.privateKey }]]);
const store = new ReleaseStore(database, targets);
let primaryClosed = false;
let primary;
let standbyServer;
let webhookServer;
const retryGate = Promise.withResolvers();
const sourceCommit = 'b'.repeat(40);
const at = new Date().toISOString();
const proof = (phase, revision, time = at) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, time, sourceCommit, phase), observer.privateKey);
};

async function until(description, read, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  do {
    const result = await read();
    if (result) return result;
    await delay(75);
  } while (Date.now() < deadline);
  assert.fail('Timed out waiting for ' + description);
}

async function startCoordinator(config, db, integrations, cert, token) {
  const child = spawn(process.execPath, [fileURLToPath(new URL('../src/release-server.mjs', import.meta.url)), config, db], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: integrations, TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '', NODE_EXTRA_CA_CERTS: cert,
      KUBECONFIG: kubeconfig },
  });
  const closed = once(child, 'close');
  const stop = async signal => {
    if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    await closed;
  };
  let output = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-2000); });
  try {
    const port = await until('the coordinator listener', () => {
      assert.equal(child.exitCode, null, output);
      return /listening on port (\d+)/.exec(output)?.[1];
    });
    const api = async (route, input, status = 200) => {
      const response = await fetch('http://127.0.0.1:' + port + route, {
        headers: { authorization: 'Bearer ' + token, ...(input && { 'content-type': 'application/json' }) },
        ...(input && { method: 'POST', body: JSON.stringify(input) }), signal: AbortSignal.timeout(5000),
      });
      const payload = await response.json();
      assert.equal(response.status, status, payload.error);
      return payload;
    };
    return { api, stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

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
  const cert = join(root, 'receiver.pem');
  const receiverKey = join(root, 'receiver.key');
  execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-days', '1', '-subj', '/CN=trustspan-restore', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', receiverKey, '-out', cert], { stdio: 'ignore' });
  const destinationNames = ['helpdesk', 'on-call', 'operations-webhook', 'interrupted-webhook'];
  const deliveries = [];
  const receipts = new Map();
  let onCallUnavailable = true;
  webhookServer = createServer({ key: readFileSync(receiverKey), cert: readFileSync(cert) }, async (req, res) => {
    const destination = destinationNames.find(name => req.url === '/notifications/' + name);
    if (req.method !== 'POST' || !destination) {
      res.writeHead(404).end();
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    const { kind, incidentUrl } = JSON.parse(body);
    const id = req.headers['idempotency-key'];
    assert.match(id, /^[a-f0-9]{64}$/);
    deliveries.push({ destination, kind, id, incidentUrl });
    if (destination === 'on-call' && onCallUnavailable) {
      res.writeHead(503).end();
      return;
    }
    const prior = receipts.get(id);
    if (prior) {
      assert.deepEqual(prior, { destination, kind, body });
    } else {
      receipts.set(id, { destination, kind, body });
      if (destination === 'operations-webhook' && kind === 'trust-incident-opened') {
        res.destroy();
        return;
      }
    }
    if (destination === 'interrupted-webhook' && kind === 'trust-incident-opened' && onCallUnavailable) return;
    if (kind === 'trust-incident-opened' && !onCallUnavailable) await retryGate.promise;
    res.writeHead(204).end();
  });
  webhookServer.listen(0, '127.0.0.1');
  await once(webhookServer, 'listening');
  const origin = 'https://127.0.0.1:' + webhookServer.address().port;
  const token = randomBytes(32).toString('hex');
  const keyPath = join(root, 'coordinator.pem');
  const configPath = join(root, 'coordinator.json');
  const integrations = join(root, 'integrations.json');
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1, targets: [{ verification, coordinatorKeyPath: keyPath, argo }],
    principals: [{ id: 'operator', role: 'operator', targets: [targetId], tokenSha256: digest(token), approvalKeyId: null }],
  }), { mode: 0o600 });
  const configureReceiver = incidentOrigin => writeFileSync(integrations, JSON.stringify({ schemaVersion: 1, targets: { [targetId]: {
    dynatrace: { origin }, serviceNow: { origin }, entries: [{ id: workflow.id, name: 'Checkout' }],
    notifications: { incidentOrigin, routes: destinationNames.map(id => ({ id, type: 'webhook', group: paymentTeam.id,
      url: origin + '/notifications/' + id })) },
  } } }), { mode: 0o600 });
  const configuredConsole = 'https://trustspan-operations.example';
  const recoveredConsole = 'https://next-operations.example';
  const incidentPathname = '/incidents?' + new URLSearchParams({ target: targetId, workflow: workflow.id, incident: opened.id });
  configureReceiver(configuredConsole);
  const workflowPath = '/api/v1/trust-workflows/' + targetId + '/' + workflow.id;
  const incidentPath = workflowPath + '/incident';
  const reportPath = incidentPath + '?id=' + opened.id;
  assert.equal(trust.incidentResponse(targetId, workflow.id, opened.id, monitoringAt + 5).response.notification.events, undefined);
  primary = await startCoordinator(configPath, database, integrations, cert, token);
  const beforeRestore = await until('the primary notification attempt', async () => {
    const notification = (await primary.api(reportPath)).response.notification;
    const routes = notification.events?.[0]?.routes;
    return notification.status === 'retrying' && routes?.length === 4 &&
      routes.slice(0, 3).every(route => route.status !== 'sending') && receipts.size === 3
      ? notification : null;
  });
  assert.equal(beforeRestore.events[0].kind, 'trust-incident-opened');
  assert.deepEqual(beforeRestore.events[0].routes.map(item => [item.name, item.kind, item.status, item.attempts]), [
    ['helpdesk', 'webhook', 'delivered', 1],
    ['on-call', 'webhook', 'destination-rejected', 1],
    ['operations-webhook', 'webhook', 'confirmation-missing', 1],
    ['interrupted-webhook', 'webhook', 'sending', 1],
  ]);
  assert.ok(Date.parse(beforeRestore.events[0].routes[0].deliveredAt) >= monitoringAt);
  assert.doesNotMatch(JSON.stringify(beforeRestore), /https:\/\/|tokenEnv|connection closed/);
  assert.equal(deliveries.length, 4);
  assert.ok(deliveries.every(item => item.incidentUrl === configuredConsole + incidentPathname));
  assert.equal(receipts.size, 3);
  const originalOpening = new Map(deliveries.map(item => [item.destination, item.id]));

  const settled = join(root, 'settled.sqlite');
  const restoredFile = join(root, 'restored.sqlite');
  const primaryLease = store.db.prepare('SELECT next_attempt FROM trust_notifications WHERE sent_at IS NULL').get().next_attempt;
  const settledProof = await snapshotDatabase(database, settled);
  await primary.stop('SIGKILL');
  primary = null;
  configureReceiver(recoveredConsole);
  store.close();
  primaryClosed = true;
  const restore = await restoreDatabase(settled, settledProof.sha256, restoredFile);
  const restored = new ReleaseStore(restoredFile, targets);
  try {
    const openingRetryAt = restored.db.prepare('SELECT next_attempt FROM trust_notifications WHERE sent_at IS NULL').get().next_attempt;
    assert.ok(openingRetryAt < primaryLease, 'The stopped primary cannot hold its original send lease');
    assert.equal(openingRetryAt, Date.parse(restore.restoredAt));
    const restoredNotification = structuredClone(beforeRestore);
    restoredNotification.events[0].routes[3].status = 'confirmation-missing';
    standbyServer = await startCoordinator(configPath, restoredFile, integrations, cert, token);
    const { api } = standbyServer;
    assert.deepEqual(await api('/health'), { status: 'reconcile-only' });
    const heldIncident = await api(reportPath);
    assert.equal(heldIncident.response.reconcileOnly, true);
    assert.equal(heldIncident.response.windowsRollbacks, undefined);
    assert.deepEqual(heldIncident.actions.map(action => [action.type, action.note]),
      [['acknowledged', ''], ['mitigation', mitigation.note]]);
    assert.deepEqual(heldIncident.response.notification, restoredNotification);
    const exportPath = incidentPath + '-export?id=' + opened.id;
    const exported = openSignedEnvelope(await api(exportPath), 'trust-incident', [scope.coordinator]).payload;
    assert.deepEqual(exported.events, heldIncident.events);
    assert.deepEqual(exported.actions, heldIncident.actions);
    assert.match((await api(incidentPath, { ...mitigation, request: randomUUID() }, 409)).error, /reconcile-only/);
    assert.match((await api(incidentPath + '-rollback', {}, 409)).error, /reconcile-only/);
    assert.match((await api(incidentPath + '-rollback-queue', {}, 409)).error, /reconcile-only/);
    const recoveryCheck = signedCheck(Date.now(), true);
    assert.match((await api(workflowPath + '/check', recoveryCheck, 409)).error, /reconcile-only/);
    assert.deepEqual((await api(reportPath)).events, heldIncident.events);
    assert.ok(Date.now() >= openingRetryAt);
    await delay(2_100);
    assert.equal(deliveries.length, 4, 'The held standby must leave due notifications in the queue');
    assert.deepEqual((await api(reportPath)).response.notification, restoredNotification);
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
    onCallUnavailable = false;
    const result = await resumeRestoration(restored, evidence, { read });
    assert.equal(result.holdId, restore.holdId);
    assert.equal(result.status, 'ready');
    assert.equal(restored.restoration().reconciled_at, result.reconciledAt);
    assert.deepEqual(await api('/health'), { status: 'ready' });
    await api(incidentPath, ack);
    await api(incidentPath, mitigation);
    assert.deepEqual((await api(reportPath)).actions, heldIncident.actions);
    await api(workflowPath + '/check', recoveryCheck);
    const waiting = (await api(reportPath)).response.notification;
    assert.equal(waiting.status, 'queued');
    assert.equal(waiting.waitingForEarlierAlert, true);
    assert.equal(waiting.events[0].kind, 'trust-incident-opened');
    await until('all opening retries', () => deliveries.length >= 7);
    const openingRetries = deliveries.slice(4);
    assert.deepEqual(openingRetries.map(item => item.destination).sort(),
      ['interrupted-webhook', 'on-call', 'operations-webhook']);
    for (const retry of openingRetries) {
      assert.equal(retry.id, originalOpening.get(retry.destination));
      assert.equal(retry.incidentUrl, configuredConsole + incidentPathname);
    }
    assert.equal(receipts.size, 4, 'A lost response or interrupted send must not create a duplicate receiver record');
    retryGate.resolve();
    const closed = await until('verified recovery and notification confirmation', async () => {
      const report = await api(reportPath);
      return report.response.notification.status === 'delivered' ? report : null;
    });
    await delay(2_100);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-opened' && item.destination === 'helpdesk').length, 1);
    assert.equal(deliveries.filter(item => item.kind === 'trust-incident-recovered').length, 4);
    assert.ok(deliveries.filter(item => item.kind === 'trust-incident-recovered')
      .every(item => item.incidentUrl === recoveredConsole + incidentPathname));
    for (const destination of originalOpening.keys()) {
      assert.deepEqual([...receipts.values()].filter(item => item.destination === destination).map(item => item.kind),
        ['trust-incident-opened', 'trust-incident-recovered']);
    }
    assert.equal(closed.response.reconcileOnly, false);
    assert.deepEqual(closed.events.slice(0, -1), heldIncident.events);
    assert.equal(closed.events.at(-1).open, false);
    assert.equal(closed.response.requirements[0].status, 'verified');
    assert.equal(closed.response.notification.status, 'delivered');
    const [opening, recovery] = closed.response.notification.events;
    assert.equal(recovery.kind, 'trust-incident-recovered');
    assert.ok([...opening.routes, ...recovery.routes].every(item => item.status === 'delivered'));
    assert.deepEqual(opening.routes.map(item => item.attempts), [1, 2, 2, 2]);
    assert.deepEqual(recovery.routes.map(item => item.attempts), [1, 1, 1, 1]);
    await assert.rejects(resumeRestoration(restored, evidence, { read }), /No restoration/);
  } finally {
    retryGate.resolve();
    await standbyServer?.stop();
    restored.close();
  }

  const damaged = readFileSync(destination);
  damaged[0] ^= 1;
  writeFileSync(destination, damaged);
  await assert.rejects(verifySnapshot(destination, snapshot.sha256), /digest differs/);
  console.log('After the primary was killed during an HTTPS send, the standby showed the delivery as unconfirmed and held retries until signed reconciliation. Stable delivery IDs preserved one opening and one recovery per idempotent destination. The incident retained its original actions and verified recovery evidence.');
} finally {
  retryGate.resolve();
  await primary?.stop();
  if (webhookServer?.listening) {
    const closed = new Promise(resolve => webhookServer.close(resolve));
    webhookServer.closeAllConnections();
    await closed;
  }
  if (!primaryClosed) store.close();
  rmSync(root, { recursive: true, force: true });
}
