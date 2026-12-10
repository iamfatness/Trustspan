import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { copyFileSync, readFileSync } from 'node:fs';
import { request } from 'node:https';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { approvalFor, digest, evidenceKeyId, nonce, openSignedEnvelope, readJson, seal } from '../../src/operator-evidence.mjs';
import { readArgoApplication, reconcileArgo } from '../../src/release-argo.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { approvalRequest, gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { ReleaseStore } from '../../src/release-store.mjs';
import { GROUP } from '../../src/tls-observation.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustRollouts } from '../../src/trust-rollouts.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflowId = 'checkout';
const evidenceKind = 'staging-argo-rollout-observation';
const appTarget = ['stage-east', 'stage-west'];
const iso = () => new Date().toISOString();
const privateKey = (directory, name) => readFileSync(join(directory, name + '.key'), 'utf8');
const open = (document, kind, keys) => openSignedEnvelope(document, kind, keys).payload;

function ledgerRequest(port, ca, order, method) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, servername: 'proxy.trustspan.test', path: '/checkout/' + order, method,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP, ca, agent: false, signal: AbortSignal.timeout(5000),
    }, async res => {
      try {
        let body = '';
        for await (const chunk of res) {
          body += chunk;
          assert.ok(body.length <= 1024, 'Unexpected checkout response size');
        }
        resolve({ status: res.statusCode, body });
      } catch (error) { reject(error); }
    });
    req.on('error', reject);
    req.end();
  });
}

export function verifyOwnedArgoRollout(packet, source) {
  assert.match(source, gitCommit);
  requireShape(packet, ['schemaVersion', 'evidenceClass', 'sourceRevision', 'verification', 'observations', 'manualHold', 'dispatchHold', 'completed']);
  assert.ok([1, 2].includes(packet.schemaVersion), 'Unsupported owned rollout evidence version');
  assert.equal(packet.evidenceClass, 'owned-staging');
  assert.equal(packet.sourceRevision, source);
  requireShape(packet.observations, ['baseline', 'manualHold', 'dispatchHold', 'applied']);
  assert.equal(packet.observations.baseline.length, appTarget.length);
  assert.equal(packet.observations.applied.length, appTarget.length);
  const scopes = new Map(packet.verification.map(config => [config.manifest.targetId, verificationScope(config)]));
  assert.deepEqual([...scopes.keys()], appTarget);
  const coordinator = scopes.get(appTarget[0]);
  const check = document => ({ result: verifyTrustExport(document, 'trust-rollout', coordinator, scopes),
    proof: open(document, 'trust-rollout', [coordinator.coordinator]) });
  const manual = check(packet.manualHold);
  const blocked = check(packet.dispatchHold);
  const completed = check(packet.completed);
  assert.ok(manual.proof.id === blocked.proof.id && blocked.proof.id === completed.proof.id);
  assert.equal(manual.result.hold.criterion, 'preceding-live');
  assert.equal(manual.result.hold.gate, 'promotion');
  assert.equal(manual.result.hold.target, appTarget[0]);
  assert.equal(manual.result.hold.destination, appTarget[1]);
  assert.ok(manual.result.hold.unresolvedConsumers.some(row => row.status === 'loaded-different-digest'));
  assert.equal(manual.proof.waveEvidenceHold.proof.consumerProof[0].rule.refresh, 'manual');
  assert.equal(blocked.result.hold.criterion, 'consumer-outcome');
  assert.equal(blocked.result.hold.gate, 'dispatch');
  assert.equal(blocked.result.hold.target, appTarget[1]);
  assert.match(blocked.result.hold.reason, /different operation/);
  assert.equal(blocked.proof.waveDispatches[1], null);
  assert.equal(completed.result.status, 'verified');
  assert.equal(completed.result.waveTargetsVerified, 2);
  assert.equal(completed.result.waveDispatchesVerified, 2);
  if (packet.schemaVersion === 2) {
    assert.equal(manual.result.promotionHoldHistory?.length, 1, 'Record the owned staging promotion attempt');
    const [entry] = manual.result.promotionHoldHistory;
    assert.equal(entry.actor, 'staging-rollout-operator');
    assert.equal(entry.criterion, 'preceding-live');
    assert.equal(entry.target, appTarget[1]);
    assert.equal(entry.affectedTarget, appTarget[0]);
    assert.deepEqual(completed.result.promotionHoldHistory, manual.result.promotionHoldHistory);
  }
  assert.deepEqual(completed.result.dispatchHoldHistory, blocked.result.dispatchHoldHistory);
  assert.equal(blocked.result.dispatchHoldHistory.length, 1);

  const finished = completed.proof.waves.map((wave, index) => {
    const scope = scopes.get(wave.target);
    const journal = completed.proof.releaseExports[index].events.map(event => open(event, 'release-event', [scope.coordinator]));
    const proposal = journal.find(event => event.action === 'propose').data;
    assert.equal(proposal.sourceCommit, source);
    const acquired = journal.find(event => event.action === 'receipt').data;
    const dispatch = open(completed.proof.waveDispatches[index], 'trust-wave-dispatch', [coordinator.coordinator]);
    assert.deepEqual(acquired, { operationId: dispatch.operationId, requestedGit: proposal.candidateGit,
      observedGit: proposal.candidateGit, outcome: 'applied' });
    assert.ok(dispatch.baseline && !dispatch.baseline.firstUseOrder && dispatch.shadow.firstUseOrder === 'state-time');
    const observation = (document, checkpoint) => {
      const value = open(document, evidenceKind, scope.trust.evidenceKeys);
      assert.equal(value.evidenceClass, 'owned-staging');
      assert.equal(value.checkpoint, checkpoint);
      assert.equal(value.targetSha256, scope.selected.targetSha256);
      assert.equal(value.application, wave.target);
      assert.equal(value.sourceRevision, source);
      assert.match(value.appUidSha256, sha256);
      assert.equal(value.requestedGit, value.observedGit);
      if (checkpoint === 'applied') assert.ok(['Synced', 'OutOfSync'].includes(value.sync));
      else assert.equal(value.sync, 'Synced');
      return value;
    };
    const baseline = observation(packet.observations.baseline[index], 'baseline');
    const applied = observation(packet.observations.applied[index], 'applied');
    assert.equal(baseline.appUidSha256, applied.appUidSha256);
    assert.equal(baseline.requestedGit, proposal.baselineGit);
    assert.equal(applied.requestedGit, acquired.observedGit);
    assert.equal(applied.operationId, acquired.operationId);
    assert.equal(applied.completedOperationId, acquired.operationId);
    assert.equal(applied.phase, 'Succeeded');
    assert.equal(applied.resultGit, acquired.observedGit);
    assert.equal(applied.candidateDeployments, baseline.candidateDeployments + 1);
    const [checkout] = completed.proof.waveLive[index].evidence.paths;
    const outcome = open(checkout.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
    assert.equal(outcome.operationSha256, checkout.operationSha256);
    assert.equal(outcome.eventSha256, hash({ order: checkout.operationSha256, status: 'recorded' }),
      'The live checkout outcome must commit to the recorded order receipt');
    if (index === 1) {
      for (const [document, checkpoint, at] of [[packet.observations.manualHold, 'manual-hold', manual.proof.at],
        [packet.observations.dispatchHold, 'dispatch-hold', blocked.proof.at]]) {
        const held = observation(document, checkpoint);
        assert.equal(held.requestedGit, baseline.requestedGit);
        assert.equal(held.appUidSha256, baseline.appUidSha256);
        assert.equal(held.operationId, baseline.operationId);
        assert.equal(held.candidateDeployments, baseline.candidateDeployments);
        assert.equal(held.operationPending, false);
        assert.ok(at <= held.at && held.at < dispatch.at);
      }
      assert.equal(blocked.result.dispatchHoldHistory[0].operationId, acquired.operationId);
    }
    return { target: wave.target, operationId: acquired.operationId, revision: acquired.observedGit, applicationSync: applied.sync };
  });
  return { evidenceClass: packet.evidenceClass, sourceRevision: source, manualHoldVerified: true,
    ...(packet.schemaVersion === 2 && { promotionHoldVerified: true }),
    dispatchHoldVerified: true, applicationRecoveryVerified: true, deployed: finished };
}

export async function runOwnedArgoRollout({ location, source, observeGateway, baselineGit, candidateGit }) {
  const enrollment = readJson(join(location, 'coordinator.json'));
  const contexts = appTarget.map(id => {
    const directory = join(location, id);
    const configured = enrollment.targets.find(entry => entry.verification.manifest.targetId === id);
    const roles = Object.fromEntries(['issuer', 'distribution', 'runtime', 'application'].map(role => [role,
      generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } })]));
    const verification = { ...configured.verification, trust: { ...configured.verification.trust,
      evidenceKeys: [...configured.verification.trust.evidenceKeys, ...Object.values(roles).map(key => key.publicKey)] } };
    return { id, directory, roles, verification, observer: privateKey(directory, 'observer'), reviewer: privateKey(directory, 'approver'),
      oldPolicy: hash(id + ' baseline workflow policy'), policy: hash('approved candidate workflow policy'),
      replacement: digest(readFileSync(join(directory, 'pki/root-b.pem'))),
      scope: { ...verificationScope(verification), argo: configured.argo, privateKey: privateKey(directory, 'coordinator') } };
  });
  const [east, west] = contexts;
  const scopes = new Map(contexts.map(ctx => [ctx.id, ctx.scope]));
  const operator = { id: 'staging-rollout-operator', role: 'operator', targets: appTarget };
  const store = new ReleaseStore(':memory:', scopes);
  const trust = new TrustOperations(store.db, scopes);
  const rollouts = new TrustRollouts(store, trust);
  store.checkWorkflowPromotion = (...args) => rollouts.assertPromotion(...args);
  store.recordWorkflowDispatchHold = (...args) => rollouts.recordDispatchHold(...args);
  store.recordWorkflowPromotionHold = (...args) => rollouts.recordPromotionHold(...args);
  const append = (ctx, action, data, actor = operator.id) => store.append({ id: ctx.release, target: ctx.id, actor, action, data,
    idempotency: hash(nonce()) });
  async function readWithCoordinatorCredentials(action) {
    const admin = process.env.KUBECONFIG;
    process.env.KUBECONFIG = join(location, 'coordinator-kubeconfig');
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          return await action();
        } catch (error) {
          const transient = error.killed === true ||
            /TLS handshake timeout|context deadline exceeded|connection refused|connection reset by peer/i.test(error.stderr ?? '');
          if (!transient || attempt === 2) throw error;
          await delay(350);
        }
      }
    } finally {
      if (admin === undefined) delete process.env.KUBECONFIG;
      else process.env.KUBECONFIG = admin;
    }
  }
  const reconcile = (ctx, state) => readWithCoordinatorCredentials(() =>
    reconcileArgo(ctx.scope.argo, state.intent, () => store.assertDispatch(state)));
  const snapshot = (ctx, checkpoint) => readWithCoordinatorCredentials(() => readArgoApplication(ctx.scope.argo)).then(app =>
    seal({ schemaVersion: 1, kind: evidenceKind, evidenceClass: 'owned-staging', sourceRevision: source, checkpoint, at: iso(), targetSha256: ctx.scope.selected.targetSha256,
      application: app.metadata.name, appUidSha256: digest(app.metadata.uid), requestedGit: app.spec.source.targetRevision,
      observedGit: app.status.sync.revision, sync: app.status.sync.status,
      operationPending: Boolean(app.operation), operationId: app.metadata.annotations?.['trustspan.iamfatness.us/operation'] ?? null,
      completedOperationId: app.status.operationState?.operation?.info?.find(item => item.name === 'trustspan-operation')?.value ?? null,
      phase: app.status.operationState?.phase ?? null, resultGit: app.status.operationState?.syncResult?.revision ?? null,
      candidateDeployments: (app.status.history ?? []).filter(row => row.revision === candidateGit).length }, ctx.observer));

  async function signReceipts(ctx, lane, policy, measurement, withGateway, { use = null, publish = false } = {}) {
    const evidence = open(measurement, 'observation', ctx.scope.trust.evidenceKeys);
    assert.equal(evidence.verdict, 'pass');
    const operationSha256 = hash({ measurement: hash(measurement), operation: nonce() });
    const channel = { targetSha256: ctx.scope.selected.targetSha256, workflow: workflowId, version: ctx.workflow.version,
      path: ctx.path, lane, policy };
    const stage = (name, number, signer, observedAt = iso()) => trust.observeConsumer(ctx.id, workflowId,
      signConsumerEvidence({ ...channel, observedAt, consumer: 'checkout-ca-bundle', stage: name, digest: number, stateAt: observedAt,
        vantage: null, validUntil: null, ...(name === 'exercised' && { operationSha256 }) }, ctx.roles[signer].privateKey));
    if (publish) {
      stage('issued', ctx.replacement, 'issuer');
      stage('distributed', ctx.replacement, 'distribution');
    }
    let material;
    if (use) {
      const pin = join(ctx.directory, 'rollout-' + lane + '.pem');
      copyFileSync(join(ctx.directory, 'pki/root-' + use + '.pem'), pin);
      material = digest(readFileSync(pin));
      stage('loaded', material, 'runtime');
    }
    const ca = readFileSync(join(ctx.directory, 'pki/gateway.pem'));
    const ledger = method => withGateway(port => ledgerRequest(port, ca, operationSha256, method));
    assert.equal((await ledger('GET')).status, 404, 'The new order must be absent from the ledger');
    assert.equal((await ledger('POST')).status, 204, 'The gateway must deliver the staged order');
    const observedAt = iso();
    if (material) stage('exercised', material, 'runtime', observedAt);
    trust.observe(ctx.id, workflowId, seal({ ...channel, observedAt, schemaVersion: 1, kind: 'workflow-check',
      identitySha256: evidence.observedRevision, trust: 'accepted', operation: 'passed', operationSha256,
      detail: 'Staging gateway accepted the order through the observed workload' }, ctx.observer));
    const recorded = await ledger('GET');
    assert.equal(recorded.status, 200);
    const receipt = JSON.parse(recorded.body);
    assert.deepEqual(receipt, { order: operationSha256, status: 'recorded' });
    trust.observeOutcome(ctx.id, workflowId, signWorkflowOutcome({ ...channel, observedAt: iso(), assertion: 'checkout-acknowledged',
      source: 'staging-checkout-ledger', provenance: 'application', operationSha256,
      eventSha256: hash(receipt), result: 'passed' }, ctx.roles.application.privateKey));
  }

  const checkout = (ctx, lane, options) => observeGateway(ctx.id, lane === 'live' ? 'gateway' : 'preview-candidate',
    'candidate', lane === 'live' ? 'deployment' : 'promotion', false,
    (measurement, withGateway) => signReceipts(ctx, lane, ctx.policy, measurement, withGateway, options));

  async function deploy(ctx, options) {
    const state = store.pending().find(row => row.releaseId === ctx.release);
    assert.ok(state, 'Expected a queued Argo deployment');
    const deadline = Date.now() + 90_000;
    let receipt;
    while (Date.now() < deadline && !receipt) {
      receipt = await reconcile(ctx, state);
      if (!receipt) await delay(350);
    }
    assert.ok(receipt && receipt.outcome === 'applied', 'Argo did not apply the approved revision');
    append(ctx, 'receipt', receipt, 'deployment-worker');
    await observeGateway(ctx.id, 'gateway', 'candidate', 'deployment', false, async (measurement, withGateway) => {
      assert.equal(append(ctx, 'observe', { observation: measurement }).status, 'monitoring');
      assert.equal(append(ctx, 'complete', {}).status, 'verified');
      trust.monitor(ctx.id, workflowId, operator.id, { version: ctx.workflow.version, policy: ctx.policy });
      await signReceipts(ctx, 'live', ctx.policy, measurement, withGateway, options);
    });
  }

  try {
    const observations = { baseline: [], applied: [] };
    for (const ctx of contexts) {
      observations.baseline.push(await snapshot(ctx, 'baseline'));
      const from = { id: 'entry:checkout', name: 'Checkout client' };
      const owner = { id: 'checkout-ops', name: 'Checkout operations' };
      const to = { id: ctx.id + '-gateway', name: 'Checkout gateway', ci: { id: ctx.id + '-ci', owner, support: owner } };
      ctx.path = hash({ from: from.id, to: to.id });
      const discovery = trust.discover(ctx.id, { workflows: [{ id: workflowId, name: 'Checkout', entry: to,
        edges: [{ id: ctx.path, from, to, sources: ['configured-entry'] }] }], services: [from, to] });
      ctx.workflow = trust.confirm(ctx.id, workflowId, operator.id, { snapshot: hash(discovery), requiredPaths: [ctx.path],
        successCriterion: 'Acknowledge the staged checkout order', maxAgeSeconds: 300,
        consumers: [{ id: 'checkout-ca-bundle', path: ctx.path, vantage: null, store: 'static-bundle', refresh: 'manual',
          ...Object.fromEntries(['issuer', 'distribution', 'runtime'].map(role => [role, evidenceKeyId(ctx.roles[role].publicKey)])) }],
        outcomes: { [ctx.path]: { assertion: 'checkout-acknowledged', source: 'staging-checkout-ledger',
          provenance: 'application', signer: evidenceKeyId(ctx.roles.application.publicKey) } } });
      trust.monitor(ctx.id, workflowId, operator.id, { version: ctx.workflow.version, policy: ctx.oldPolicy });
      const baseline = await observeGateway(ctx.id, 'gateway', 'baseline', 'baseline', false,
        (measurement, withGateway) => signReceipts(ctx, 'live', ctx.oldPolicy, measurement, withGateway));
      const candidate = await observeGateway(ctx.id, 'preview-candidate', 'candidate', 'promotion');
      const expectedRevision = open(candidate, 'observation', ctx.scope.trust.evidenceKeys).expectedRevision;
      ctx.release = append(ctx, 'propose', { baseline, candidate, baselineGit, candidateGit, expectedRevision, sourceCommit: source }).releaseId;
      append(ctx, 'approve', { baselineApproval: seal(approvalFor(baseline, ctx.scope.selected, ctx.scope.trust, Date.now()), ctx.reviewer),
        approval: seal(approvalRequest(store.read(ctx.release).state, iso()), ctx.reviewer) }, ctx.id + '-approver');
    }
    const plan = rollouts.create(east.id, workflowId, operator, { version: east.workflow.version, policy: east.policy, since: iso(),
      waves: contexts.map(ctx => ctx.release), retiredIdentity: null, requireConsumerOutcomes: true,
      waveConsumerTargets: Object.fromEntries(contexts.map(ctx => [ctx.id, { 'checkout-ca-bundle': ctx.replacement }])) });
    for (const ctx of contexts) await checkout(ctx, 'rehearsal', { use: 'b', publish: true });
    append(east, 'promote', {});
    await deploy(east, { use: 'a', publish: true });
    observations.applied.push(await snapshot(east, 'applied'));
    assert.throws(() => append(west, 'promote', {}), /stage-east needs current live replacement evidence/);
    const manualHold = rollouts.export(plan.id, operator);
    observations.manualHold = await snapshot(west, 'manual-hold');

    await checkout(east, 'live', { use: 'b' });
    append(west, 'promote', {});
    const queued = store.pending().find(row => row.releaseId === west.release);
    assert.ok(queued);
    await checkout(west, 'rehearsal');
    await assert.rejects(reconcile(west, queued), /different operation/);
    const dispatchHold = rollouts.export(plan.id, operator);
    observations.dispatchHold = await snapshot(west, 'dispatch-hold');
    await checkout(west, 'rehearsal', { use: 'b' });
    await deploy(west, { use: 'b', publish: true });
    observations.applied.push(await snapshot(west, 'applied'));
    assert.equal(rollouts.complete(plan.id, operator).status, 'complete');
    const completed = rollouts.export(plan.id, operator);
    const packet = { schemaVersion: 2, evidenceClass: 'owned-staging', sourceRevision: source,
      verification: contexts.map(ctx => ctx.verification), observations, manualHold, dispatchHold, completed };
    verifyOwnedArgoRollout(packet, source);
    const swapped = { ...packet, observations: { ...observations, applied: [observations.baseline[0], observations.applied[1]] } };
    assert.throws(() => verifyOwnedArgoRollout(swapped, source), /applied/);
    return packet;
  } finally {
    store.close();
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [mode, file, source] = process.argv.slice(2);
  assert.equal(mode, 'verify', 'Usage: node test/control/argo-rollout.mjs verify packet.json source-commit');
  console.log(JSON.stringify(verifyOwnedArgoRollout(readJson(file), source)));
}
