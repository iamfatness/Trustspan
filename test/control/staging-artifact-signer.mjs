import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { approvalFor, digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { argoConfig, readArgoApplication } from '../../src/release-argo.mjs';
import { observeAdmission, signArtifactManifest } from '../../src/release-artifacts.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { approvalRequest, gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { createArtifactWorkflowVerifier } from '../../src/trust-artifact-runtime.mjs';
import { cbomReference } from '../../src/trust-cbom.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflow = 'artifact-checkout';
const name = 'staging-artifact-deployment';
const owner = 'artifact-checkout-support';
const ledger = { source: 'checkout-ledger', assertion: 'order-recorded', provenance: 'application' };
const observer = 'checkout-gateway';
const runtimeSource = 'checkout-artifact-runtime';
const endpoint = new URL('https://localhost:28807/checkout');
const stages = ['predecessor', 'successor'];
const material = { predecessor: 'Checkout acknowledged with the predecessor artifact', successor: 'Checkout acknowledged with the successor artifact' };
const retiredBytes = 'Checkout artifact signed by a retired fixture publisher';
const retiredCommit = 'd'.repeat(40);
const iso = () => new Date().toISOString();
const json = path => JSON.parse(readFileSync(path, 'utf8'));
const signed = (document, kind, keys) => openSignedEnvelope(document, kind, keys).payload;
const query = artifactSignerSha256 => ({ scope: 'target', direction: 'consumers', action: 'revoke', artifactSignerSha256 });

function prepare(directory, namespace, issuerState) {
  const put = (file, content) => writeFileSync(join(directory, file), content, { mode: 0o600 });
  const key = name => {
    const pair = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' } });
    put(name + '.key', pair.privateKey);
    return pair.publicKey;
  };
  const coordinatorKey = key('coordinator-signing');
  const observationKey = key('observer');
  const applicationKey = key('application');
  const runtimeVerifierKey = key('runtime-verifier');
  const runtimeTelemetryKey = key('runtime-telemetry');
  const approverKey = key('approver');
  const argo = argoConfig({ context: 'installed-artifact', namespace: 'argocd', project: 'artifact-staging',
    application: workflow, repoURL: 'http://git-fixture.trustspan-infra.svc:8080/repo.git', path: 'checkout', destinationNamespace: namespace });
  const manifest = { schemaVersion: 1, targetId: workflow, environment: 'staging',
    topology: 'operator-runner', profile: 'gateway-tls', policySha256: hash('Installed artifact release policy') };
  const verification = { manifest, mode: 'deploy', coordinatorKey, deploymentBinding: hash(argo),
    artifactPolicy: { allowedKeys: stages.map(key), retiredKeys: [key('retired')], verifierKey: key('admission'), deploymentKey: key('deployment') },
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
      maxObservationAgeSeconds: 300, maxApprovalAgeSeconds: 300,
      evidenceKeys: [observationKey, applicationKey, runtimeVerifierKey, runtimeTelemetryKey], approvalKeys: [approverKey] } };
  const { oidc } = json(join(issuerState, 'config.json'));
  const principals = ['operator', 'approver', 'reviewer', 'collector'].map(role => {
    const subject = role === 'approver' ? 'fixture-artifact-approver' : 'fixture-' + role;
    put(role + '.token', readFileSync(join(issuerState, subject + '.token')));
    return { id: role, subject, role, targets: [workflow], approvalKeyId: role === 'approver' ? evidenceKeyId(approverKey) : null };
  });
  put('verification.json', JSON.stringify(verification));
  put('config.json', JSON.stringify({ schemaVersion: 1, principals, oidc, targets: [{
    verification, coordinatorKeyPath: '/etc/trustspan/config/coordinator-signing.key', argo,
  }] }));
  for (const stage of stages) put(stage + '.bin', material[stage]);
  put('retired.bin', retiredBytes);
}

async function capture(directory, revision, context) {
  const read = filename => readFileSync(join(directory, filename), 'utf8');
  const { verification, argo } = json(join(directory, 'config.json')).targets[0];
  const scope = verificationScope(verification);
  const issued = Object.fromEntries(['bootstrap', ...stages].map(stage => [stage, read(stage + '.git').trim()]));
  const fingerprints = verification.artifactPolicy.allowedKeys.map(evidenceKeyId);
  const namespace = argo.destinationNamespace;
  const runKube = (args, input, encoding = 'utf8') => execFileSync('kubectl', ['--context', context, '--namespace', namespace, ...args],
    { encoding, timeout: 110_000, input, env: process.env, stdio: ['pipe', 'pipe', 'pipe'] });
  const execPod = (deployment, container, command, input, encoding) => runKube(['exec', ...(input ? ['-i'] : []),
    'deployment/' + deployment, '-c', container, '--', ...command], input, encoding);
  const tokens = Object.fromEntries(['operator', 'approver', 'reviewer', 'collector'].map(role => [role, read(role + '.token')]));
  async function api(role, path, body) {
    const options = { redirect: 'error',
      headers: { authorization: 'Bearer ' + tokens[role], connection: 'close',
        ...(body && { 'content-type': 'application/json', 'idempotency-key': hash(nonce()) }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }) };
    const retryable = !body || path.startsWith('/releases') || path.endsWith('/graph-impact') || path.endsWith('/transitions');
    for (let attempt = 0; ; attempt++) {
      try {
        const response = await fetch('https://localhost:28806/api/v1' + path, { ...options, signal: AbortSignal.timeout(8000) });
        const data = await response.json();
        assert.equal(response.status, 200, data.error ?? path);
        return data;
      } catch (error) {
        if (!retryable || attempt >= 2 || !['UND_ERR_SOCKET', 'ECONNRESET'].includes(error.cause?.code)) {
          throw new Error('Installed coordinator request failed at ' + path, { cause: error });
        }
        await delay(250);
      }
    }
  }
  const base = '/trust-workflows/' + workflow + '/' + workflow;
  const getHealth = () => api('reviewer', base + '/health-export');
  const getCbom = () => api('reviewer', '/trust-settings/' + workflow + '/cbom?format=evidence&workflow=' + workflow);
  const lookup = async fingerprint => (await api('reviewer', '/trust-settings/' + workflow + '/graph-impact', query(fingerprint))).evidence;
  const { path } = json(join(directory, 'workflow.json'));
  const observerKey = read('observer.key');
  const applicationKey = read('application.key');
  const decisionKey = read('runtime-verifier.key');
  const telemetryKey = read('runtime-telemetry.key');
  const decision = { profile: 'artifact-signature', source: 'checkout-artifact-verifier', action: 'serve-order', signer: evidenceKeyId(decisionKey),
    issuerSha256: null, audienceSha256: null, retiredCredentialSha256: evidenceKeyId(verification.artifactPolicy.retiredKeys[0]) };
  const policy = hash('Installed artifact checkout workflow policy');
  const session = await api('reviewer', '/session/evidence?target=' + workflow);
  const { snapshotHash } = await api('reviewer', '/trust-workflows/' + workflow);
  const enrollment = await api('operator', base + '/confirm', { snapshot: snapshotHash, requiredPaths: [path], maxAgeSeconds: 180,
    successCriterion: 'Record the test order and return the installed artifact response',
    vantages: { [path]: [{ id: observer, signer: evidenceKeyId(observerKey),
      endpoint: { ...httpsProbeAuthority(endpoint), requestTargetSha256: digest(endpoint.pathname) } }] },
    outcomes: { [path]: { ...ledger, signer: evidenceKeyId(applicationKey) } }, decisions: { [path]: decision },
    telemetry: [{ source: runtimeSource, path, vantage: observer, profile: 'artifact', signer: evidenceKeyId(telemetryKey),
      heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 0, allowedAlgorithms: ['ed25519'], maxLifetimeSeconds: null }] });
  const { version } = enrollment;
  const binding = { targetSha256: scope.selected.targetSha256, workflow, version, policy, path, lane: 'live', vantage: observer };
  await api('operator', base + '/monitor', { version, policy });
  const verifyMountedArtifact = createArtifactWorkflowVerifier(scope, { ...binding, source: decision.source, action: decision.action },
    { decisionKey, telemetryKey, telemetrySource: runtimeSource });
  const retiredFile = join(directory, 'retired.bin');
  const retiredManifest = await signArtifactManifest(retiredFile, retiredCommit, 'retired-fixture', read('retired.key'));
  const retirement = {};
  async function checkRetirement(filename, operationSha256) {
    const control = await verifyMountedArtifact({ filename, manifest: retiredManifest, commit: retiredCommit,
      operationSha256, purpose: 'retirement' });
    assert.equal(control.authorized, false);
    await api('operator', base + '/verifier', control.evidence);
  }

  function measure(phase, stage, deployment) {
    const order = hash(nonce());
    const readPort = port => execPod(deployment, 'checkout', ['curl', '--silent', '--show-error', '--fail', '--max-time', '6',
      '--cacert', '/ca/ca.pem', '-H', 'x-trustspan-operation: ' + order, 'https://localhost:' + port + '/checkout']);
    assert.equal(readPort(8443), material[stage], 'The client HTTPS route must return the expected artifact');
    assert.equal(readPort(9443), material[stage], 'The upstream HTTPS route must return the expected artifact');
    assert.equal(execPod(deployment, 'deployment-observer', ['cat', '/artifact/checkout.bin']), material[stage]);
    const challenge = nonce();
    const digest = hash(material[stage]);
    const checked = measurement({ schemaVersion: 1, challenge, targetSha256: binding.targetSha256, revision: digest,
      checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) },
    scope.selected, challenge, digest, iso(), revision, phase);
    return { challenge, observation: seal(checked, observerKey) };
  }

  async function admission(stage, git) {
    const file = join(directory, stage + '.bin');
    const manifest = await signArtifactManifest(file, git, stage, read(stage + '.key'));
    return observeAdmission(file, manifest, git, scope, read('admission.key'));
  }

  async function awaitApplication(releasePath) {
    const deadline = Date.now() + 110_000;
    while (Date.now() < deadline) {
      const state = await api('reviewer', releasePath);
      if (state.status === 'awaiting-observation') return;
      assert.equal(state.status, 'deploying', state.finding ?? 'The release stopped reconciling');
      await delay(1000);
    }
    assert.fail('Timed out waiting for the installed coordinator to reconcile the Argo CD release');
  }

  async function recordOrder(stage, git, capturePending) {
    const operationSha256 = hash(nonce());
    const snapshot = join(directory, 'runtime-observed.bin');
    writeFileSync(snapshot, execPod(workflow, 'deployment-observer', ['cat', '/artifact/checkout.bin'], undefined, 'buffer'), { mode: 0o600 });
    const manifest = await signArtifactManifest(join(directory, stage + '.bin'), git, stage, read(stage + '.key'));
    const runtime = await verifyMountedArtifact({ filename: snapshot, manifest, commit: git, operationSha256 });
    assert.equal(runtime.authorized, true, 'The runtime verifier must accept the actual mounted bytes');
    await api('operator', base + '/verifier', runtime.evidence);
    await api('collector', base + '/telemetry', runtime.telemetry);
    const port = spawn('kubectl', ['--context', context, '--namespace', namespace, 'port-forward', '--address', '127.0.0.1',
      'deployment/' + workflow, '28807:8443'], { stdio: ['ignore', 'pipe', 'inherit'] });
    const closed = once(port, 'exit');
    try {
      const [message] = await Promise.race([once(port.stdout, 'data', { signal: AbortSignal.timeout(10000) }),
        closed.then(() => assert.fail('The checkout port-forward stopped before the probe'))]);
      assert.match(String(message), /Forwarding from 127\.0\.0\.1:28807/);
      const check = await runTrustProbe({ ...binding, operationSha256, url: endpoint.href, bindEndpoint: true,
        caFile: join(directory, 'ca.pem'), signingKeyFile: join(directory, 'observer.key'), expectedStatus: 200,
        expectedBodySha256: digest(material[stage]), disallowedIdentities: [] });
      assert.equal(signed(check, 'workflow-check', scope.trust.evidenceKeys).operation, 'passed');
      await api('operator', base + '/check', check);
      const pending = await getHealth();
      if (capturePending) await capturePending();
      const orders = execPod(workflow, 'checkout', ['cat', '/ledger/orders']).trim().split('\n');
      const count = orders.filter(order => order === operationSha256).length;
      assert.equal(count, 1, 'The application ledger must record the exact order once');
      await api('operator', base + '/outcome', signWorkflowOutcome({ ...binding, ...ledger, operationSha256,
        eventSha256: hash({ operationSha256, artifactSha256: digest(material[stage]), count }), observedAt: iso(), result: 'passed' }, applicationKey));
      if (stage === 'successor') {
        retirement.missing = await getHealth();
        await checkRetirement(snapshot, operationSha256);
        retirement.mismatched = await getHealth();
      }
      await checkRetirement(retiredFile, operationSha256);
      return { pending, recovered: await getHealth() };
    } finally {
      port.kill();
      await closed;
    }
  }

  const receipts = {};
  const releases = {};
  const reports = {};
  const health = {};
  const runtimeCbom = {};
  let signatureTransition;
  for (const [index, stage] of stages.entries()) {
    const baseline = index === 0 ? 'bootstrap' : 'predecessor';
    const previousAsset = 'predecessor';
    const proposal = { baseline: measure('baseline', previousAsset, workflow).observation,
      candidate: measure('promotion', stage, index === 0 ? workflow : 'artifact-preview').observation,
      baselineGit: issued[baseline], candidateGit: issued[stage], expectedRevision: hash(material[stage]), sourceCommit: revision,
      artifacts: { workflow: { id: workflow, version, path }, candidate: await admission(stage, issued[stage]),
        recovery: await admission(previousAsset, issued[baseline]) } };
    const created = await api('operator', '/releases', { target: workflow, proposal });
    assert.equal(created.status, 'awaiting-approval');
    const releasePath = '/releases/' + created.releaseId;
    if (index === 0) reports.before = await lookup(fingerprints[index]);
    const approval = await api('approver', releasePath + '/approval-request');
    const approverKey = read('approver.key');
    await api('approver', releasePath + '/approve', {
      baselineApproval: seal(approvalFor(proposal.baseline, scope.selected, scope.trust, Date.now()), approverKey),
      approval: seal(approvalRequest(approval, iso()), approverKey),
    });
    assert.equal((await api('operator', releasePath + '/promote', {})).status, 'deploying');
    await awaitApplication(releasePath);
    process.stderr.write('Argo CD applied the ' + stage + ' revision\n');
    runKube(['rollout', 'status', 'deployment/' + workflow, '--timeout=90s']);
    if (index === 1) reports.awaitingBytes = await lookup(fingerprints[index]);
    const app = await readArgoApplication({ ...argo, context });
    const operationId = app.metadata.annotations['trustspan.iamfatness.us/operation'];
    assert.equal(app.status.operationState.phase, 'Succeeded');
    assert.equal(app.status.operationState.syncResult.revision, issued[stage]);
    const { items } = JSON.parse(runKube(['get', 'pods', '-l', 'app=' + workflow, '-o', 'json']));
    const [pod] = items.filter(item => !item.metadata.deletionTimestamp && item.status.conditions.some(condition =>
      condition.type === 'Ready' && condition.status === 'True'));
    assert.equal(pod.metadata.annotations['trustspan.iamfatness.us/artifact-stage'], stage);
    const { challenge, observation } = measure('deployment', stage, workflow);
    const request = { releaseId: created.releaseId, operationId, git: issued[stage], requestId: challenge };
    const artifactDeployment = JSON.parse(runKube(['exec', '-i', pod.metadata.name, '-c', 'deployment-observer', '--',
      'node', '/app/src/release-cli.mjs', 'observe-artifact', '--config', '/observer/verification.json',
      '--artifact', '/artifact/checkout.bin', '--request', '/dev/stdin', '--key', '/observer/deployment.key'], JSON.stringify(request)));
    assert.equal((await api('operator', releasePath + '/observe', { observation, artifactDeployment })).status, 'monitoring');
    if (index === 0) {
      reports.beforeRuntime = await lookup(fingerprints[index]);
      runtimeCbom.before = await getCbom();
    }
    const transition = stage === 'successor' ? await startTransitionWindow() : null;
    health[stage] = await recordOrder(stage, issued[stage], index === 1 && (async () => {
      reports.runtimePending = await lookup(fingerprints[index]);
      runtimeCbom.pending = await getCbom();
      await delay(Math.max(0, Date.parse(transition.query.to) - Date.now() + 1));
      const { evidence: report } = await api('reviewer', '/trust-settings/' + workflow + '/transitions', transition.query);
      signatureTransition = { approval: transition.approval, report, pending: await getHealth() };
    }));
    assert.equal((await api('operator', releasePath + '/complete', {})).status, 'verified');
    releases[stage] = await api('reviewer', releasePath + '/export');
    receipts[stage] = seal({ schemaVersion: 1, kind: name, sourceRevision: revision, targetSha256: binding.targetSha256,
      stage, git: issued[stage], releaseId: created.releaseId, operationId,
      appUidSha256: hash(app.metadata.uid), podUidSha256: hash(pod.metadata.uid),
      mountedReceiptSha256: hash(artifactDeployment), at: iso() }, observerKey);
    reports[stage] = await lookup(fingerprints[index]);
    process.stderr.write('Verified mounted bytes and checkout acknowledgment for the ' + stage + ' release\n');
  }
  reports.former = await lookup(fingerprints[0]);
  runtimeCbom.recovered = await getCbom();
  return { verification, session, releases, receipts, reports, health, retirement, runtimeCbom, signatureTransition };

  async function startTransitionWindow() {
    const { since } = signed(await getHealth(), 'workflow-health', [scope.coordinator]);
    const now = Date.now();
    const query = { workflow, purpose: 'artifact-signature', lane: 'live', policy, from: new Date(now).toISOString(),
      to: new Date(now + 15_000).toISOString(), selections: { legacy: [], successor: ['ed25519'], hybrid: [] }, includeReceipts: true };
    const approval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'owned-staging', workflow, version, policy,
      monitoringSince: since, from: query.from, to: query.to, selections: query.selections,
      criteria: { schemaVersion: 3, purpose: query.purpose, acceptedSelections: ['ed25519'], minimumAdoptionPercent: 100,
        minimumAttemptsPerCohort: 1, requireLatestAcceptedSelection: true, requireApplicationOutcome: true } },
    scope, read('approver.key'), now);
    return { query, approval };
  }
}

function verify(packet, revision, requirement) {
  const hasRetirement = Object.hasOwn(packet, 'retirement');
  const hasCbom = Object.hasOwn(packet, 'runtimeCbom');
  const hasTransition = Object.hasOwn(packet, 'signatureTransition');
  requireShape(packet, ['verification', 'session', 'releases', 'receipts', 'reports', 'health', ...(hasRetirement ? ['retirement'] : []),
    ...(hasCbom ? ['runtimeCbom'] : []), ...(hasTransition ? ['signatureTransition'] : [])]);
  if (requirement === '--require-runtime-signature-transition') assert.ok(hasTransition, 'Missing owned-staging artifact signature transition');
  if (hasTransition || requirement === '--require-runtime-cbom') assert.ok(hasCbom, 'Missing owned-staging runtime CBOM checkpoints');
  if (hasCbom || requirement === '--require-runtime-retirement') {
    assert.ok(hasRetirement, 'Missing owned-staging runtime retirement checkpoints');
  }
  const hasRuntime = Object.hasOwn(packet.reports, 'beforeRuntime');
  if (requirement || hasRetirement) assert.ok(hasRuntime, 'Missing owned-staging runtime artifact signer reports');
  requireShape(packet.reports, ['before', 'awaitingBytes', 'predecessor', 'successor', 'former',
    ...(hasRuntime ? ['beforeRuntime', 'runtimePending'] : [])]);
  for (const value of [packet.releases, packet.receipts, packet.health]) requireShape(value, stages);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild.sourceRevision, revision);
  const proofs = {};
  const states = {};
  const pendingStates = {};
  const readHealth = document => {
    const status = verifyTrustExport(document, 'workflow-health', scope);
    const value = signed(document, 'workflow-health', [scope.coordinator]);
    assert.deepEqual(value.coordinatorBuild, session.coordinatorBuild);
    assert.equal(value.workflow, workflow);
    return { ...value, status: status.status };
  };
  for (const stage of stages) {
    const journal = packet.releases[stage];
    const result = verifyReleaseExport(journal, scope);
    const events = journal.events.map(document => signed(document, 'release-event', [scope.coordinator]));
    assert.equal(result.status, 'verified');
    const { data: proposal } = events.find(event => event.action === 'propose');
    const applied = events.find(event => event.action === 'receipt');
    const { data: observed } = events.find(event => event.action === 'observe');
    assert.equal(proposal.sourceCommit, revision);
    assert.deepEqual(applied.data, { operationId: result.deployedArtifact.operationId, requestedGit: proposal.candidateGit,
      observedGit: proposal.candidateGit, outcome: 'applied' });
    assert.equal(result.deployedArtifact.sha256, digest(material[stage]));
    const receipt = signed(packet.receipts[stage], name, scope.trust.evidenceKeys);
    const { signer } = openSignedEnvelope(observed.artifactDeployment, 'artifact-deployment', [scope.artifactPolicy.deployer]);
    assert.equal(signer, evidenceKeyId(scope.artifactPolicy.deployer));
    assert.deepEqual([receipt.sourceRevision, receipt.targetSha256, receipt.stage, receipt.git, receipt.releaseId, receipt.operationId,
      receipt.mountedReceiptSha256], [revision, scope.selected.targetSha256, stage, proposal.candidateGit, result.releaseId,
      applied.data.operationId, hash(observed.artifactDeployment)]);
    for (const field of ['appUidSha256', 'podUidSha256']) assert.match(receipt[field], sha256);
    assert.ok(receipt.at >= result.deployedArtifact.observedAt);
    proofs[stage] = { result, receipt, appliedAt: applied.at };
    requireShape(packet.health[stage], ['pending', 'recovered']);
    const pending = readHealth(packet.health[stage].pending);
    const recovered = readHealth(packet.health[stage].recovered);
    for (const value of [pending, recovered]) {
      assert.equal(value.version, result.artifact.workflow.version);
      assert.equal(value.paths[0].path.id, result.artifact.workflow.path);
      assert.equal(value.paths[0].owner.id, owner);
    }
    const [unacknowledged] = pathChecks(pending.paths[0]);
    const [passed] = pathChecks(recovered.paths[0]);
    assert.equal(unacknowledged.trust, 'accepted');
    assert.equal(pending.status, 'unverified');
    assert.equal(unacknowledged.outcome.evidence, null);
    assert.equal(passed.operationSha256, unacknowledged.operationSha256);
    assert.equal(passed.outcome.status, 'passed');
    assert.equal(recovered.status, 'healthy');
    const outcome = signed(passed.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
    assert.equal(outcome.eventSha256, hash({ operationSha256: passed.operationSha256, artifactSha256: result.deployedArtifact.sha256, count: 1 }));
    states[stage] = recovered;
    pendingStates[stage] = pending;
    if (hasRuntime) {
      const decision = check => check.decisions.find(item => item.purpose === 'operation');
      for (const observed of [decision(unacknowledged), decision(passed)]) {
        assert.equal(observed.status, 'accepted');
        assert.ok(observed.receivedAt);
        assert.deepEqual([observed.decision.credentialSha256, observed.decision.artifactSha256, observed.decision.operationSha256],
          [result.artifact.candidate.signer, result.deployedArtifact.sha256, passed.operationSha256]);
      }
      assert.deepEqual(decision(unacknowledged).evidence, decision(passed).evidence);
    }
  }
  if (hasRetirement) {
    requireShape(packet.retirement, ['missing', 'mismatched']);
    assert.equal(scope.artifactPolicy.retired.length, 1);
    const retired = evidenceKeyId(scope.artifactPolicy.retired[0]);
    const path = proofs.successor.result.artifact.workflow.path;
    const [qualified] = pathChecks(states.successor.paths[0]);
    const controlStatuses = ['missing', 'unverified', 'rejected'];
    const snapshots = [readHealth(packet.retirement.missing), readHealth(packet.retirement.mismatched), states.successor];
    assert.ok(snapshots[0].at < snapshots[1].at && snapshots[1].at < snapshots[2].at);
    for (const [index, snapshot] of snapshots.entries()) {
      assert.equal(snapshot.requiredDecisions[path].retiredCredentialSha256, retired);
      assert.deepEqual([snapshot.policy, snapshot.since, snapshot.version, snapshot.paths[0].path.id],
        [states.successor.policy, states.successor.since, states.successor.version, path]);
      assert.equal(snapshot.status, index === 2 ? 'healthy' : 'unverified');
      const [check] = pathChecks(snapshot.paths[0]);
      assert.deepEqual([check.operationSha256, check.evidence, check.outcome, check.decisions[0]],
        [qualified.operationSha256, qualified.evidence, qualified.outcome, qualified.decisions[0]]);
      const control = check.decisions.find(item => item.purpose === 'retirement');
      assert.equal(control.status, controlStatuses[index]);
      if (index === 0) assert.equal(control.evidence, null);
      else {
        const acceptedRelease = proofs.successor.result.deployedArtifact.sha256;
        assert.deepEqual([control.decision.credentialSha256, control.decision.operationSha256, control.decision.reason, control.decision.artifactSha256],
          [retired, qualified.operationSha256, index === 1 ? 'challenge-inconclusive' : 'retired-credential',
            index === 1 ? acceptedRelease : digest(retiredBytes)]);
        assert.ok(control.receivedAt && control.receivedAt <= snapshot.at);
      }
    }
  }
  if (hasCbom) {
    requireShape(packet.runtimeCbom, ['before', 'pending', 'recovered']);
    const { deployedArtifact, artifact } = proofs.successor.result;
    const ref = (kind, value) => cbomReference(scope.selected.targetSha256, kind, value);
    const [qualified] = pathChecks(states.successor.paths[0]);
    for (const [label, outcome] of [['before', 'missing'], ['pending', 'missing'], ['recovered', 'passed']]) {
      const evidence = packet.runtimeCbom[label];
      const checkpoint = readHealth(evidence.health);
      const verified = verifyWorkflowCbomEvidence(evidence, scope, Date.now(), label === 'recovered' ? packet.releases.successor : undefined);
      assert.deepEqual([verified.workflow, verified.requiredPairs, verified.workflowHealthBound], [workflow, 1, true]);
      const [{ path, observer: vantage, supportGroup, artifactRuntime }] = verified.pairs;
      assert.deepEqual([path, vantage, supportGroup], [artifact.workflow.path, observer, owner]);
      assert.equal(artifactRuntime.coverage, label === 'before' ? 'unknown' : 'observed');
      assert.equal(artifactRuntime.algorithmCoverage, artifactRuntime.coverage);
      assert.equal(artifactRuntime.retirement, label === 'recovered' ? 'rejected' : 'unknown');
      if (label === 'before') {
        assert.equal(artifactRuntime.operation, undefined);
        continue;
      }
      const [check] = pathChecks(checkpoint.paths[0]);
      assert.equal(check.operationSha256, qualified.operationSha256);
      assert.deepEqual(check.decisions[0].evidence, qualified.decisions[0].evidence);
      assert.equal(check.outcome.status, outcome);
      assert.deepEqual([artifactRuntime.operation.artifactRef, artifactRuntime.operation.signerRef, artifactRuntime.operation.signatureAlgorithm],
        [ref('runtime-artifact', deployedArtifact.sha256), ref('runtime-artifact-signer', artifact.candidate.signer), 'Ed25519']);
      assert.equal(artifactRuntime.operation.receiptSha256, hash(check.decisions[0].evidence));
      if (label === 'recovered') {
        assert.equal(verified.artifactDeployment.artifactRef, ref('artifact', deployedArtifact.sha256));
        assert.equal(artifactRuntime.control.receiptSha256, hash(qualified.decisions[1].evidence));
        assert.deepEqual(check.outcome.evidence, qualified.outcome.evidence);
      }
    }
  }
  if (hasTransition) {
    const { approval, report, pending } = packet.signatureTransition;
    requireShape(packet.signatureTransition, ['approval', 'report', 'pending']);
    const pendingHealth = readHealth(pending);
    const transition = signed(report, 'trust-transition', [scope.coordinator]);
    assert.deepEqual(transition.coordinatorBuild, session.coordinatorBuild);
    assert.ok(transition.to <= transition.at && transition.at <= pendingHealth.at && pendingHealth.at < states.successor.at);
    assert.equal(pendingHealth.paths[0].owner.id, owner);
    const [unacknowledged] = pathChecks(pendingHealth.paths[0]);
    const [acknowledged] = pathChecks(states.successor.paths[0]);
    assert.deepEqual([unacknowledged.operationSha256, unacknowledged.evidence, unacknowledged.decisions[0]],
      [acknowledged.operationSha256, acknowledged.evidence, acknowledged.decisions[0]]);
    assert.equal(unacknowledged.outcome.evidence, null);
    assert.ok(acknowledged.outcome.receivedAt > transition.to);
    assert.equal(transition.cohorts.length, 1);
    const [cohort] = transition.cohorts;
    assert.deepEqual([cohort.path, cohort.vantage, cohort.samples.length], [proofs.successor.result.artifact.workflow.path, observer, 1]);
    const [sample] = cohort.samples;
    assert.deepEqual([sample.selection, sample.result, sample.observationSha256, sample.verifierSha256],
      ['ed25519', 'succeeded', hash(acknowledged.evidence), hash(acknowledged.decisions[0].evidence)]);
    for (const [health, status, application] of [[pending, 'hold', 'unverified'], [packet.health.successor.recovered, 'meets-criteria', 'passed']]) {
      const review = verifyApprovedTransitionCoverage(report, health, approval, scope);
      assert.equal(review.approval.evidenceClass, 'owned-staging');
      assert.equal(review.verifierReceiptsVerified, 1);
      assert.equal(review.readiness.status, status);
      assert.equal(review.readiness.aggregate.adoptionPercent, 100);
      assert.deepEqual(review.readiness.cohorts.map(row => [row.latestAccepted, row.applicationOutcome]), [[true, application]]);
    }
    const historical = verifyApprovedTransitionCoverage(report, packet.health.successor.recovered, approval, scope,
      Date.now(), { assessAtWindowEnd: true });
    assert.equal(historical.readiness.status, 'hold');
  }
  assert.equal(proofs.predecessor.receipt.appUidSha256, proofs.successor.receipt.appUidSha256);
  assert.notEqual(proofs.predecessor.receipt.podUidSha256, proofs.successor.receipt.podUidSha256);
  assert.notEqual(proofs.predecessor.result.artifact.candidate.signer, proofs.successor.result.artifact.candidate.signer);

  for (const [label, stage, match, hasDeployment] of [
    ['before', 'predecessor', false, false], ['predecessor', 'predecessor', true, true],
    ['awaitingBytes', 'successor', false, false], ['successor', 'successor', true, true], ['former', 'predecessor', false, true],
    ...(hasRuntime ? [['beforeRuntime', 'predecessor', true, true], ['runtimePending', 'successor', true, true]] : []),
  ]) {
    const document = packet.reports[label];
    const result = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    const payload = signed(document, 'trust-target-graph-impact', [scope.coordinator]);
    const { result: release, receipt, appliedAt } = proofs[stage];
    assert.deepEqual(payload.input, query(release.artifact.candidate.signer));
    assert.deepEqual(result.coordinatorBuild, session.coordinatorBuild);
    assert.deepEqual([result.scanned, result.matched, result.truncated, result.coverageProtocol],
      [1, Number(match), false, 'installed-artifact-signer']);
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.equal(graph.workflow, workflow);
    const early = ['beforeRuntime', 'runtimePending'].includes(label);
    assert.deepEqual(result.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
      match ? [[workflow, owner, label === 'beforeRuntime' ? 'potential' : 'confirmed']] : []);
    const gaps = result.coverageWorkflows.flatMap(item => item.gaps);
    const installedGaps = gaps.filter(gap => gap.source !== 'Artifact runtime verifier');
    if (hasDeployment) {
      const expected = label === 'former' ? proofs.successor : { result: release, receipt };
      assert.ok(result.at >= (early ? expected.result.deployedArtifact.observedAt : expected.receipt.at));
      assert.deepEqual(installedGaps, []);
      const [reference] = graph.artifactSignerLookup.receipts;
      const witness = verifyReleaseExport(graph.documents[reference], scope);
      assert.equal(witness.releaseId, expected.result.releaseId);
      assert.deepEqual(witness.deployedArtifact, expected.result.deployedArtifact);
      const actual = signed(graph.documents[graph.artifactSignerLookup.healthSha256], 'workflow-health', [scope.coordinator]);
      assert.equal(actual.at, result.at);
      if (label !== 'beforeRuntime') {
        const checkpoint = label === 'runtimePending' ? pendingStates[stage] : label === 'former' ? states.successor : states[stage];
        assert.deepEqual(pathChecks(actual.paths[0])[0].outcome.evidence, pathChecks(checkpoint.paths[0])[0].outcome.evidence);
      }
    } else {
      assert.ok(result.at < release.deployedArtifact.observedAt);
      if (label === 'awaitingBytes') assert.ok(result.at >= appliedAt);
      assert.deepEqual(graph.artifactSignerLookup.receipts, []);
      assert.deepEqual(installedGaps.map(gap => [gap.path, gap.owner.id, gap.reason]),
        [[release.artifact.workflow.path, owner, 'No current signed installed-artifact evidence']]);
    }
    if (hasRuntime) {
      const [runtime] = result.artifactRuntimeSigners.find(item => item.workflow === workflow).bindings;
      const expected = ['before', 'beforeRuntime'].includes(label) ? 'unknown' : match ? 'matched' : 'different-key';
      assert.deepEqual([runtime.path, runtime.vantage, runtime.owner.id, runtime.accepted],
        [release.artifact.workflow.path, observer, owner, expected]);
      assert.deepEqual(gaps.filter(gap => gap.source === 'Artifact runtime verifier').map(gap => gap.reason),
        expected === 'unknown' ? ['No current accepted runtime artifact signing decision'] : []);
      if (expected === 'matched') {
        assert.equal(runtime.artifactSha256, release.deployedArtifact.sha256);
        assert.equal(runtime.attempt.status, 'accepted');
        const checkpoint = label === 'runtimePending' ? pendingStates[stage] : states[stage];
        const [check] = pathChecks(checkpoint.paths[0]);
        assert.equal(runtime.attempt.operationSha256, check.operationSha256);
        assert.equal(runtime.applicationOutcome.status, label === 'runtimePending' ? 'missing' : 'passed');
        assert.equal(runtime.applicationOutcome.evidenceSha256, check.outcome.evidence ? hash(check.outcome.evidence) : null);
      }
    }
  }
  return { evidenceClass: 'owned-staging', sourceRevision: revision, workflow, argoDeploymentsVerified: 2,
    mountedBytesVerified: true, heldWithoutByteObservation: true, sameOrderRecoveryVerified: true, supersededSignerExcluded: true,
    ...(hasRuntime && { runtimeSignerLookupVerified: true }), ...(hasRetirement && { runtimeRetirementVerified: true }),
    ...(hasCbom && { runtimeArtifactCbomVerified: true }), ...(hasTransition && { artifactSignatureTransitionVerified: true }) };
}

const [mode, file, revision, context] = process.argv.slice(2);
assert.ok(file && ['prepare', 'capture', 'verify'].includes(mode));
if (mode === 'prepare') {
  prepare(file, revision, context);
} else {
  assert.match(revision, gitCommit);
  const packet = mode === 'capture' ? await capture(file, revision, context) : json(file);
  assert.ok(mode === 'capture' ? context : !context ||
    ['--require-runtime-signer-lookup', '--require-runtime-retirement', '--require-runtime-cbom', '--require-runtime-signature-transition'].includes(context));
  const result = verify(packet, revision, mode === 'capture' ? '--require-runtime-signature-transition' : context);
  console.log(JSON.stringify(mode === 'capture' ? packet : result));
}
