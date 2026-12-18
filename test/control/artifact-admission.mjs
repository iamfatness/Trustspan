import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { argoConfig, argoStep } from '../../src/release-argo.mjs';
import { digestArtifact, observeAdmission, observeDeployedArtifact, signArtifactManifest } from '../../src/release-artifacts.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { ReleaseStore } from '../../src/release-store.mjs';
import { captureWorkflowCbom, inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { createArtifactWorkflowVerifier } from '../../src/trust-artifact-runtime.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { TrustGraph } from '../../src/trust-graph.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { TrustRollouts } from '../../src/trust-rollouts.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { approveTransitionCriteria } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const root = mkdtempSync(join(tmpdir(), 'trustspan-artifact-'));
const put = (name, contents) => {
  const path = join(root, name);
  writeFileSync(path, typeof contents === 'string' ? contents : JSON.stringify(contents));
  return path;
};
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const publisher = key();
const successorPublisher = key();
const retired = key();
const verifier = key();
const workflowVerifier = key();
const artifactTelemetryKey = key();
const settlementLedger = key();
const deployer = key();
const coordinator = key();
const observer = key();
const runtime = key();
const issuingSource = key();
const distributionSource = key();
const reviewer = key();
const manifest = { schemaVersion: 1, targetId: 'artifact-stage', environment: 'stage', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('checkout-artifact') };
const demo = argoConfig({ context: 'artifact-fixture', namespace: 'argocd', application: 'checkout', project: 'trustspan',
  repoURL: 'https://git.fixture.invalid/checkout', path: 'deploy', destinationNamespace: 'checkout' });
const config = { manifest, mode: 'deploy', deploymentBinding: hash(demo), coordinatorKey: coordinator.publicKey,
  artifactPolicy: { allowedKeys: [publisher.publicKey, successorPublisher.publicKey], retiredKeys: [retired.publicKey], verifierKey: verifier.publicKey,
    deploymentKey: deployer.publicKey }, trust: { schemaVersion: 1, environment: manifest.environment,
    targetSha256: target(manifest).targetSha256, evidenceKeys: [observer.publicKey, issuingSource.publicKey, distributionSource.publicKey, runtime.publicKey, workflowVerifier.publicKey, artifactTelemetryKey.publicKey, settlementLedger.publicKey],
    approvalKeys: [reviewer.publicKey],
    maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 90 } };
const scope = verificationScope(config);
const targets = new Map([[manifest.targetId, { ...scope, privateKey: coordinator.privateKey }]]);
const baselineGit = 'a'.repeat(40);
const candidateGit = 'b'.repeat(40);
const deniedGit = 'c'.repeat(40);
const baselineRevision = hash('baseline config');
const candidateRevision = hash('candidate config');
const source = process.env.GITHUB_SHA ?? 'd'.repeat(40);
const policy = hash('checkout-policy');
const targetId = manifest.targetId;
const filename = join(root, 'state.sqlite');
const database = new ReleaseStore(filename, targets);
const trust = new TrustOperations(database.db, targets, undefined, database);
const rollouts = new TrustRollouts(database, trust);
database.checkWorkflowPromotion = (...args) => rollouts.assertPromotion(...args);
database.checkArtifactWorkflow = (...args) => trust.assertArtifactWorkflow(...args);
const principal = { id: 'operator', targets: [targetId] };
const submit = (action, data, id = null, actor = 'operator', now = Date.now()) => database.append({ id, target: targetId,
  actor, action, data, now, idempotency: hash(nonce()) });
const observe = (phase, revision) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, challenge, targetSha256: scope.selected.targetSha256, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, scope.selected, challenge, revision, new Date().toISOString(), source, phase), observer.privateKey);
};
const owner = { id: 'checkout', name: 'Checkout operations' };
const entry = { id: 'checkout-api', name: 'Checkout API', ci: { id: 'checkout-ci', owner, support: owner } };
const from = { id: 'entry:checkout', name: 'Checkout customer' };
const path = { id: hash({ from: from.id, to: entry.id }), from, to: entry, sources: ['configured-entry'] };
const snapshot = trust.discover(targetId, { workflows: [{ id: 'checkout', name: 'Checkout', entry, edges: [path] }], services: [entry], unmatched: [] });
const consumers = ['checkout-process', 'partner-bundle'].map((id, index) => ({ id, path: path.id, vantage: null,
  store: 'static-bundle', refresh: index ? 'manual' : 'automatic', issuer: evidenceKeyId(issuingSource.publicKey),
  distribution: evidenceKeyId(distributionSource.publicKey), runtime: evidenceKeyId(runtime.publicKey) }));
const artifactDecision = { profile: 'artifact-signature', action: 'settle-order', source: 'checkout-artifact-verifier',
  signer: evidenceKeyId(workflowVerifier.publicKey), issuerSha256: null, audienceSha256: null, retiredCredentialSha256: null };
const workflow = trust.confirm(targetId, 'checkout', principal.id, { snapshot: hash(snapshot), requiredPaths: [path.id], maxAgeSeconds: 60,
  successCriterion: 'Checkout returns the expected settled-order response', consumers, decisions: { [path.id]: artifactDecision } });
trust.monitor(targetId, workflow.id, principal.id, { version: workflow.version, policy });
const graph = new TrustGraph(trust, { map: () => ({ workflows: trust.snapshot(targetId).workflows }) }, database);
const signerLookup = artifactSignerSha256 => ({ scope: 'target', direction: 'consumers', action: 'revoke', artifactSignerSha256 });
const lookupSigner = (signer, at = Date.now()) => graph.report(targetId, null, signerLookup(evidenceKeyId(signer.publicKey)), at).evidence;
const lookupAlgorithm = (algorithm, at) => graph.report(targetId, null, {
  scope: 'target', direction: 'consumers', action: 'change-policy', algorithmRef: 'artifact-signature:' + algorithm,
}, at).evidence;
function impact(now, kind, ref, confidence = 'confirmed') {
  const view = graph.view(targetId, workflow.id, now);
  const subject = view.nodes.find(node => node.kind === kind && node.ref === ref);
  const report = graph.report(targetId, workflow.id, { revision: view.revision, subject: subject.id, direction: 'consumers', action: 'rotate' }, now);
  const reviewed = verifyTrustExport(report.evidence, 'trust-graph-impact', scope, new Map(), now);
  assert.equal(reviewed.rootAffected, true);
  const consumer = report.matches.find(({ node }) => node.ref === entry.id);
  assert.deepEqual(consumer.owner, owner);
  assert.equal(consumer.confidence, confidence);
  assert.equal(consumer.route.length, 2);
  return report.evidence;
}
const binding = { id: workflow.id, version: workflow.version, path: path.id };
const baselineFile = put('baseline.bin', 'Order approved, baseline');
const candidateFile = put('candidate.bin', 'Order approved, successor');
const retiredFile = put('retired.bin', 'Order approved, retired signature');
const deploymentFile = put('mounted.bin', readFileSync(baselineFile, 'utf8'));
const loaded = new Map(consumers.map(rule => [rule.id, readFileSync(baselineFile)]));
const configPath = put('verification.json', config);
const observerPath = put('probe.pem', observer.privateKey);
const reviewerPath = put('reviewer.pem', reviewer.privateKey);
const verifierPath = put('verifier.pem', verifier.privateKey);
const deployerPath = put('deployer.pem', deployer.privateKey);
const cli = (command, pairs, expected = 0) => {
  const args = Object.entries({ config: configPath, ...pairs }).flatMap(([name, value]) => ['--' + name, value]);
  const result = spawnSync(process.execPath, ['src/release-cli.mjs', command, ...args], { encoding: 'utf8' });
  assert.equal(result.status, expected, result.stderr);
  return JSON.parse(result.stdout);
};
let server;
let retiredServer;
const settlementRoutes = new Map();

try {
  const cert = join(root, 'fixture.pem');
  const certKey = join(root, 'fixture.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', certKey, '-out', cert], { stdio: 'ignore' });
  server = createServer({ cert: readFileSync(cert), key: readFileSync(certKey) }, async (req, res) => {
    const settle = settlementRoutes.get(req.url);
    if (settle) {
      try {
        if (await settle()) return res.writeHead(200).end('Settlement recorded');
        return res.writeHead(403).end('Settlement rejected');
      } catch {
        return res.writeHead(500).end('Settlement verifier unavailable');
      }
    }
    const entry = loaded.get(req.url.slice(1));
    res.end(entry ?? readFileSync(req.url === '/rehearse' ? candidateFile : deploymentFile));
  });
  server.listen(0, 'localhost');
  await once(server, 'listening');
  const retiredCert = join(root, 'retired-fixture.pem');
  const retiredKey = join(root, 'retired-fixture.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', retiredKey, '-out', retiredCert], { stdio: 'ignore' });
  const retiredIdentity = digest(new X509Certificate(readFileSync(retiredCert)).raw);
  retiredServer = createServer({ cert: readFileSync(retiredCert), key: readFileSync(retiredKey) });
  retiredServer.listen(0, 'localhost');
  await once(retiredServer, 'listening');
  const evidence = async (lane, endpoint, { denied = false, artifactSha256, artifactManifest } = {}) => {
    const operationSha256 = hash(nonce());
    const location = { workflow: workflow.id, version: workflow.version, path: path.id, targetSha256: scope.selected.targetSha256,
      lane, policy };
    const document = await runTrustProbe({ ...location, operationSha256, url: `https://localhost:${server.address().port}/${endpoint}`,
      caFile: cert, signingKeyFile: observerPath, expectedStatus: 200, expectedBodySha256: await digestArtifact(candidateFile),
      disallowedIdentities: [retiredIdentity],
      retiredChallenge: { url: `https://localhost:${retiredServer.address().port}/`, identitySha256: retiredIdentity } });
    const { source, profile, action, issuerSha256, audienceSha256 } = artifactDecision;
    const filename = endpoint === 'rehearse' ? candidateFile : deploymentFile;
    const decision = artifactManifest
      ? (await createArtifactWorkflowVerifier(scope, { ...location, source, action }, {
        decisionKey: workflowVerifier.privateKey, telemetrySource: 'artifact-fixture', telemetryKey: artifactTelemetryKey.privateKey,
      })({ filename, manifest: artifactManifest, commit: candidateGit, operationSha256 })).evidence
      : signDecision({ ...location, operationSha256, source, profile, action, issuerSha256, audienceSha256,
        artifactSha256: artifactSha256 ?? await digestArtifact(filename), observedAt: new Date().toISOString(),
        eventSha256: hash(operationSha256), purpose: 'operation', credentialSha256: hash('checkout runtime artifact signature'),
        result: denied ? 'denied' : 'accepted', reason: denied ? 'policy-denied' : 'authorized' }, workflowVerifier.privateKey);
    trust.observeDecision(targetId, workflow.id, decision);
    return trust.observe(targetId, workflow.id, document);
  };

  const historicManifest = await signArtifactManifest(baselineFile, baselineGit, 'fixture-build', publisher.privateKey);
  const retiredManifest = put('retired-manifest.json', await signArtifactManifest(retiredFile, deniedGit, 'retired-build', retired.privateKey));
  const badAdmission = cli('admit-artifact', { artifact: retiredFile, manifest: retiredManifest, git: deniedGit, key: verifierPath }, 1);
  const candidateManifest = cli('sign-artifact', { artifact: candidateFile, git: candidateGit,
    publisher: 'fixture-successor', key: put('publisher.pem', successorPublisher.privateKey) });
  const successorDigest = await digestArtifact(candidateFile);
  function consumerStage(rule, lane, stage, digest, key, at = new Date().toISOString()) {
    return signConsumerEvidence({ targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version, path: rule.path,
      policy, lane, consumer: rule.id, vantage: null, stage, digest, stateAt: digest ? at : null, observedAt: at, validUntil: null }, key.privateKey);
  }
  const capture = (rule, lane, stage, digest, key) => trust.observeConsumer(targetId, workflow.id, consumerStage(rule, lane, stage, digest, key));
  function publishStages(lane, distributed) {
    for (const rule of consumers) {
      capture(rule, lane, 'issued', successorDigest, issuingSource);
      capture(rule, lane, 'distributed', distributed, distributionSource);
    }
  }
  async function captureRuntime(rule, lane) {
    capture(rule, lane, 'loaded', digest(loaded.get(rule.id)), runtime);
    const observed = await runTrustProbe({ workflow: workflow.id, version: workflow.version, path: path.id,
      targetSha256: scope.selected.targetSha256, url: `https://localhost:${server.address().port}/${rule.id}`, caFile: cert,
      signingKeyFile: observerPath, expectedStatus: 200, expectedBodySha256: digest(loaded.get(rule.id)), disallowedIdentities: [], lane, policy });
    assert.equal(openSignedEnvelope(observed, 'workflow-check', scope.trust.evidenceKeys).payload.operation, 'passed');
    capture(rule, lane, 'exercised', digest(loaded.get(rule.id)), runtime);
  }
  const buildProposal = async (commit, admission, workflowBinding = binding) => ({
    baseline: observe('baseline', baselineRevision), candidate: observe('promotion', candidateRevision),
    baselineGit, candidateGit: commit, expectedRevision: candidateRevision, sourceCommit: source,
    artifacts: { workflow: workflowBinding, candidate: admission,
      recovery: await observeAdmission(baselineFile, historicManifest, baselineGit, scope, verifier.privateKey) },
  });
  const badProposal = await buildProposal(deniedGit, badAdmission);
  const contradicted = openSignedEnvelope(badAdmission, 'artifact-admission', [scope.artifactPolicy.verifier]).payload;
  const falseAdmission = seal({ ...contradicted, status: 'accepted', reason: 'accepted' }, verifier.privateKey);
  assert.throws(() => submit('propose', { ...badProposal, artifacts: { ...badProposal.artifacts, candidate: falseAdmission } }), /contradicts/);
  const denied = submit('propose', badProposal);
  assert.equal(denied.status, 'blocked');
  assert.equal(denied.artifact.candidate.reason, 'retired-signer');
  assert.equal(denied.artifact.workflow.id, workflow.id);
  assert.equal(denied.artifact.candidate.sha256, await digestArtifact(retiredFile));
  assert.throws(() => submit('promote', {}, denied.releaseId), /cannot start/);
  assert.deepEqual(database.pending(), []);
  assert.equal(await digestArtifact(deploymentFile), await digestArtifact(baselineFile));
  const blockedExport = database.export(denied.releaseId);
  assert.equal(verifyReleaseExport(blockedExport, scope).artifact.candidate.reason, 'retired-signer');
  await assert.rejects(async () => submit('propose', await buildProposal(deniedGit, badAdmission, { ...binding, path: hash('other') })), /outside/);

  function admitCandidate() {
    return observeAdmission(candidateFile, candidateManifest, candidateGit, scope, verifier.privateKey);
  }
  async function approveCandidate() {
    const proposal = await buildProposal(candidateGit, await admitCandidate());
    const created = submit('propose', proposal);
    const id = created.releaseId;
    const approval = cli('sign-approval', { request: put('request.json', { releaseId: id, targetSha256: scope.selected.targetSha256,
      proposalSha256: created.proposalSha256, proposal }), key: reviewerPath });
    assert.equal(submit('approve', approval, id, 'reviewer').status, 'approved');
    return id;
  }
  function apply(id, mountedFile, beforeGit) {
    const state = database.pending().find(item => item.releaseId === id);
    database.assertDispatch(state);
    const app = { metadata: { name: demo.application, namespace: demo.namespace, resourceVersion: '1' }, spec: {
      project: demo.project, destination: { namespace: demo.destinationNamespace, server: 'https://kubernetes.default.svc' },
      source: { repoURL: demo.repoURL, path: demo.path, targetRevision: beforeGit },
    }, status: { sync: { status: 'Synced', revision: beforeGit } } };
    const { patch } = argoStep(app, demo, state.intent);
    const operation = patch.find(change => change.path === '/operation').value;
    copyFileSync(mountedFile, deploymentFile);
    app.metadata.annotations = { 'trustspan.iamfatness.us/operation': state.intent.operationId };
    app.spec.source.targetRevision = state.intent.git;
    app.status.operationState = { operation, phase: 'Succeeded', syncResult: { revision: state.intent.git } };
    const { receipt } = argoStep(app, demo, state.intent);
    submit('receipt', receipt, id, 'deployment-worker');
    return { releaseId: id, operationId: state.intent.operationId, git: state.intent.git };
  }
  function mountedObservation(operation, phase, revision) {
    const observation = observe(phase, revision);
    const { payload } = openSignedEnvelope(observation, 'observation', scope.trust.evidenceKeys);
    return { observation, artifactDeployment: cli('observe-artifact', { artifact: deploymentFile,
      request: put('operation.json', { ...operation, requestId: payload.requestId }), key: deployerPath }) };
  }

  const mismatchId = await approveCandidate();
  submit('promote', {}, mismatchId);
  const wrong = apply(mismatchId, retiredFile, baselineGit);
  const mismatch = submit('observe', mountedObservation(wrong, 'deployment', candidateRevision), mismatchId);
  assert.equal(mismatch.status, 'rollback-required');
  assert.equal(mismatch.finding, 'deployed-artifact-mismatch');
  const mismatchSignerImpact = lookupSigner(retired);
  const mismatchGraph = graph.view(targetId, workflow.id);
  assert.ok(mismatchGraph.gaps.some(gap => gap.source === mismatchId && gap.reason.includes('signing evidence')));
  assert.ok(!mismatchGraph.nodes.some(node => node.ref === evidenceKeyId(retired.publicKey)));
  assert.ok(!mismatchGraph.edges.some(edge => edge.sources.some(item => item.kind === 'artifact-deployment')));
  assert.throws(() => submit('complete', {}, mismatchId), /verified live/);
  await assert.rejects(async () => submit('rollback', { artifactAdmission: await observeAdmission(candidateFile, candidateManifest,
    candidateGit, scope, verifier.privateKey) }, mismatchId), /another Git revision/);
  const recoveryProof = await observeAdmission(baselineFile, historicManifest, baselineGit, scope, verifier.privateKey);
  submit('rollback', { artifactAdmission: recoveryProof }, mismatchId);
  const recovery = apply(mismatchId, baselineFile, candidateGit);
  assert.equal(submit('observe', mountedObservation(recovery, 'rollback', baselineRevision), mismatchId).status, 'rolled-back');
  const recoveryExport = database.export(mismatchId);
  assert.equal(verifyReleaseExport(recoveryExport, scope).deployedArtifact.sha256, await digestArtifact(baselineFile));
  const recoveryAt = Date.now();
  const recoveryInventory = inventoryCbom(trust, { map: () => ({ certificates: [] }) }, targetId, recoveryAt,
    database.artifactInventory(targetId, recoveryAt), [], true);
  const rollbackInventory = signCbom(recoveryInventory.bom, trust.scope(targetId), recoveryInventory.mtlsReceipts);
  const rollbackHealth = trust.healthReport(targetId, workflow.id, recoveryAt);
  assert.equal(verifyCbomCoverage(rollbackInventory, rollbackHealth, scope, Date.now(), recoveryExport).artifactDeployment.role, 'recovery');
  const rollbackImpact = impact(recoveryAt, 'credential', evidenceKeyId(publisher.publicKey));
  const rollbackSignerImpact = lookupSigner(publisher, recoveryAt);

  const replacement = await approveCandidate();
  const targets = Object.fromEntries(consumers.map(rule => [rule.id, successorDigest]));
  assert.throws(() => rollouts.create(targetId, workflow.id, principal, { version: workflow.version, policy,
    since: new Date().toISOString(), waves: [replacement], retiredIdentity }), /Expected an object/);
  const plan = rollouts.create(targetId, workflow.id, principal,
    { version: workflow.version, policy, since: new Date().toISOString(), waves: [replacement], retiredIdentity, consumerTargets: targets });
  assert.throws(() => submit('promote', {}, replacement), /fresh passing/);
  await evidence('rehearsal', 'rehearse');
  assert.throws(() => submit('promote', {}, replacement), /checkout-process · issued missing/);
  assert.throws(() => trust.observeConsumer(targetId, workflow.id, consumerStage(consumers[0], 'rehearsal', 'loaded', successorDigest, distributionSource)),
    /stage, or signer/);
  publishStages('rehearsal', successorDigest);
  for (const rule of consumers) {
    loaded.set(rule.id, readFileSync(candidateFile));
    await captureRuntime(rule, 'rehearsal');
    loaded.set(rule.id, readFileSync(baselineFile));
  }
  submit('promote', {}, replacement);
  const installed = apply(replacement, candidateFile, baselineGit);
  const wrongSignerCheck = observe('deployment', candidateRevision);
  const wrongSignerRequest = openSignedEnvelope(wrongSignerCheck, 'observation', scope.trust.evidenceKeys).payload.requestId;
  await assert.rejects(async () => submit('observe', { observation: wrongSignerCheck,
    artifactDeployment: await observeDeployedArtifact(deploymentFile, { ...installed, requestId: wrongSignerRequest }, scope, verifier.privateKey) },
  replacement), /signer/);
  assert.throws(() => submit('observe', mountedObservation(wrong, 'deployment', candidateRevision), replacement), /another release/);
  const installedCheck = mountedObservation(installed, 'deployment', candidateRevision);
  submit('observe', installedCheck, replacement);
  assert.throws(() => submit('observe', { ...installedCheck, observation: observe('deployment', candidateRevision) }, replacement), /another workflow observation/);
  submit('complete', {}, replacement);
  assert.equal(rollouts.view(rollouts.read(plan.id), false).status, 'awaiting-final-evidence');
  await evidence('live', 'checkout', { denied: true, artifactSha256: hash('unrelated artifact') });
  const incident = trust.view(targetId).workflows[0].incident;
  assert.equal(incident.open, true);
  const incidentExport = () => trust.exportIncident(targetId, workflow.id, incident.id);
  const beforePublisherCheck = verifyTrustExport(incidentExport(), 'trust-incident', scope);
  assert.equal(beforePublisherCheck.deploymentContext.changes.find(item => item.releaseId === replacement).status, 'candidate');
  const reusedBytes = await signArtifactManifest(candidateFile, candidateGit, 'retired-build', retired.privateKey);
  await evidence('live', 'checkout', { artifactManifest: reusedBytes });
  const candidateDeploymentIncident = incidentExport();
  const candidateView = verifyTrustExport(candidateDeploymentIncident, 'trust-incident', scope);
  assert.equal(candidateView.status, 'open');
  assert.equal(candidateView.deploymentContext.changes.find(item => item.releaseId === replacement).status, 'candidate');
  assert.equal((await evidence('live', 'checkout', { artifactManifest: candidateManifest })).retirement.outcome, 'rejected');
  const recoveredDeploymentIncident = incidentExport();
  const recoveredIncident = verifyTrustExport(recoveredDeploymentIncident, 'trust-incident', scope);
  const linked = recoveredIncident.deploymentContext.changes.find(item => item.releaseId === replacement);
  const limited = openSignedEnvelope(incidentExport(), 'trust-incident', [scope.coordinator]).payload;
  limited.deploymentEvidence.truncated = true;
  const limitedReview = verifyTrustExport(seal(limited, coordinator.privateKey), 'trust-incident', scope).deploymentContext;
  assert.equal(limitedReview.truncated, true);
  assert.ok(limitedReview.changes.every(item => item.status === 'candidate'));
  assert.equal(linked.status, 'decision-linked');
  assert.equal(linked.decision, 'accepted');
  assert.equal(linked.artifactSha256, successorDigest);
  assert.equal(linked.publisherSha256, evidenceKeyId(successorPublisher.publicKey));
  assert.equal(linked.artifactSignatureAlgorithm, 'Ed25519');
  assert.equal(recoveredIncident.status, 'recovered');
  assert.deepEqual(trust.incidentResponse(targetId, workflow.id, incident.id).deploymentContext, recoveredIncident.deploymentContext);
  const invalid = openSignedEnvelope(candidateDeploymentIncident, 'trust-incident', [scope.coordinator]).payload;
  invalid.deploymentEvidence.releases[0].events.shift();
  assert.throws(() => verifyTrustExport(seal(invalid, coordinator.privateKey), 'trust-incident', scope), /Missing or reordered release event/);
  publishStages('live', await digestArtifact(deploymentFile));
  await captureRuntime(consumers[0], 'live');
  capture(consumers[1], 'live', 'loaded', null, runtime);
  const pending = rollouts.view(rollouts.read(plan.id), false);
  assert.deepEqual(pending.consumerReadiness.map(row => row.status), ['loaded-different-digest', 'loaded-unknown']);
  assert.equal(pending.retired, false);
  assert.throws(() => rollouts.complete(plan.id, principal), /Fresh post-cutover/);
  const heldRollout = rollouts.export(plan.id, principal);
  assert.equal(verifyTrustExport(heldRollout, 'trust-rollout', scope, new Map([[targetId, scope]])).status, 'awaiting-final-evidence');
  for (const rule of consumers) {
    loaded.set(rule.id, readFileSync(deploymentFile));
    await captureRuntime(rule, 'live');
  }
  assert.equal(rollouts.view(rollouts.read(plan.id)).status, 'verified');
  await delay(2);
  const alternatePolicy = hash('unrelated live artifact policy');
  trust.monitor(targetId, workflow.id, principal.id, { version: workflow.version, policy: alternatePolicy });
  const switchedHealth = trust.healthReport(targetId, workflow.id);
  const switchedPolicy = rollouts.export(plan.id, principal);
  const switched = openSignedEnvelope(switchedPolicy, 'trust-rollout', [scope.coordinator]).payload;
  assert.equal(switched.status, 'held');
  assert.match(switched.blockedReason, /enable the candidate live policy/);
  assert.throws(() => rollouts.complete(plan.id, principal), /Fresh post-cutover/);
  await delay(2);
  const session = trust.monitor(targetId, workflow.id, principal.id, { version: workflow.version, policy });
  const resumedMonitoring = rollouts.export(plan.id, principal);
  const resumed = openSignedEnvelope(resumedMonitoring, 'trust-rollout', [scope.coordinator]).payload;
  assert.equal(resumed.monitoringSince, session.monitoringSince);
  assert.equal(resumed.status, 'awaiting-final-evidence');
  assert.ok(resumed.consumerReadiness.every(row => row.status === 'loaded-stale'));
  assert.throws(() => rollouts.complete(plan.id, principal), /Fresh post-cutover/);
  await evidence('live', 'checkout');
  assert.equal(rollouts.view(rollouts.read(plan.id)).retired, false, 'Fresh transport alone must leave the consumer hold in place');
  for (const rule of consumers) await captureRuntime(rule, 'live');
  assert.equal(rollouts.complete(plan.id, principal).status, 'complete');
  assert.equal(rollouts.view(rollouts.read(plan.id)).retired, true);
  const releaseExport = database.export(replacement);
  const rolloutExport = rollouts.export(plan.id, principal);
  const verified = verifyReleaseExport(releaseExport, scope);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.deployedArtifact.sha256, await digestArtifact(candidateFile));
  assert.equal(verifyTrustExport(rolloutExport, 'trust-rollout', scope, new Map([[targetId, scope]])).status, 'verified');
  const altered = openSignedEnvelope(rolloutExport, 'trust-rollout', [scope.coordinator]).payload;
  delete altered.consumerReadiness[0].stages.exercised.evidence;
  assert.throws(() => verifyTrustExport(seal(altered, coordinator.privateKey), 'trust-rollout', scope, new Map([[targetId, scope]])),
    /disagrees with signed stage evidence/);
  const laterSession = openSignedEnvelope(rolloutExport, 'trust-rollout', [scope.coordinator]).payload;
  laterSession.monitoringSince = laterSession.at;
  assert.throws(() => verifyTrustExport(seal(laterSession, coordinator.privateKey), 'trust-rollout', scope, new Map([[targetId, scope]])),
    /Probe was outside the evidence window|disagrees with signed stage evidence/);
  const inventoryAt = Date.now();
  const inventory = database.artifactInventory(targetId, inventoryAt);
  assert.ok(inventory.releases.some(record => record.candidate.reason === 'retired-signer' && record.deployment === null));
  assert.ok(inventory.releases.some(record => record.deployment?.status === 'historical'));
  assert.equal(inventory.releases.find(record => record.deployment?.status === 'observed')?.id, replacement);
  const replacementImpact = impact(inventoryAt, 'credential', evidenceKeyId(successorPublisher.publicKey));
  const currentSignerImpact = lookupSigner(successorPublisher, inventoryAt);
  const replacedSignerImpact = lookupSigner(publisher, inventoryAt);
  const algorithmImpact = impact(inventoryAt, 'algorithm', 'artifact-signature:Ed25519');
  const replacementGraph = graph.view(targetId, workflow.id, inventoryAt);
  assert.ok(!replacementGraph.nodes.some(node => node.kind === 'credential' && node.ref === evidenceKeyId(publisher.publicKey)));
  const expiredAt = Date.parse(verified.deployedArtifact.observedAt) + scope.trust.maxObservationAgeSeconds * 1000;
  const expiredImpact = impact(expiredAt, 'credential', evidenceKeyId(successorPublisher.publicKey), 'unknown');
  const expiredSignerImpact = lookupSigner(successorPublisher, expiredAt);
  const missingRelease = openSignedEnvelope(currentSignerImpact, 'trust-target-graph-impact', [scope.coordinator]).payload;
  const currentGraph = missingRelease.records[0].graph;
  delete currentGraph.documents[currentGraph.artifactSignerLookup.receipts[0]];
  assert.throws(() => verifyTrustExport(seal(missingRelease, coordinator.privateKey), 'trust-target-graph-impact', scope),
    /Artifact release proof is missing/);
  const relabeled = openSignedEnvelope(replacementImpact, 'trust-graph-impact', [scope.coordinator]).payload;
  const provenSigner = relabeled.graph.edges.find(edge => edge.relation === 'authenticates-with' &&
    edge.sources.some(item => item.kind === 'artifact-deployment'));
  delete relabeled.graph.documents[provenSigner.sources[0].reference];
  assert.throws(() => verifyTrustExport(seal(relabeled, coordinator.privateKey), 'trust-graph-impact', scope), /Artifact release proof is missing/);
  const { bom, mtlsReceipts } = inventoryCbom(trust, { map: () => ({ certificates: [] }) }, targetId, inventoryAt, inventory, [], true);
  const files = bom.components.filter(item => item['bom-ref'].startsWith('urn:trustspan:artifact:'));
  assert.equal(files.length, 3);
  const installedRef = files.find(item => item.properties.some(property => property.value.startsWith('observed:')))['bom-ref'];
  assert.ok(bom.dependencies.some(item => item.ref === bom.services[0]['bom-ref'] && item.dependsOn.includes(installedRef)));
  assert.ok(!JSON.stringify(bom).includes(verified.deployedArtifact.sha256));
  const inventoryProof = signCbom(bom, trust.scope(targetId), mtlsReceipts);
  const inventoryHealth = trust.healthReport(targetId, workflow.id, inventoryAt);
  const coverage = (document, release) => verifyCbomCoverage(document, inventoryHealth, scope, Date.now(), release);
  const installedCoverage = coverage(inventoryProof, releaseExport);
  assert.equal(installedCoverage.artifactDeployment.artifactRef, installedRef);
  const legacyRuntime = installedCoverage.pairs[0].artifactRuntime;
  assert.deepEqual([legacyRuntime.coverage, legacyRuntime.algorithmCoverage], ['observed', 'unknown']);
  assert.notEqual(legacyRuntime.operation.artifactRef, installedRef);
  const scopedInventory = inventoryCbom(trust, { map: () => ({ certificates: [] }) }, targetId, inventoryAt, inventory, [], true,
    { workflowId: workflow.id });
  const scopedCoverage = coverage(signCbom(scopedInventory.bom, trust.scope(targetId), scopedInventory.mtlsReceipts), releaseExport);
  assert.equal(scopedCoverage.workflowScoped, true);
  assert.equal(scopedCoverage.artifactDeployment.artifactRef, installedRef);
  assert.throws(() => coverage(inventoryProof, blockedExport), /requires a verified deployment or rollback/);
  assert.throws(() => coverage(inventoryProof, recoveryExport), /deployment evidence differs from the signed observation/);
  const wrongLink = structuredClone(bom);
  const pathDependency = wrongLink.dependencies.find(item => item.ref === wrongLink.services[0]['bom-ref']);
  pathDependency.dependsOn = pathDependency.dependsOn.filter(ref => ref !== installedRef);
  assert.throws(() => coverage(signCbom(wrongLink, trust.scope(targetId), mtlsReceipts), releaseExport), /path artifact dependencies differ/);
  const token = nonce() + nonce();
  const serverConfig = put('coordinator.json', { schemaVersion: 1,
    principals: [{ id: 'reviewer', role: 'reviewer', tokenSha256: digest(token), targets: [targetId], approvalKeyId: null }],
    targets: [{ verification: config, coordinatorKeyPath: put('coordinator.pem', coordinator.privateKey), argo: demo }],
  });
  const service = spawn(process.execPath, ['src/release-server.mjs', serverConfig, filename], {
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0' }, stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exited = once(service, 'exit');
  try {
    const [ready] = await Promise.race([once(service.stdout, 'data', { signal: AbortSignal.timeout(10000) }),
      exited.then(() => assert.fail('Artifact reviewer API did not start'))]);
    const [, port] = /listening on port (\d+)/.exec(ready.toString());
    const base = `http://127.0.0.1:${port}/api/v1/trust-workflows/${targetId}/${workflow.id}/incident`;
    const headers = { authorization: 'Bearer ' + token };
    const get = async suffix => {
      const response = await fetch(base + suffix + '?id=' + incident.id, { headers });
      assert.equal(response.status, 200);
      return response.json();
    };
    const response = await fetch('http://127.0.0.1:' + port + '/api/v1/trust-settings/' + targetId + '/graph-impact', {
      method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify(signerLookup(evidenceKeyId(successorPublisher.publicKey))),
    });
    assert.equal(response.status, 200);
    const exact = await response.json();
    const verified = verifyTrustExport(exact.evidence, 'trust-target-graph-impact', scope);
    assert.equal(verified.matched, 1);
    assert.deepEqual(verified.workflowDependencies.map(item => item.workflow), [workflow.id]);
    const exported = verifyTrustExport(await get('-export'), 'trust-incident', scope);
    assert.deepEqual((await get('')).deploymentContext, recoveredIncident.deploymentContext);
    assert.deepEqual(exported.deploymentContext, recoveredIncident.deploymentContext);
    assert.equal(exported.status, 'recovered');
  } finally {
    service.kill();
    await exited;
  }
  const settlementEntry = { id: 'entry:settlement', name: 'Settlement customer' };
  const settlementPath = { ...path, id: hash({ from: settlementEntry.id, to: entry.id }), from: settlementEntry };
  const settlement = { id: 'settlement', name: 'Settlement', entry, edges: [settlementPath] };
  const settlementSnapshot = trust.discover(targetId, { ...snapshot, workflows: [...snapshot.workflows, settlement] });
  const sourceId = 'checkout-artifact-runtime';
  const settlementOutcome = { source: 'settlement-ledger', assertion: 'settlement-recorded', provenance: 'application' };
  const retirementRule = { ...artifactDecision, retiredCredentialSha256: evidenceKeyId(retired.publicKey) };
  const predecessorManifest = JSON.parse(readFileSync(retiredManifest, 'utf8'));
  let clock = Date.now();
  const enrolled = trust.confirm(targetId, settlement.id, principal.id, { snapshot: hash(settlementSnapshot), requiredPaths: [settlementPath.id],
    maxAgeSeconds: 60, successCriterion: 'Record the settlement', decisions: { [settlementPath.id]: retirementRule },
    outcomes: { [settlementPath.id]: { ...settlementOutcome, signer: evidenceKeyId(settlementLedger.publicKey) } },
    telemetry: [{ source: sourceId, path: settlementPath.id, vantage: null, profile: 'artifact', signer: evidenceKeyId(artifactTelemetryKey.publicKey),
      heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 0, allowedAlgorithms: ['ed25519'], maxLifetimeSeconds: null }],
  }, clock);
  trust.monitor(targetId, settlement.id, principal.id, { version: enrolled.version, policy }, clock);
  const windowEnd = clock + 4_000;
  const transitionQuery = { workflow: settlement.id, purpose: 'artifact-signature', lane: 'live', policy,
    from: new Date(clock).toISOString(), to: new Date(windowEnd).toISOString(),
    selections: { legacy: [], successor: ['ed25519'], hybrid: [] }, includeReceipts: true };
  const transitionApproval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture', workflow: settlement.id,
    version: enrolled.version, policy, monitoringSince: transitionQuery.from, from: transitionQuery.from, to: transitionQuery.to,
    selections: transitionQuery.selections, criteria: { schemaVersion: 3, purpose: transitionQuery.purpose,
      acceptedSelections: ['ed25519'], minimumAdoptionPercent: 50, minimumAttemptsPerCohort: 4,
      requireLatestAcceptedSelection: true, requireApplicationOutcome: true } }, scope, reviewer.privateKey, clock);
  const location = { targetSha256: scope.selected.targetSha256, workflow: settlement.id, version: enrolled.version, path: settlementPath.id, policy, lane: 'live' };
  const artifactBinding = { ...location, source: artifactDecision.source, action: artifactDecision.action };
  const options = { decisionKey: workflowVerifier.privateKey, telemetrySource: sourceId, telemetryKey: artifactTelemetryKey.privateKey, now: () => clock };
  assert.throws(() => createArtifactWorkflowVerifier(scope, artifactBinding, { ...options, telemetryKey: workflowVerifier.privateKey }), /separate enrolled/);
  const verifyArtifact = createArtifactWorkflowVerifier(scope, artifactBinding, options);
  const stalePolicy = { ...scope.artifactPolicy, allowed: [...scope.artifactPolicy.allowed, ...scope.artifactPolicy.retired], retired: [] };
  const verifyWithStalePolicy = createArtifactWorkflowVerifier({ ...scope, artifactPolicy: stalePolicy }, artifactBinding, options);
  trust.observeTelemetry(targetId, settlement.id, verifyArtifact.telemetryHeartbeat(), clock);
  const settlements = new Set();
  async function checkRetirement(operationSha256, filename, verify = verifyArtifact) {
    const control = await verify({ filename, manifest: predecessorManifest, commit: deniedGit, operationSha256, purpose: 'retirement' });
    assert.equal(control.authorized, false);
    assert.equal(control.telemetry, undefined);
    trust.observeDecision(targetId, settlement.id, control.evidence, ++clock);
  }
  async function settle(operation, product, approvedManifest, commit, capturePending) {
    const operationSha256 = hash(operation);
    const route = '/settlement/' + operationSha256;
    settlementRoutes.set(route, async () => {
      clock = Math.max(clock, Date.now());
      const result = await verifyArtifact({ filename: product, manifest: approvedManifest, commit, operationSha256 });
      let decision = result.evidence;
      if (operation === 'settlement-ready') {
        const { payload: legacy } = openSignedEnvelope(decision, 'workflow-verifier', scope.trust.evidenceKeys);
        delete legacy.artifactSignatureAlgorithm;
        decision = signDecision(legacy, workflowVerifier.privateKey);
      }
      trust.observeDecision(targetId, settlement.id, decision, clock);
      trust.observeTelemetry(targetId, settlement.id, result.telemetry, clock);
      if (!capturePending) await checkRetirement(operationSha256, retiredFile,
        operation === 'settlement-policy-stale' ? verifyWithStalePolicy : verifyArtifact);
      if (result.authorized) settlements.add(operationSha256);
      return result.authorized;
    });
    try {
      const probe = await runTrustProbe({ ...location, operationSha256, url: 'https://localhost:' + server.address().port + route,
        caFile: cert, signingKeyFile: observerPath, expectedStatus: 200, expectedBodySha256: digest('Settlement recorded'), disallowedIdentities: [] });
      clock = Math.max(clock + 1, Date.now());
      trust.observe(targetId, settlement.id, probe, clock);
    } finally {
      settlementRoutes.delete(route);
    }
    const recorded = settlements.has(operationSha256);
    await capturePending?.();
    trust.observeOutcome(targetId, settlement.id, signWorkflowOutcome({ ...location, ...settlementOutcome, operationSha256,
      eventSha256: hash({ operationSha256, event: 'settlement-ledger' }), observedAt: new Date(++clock).toISOString(),
      result: recorded ? 'passed' : 'failed' }, settlementLedger.privateKey), clock);
    return recorded;
  }
  const runtimeReport = () => trust.runtimeReport(targetId, settlement.id, clock, { includeWindowReceipts: true }).evidence;
  const runtimeCbom = (at = clock) => {
    const inventory = inventoryCbom(trust, null, targetId, at, undefined, [], true, { workflowId: settlement.id });
    return captureWorkflowCbom(trust, targetId, settlement.id, inventory, at);
  };
  const artifactRuntimeCbom = { noObservation: runtimeCbom() };
  ++clock;
  assert.equal(await settle('settlement-ready', candidateFile, candidateManifest, candidateGit), true);
  ++clock;
  assert.equal(await settle('settlement-mismatch', baselineFile, candidateManifest, candidateGit), false);
  const failed = trust.healthReport(targetId, settlement.id, clock);
  const rejectedRuntime = runtimeReport();
  artifactRuntimeCbom.denied = runtimeCbom();
  const rejectedSignerImpact = lookupSigner(successorPublisher, clock);
  const artifactAlgorithmLookups = { denied: lookupAlgorithm('Ed25519', clock) };
  ++clock;
  assert.equal(await settle('settlement-policy-stale', candidateFile, candidateManifest, candidateGit), true);
  const stillAccepted = trust.healthReport(targetId, settlement.id, clock);
  const stillAcceptedImpact = lookupSigner(retired, clock);
  let pendingSignerImpact;
  let transitionPending;
  ++clock;
  assert.equal(await settle('settlement-recovered', candidateFile, candidateManifest, candidateGit, async () => {
    assert.ok(clock <= windowEnd);
    await delay(Math.max(0, windowEnd - Date.now()));
    clock = windowEnd;
    transitionPending = trust.healthReport(targetId, settlement.id, clock);
    pendingSignerImpact = lookupSigner(successorPublisher, clock);
    artifactRuntimeCbom.pending = runtimeCbom();
    artifactAlgorithmLookups.pending = lookupAlgorithm('ED25519', clock);
  }), true);
  const missing = trust.healthReport(targetId, settlement.id, clock);
  const missingImpact = lookupSigner(retired, clock);
  const operation = hash('settlement-recovered');
  await checkRetirement(operation, baselineFile);
  const mismatched = trust.healthReport(targetId, settlement.id, clock);
  const mismatchedImpact = lookupSigner(retired, clock);
  await checkRetirement(operation, retiredFile);
  const rejected = trust.healthReport(targetId, settlement.id, clock);
  const rejectedImpact = lookupSigner(retired, clock);
  artifactRuntimeCbom.recovered = runtimeCbom();
  artifactRuntimeCbom.expired = runtimeCbom(clock + 60_000);
  const { payload: cbomClaim } = openSignedEnvelope(artifactRuntimeCbom.pending.inventory, 'trust-cbom', [scope.coordinator]);
  const pathLinks = cbomClaim.bom.dependencies.find(item => item.ref === cbomClaim.bom.services[0]['bom-ref']);
  const unsupported = pathLinks.dependsOn.find(ref => ref.startsWith('urn:trustspan:runtime-artifact:'));
  assert.ok(unsupported);
  pathLinks.dependsOn = pathLinks.dependsOn.filter(ref => ref !== unsupported);
  cbomClaim.bom.components = cbomClaim.bom.components.filter(component => component['bom-ref'] !== unsupported);
  const forgedCbom = { ...artifactRuntimeCbom.pending, inventory: seal(cbomClaim, trust.scope(targetId).privateKey) };
  assert.throws(() => verifyWorkflowCbomEvidence(forgedCbom, scope, clock), /runtime artifact dependencies differ/);
  const signatureTransition = { approval: transitionApproval,
    report: transitionReport(trust, targetId, transitionQuery, clock).evidence, pending: transitionPending, recovered: rejected };
  const { payload: unsupportedSelection } = openSignedEnvelope(signatureTransition.report, 'trust-transition', [scope.coordinator]);
  unsupportedSelection.cohorts[0].samples.find(sample => sample.selection === 'ed25519').selection = 'ml-dsa-65';
  assert.throws(() => verifyTrustExport(seal(unsupportedSelection, coordinator.privateKey), 'trust-transition', scope, new Map(), clock),
    /Transition selection differs from the signed verifier receipt/);
  const artifactRuntimeRetirement = { stillAccepted, missing, mismatched, rejected,
    impact: { stillAccepted: stillAcceptedImpact, missing: missingImpact, mismatched: mismatchedImpact, rejected: rejectedImpact } };
  const { incident: settlementIncident } = openSignedEnvelope(failed, 'workflow-health', [scope.coordinator]).payload;
  const settlementRecovery = trust.exportIncident(targetId, settlement.id, settlementIncident.id, clock);
  assert.equal(verifyTrustExport(settlementRecovery, 'trust-incident', scope, new Map(), clock).recoveryVerified, true);
  const artifactRuntime = { rejected: rejectedRuntime, recovered: runtimeReport(), incident: settlementRecovery };
  const runtimeReview = verifyTrustExport(artifactRuntime.recovered, 'trust-runtime-report', scope, new Map(), clock);
  const verifiedRejection = runtimeReview.operationLinks.find(link => link.operationSha256 === hash('settlement-mismatch'));
  const recoveredSettlement = runtimeReview.operationLinks.find(link => link.operationSha256 === hash('settlement-recovered'));
  assert.deepEqual([verifiedRejection.verifierResult, verifiedRejection.outcomeResult], ['denied', 'failed']);
  assert.deepEqual([recoveredSettlement.verifierResult, recoveredSettlement.outcomeResult], ['accepted', 'passed']);
  const retiredOperation = await verifyArtifact({ filename: retiredFile, manifest: JSON.parse(readFileSync(retiredManifest, 'utf8')),
    commit: deniedGit, operationSha256: hash('retired-settlement-check') });
  assert.equal(retiredOperation.authorized, false);
  const retiredObservation = openSignedEnvelope(retiredOperation.telemetry, 'workflow-telemetry', scope.trust.evidenceKeys).payload.events[0];
  assert.equal(retiredObservation.reason, 'signer-denied');

  artifactAlgorithmLookups.current = lookupAlgorithm('Ed25519', clock);
  artifactAlgorithmLookups.absent = lookupAlgorithm('ML-DSA-65', clock);
  artifactAlgorithmLookups.expired = lookupAlgorithm('Ed25519', clock + 60_000);
  const scopedSignerImpact = lookupSigner(successorPublisher, clock);
  const scopedSigner = verifyTrustExport(scopedSignerImpact, 'trust-target-graph-impact', scope);
  assert.deepEqual(scopedSigner.workflowDependencies.map(item => item.workflow).sort(), [workflow.id, settlement.id].sort());
  assert.deepEqual(scopedSigner.coverageWorkflows.map(item => item.workflow), [settlement.id]);

  if (process.env.TRUSTSPAN_ARTIFACT_CBOM) writeFileSync(process.env.TRUSTSPAN_ARTIFACT_CBOM, JSON.stringify(bom, null, 2) + '\n');
  if (process.env.TRUSTSPAN_ARTIFACT_EVIDENCE) {
    writeFileSync(process.env.TRUSTSPAN_ARTIFACT_EVIDENCE, JSON.stringify({ schemaVersion: 2, scenario: 'artifact-recovery', sourceRevision: source,
      evidenceClass: 'fixture',
      environment: 'Local HTTPS and file-backed deployment fixture',
      manifest: { workflow: workflow.id, version: workflow.version, path: binding.path, target: targetId,
        faults: ['Retired publisher', 'Installed bytes differ from the approved artifact', 'Consumers retain the old artifact after deployment'],
        expected: 'Block the retired signer, roll back mismatched bytes and verify the approved replacement after consumer reload.',
        verifier: 'node test/control/verify-recovery-scenarios.mjs evidence-directory [source-commit]' },
      verification: config, blocked: blockedExport, rollback: recoveryExport, replacement: releaseExport, heldRollout, rollout: rolloutExport,
      candidateDeploymentIncident, recoveredDeploymentIncident,
      monitoringPolicyChange: { switchedHealth, switchedPolicy, resumedMonitoring },
      inventory: inventoryProof, health: inventoryHealth, rollbackInventory, rollbackHealth,
      rollbackImpact, replacementImpact, algorithmImpact, expiredImpact, artifactRuntime, artifactRuntimeRetirement, artifactRuntimeCbom,
      artifactSignatureTransition: signatureTransition, artifactAlgorithmLookups,
      artifactSignerLookups: { mismatch: mismatchSignerImpact, rollback: rollbackSignerImpact, current: currentSignerImpact,
        replaced: replacedSignerImpact, expired: expiredSignerImpact, scoped: scopedSignerImpact,
        runtime: { rejected: rejectedSignerImpact, pending: pendingSignerImpact } } }, null, 2) + '\n');
  }
  console.log('Verified retired signer denial, deployment rollback, replacement, stale consumer hold, manual reload, and offline release and rollout evidence.');
} finally {
  if (retiredServer?.listening) await new Promise(resolve => retiredServer.close(resolve));
  if (server?.listening) await new Promise(resolve => server.close(resolve));
  database.close();
  rmSync(root, { recursive: true, force: true });
}
