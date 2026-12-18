import assert from 'node:assert/strict';
import { createPublicKey, randomUUID, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer, request } from 'node:https';
import { join } from 'node:path';
import { checkServerIdentity } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { cbomReference } from '../../src/trust-cbom.mjs';
import { importCbomDeclarations } from '../../src/trust-cbom-import.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { collectRuntimeConsumer, processConsumerResponder } from '../../src/trust-consumer-collector.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { verifyCurrentConsumerReview, verifyReloadReview } from '../../src/trust-reload-review.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflowId = 'manual-pin-checkout';
const outcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const responseBody = 'Checkout acknowledged';
const stamp = () => new Date().toISOString();
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));
const keyDigest = peer => digest(peer.publicKey.export({ type: 'spki', format: 'der' }));

function verify(packet, revision, { requireReceiptTiming, requireCheckpointBuilds, requireCurrentReview, requireFirstUse, publicKeyPin,
  requireKeyImpact, requireKeyInventory, requireCbomImport, requireTargetLookups, requireConsumerMaterialLookup }) {
  const names = ['waiting', 'earlyProbe', 'differentLeaf', ...(publicKeyPin ? ['unknownPublicKey'] : []), 'recovered'];
  const peerDigest = check => publicKeyPin ? check.transport?.publicKeySha256 : check.identitySha256;
  requireShape(packet, ['verification', 'session', 'plan', 'before', 'beforeImpact', ...names,
    ...(Object.hasOwn(packet, 'currentReviews') ? ['currentReviews'] : []), ...(Object.hasOwn(packet, 'keyImpacts') ? ['keyImpacts'] : []),
    ...(Object.hasOwn(packet, 'keyInventories') ? ['keyInventories'] : []), ...(Object.hasOwn(packet, 'cbomImport') ? ['cbomImport'] : []),
    ...(Object.hasOwn(packet, 'targetLookups') ? ['targetLookups'] : []),
    ...(Object.hasOwn(packet, 'consumerMaterialLookup') ? ['consumerMaterialLookup'] : [])]);
  if (requireCurrentReview) assert.ok(packet.currentReviews, 'Current consumer and workflow checkpoints are required');
  if (requireTargetLookups) assert.ok(packet.targetLookups, 'Signed target-wide certificate and key lookups are required');
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);
  assert.equal(packet.plan.workflow, workflowId);
  assert.equal(packet.plan.requireCohortOutcomes, true);
  const cases = names.map(name => {
    const { workflowHealth } = packet[name];
    const { payload: health } = openSignedEnvelope(workflowHealth, 'workflow-health', [scope.coordinator]);
    assert.equal(health.coordinatorBuild?.sourceRevision, revision);
    const review = verifyReloadReview(packet.plan, { before: packet.before, beforeImpact: packet.beforeImpact, ...packet[name] }, scope);
    assert.equal(review.consumerProgress.length, 1);
    const [row] = review.consumerProgress;
    assert.equal(row.refresh, 'manual');
    assert.equal(row.store, publicKeyPin ? 'public-key-pin' : 'certificate-pin');
    assert.equal(row.supportGroup, 'checkout-support');
    return { review, row, health, check: pathChecks(health.paths[0])[0] };
  });
  const checkpointBuilds = cases.flatMap(({ review }) => Object.values(review.coordinatorBuilds));
  for (const build of checkpointBuilds.filter(Boolean)) assert.deepEqual(build, session.coordinatorBuild,
    'A signed checkpoint came from a different coordinator build than the staging session');
  const checkpointBuildsVerified = checkpointBuilds.every(Boolean);
  if (requireCheckpointBuilds) assert.equal(checkpointBuildsVerified, true, 'One or more signed checkpoints lack coordinator build metadata');
  const [waiting, early, wrong] = cases;
  const recovered = cases.at(-1);
  if (requireKeyImpact) assert.ok(packet.keyImpacts, 'Signed HTTPS server public-key impact checkpoints are required');
  if (packet.keyImpacts) {
    assert.ok(publicKeyPin, 'Use the public-key pin scenario to verify key impact');
    requireShape(packet.keyImpacts, ['earlyProbe', 'differentLeaf', 'recovered']);
    for (const [name, { check }] of [['earlyProbe', early], ['differentLeaf', wrong], ['recovered', recovered]]) {
      const envelope = packet.keyImpacts[name];
      const verified = verifyTrustExport(envelope, 'trust-graph-impact', scope);
      assert.deepEqual(verified.coordinatorBuild, session.coordinatorBuild);
      assert.equal(verified.workflowDependency.confidence, 'confirmed');
      assert.deepEqual(verified.tlsServerKeyCoverageGaps, []);
      const { payload: { graph, result } } = openSignedEnvelope(envelope, 'trust-graph-impact', [scope.coordinator]);
      assert.equal(result.subject.ref, peerDigest(check));
      assert.equal(result.subject.kind, 'credential');
      const reference = hash(check.evidence);
      assert.ok(graph.edges.some(edge => edge.to === result.subject.id && edge.relation === 'authenticates-with' &&
        verified.workflowDependency.route.includes(edge.id) &&
        edge.sources.some(source => source.kind === 'probe' && source.reference === reference)));
    }
  }
  if (requireKeyInventory) assert.ok(packet.keyInventories, 'Signed HTTPS server key inventory checkpoints are required');
  if (requireCbomImport) assert.ok(packet.cbomImport && packet.keyInventories, 'Signed CycloneDX import checkpoints are required');
  if (packet.keyInventories) {
    assert.ok(publicKeyPin, 'Use the public-key pin scenario to verify server key inventory');
    requireShape(packet.keyInventories, names.slice(1));
    for (const [index, name] of names.entries()) {
      if (name === 'waiting') continue;
      const { check } = cases[index];
      const bundle = packet.keyInventories[name];
      const inventory = openSignedEnvelope(bundle.inventory, 'trust-cbom', [scope.coordinator]).payload;
      assert.deepEqual(inventory.coordinatorBuild, session.coordinatorBuild);
      const verified = verifyWorkflowCbomEvidence(bundle, scope);
      assert.equal(verified.requiredPairs, 1);
      const [pair] = verified.pairs;
      const peer = peerDigest(check);
      assert.equal(pair.tlsCoverage, 'observed');
      assert.equal(pair.tlsServerKeyCoverage, peer ? 'observed' : 'unknown');
      assert.equal(pair.tlsServerKeyRef, peer ? cbomReference(verified.targetSha256, 'tls-server-key', peer) : undefined);
      assert.equal(pair.certificateSha256, check.identitySha256);
      assert.equal(pair.probeReceipt.probeSha256, hash(check.evidence));
      assert.equal(pair.supportGroup, 'checkout-support');
      if (packet.cbomImport) {
        const declarations = importCbomDeclarations([packet.cbomImport], new Set([pair.path]));
        const health = openSignedEnvelope(bundle.health, 'workflow-health', [scope.coordinator]).payload;
        assert.deepEqual(health.cbomDeclarations, declarations);
        const [declared] = pair.cbomDeclarations;
        assert.equal(declared.bomSha256, hash(packet.cbomImport.bom));
        assert.equal(declared.references.length, 2);
        assert.ok(!declared.references.includes(pair.tlsServerKeyRef));
      }
    }
  }
  assert.deepEqual(cases.map(item => item.review.consumerReadiness), cases.map(({ review }, index) =>
    names[index] === 'recovered' && review.consumerEnrollment === 'verified' ? 'verified' : 'held'));
  assert.equal(waiting.row.after.status, 'previous-material-observed');
  assert.deepEqual(waiting.row.after.previousStages, ['loaded', 'exercised']);
  assert.equal(waiting.row.after.replacementTiming.loadedAt, null);
  assert.equal(early.row.after.status, 'replacement-verified');
  assert.equal(early.check.outcome.status, 'passed');
  assert.match(early.row.after.applicationOutcome.reason, /predates the replacement load/);
  assert.equal(wrong.row.after.status, 'replacement-verified');
  assert.equal(wrong.check.outcome.status, 'passed');
  assert.equal(peerDigest(wrong.check), packet.plan.previousDigest);
  assert.equal(peerDigest(recovered.check), packet.plan.replacementDigest);
  if (publicKeyPin) {
    assert.match(wrong.row.after.applicationOutcome.reason, /different public key from the exercised pin/);
    const unknown = cases[3];
    assert.equal(unknown.row.after.status, 'replacement-verified');
    assert.equal(unknown.check.outcome.status, 'passed');
    assert.equal(peerDigest(unknown.check), undefined);
    assert.match(unknown.row.after.applicationOutcome.reason, /did not record the peer public key/);
    assert.notEqual(recovered.check.identitySha256, early.check.identitySha256, 'Use a reissued leaf for the recovered public-key pin');
    assert.equal(peerDigest(early.check), peerDigest(recovered.check));
  } else {
    assert.match(wrong.row.after.applicationOutcome.reason, /different certificate from the exercised pin/);
  }
  const proof = recovered.row.after.applicationOutcome.proof;
  assert.equal(proof.operationSha256, recovered.check.operationSha256);
  const probeReceiptVerified = recovered.review.requireReceiptTiming;
  if (requireReceiptTiming) assert.equal(probeReceiptVerified, true, 'The installed manual pin drill requires recorded workflow receipts');
  if (probeReceiptVerified) {
    assert.equal(proof.probeReceivedAt, recovered.check.probeReceivedAt);
    assert.equal(proof.applicationReceivedAt, recovered.check.outcome.receivedAt);
    assert.ok(proof.probeReceivedAt && proof.applicationReceivedAt);
  }
  const consumerAt = checkpoint => {
    const { payload } = openSignedEnvelope(packet[checkpoint].after, 'trust-consumer-report', [scope.coordinator]);
    return payload.consumers.find(item => item.rule.id === packet.plan.consumer);
  };
  const finalConsumer = consumerAt('recovered');
  const firstUseReceiptVerified = Object.hasOwn(finalConsumer, 'firstUse');
  if (requireFirstUse) assert.equal(firstUseReceiptVerified, true, 'A signed first-use receipt is required');
  if (firstUseReceiptVerified) {
    const earlyConsumer = consumerAt('earlyProbe');
    assert.deepEqual(finalConsumer.firstUse, earlyConsumer.firstUse);
    assert.equal(finalConsumer.firstUse.event.operationSha256, earlyConsumer.stages.exercised.event.operationSha256);
    assert.notEqual(finalConsumer.firstUse.event.operationSha256, proof.operationSha256);
    const timing = recovered.row.after.replacementTiming;
    assert.equal(timing.firstExercisedAt, finalConsumer.firstUse.event.stateAt);
    assert.ok(timing.exercisedAt > timing.firstExercisedAt);
    assert.equal(timing.firstUseMs, early.row.after.replacementTiming.firstUseMs);
  }
  if (packet.currentReviews) {
    requireShape(packet.currentReviews, names);
    for (const [index, name] of names.entries()) {
      const current = verifyCurrentConsumerReview(packet.currentReviews[name], scope);
      const { review, row } = cases[index];
      assert.equal(current.workflow, workflowId);
      assert.equal(current.consumerEnrollment, review.consumerEnrollment);
      assert.deepEqual(current.coordinatorBuild, session.coordinatorBuild);
      assert.equal(current.consumers.length, 1);
      const [consumer] = current.consumers;
      assert.equal(consumer.id, row.id);
      assert.equal(consumer.path, row.path);
      assert.equal(consumer.supportGroup, row.supportGroup);
      if (index === 0) {
        assert.equal(consumer.stageStatus, 'loaded-different-digest');
        assert.equal(consumer.timing.reloadMs, null);
        assert.equal(consumer.timing.firstUseMs, null);
        assert.equal(consumer.applicationOutcome.status, 'unverified');
        continue;
      }
      assert.equal(consumer.stageStatus, 'ready');
      for (const metric of ['distributionMs', 'reloadMs', 'firstUseMs']) {
        assert.equal(consumer.timing[metric], row.after.replacementTiming[metric]);
      }
      assert.deepEqual(consumer.applicationOutcome, row.after.applicationOutcome);
      assert.ok(current.at >= review.assessedAt);
    }
    assert.throws(() => verifyCurrentConsumerReview({
      ...packet.currentReviews.waiting, workflowHealth: packet.currentReviews.recovered.workflowHealth,
    }, scope), /Consumer and workflow evidence differ at at/);
  }
  const targetLookups = packet.targetLookups && verifyTargetLookups(packet.targetLookups, names, cases, scope, publicKeyPin);
  if (requireConsumerMaterialLookup) assert.ok(packet.consumerMaterialLookup, 'Signed target-wide consumer material lookups are required');
  const consumerMaterialLookup = packet.consumerMaterialLookup &&
    verifyConsumerMaterialLookup(packet, cases, scope, session.coordinatorBuild, publicKeyPin);
  return { evidenceClass: 'owned-staging', sourceRevision: revision, workflow: workflowId, consumer: recovered.row.id,
    supportGroup: recovered.row.supportGroup, timing: recovered.row.after.replacementTiming,
    heldBeforeManualLoad: true, rejectedEarlyProbe: true, readiness: recovered.review.consumerReadiness,
    consumerEnrollment: recovered.review.consumerEnrollment,
    ...(publicKeyPin ? { rejectedDifferentPublicKey: true, heldWithoutPeerKey: true, acceptedReissuedLeaf: true } : { rejectedDifferentLeaf: true }),
    ...(packet.keyImpacts && { signedKeyImpactCheckpoints: Object.keys(packet.keyImpacts).length }),
    ...(packet.keyInventories && { signedKeyInventoryCheckpoints: Object.keys(packet.keyInventories).length }),
    ...(packet.cbomImport && { scopedCbomImportVerified: true }),
    ...(probeReceiptVerified && { probeReceiptVerified }),
    ...(checkpointBuildsVerified && { checkpointBuildsVerified }),
    ...(packet.currentReviews && { currentConsumerReviewsVerified: true }),
    ...(firstUseReceiptVerified && { firstUseReceiptVerified }), ...(targetLookups && { targetLookups }),
    ...(consumerMaterialLookup && { consumerMaterialLookup }) };
}

function verifyTargetLookups(lookups, names, cases, scope, publicKeyPin) {
  requireShape(lookups, names);
  function verifyQuery(envelope, checkpoint, field, fingerprint, { relation, zeroMatches, unknownReason } = {}) {
    const { payload } = openSignedEnvelope(envelope, 'trust-target-graph-impact', [scope.coordinator]);
    const result = verifyTrustExport(envelope, 'trust-target-graph-impact', scope);
    const { health, check, row } = cases[checkpoint];
    assert.deepEqual(payload.input, { scope: 'target', direction: 'consumers', action: 'revoke', [field]: fingerprint });
    assert.equal(result.subject.ref, fingerprint);
    assert.equal(result.scanned, 1);
    assert.equal(result.truncated, false);
    assert.deepEqual(result.coordinatorBuild, health.coordinatorBuild);
    assert.ok(result.at >= health.at && (!cases[checkpoint + 1] || result.at <= cases[checkpoint + 1].health.at),
      'Target lookup is outside the signed workflow checkpoint');
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.equal(graph.workflow, workflowId);
    assert.equal(graph.version, health.version);
    assert.equal(graph.policy, health.policy);
    assert.equal(graph.monitoringSince, health.since);
    const reference = check.evidence ? hash(check.evidence) : null;
    const tlsGaps = result.coverageWorkflows.flatMap(item => item.gaps.filter(gap => !gap.consumer));
    if (unknownReason) {
      const [gap] = tlsGaps;
      assert.equal(tlsGaps.length, 1);
      assert.equal(gap.reason, unknownReason);
      assert.equal(gap.owner.id, row.supportGroup);
      assert.equal(gap.path, row.path);
      assert.equal(gap.vantage, check.vantage);
      assert.equal(gap.evidenceSha256, reference);
    } else {
      assert.deepEqual(tlsGaps, []);
    }
    if (reference) {
      const observed = source => source.kind === 'probe' && source.reference === reference &&
        source.path === row.path && source.vantage === check.vantage && source.status === 'observed';
      assert.ok(graph.edges.some(edge => edge.relation === 'calls' && edge.sources.some(observed)));
      assert.equal(graph.workflowEvidenceReceiptTimes[reference], check.probeReceivedAt);
      if (relation) {
        const dependency = graph.edges.find(edge => edge.to === result.subject.id && edge.relation === relation && edge.sources.some(observed));
        assert.ok(dependency && result.workflowDependencies.some(item =>
          item.confidence === 'confirmed' && item.route.includes(dependency.id)));
      }
    }
    if (zeroMatches) assert.equal(result.matched, 0);
  }

  requireShape(lookups.waiting, ['absentKey']);
  const absentKey = openSignedEnvelope(lookups.waiting.absentKey, 'trust-target-graph-impact', [scope.coordinator]).payload.input.tlsServerKeySha256;
  assert.match(absentKey, sha256);
  verifyQuery(lookups.waiting.absentKey, 0, 'tlsServerKeySha256', absentKey,
    { zeroMatches: true, unknownReason: 'No current accepted TLS observation' });
  for (const [index, name] of names.entries()) {
    if (name === 'waiting') continue;
    const isRecovered = name === 'recovered';
    requireShape(lookups[name], ['certificate', 'key', ...(isRecovered ? ['ca', 'absentKey', ...(publicKeyPin ? ['formerLeaf'] : [])] : [])]);
    const { check } = cases[index];
    verifyQuery(lookups[name].certificate, index, 'certificateSha256', check.identitySha256, { relation: 'authenticates-with' });
    if (name === 'unknownPublicKey') {
      const replacementKey = cases.at(-1).check.transport.publicKeySha256;
      verifyQuery(lookups[name].key, index, 'tlsServerKeySha256', replacementKey,
        { unknownReason: 'The signed probe did not identify the TLS server public key' });
    } else {
      verifyQuery(lookups[name].key, index, 'tlsServerKeySha256', check.transport.publicKeySha256, { relation: 'authenticates-with' });
    }
    if (isRecovered) {
      verifyQuery(lookups[name].ca, index, 'certificateSha256', check.transport.trustAnchorSha256, { relation: 'trusts' });
      verifyQuery(lookups[name].absentKey, index, 'tlsServerKeySha256', absentKey, { zeroMatches: true });
      if (publicKeyPin) {
        verifyQuery(lookups[name].formerLeaf, index, 'certificateSha256', cases[1].check.identitySha256, { zeroMatches: true });
      }
    }
  }
  return { certificate: true, ca: true, serverKey: true, zeroMatch: true, ...(publicKeyPin && { sameKeyAcrossReissue: true }) };
}

function verifyConsumerMaterialLookup(packet, cases, scope, coordinatorBuild, publicKeyPin) {
  assert.ok(publicKeyPin, 'The consumer material lookup applies to the public-key pin drill');
  const { consumerMaterialLookup: lookups, plan } = packet;
  requireShape(lookups, ['declared', 'loaded', 'exercised', 'recovered', 'absent']);
  const [waiting, early] = cases;
  const recovered = cases.at(-1);
  const check = (document, fingerprint, from, until, matched, reason) => {
    const { payload } = openSignedEnvelope(document, 'trust-target-graph-impact', [scope.coordinator]);
    const result = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    assert.deepEqual(payload.input, { scope: 'target', direction: 'consumers', action: 'rotate', consumerDigestSha256: fingerprint });
    assert.equal(result.subject.ref, fingerprint);
    assert.deepEqual(result.coordinatorBuild, coordinatorBuild);
    assert.equal(result.coverageProtocol, 'consumer-material');
    assert.deepEqual([result.scanned, result.matched, result.truncated], [1, matched ? 1 : 0, false]);
    assert.ok(result.at >= from && result.at <= until, 'Consumer material lookup falls outside the drill checkpoint');
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.equal(graph.workflow, plan.workflow);
    assert.equal(graph.version, plan.version);
    assert.equal(graph.policy, plan.policy);
    assert.equal(graph.monitoringSince, recovered.health.since);
    const { payload: report } = openSignedEnvelope(graph.consumerCoverageEvidence, 'trust-consumer-report', [scope.coordinator]);
    const enrollment = graph.consumerStoreEnrollments.find(item => item.rule.id === plan.consumer);
    assert.equal(enrollment.rule.store, 'public-key-pin');
    assert.equal(enrollment.rule.refresh, 'manual');
    assert.equal(enrollment.rule.declaredDigest, plan.previousDigest);
    assert.deepEqual(result.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
      matched ? [[plan.workflow, recovered.row.supportGroup, 'potential']] : []);
    assert.deepEqual(result.coverageWorkflows.flatMap(item => item.gaps.map(gap =>
      [item.workflow, gap.path, gap.vantage, gap.consumer.id, gap.owner.id, gap.reason])), reason ?
      [[plan.workflow, recovered.row.path, recovered.check.vantage, plan.consumer, recovered.row.supportGroup, reason]] : []);
    return report.consumers.find(item => item.rule.id === plan.consumer).stages;
  };
  const declared = check(lookups.declared, plan.previousDigest, recovered.health.since, waiting.health.at,
    true, 'Consumer trust material is Unknown');
  assert.equal(declared.loaded.status, 'missing');
  assert.equal(declared.exercised.status, 'missing');

  const conflict = 'Loaded and exercised digests differ';
  const loaded = check(lookups.loaded, plan.replacementDigest, waiting.health.at, early.health.at, true, conflict);
  const exercised = check(lookups.exercised, plan.previousDigest, waiting.health.at, early.health.at, true, conflict);
  for (const stages of [loaded, exercised]) {
    assert.equal(stages.loaded.event.digest, plan.replacementDigest);
    assert.equal(stages.exercised.event.digest, plan.previousDigest);
    assert.ok(stages.loaded.receivedAt && stages.exercised.receivedAt);
    assert.ok(stages.exercised.event.stateAt < stages.loaded.event.stateAt);
  }
  const absent = hash('Unused consumer pin for the installed pin drill');
  const final = check(lookups.recovered, plan.replacementDigest, recovered.health.at, recovered.check.expiresAt, true);
  check(lookups.absent, absent, recovered.health.at, recovered.check.expiresAt);
  assert.equal(final.loaded.event.digest, plan.replacementDigest);
  assert.equal(final.exercised.event.digest, plan.replacementDigest);
  assert.ok(final.loaded.receivedAt && final.exercised.receivedAt);
  const application = recovered.row.after.applicationOutcome;
  assert.equal(application.status, 'passed');
  assert.equal(final.exercised.event.operationSha256, application.proof.operationSha256);
  assert.equal(hash(final.exercised.evidence), application.proof.useSha256);
  return { declaredDependency: true, loadedAndExercisedSeparately: true, acknowledgedUse: true, zeroMatches: true };
}

async function capture(state, publicKeyPin) {
  const read = file => readFileSync(join(state, file), 'utf8');
  const { verification } = readJSON(join(state, 'config.json')).targets[0];
  const { workflow, affected: path } = readJSON(join(state, 'manual-pin-workflow.json'));
  assert.equal(workflow, workflowId);
  const scope = verificationScope(verification);
  const target = scope.selected.targetId;
  const roleTokens = Object.fromEntries(['operator', 'reviewer', 'collector'].map(role => [role, read('fixture-' + role + '.token')]));
  const stageKeys = Object.fromEntries(['issuer', 'delivery', 'runtime'].map(role => [role, read('pin-' + role + '.key')]));
  const ledgerKey = read('application-signing.key');
  const observerFile = join(state, 'observer-signing.key');
  const pinDigest = cert => publicKeyPin ? keyDigest(cert) : digest(cert.raw);
  const material = (prefix, keyPrefix = prefix) => {
    const cert = read(prefix + '.pem');
    const x509 = new X509Certificate(cert);
    return { context: { cert, key: read(keyPrefix + '.key') }, digest: pinDigest(x509),
      certificateSha256: digest(x509.raw), publicKeySha256: keyDigest(x509),
      issuedAt: x509.validFromDate.toISOString(), validUntil: x509.validToDate.toISOString() };
  };
  const previous = material('previous-pin');
  const replacement = material('replacement-pin');
  const ledger = new Set();
  const service = createHttpsServer(previous.context, (req, res) => {
    const operation = req.headers['x-trustspan-operation'];
    if (req.url !== '/checkout' || typeof operation !== 'string' || !sha256.test(operation)) return res.writeHead(400).end();
    ledger.add(operation);
    res.end(responseBody);
  });
  service.listen(0, '127.0.0.1');
  await once(service, 'listening');
  const endpoint = new URL('https://localhost:' + service.address().port + '/checkout');
  const ca = read('ca.pem');
  const trustAnchorSha256 = digest(new X509Certificate(ca).raw);
  const absentKey = hash('Unused public key for the installed pin drill');
  const absentMaterial = hash('Unused consumer pin for the installed pin drill');
  const reissued = publicKeyPin ? material('replacement-pin-reissued', 'replacement-pin') : replacement;
  const base = '/trust-workflows/' + target + '/' + workflow;
  const vantage = 'checkout-client';
  let socket;
  async function api(role, route, body, expected = 200) {
    const response = await fetch('https://localhost:28795/api/v1' + route, {
      headers: { authorization: 'Bearer ' + roleTokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const data = await response.json();
    assert.equal(response.status, expected, data.error ?? route);
    return data;
  }
  try {
    const session = await api('reviewer', '/session/evidence?target=' + target);
    const { snapshotHash } = await api('reviewer', '/trust-workflows/' + target);
    const consumer = 'manual-checkout-pin';
    const cbomImport = publicKeyPin ? { path, componentRefs: ['previous-leaf', 'replacement-key'],
      bom: { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [
        { type: 'cryptographic-asset', name: 'Previous X.509 leaf', 'bom-ref': 'previous-leaf',
          cryptoProperties: { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } },
          hashes: [{ alg: 'SHA-256', content: new X509Certificate(previous.context.cert).fingerprint256.replaceAll(':', '').toLowerCase() }] },
        { type: 'cryptographic-asset', name: 'Replacement public key', 'bom-ref': 'replacement-key',
          cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
          hashes: [{ alg: 'SHA-256', content: replacement.digest }] },
      ] } } : null;
    const confirmation = { snapshot: snapshotHash, requiredPaths: [path],
      successCriterion: responseBody, maxAgeSeconds: 60, outcomes: { [path]: { ...outcome, signer: evidenceKeyId(ledgerKey) } },
      vantages: { [path]: [{ id: vantage, signer: evidenceKeyId(read('observer-signing.key')),
        endpoint: { ...httpsProbeAuthority(endpoint), requestTargetSha256: digest(endpoint.pathname) } }] },
      consumers: [{ id: consumer, path, vantage, store: publicKeyPin ? 'public-key-pin' : 'certificate-pin', refresh: 'manual', declaredDigest: previous.digest,
        issuer: evidenceKeyId(stageKeys.issuer), distribution: evidenceKeyId(stageKeys.delivery), runtime: evidenceKeyId(stageKeys.runtime) }],
      ...(cbomImport && { cbomImports: [cbomImport] }),
    };
    if (cbomImport) await api('reviewer', base + '/confirm', confirmation, 403);
    const enrollment = await api('operator', base + '/confirm', confirmation);
    if (cbomImport) assert.deepEqual(enrollment.cbomDeclarations, importCbomDeclarations([cbomImport], new Set([path])));
    const policy = hash('Installed manual pin policy');
    await api('operator', base + '/monitor', { version: enrollment.version, policy });
    const lookupMaterial = async fingerprint => (await api('reviewer', '/trust-settings/' + target + '/graph-impact',
      { consumerDigestSha256: fingerprint, scope: 'target', direction: 'consumers', action: 'rotate' })).evidence;
    const consumerMaterialLookup = publicKeyPin ? { declared: await lookupMaterial(previous.digest) } : null;
    const probeBinding = { targetSha256: scope.selected.targetSha256, workflow, version: enrollment.version, policy, path, lane: 'live', vantage };
    const runtimeBinding = { ...probeBinding, consumer };
    let loaded = { digest: previous.digest, stateAt: stamp() };
    let exercised = null;
    const socketPath = join(state, 'manual-pin.sock');
    socket = createHttpServer(processConsumerResponder(runtimeBinding, () => ({ loaded, exercised })));
    socket.listen(socketPath);
    await once(socket, 'listening');
    chmodSync(socketPath, 0o600);
    const pinFile = join(state, 'delivered-pin');
    writeFileSync(pinFile, replacement.digest);
    for (const [stage, signer, stateAt, validUntil] of [
      ['issued', stageKeys.issuer, replacement.issuedAt, replacement.validUntil], ['distributed', stageKeys.delivery, stamp(), null],
    ]) {
      await api('operator', base + '/consumer', signConsumerEvidence({ ...runtimeBinding, stage, digest: replacement.digest,
        stateAt, observedAt: stamp(), validUntil }, signer));
    }
    const submitState = async () => {
      const records = await collectRuntimeConsumer(runtimeBinding, socketPath);
      await api('collector', base + '/consumer-runtime', records.map(event => signConsumerEvidence(event, stageKeys.runtime)));
    };
    async function pinnedOrder(operationSha256) {
      const effective = loaded.digest;
      const response = await new Promise((resolve, reject) => {
        const client = request(endpoint, { ca, agent: false, signal: AbortSignal.timeout(4000),
          headers: { 'x-trustspan-operation': operationSha256 },
          checkServerIdentity(host, certificate) {
            return checkServerIdentity(host, certificate) ??
              (pinDigest(new X509Certificate(certificate.raw)) === effective ? undefined : new Error('The client rejected the different pin'));
          },
        }, incoming => {
          let body = '';
          incoming.setEncoding('utf8');
          incoming.on('error', reject);
          incoming.on('data', chunk => { body += chunk; });
          incoming.on('end', () => resolve({ status: incoming.statusCode, body }));
        });
        client.on('error', reject);
        client.end();
      });
      assert.deepEqual(response, { status: 200, body: responseBody });
      exercised = { digest: effective, stateAt: stamp(), operationSha256 };
      await submitState();
    }
    const observe = async (operationSha256, { omitPeerKey = false } = {}) => {
      let document = await runTrustProbe({ ...probeBinding, operationSha256, url: endpoint.href, caFile: join(state, 'ca.pem'),
        trustAnchorSha256, bindEndpoint: true, expectedStatus: 200, expectedBodySha256: digest(responseBody),
        disallowedIdentities: [], signingKeyFile: observerFile });
      if (omitPeerKey) {
        const key = read('observer-signing.key');
        const { payload } = openSignedEnvelope(document, 'workflow-check', [createPublicKey(key)]);
        const { publicKeySha256, ...transport } = payload.transport;
        assert.equal(publicKeySha256, replacement.digest);
        document = seal({ ...payload, transport }, key);
      }
      await api('operator', base + '/check', document);
    };
    const acknowledge = operationSha256 => {
      assert.ok(ledger.delete(operationSha256), 'The staging ledger must observe the actual checkout');
      return api('operator', base + '/outcome', signWorkflowOutcome({ ...probeBinding, ...outcome, operationSha256,
        eventSha256: hash({ operationSha256, source: outcome.source }), observedAt: stamp(), result: 'passed' }, ledgerKey));
    };
    const consumerReport = async () => (await api('reviewer', base + '/consumer-report')).evidence;
    const impact = async () => (await api('reviewer', '/trust-settings/' + target + '/impact', {
      kind: publicKeyPin ? 'consumer-digest' : 'certificate', id: previous.digest,
    })).evidence;
    const keyImpacts = {};
    const keyInventories = {};
    const targetLookups = {};
    const lookup = async (field, fingerprint) => (await api('reviewer', '/trust-settings/' + target + '/graph-impact',
      { [field]: fingerprint, scope: 'target', direction: 'consumers', action: 'revoke' })).evidence;
    const observeLookups = async (name, selected) => {
      targetLookups[name] = {
        certificate: await lookup('certificateSha256', selected.certificateSha256),
        key: await lookup('tlsServerKeySha256', selected.publicKeySha256),
      };
    };
    const keySnapshot = async (name, fingerprint) => {
      if (!publicKeyPin) return;
      const settings = '/trust-settings/' + target;
      const query = '?' + new URLSearchParams({ workflow });
      const view = await api('reviewer', settings + '/graph' + query);
      const key = view.nodes.find(node => node.kind === 'credential' && node.ref === fingerprint);
      assert.ok(key, 'The signed HTTPS observation must make the peer key queryable');
      const report = await api('reviewer', settings + '/graph-impact' + query,
        { revision: view.revision, subject: key.id, direction: 'consumers', action: 'revoke' });
      keyImpacts[name] = report.evidence;
    };
    const currentReviews = {};
    const snapshot = async name => {
      const checkpoint = { after: await consumerReport(), afterImpact: await impact(), workflowHealth: await api('reviewer', base + '/health-export') };
      const current = await api('reviewer', base + '/consumer-review');
      const view = await api('reviewer', '/trust-workflows/' + target);
      const [row] = view.workflows.find(item => item.id === workflow).consumerState;
      const offline = verifyCurrentConsumerReview(current, scope);
      assert.equal(offline.consumerEnrollment, 'verified');
      const [review] = offline.consumers;
      assert.equal(row.status, review.stageStatus);
      assert.deepEqual(row.timing, review.timing);
      assert.deepEqual(row.applicationOutcome, review.applicationOutcome);
      currentReviews[name] = current;
      if (publicKeyPin && name !== 'waiting') {
        const query = '?' + new URLSearchParams({ workflow, format: 'evidence' });
        keyInventories[name] = await api('reviewer', '/trust-settings/' + target + '/cbom' + query);
      }
      return checkpoint;
    };
    const order = () => hash(randomUUID());
    await pinnedOrder(order());
    const before = await consumerReport();
    const beforeImpact = await impact();
    service.setSecureContext(replacement.context);
    await assert.rejects(pinnedOrder(order()), /client rejected the different pin/);
    await submitState();
    const waiting = await snapshot('waiting');
    targetLookups.waiting = { absentKey: await lookup('tlsServerKeySha256', absentKey) };
    await api('collector', base + '/consumer-review', undefined, 403);

    const early = order();
    await observe(early);
    await delay(5);
    loaded = { digest: read('delivered-pin'), stateAt: stamp() };
    if (consumerMaterialLookup) {
      await submitState();
      consumerMaterialLookup.loaded = await lookupMaterial(replacement.digest);
      consumerMaterialLookup.exercised = await lookupMaterial(previous.digest);
    }
    await pinnedOrder(early);
    await acknowledge(early);
    const earlyProbe = await snapshot('earlyProbe');
    await keySnapshot('earlyProbe', replacement.digest);
    await observeLookups('earlyProbe', replacement);

    const different = order();
    service.setSecureContext(previous.context);
    await observe(different);
    service.setSecureContext(replacement.context);
    await pinnedOrder(different);
    await acknowledge(different);
    const differentLeaf = await snapshot('differentLeaf');
    await keySnapshot('differentLeaf', previous.digest);
    await observeLookups('differentLeaf', previous);
    let unknownPublicKey;
    if (publicKeyPin) {
      const legacy = order();
      await pinnedOrder(legacy);
      await observe(legacy, { omitPeerKey: true });
      await acknowledge(legacy);
      unknownPublicKey = await snapshot('unknownPublicKey');
      await observeLookups('unknownPublicKey', replacement);
      service.setSecureContext(reissued.context);
    }

    const final = order();
    await pinnedOrder(final);
    await observe(final);
    await acknowledge(final);
    const recovered = await snapshot('recovered');
    await keySnapshot('recovered', replacement.digest);
    await observeLookups('recovered', reissued);
    targetLookups.recovered.ca = await lookup('certificateSha256', trustAnchorSha256);
    targetLookups.recovered.absentKey = await lookup('tlsServerKeySha256', absentKey);
    if (publicKeyPin) {
      targetLookups.recovered.formerLeaf = await lookup('certificateSha256', replacement.certificateSha256);
      consumerMaterialLookup.recovered = await lookupMaterial(replacement.digest);
      consumerMaterialLookup.absent = await lookupMaterial(absentMaterial);
    }
    const plan = { schemaVersion: 2, workflow, version: enrollment.version, policy, consumer,
      previousDigest: previous.digest, replacementDigest: replacement.digest, requireCohortOutcomes: true };
    return { verification, session, plan, before, beforeImpact, waiting, earlyProbe, differentLeaf,
      ...(publicKeyPin && { unknownPublicKey, keyImpacts, keyInventories, cbomImport, consumerMaterialLookup }),
      recovered, currentReviews, targetLookups };
  } finally {
    service.closeAllConnections();
    await Promise.all([service, socket].filter(Boolean).map(server => new Promise(resolve => server.close(resolve))));
  }
}

const [mode, value, revision, ...flags] = process.argv.slice(2);
const allowedFlags = ['--public-key-pin', ...(mode === 'verify' ?
  ['--require-reload-receipts', '--require-checkpoint-builds', '--require-current-review', '--require-first-use', '--require-key-impact',
    '--require-key-inventory', '--require-cbom-import', '--require-target-lookups', '--require-consumer-material-lookup'] : [])];
assert.ok(['capture', 'verify'].includes(mode) && value && flags.every(flag => allowedFlags.includes(flag)),
  'Usage: node test/control/staging-manual-pin.mjs capture state-directory source-commit | verify packet source-commit [--public-key-pin] [--require-reload-receipts] [--require-checkpoint-builds] [--require-current-review] [--require-first-use] [--require-key-impact] [--require-key-inventory] [--require-cbom-import] [--require-target-lookups] [--require-consumer-material-lookup]');
assert.match(revision, gitCommit);
const publicKeyPin = flags.includes('--public-key-pin');
console.log(JSON.stringify(mode === 'capture' ? await capture(value, publicKeyPin) : verify(readJSON(value), revision, {
  publicKeyPin,
  requireReceiptTiming: flags.includes('--require-reload-receipts'),
  requireCheckpointBuilds: flags.includes('--require-checkpoint-builds'),
  requireCurrentReview: flags.includes('--require-current-review'),
  requireFirstUse: flags.includes('--require-first-use'),
  requireKeyImpact: flags.includes('--require-key-impact'),
  requireKeyInventory: flags.includes('--require-key-inventory'),
  requireCbomImport: flags.includes('--require-cbom-import'),
  requireTargetLookups: flags.includes('--require-target-lookups'),
  requireConsumerMaterialLookup: flags.includes('--require-consumer-material-lookup'),
})));
