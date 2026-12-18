import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape } from './release-state.mjs';
import { graphSourceObservationInRange, graphSourceReceiptKind, validateGraphSnapshot } from './trust-graph.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function openGraphSourceSnapshot(document, keys) {
  const { payload, signer } = openSignedEnvelope(document, 'trust-graph-source', keys);
  return { payload: validateGraphSnapshot(payload), signer };
}

function verifyGraphSourceEnvelope(bytes, expected, publicKey) {
  assert.ok(bytes.length <= 512 * 1024, 'Signed envelope exceeds the coordinator request limit');
  assert.equal(publicKey.asymmetricKeyType, 'ed25519', 'Use the adapter’s Ed25519 public key');
  const envelope = JSON.parse(bytes);
  const { payload, signer } = openGraphSourceSnapshot(envelope, [publicKey]);
  assert.deepEqual(payload, validateGraphSnapshot(expected), 'The signed adapter snapshot differs from the expected input');
  return { schemaVersion: payload.schemaVersion, source: payload.source, signer, coverage: payload.coverage,
    relationships: payload.edges.length, snapshotSha256: hash(envelope) };
}

function verifySubmissionReceipt(ingestion, scope, now) {
  requireShape(ingestion, ['receipt', 'submission']);
  const receipt = verifyTrustExport(ingestion.receipt, graphSourceReceiptKind, scope, new Map(), now);
  const { payload: submission, signer } = openGraphSourceSnapshot(ingestion.submission, scope.trust.evidenceKeys);
  const snapshotSha256 = hash(ingestion.submission);
  assert.equal(receipt.snapshotSha256, snapshotSha256, 'Submitted snapshot differs from its signed ingestion receipt');
  for (const field of ['targetSha256', 'workflow', 'version', 'source', 'enrollment', 'observedAt', 'coverage']) {
    assert.equal(receipt[field], submission[field], 'Ingestion receipt differs from the signed snapshot ' + field);
  }
  assert.equal(receipt.signer, signer, 'Ingestion receipt differs from the submitting signer');
  return { ...receipt, receiptSha256: hash(ingestion.receipt) };
}

export function verifyGraphSourceIngestion(result, scope, now = Date.now()) {
  requireShape(result, ['applied', 'coverage', 'disposition', 'receipt', 'submission']);
  const { applied, coverage, disposition, receipt, submission } = result;
  const verified = verifySubmissionReceipt({ receipt, submission }, scope, now);
  assert.equal(disposition, verified.disposition, 'Graph ingestion disposition differs from the signed receipt');
  assert.equal(coverage, verified.coverage, 'Graph ingestion coverage differs from the signed receipt');
  assert.equal(applied, verified.disposition === 'applied', 'Graph ingestion apply status differs from the signed receipt');
  return verified;
}

export function verifyGraphSourceSubmission(submission, impact, scope, now = Date.now()) {
  const { payload, signer } = openGraphSourceSnapshot(submission, scope.trust.evidenceKeys);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Graph evidence belongs to another target');
  assert.ok(graphSourceObservationInRange(payload.observedAt, now), 'Graph evidence is outside the receipt window');
  verifyTrustExport(impact, 'trust-graph-impact', scope, new Map(), now);
  const { payload: { graph } } = openSignedEnvelope(impact, 'trust-graph-impact', [scope.coordinator]);
  assert.ok(payload.workflow === graph.workflow && payload.version === graph.version, 'Graph evidence belongs to another workflow revision');
  const source = graph.evidenceSources.find(item => item.id === payload.source);
  assert.ok(source && source.enrollment === payload.enrollment && source.signer === signer,
    'Graph snapshot is outside the enrolled source or signer');
  const snapshotSha256 = hash(submission);
  const currentSnapshotSha256 = source.receipt;
  const currentObservedAt = source.observedAt;
  if (payload.observedAt === currentObservedAt) {
    assert.equal(snapshotSha256, currentSnapshotSha256, 'Conflicting graph source snapshot timestamp');
  }
  const expectedDisposition = currentObservedAt === null || payload.observedAt > currentObservedAt ? 'applied' :
    payload.observedAt === currentObservedAt ? 'duplicate' : 'older';
  return { targetSha256: payload.targetSha256, environment: scope.selected.environment, workflow: payload.workflow,
    workflowRevision: payload.version, source: payload.source, enrollment: payload.enrollment, signer, observedAt: payload.observedAt,
    coverage: payload.coverage, snapshotSha256, currentSnapshotSha256, currentObservedAt, expectedDisposition,
    graphAt: graph.at, graphRevision: graph.revision, graphSha256: hash(impact) };
}

export function verifyGraphSourceQualification(packet, scope, now = Date.now()) {
  requireShape(packet, ['schemaVersion', 'kind', 'evidenceClass', 'applied', 'duplicate', 'older', 'impact']);
  assert.equal(packet.schemaVersion, 1, 'Unsupported graph source qualification version');
  assert.equal(packet.kind, 'graph-source-qualification', 'Supply a graph source qualification packet');
  assert.ok(['fixture', 'owned-staging', 'live-customer'].includes(packet.evidenceClass), 'Specify the exercise environment');
  const receipts = ['applied', 'duplicate', 'older'].map(disposition => {
    const receipt = verifySubmissionReceipt(packet[disposition], scope, now);
    assert.equal(receipt.disposition, disposition, 'Expected a signed ' + disposition + ' ingestion result');
    return receipt;
  });
  const [applied, duplicate, older] = receipts;
  assert.equal(applied.coverage, 'complete', 'Apply a complete snapshot before retrying it');
  assert.ok(applied.at <= duplicate.at && duplicate.at <= older.at, 'Submit the applied snapshot, duplicate and older snapshot in order');
  for (const receipt of [duplicate, older]) {
    for (const field of ['workflow', 'version', 'source', 'enrollment', 'signer']) {
      assert.equal(receipt[field], applied[field], 'Use the same graph source enrollment for all submissions');
    }
    assert.equal(receipt.currentSnapshotSha256, applied.snapshotSha256, 'A retry or an older snapshot changed the retained snapshot');
    assert.equal(receipt.currentObservedAt, applied.observedAt, 'Retained observation time differs from the applied snapshot');
  }

  const verified = verifyTrustExport(packet.impact, 'trust-graph-impact', scope, new Map(), now);
  const { payload: { graph, input, result, coordinatorBuild } } = openSignedEnvelope(packet.impact, 'trust-graph-impact', [scope.coordinator]);
  assert.ok(!verified.truncated && graph.at >= older.at, 'Export a complete graph query after the last submission');
  assert.ok(graph.workflow === applied.workflow && graph.version === applied.version && graph.policy &&
    graph.monitoringSince <= applied.observedAt, 'Graph query must use the enrolled workflow and monitoring session');
  const source = graph.evidenceSources.find(item => item.id === applied.source);
  assert.ok(source?.status === 'current' && source.enrollment === applied.enrollment && source.signer === applied.signer &&
    source.receipt === applied.snapshotSha256 && source.completeReceipt === applied.snapshotSha256 && source.completeAt === applied.observedAt,
  'The signed graph must use the retained complete snapshot from the qualified source');
  const sourceEdges = new Set(graph.edges.filter(edge => edge.sources.some(record => record.name === source.id &&
    record.kind === source.kind && record.reference === applied.snapshotSha256)).map(edge => edge.id));
  const candidates = input.direction === 'consumers' ? result.matches.filter(match => match.node.id === graph.root) : result.matches;
  assert.ok(input.direction === 'consumers' ? result.rootAffected : input.subject === graph.root,
    'Query the enrolled workflow entry or trace a dependency back to it');
  const matches = candidates.flatMap(({ node, route, confidence, owner }) => {
    const relationships = route.filter(id => sourceEdges.has(id));
    return relationships.length ? [{ node, route, confidence, owner, relationships }] : [];
  });
  assert.ok(matches.length, 'The signed workflow query must traverse a relationship from the applied snapshot');
  return { evidenceClass: packet.evidenceClass, evidenceClassSource: 'packet-declared', targetSha256: applied.targetSha256,
    environment: scope.selected.environment, workflow: applied.workflow, workflowRevision: applied.version, policy: graph.policy,
    source: applied.source, sourceKind: source.kind, enrollment: applied.enrollment, sourceSigner: applied.signer,
    qualificationSha256: hash(packet), retainedSnapshotSha256: applied.snapshotSha256, receipts,
    query: { at: graph.at, graphRevision: graph.revision, direction: input.direction, action: input.action, subject: result.subject,
      matches, gaps: result.gaps, evidenceSha256: hash(packet.impact) }, ...(coordinatorBuild && { coordinatorBuild }) };
}

function verifyRecoverySubmission(ingestion, expired, restored, scope, now) {
  const receipt = Object.hasOwn(ingestion, 'applied') ? verifyGraphSourceIngestion(ingestion, scope, now) :
    verifySubmissionReceipt(ingestion, scope, now);
  assert.equal(receipt.disposition, 'applied', 'Use the receipt that applied the recovery snapshot');
  assert.ok(receipt.at >= expired.graph.at && receipt.at <= restored.graph.at, 'Ingestion receipt is outside the recovery checkpoints');
  assert.equal(restored.source.signer, receipt.signer, 'Restored graph uses a different enrolled signer');
  assert.equal(restored.source.receipt, receipt.snapshotSha256, 'Restored graph did not retain the submitted snapshot');
  assert.equal(restored.source.completeReceipt, receipt.snapshotSha256, 'Restored graph uses a different complete snapshot');
  return { appliedAt: receipt.at, snapshotSha256: receipt.snapshotSha256, receiptSha256: receipt.receiptSha256 };
}

export function verifyGraphSourceRecovery(sourceId, { baseline, expired, restored, ingestion }, scope, now = Date.now()) {
  assert.match(sourceId, identifier);
  function inspect(document) {
    const verified = verifyTrustExport(document, 'trust-graph-impact', scope, new Map(), now);
    const { payload: { graph, input, result } } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
    assert.ok(!graph.truncated && !verified.truncated, 'Supply complete graph exports for all three checkpoints');
    const source = graph.evidenceSources.find(item => item.id === sourceId);
    assert.ok(source, 'The graph is missing the enrolled source');
    const edges = graph.edges.filter(edge => edge.sources.some(item =>
      item.name === sourceId && item.kind === source.kind && item.reference === source.completeReceipt));
    return { graph, input, result, source, edges, evidenceSha256: hash(document) };
  }

  const [before, during, after] = [baseline, expired, restored].map(inspect);
  for (const checkpoint of [during, after]) {
    for (const field of ['workflow', 'version', 'policy', 'root', 'monitoringSince', 'maxAgeSeconds']) {
      assert.equal(checkpoint.graph[field], before.graph[field], 'Use the same enrolled workflow at every checkpoint');
    }
    for (const field of ['subject', 'direction', 'action']) {
      assert.equal(checkpoint.input[field], before.input[field], 'Repeat the same graph query at every checkpoint');
    }
    for (const field of ['enrollment', 'signer', 'kind', 'maxAgeSeconds']) {
      assert.equal(checkpoint.source[field], before.source[field], 'Keep the same source enrollment during the drill');
    }
  }
  assert.ok(before.graph.at < during.graph.at && during.graph.at < after.graph.at, 'Capture baseline, expiry, and refresh in order');
  assert.deepEqual([before.source.status, during.source.status, after.source.status], ['current', 'stale', 'current'],
    'Expected a current source, its expiry, and a fresh complete result');
  assert.equal(during.source.completeReceipt, before.source.completeReceipt, 'The expired snapshot differs from the baseline receipt');
  assert.ok(after.source.completeAt >= during.graph.at && after.source.completeReceipt !== before.source.completeReceipt,
    'A new complete snapshot must follow the expiry checkpoint');
  const verifiedIngestion = ingestion === undefined ? null : verifyRecoverySubmission(ingestion, during, after, scope, now);

  const expiredIds = new Set(during.edges.map(edge => edge.id));
  const restoredIds = new Set(after.edges.map(edge => edge.id));
  const retained = before.edges.filter(edge => expiredIds.has(edge.id) && restoredIds.has(edge.id));
  assert.ok(retained.length, 'The source must retain a relationship through expiry and refresh');
  const retainedIds = new Set(retained.map(edge => edge.id));
  const expiredMatches = new Map(during.result.matches.map(match => [match.node.id, match]));
  const restoredMatches = new Map(after.result.matches.map(match => [match.node.id, match]));
  const queriedMatches = before.result.matches.flatMap(match => {
    const expiredMatch = expiredMatches.get(match.node.id);
    const restoredMatch = restoredMatches.get(match.node.id);
    if (!expiredMatch || !restoredMatch) return [];
    const sourceEdges = match.route.filter(id => retainedIds.has(id) && expiredMatch.route.includes(id) && restoredMatch.route.includes(id));
    if (!sourceEdges.length) return [];
    return [{ kind: match.node.kind, ref: match.node.ref, sourceEdges,
      checkpoints: [match, expiredMatch, restoredMatch].map(({ confidence, owner, route }) => ({ confidence, owner, route })) }];
  });
  assert.ok(queriedMatches.length, 'The repeated query must traverse a retained relationship from the enrolled source');
  const baselineNodes = new Map(before.graph.nodes.map(node => [node.id, node]));
  return {
    targetSha256: scope.selected.targetSha256, environment: scope.selected.environment,
    workflow: before.graph.workflow, workflowRevision: before.graph.version, source: sourceId,
    enrollment: before.source.enrollment, sourceSigner: before.source.signer, freshnessSeconds: before.source.maxAgeSeconds,
    query: { subject: before.result.subject, direction: before.input.direction, action: before.input.action, matches: queriedMatches },
    relationships: retained.map(edge => ({ id: edge.id, from: baselineNodes.get(edge.from).ref, to: baselineNodes.get(edge.to).ref, relation: edge.relation })),
    checkpoints: [before, during, after].map(({ graph, source, evidenceSha256 }) =>
      ({ at: graph.at, status: source.status, completeAt: source.completeAt, completeReceiptSha256: source.completeReceipt, evidenceSha256 })),
    ...(verifiedIngestion && { ingestion: verifiedIngestion }),
  };
}

function verifyLifecycleIncident(document, graph, recovery, coordinatorBuild, scope, now) {
  const reviewed = verifyTrustExport(document, 'trust-incident', scope, new Map(), now);
  assert.ok(reviewed.openingCutoffVerified && reviewed.recoveryVerified && !reviewed.missingEvidenceEvents,
    'Supply a complete signed incident with verified opening and recovery');
  const { payload } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
  assert.equal(payload.workflow, graph.workflow, 'The incident belongs to another adapter workflow');
  assert.deepEqual(payload.coordinatorBuild, coordinatorBuild, 'The incident belongs to another coordinator build');
  assert.ok(payload.checks.every(check => check.version === graph.version && check.policy === graph.policy &&
    check.since === graph.monitoringSince), 'The incident belongs to another workflow revision, policy, or monitoring session');
  const opening = payload.events[0];
  const closure = payload.events.at(-1);
  const [baseline, expired, restored] = recovery.checkpoints;
  assert.ok(baseline.at < opening.at && opening.at <= expired.at && restored.at < closure.at,
    'Capture the source expiry and refresh while the incident is open');

  const routeEdges = new Set(recovery.query.matches.flatMap(match => match.checkpoints[1].route));
  const refs = new Map(graph.nodes.map(node => [node.id, node.ref]));
  const relatedPaths = new Set(graph.edges.filter(edge => edge.relation === 'calls' && routeEdges.has(edge.id))
    .map(edge => hash({ from: refs.get(edge.from), to: refs.get(edge.to) })));
  const affected = closure.affected.filter(pair => relatedPaths.has(pair.path));
  assert.ok(affected.length, 'The expired adapter route must traverse an affected workflow path');
  const { paths: recoveryPaths, probeReceiptCutoff } = payload.checks.at(-1);
  const outcomes = affected.map(({ path, vantage }) => {
    const row = recoveryPaths.find(row => row.path.id === path);
    const check = row && pathChecks(row).find(check => (check.vantage ?? null) === (vantage ?? null));
    const outcome = check?.outcome;
    assert.ok(row?.owner?.id && check?.evidence && check.operationSha256 && check.observedAt >= restored.at &&
      outcome?.evidence && outcome.provenance === 'application' && outcome.status === 'passed' &&
      outcome.observedAt >= restored.at,
    'Verify the operation and its signed application outcome after the adapter refresh');
    if (probeReceiptCutoff) {
      assert.ok(typeof check.probeReceivedAt === 'string' && check.probeReceivedAt >= restored.at,
        'The coordinator must record the workflow probe receipt at or after the restored graph checkpoint');
      assert.ok(outcome.receivedAt >= restored.at,
        'The coordinator must record the application acknowledgment receipt at or after the restored graph checkpoint');
    }
    return { path, observer: vantage ?? null, supportGroup: row.owner.id, operationSha256: check.operationSha256,
      probeSha256: hash(check.evidence), outcomeSha256: hash(outcome.evidence),
      ...(probeReceiptCutoff && { probeReceivedAt: check.probeReceivedAt, outcomeReceivedAt: outcome.receivedAt }) };
  });
  return { id: reviewed.incident, openedAt: opening.at, recoveredAt: closure.at, outcomes, evidenceSha256: hash(document),
    ...(probeReceiptCutoff && { recoveryReceiptTimingVerified: true }) };
}

export function verifyGraphSourceLifecycle(packet, scope, now = Date.now()) {
  assert.ok([1, 2].includes(packet?.schemaVersion), 'Unsupported graph source lifecycle version');
  const checksIncident = packet.schemaVersion === 2;
  requireShape(packet, ['schemaVersion', 'kind', 'baseline', 'expired', 'qualification', ...(checksIncident ? ['incident'] : [])]);
  assert.equal(packet.kind, 'graph-source-lifecycle', 'Supply a graph source lifecycle packet');
  const { baseline, expired, qualification } = packet;
  const qualified = verifyGraphSourceQualification(qualification, scope, now);
  const recovery = verifyGraphSourceRecovery(qualified.source, {
    baseline, expired, restored: qualification.impact, ingestion: qualification.applied,
  }, scope, now);
  for (const checkpoint of [baseline, expired]) {
    const { payload } = openSignedEnvelope(checkpoint, 'trust-graph-impact', [scope.coordinator]);
    assert.deepEqual(payload.coordinatorBuild, qualified.coordinatorBuild, 'Use the same coordinator build throughout the lifecycle exercise');
  }
  const qualifiedMatches = new Map(qualified.query.matches.map(match => [JSON.stringify([match.node.kind, match.node.ref]), match]));
  const matches = recovery.query.matches.filter(({ kind, ref, sourceEdges }) => {
    const match = qualifiedMatches.get(JSON.stringify([kind, ref]));
    return match?.relationships.some(id => sourceEdges.includes(id));
  });
  assert.ok(matches.length, 'Follow the qualified source relationship through expiry and restoration');
  const matchedRecovery = { ...recovery, query: { ...recovery.query, matches } };
  const result = { schemaVersion: packet.schemaVersion, kind: 'graph-source-lifecycle-review', lifecycleSha256: hash(packet),
    qualification: qualified, recovery: matchedRecovery };
  if (checksIncident) {
    const { payload: { graph } } = openSignedEnvelope(expired, 'trust-graph-impact', [scope.coordinator]);
    result.incident = verifyLifecycleIncident(packet.incident, graph, matchedRecovery, qualified.coordinatorBuild, scope, now);
  }
  return result;
}

const adapterReviewKind = 'trust-graph-adapter-review';

function adapterReviewClaim(lifecycle, { team, implementation, findings }, reviewedAt, requireRecoveryReceipts) {
  assert.ok(lifecycle.incident, 'Adapter review requires signed workflow incident recovery');
  if (requireRecoveryReceipts) assert.equal(lifecycle.incident.recoveryReceiptTimingVerified, true,
    'Adapter review requires recorded probe and application receipts after the restored graph checkpoint');
  assert.match(team, identifier, 'Supply the reviewed adapter team identifier');
  assert.ok(implementation?.length && findings?.length, 'Supply the exact adapter artifact and review findings');
  const { qualification, incident } = lifecycle;
  return { schemaVersion: 1, kind: adapterReviewKind, lifecycleSha256: lifecycle.lifecycleSha256,
    targetSha256: qualification.targetSha256, workflow: qualification.workflow, source: qualification.source,
    evidenceClass: qualification.evidenceClass, incident: incident.id, team, implementationSha256: digest(implementation),
    findingsSha256: digest(findings), reviewedAt, ...(requireRecoveryReceipts && { recoveryReceiptsVerified: true }) };
}

function verifyAdapterReviewClaim(document, lifecycle, evidence, scope, now) {
  const { payload, signer } = openSignedEnvelope(document, adapterReviewKind, scope.trust.approvalKeys);
  assert.ok(signer !== lifecycle.qualification.sourceSigner && signer !== evidenceKeyId(scope.coordinator),
    'Adapter review requires an independent approval key');
  const expected = adapterReviewClaim(lifecycle, evidence, payload.reviewedAt, Object.hasOwn(payload, 'recoveryReceiptsVerified'));
  assert.deepEqual(payload, expected, 'The adapter review differs from the lifecycle packet, team, implementation, or findings');
  const reviewed = Date.parse(payload.reviewedAt);
  assert.ok(Number.isFinite(reviewed) && payload.reviewedAt === new Date(reviewed).toISOString() &&
    payload.reviewedAt >= lifecycle.incident.recoveredAt && reviewed <= now + 5_000,
  'Record adapter review after verified workflow recovery');
  return { ...payload, reviewer: signer, reviewSha256: hash(document) };
}

export function verifyGraphAdapterReview(document, packet, evidence, scope, now = Date.now()) {
  return verifyAdapterReviewClaim(document, verifyGraphSourceLifecycle(packet, scope, now), evidence, scope, now);
}

export function approveGraphAdapterReview(packet, evidence, scope, signingKey, now = Date.now()) {
  const lifecycle = verifyGraphSourceLifecycle(packet, scope, now);
  const document = seal(adapterReviewClaim(lifecycle, evidence, new Date(now).toISOString(), true), signingKey);
  verifyAdapterReviewClaim(document, lifecycle, evidence, scope, now);
  return document;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const [source, verification, baseline, expired, restored, option, receipt, submission, ...extra] = process.argv.slice(2);
    if (source === '--verify-envelope') {
      assert.ok(verification && baseline && expired && restored === undefined,
        'Usage: node src/trust-graph-source-review.mjs --verify-envelope snapshot.json signed.json adapter-public.pem');
      const publicKey = readFileSync(expired, 'utf8');
      assert.match(publicKey, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Use the adapter’s Ed25519 public key');
      console.log(JSON.stringify(verifyGraphSourceEnvelope(readFileSync(baseline), read(verification), createPublicKey(publicKey))));
    } else if (source === '--approve-adapter-review' || source === '--verify-adapter-review') {
      const [, scopeFile, packetFile, team, implementationFile, findingsFile, keyOrReview, ...rest] = process.argv.slice(2);
      const requireRecoveryReceipts = source === '--verify-adapter-review' && rest.length === 1 && rest[0] === '--require-recovery-receipts';
      assert.ok(scopeFile && packetFile && team && implementationFile && findingsFile && keyOrReview && (!rest.length || requireRecoveryReceipts),
        'Supply verification.json, incident-lifecycle.json, team ID, adapter artifact, findings file, and approval key or signed review');
      const scope = verificationScope(read(scopeFile));
      const lifecycle = read(packetFile);
      const evidence = { team, implementation: readFileSync(implementationFile), findings: readFileSync(findingsFile) };
      const result = source === '--approve-adapter-review' ? approveGraphAdapterReview(lifecycle, evidence, scope, readFileSync(keyOrReview)) :
        verifyGraphAdapterReview(read(keyOrReview), lifecycle, evidence, scope);
      if (requireRecoveryReceipts) assert.equal(result.recoveryReceiptsVerified, true, 'The signed review does not verify recovery receipt times');
      console.log(JSON.stringify(result));
    } else if (source === '--verify-submission') {
      assert.ok(verification && baseline && expired && restored === undefined,
        'Usage: node src/trust-graph-source-review.mjs --verify-submission verification.json graph-report.json submitted.json');
      console.log(JSON.stringify(verifyGraphSourceSubmission(read(expired), read(baseline), verificationScope(read(verification)))));
    } else if (source === '--assemble-lifecycle') {
      const [, scopeFile, evidenceClass, baselineFile, expiredFile, restoredFile, appliedSubmissionFile,
        appliedResponseFile, duplicateResponseFile, olderSubmissionFile, olderResponseFile, incidentFile, ...rest] = process.argv.slice(2);
      assert.ok(incidentFile && !rest.length,
        'Usage: node src/trust-graph-source-review.mjs --assemble-lifecycle verification.json EVIDENCE-CLASS baseline.json expired.json restored.json applied-submission.json applied-response.json duplicate-response.json older-submission.json older-response.json incident.json');
      const current = read(appliedSubmissionFile);
      const packet = { schemaVersion: 2, kind: 'graph-source-lifecycle', baseline: read(baselineFile), expired: read(expiredFile),
        incident: read(incidentFile), qualification: {
          schemaVersion: 1, kind: 'graph-source-qualification', evidenceClass, impact: read(restoredFile),
          applied: { receipt: read(appliedResponseFile).receipt, submission: current },
          duplicate: { receipt: read(duplicateResponseFile).receipt, submission: current },
          older: { receipt: read(olderResponseFile).receipt, submission: read(olderSubmissionFile) },
        } };
      const result = verifyGraphSourceLifecycle(packet, verificationScope(read(scopeFile)));
      assert.equal(result.incident.recoveryReceiptTimingVerified, true, 'Supply signed recovery receipt times after the restored graph checkpoint');
      console.log(JSON.stringify(packet));
    } else if (source === '--verify-lifecycle') {
      const [, scopeFile, lifecycleFile, ...requirements] = process.argv.slice(2);
      assert.ok(scopeFile && lifecycleFile && requirements.every(flag => ['--require-incident', '--require-recovery-receipts'].includes(flag)),
        'Usage: node src/trust-graph-source-review.mjs --verify-lifecycle verification.json lifecycle.json [--require-incident] [--require-recovery-receipts]');
      const result = verifyGraphSourceLifecycle(read(lifecycleFile), verificationScope(read(scopeFile)));
      if (requirements.includes('--require-incident')) assert.ok(result.incident, 'The lifecycle packet is missing signed workflow incident recovery');
      if (requirements.includes('--require-recovery-receipts')) assert.equal(result.incident?.recoveryReceiptTimingVerified, true,
        'The lifecycle packet is missing verified recovery receipt times');
      console.log(JSON.stringify(result));
    } else if (source === '--verify-qualification') {
      assert.ok(verification && baseline && expired === undefined,
        'Usage: node src/trust-graph-source-review.mjs --verify-qualification verification.json qualification.json');
      console.log(JSON.stringify(verifyGraphSourceQualification(read(baseline), verificationScope(read(verification)))));
    } else if (source === '--verify-ingestion') {
      assert.ok(verification && baseline && expired === undefined,
        'Usage: node src/trust-graph-source-review.mjs --verify-ingestion verification.json collector-result.json');
      console.log(JSON.stringify(verifyGraphSourceIngestion(read(baseline), verificationScope(read(verification)))));
    } else {
      assert.ok(source && verification && baseline && expired && restored && !extra.length &&
        (option === undefined || option === '--ingestion' && receipt && submission ||
          option === '--ingestion-bundle' && receipt && submission === undefined),
      'Usage: node src/trust-graph-source-review.mjs SOURCE verification.json baseline.json expired.json restored.json [--ingestion receipt.json submitted.json | --ingestion-bundle collector-result.json]');
      const ingestion = option === '--ingestion-bundle' ? read(receipt) :
        option === '--ingestion' ? { receipt: read(receipt), submission: read(submission) } : undefined;
      const review = verifyGraphSourceRecovery(source, {
        baseline: read(baseline), expired: read(expired), restored: read(restored), ingestion,
      }, verificationScope(read(verification)));
      console.log(JSON.stringify(review));
    }
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
