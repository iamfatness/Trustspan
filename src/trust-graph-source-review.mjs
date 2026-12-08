import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape } from './release-state.mjs';
import { graphSourceReceiptKind, validateGraphSnapshot } from './trust-graph.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function verifySubmissionReceipt(ingestion, scope, now) {
  requireShape(ingestion, ['receipt', 'submission']);
  const receipt = verifyTrustExport(ingestion.receipt, graphSourceReceiptKind, scope, new Map(), now);
  const { payload: submission, signer } = openSignedEnvelope(ingestion.submission, 'trust-graph-source', scope.trust.evidenceKeys);
  validateGraphSnapshot(submission);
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
    const sourceEdges = match.route.filter(id => retainedIds.has(id) && restoredMatch.route.includes(id));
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

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const [source, verification, baseline, expired, restored, option, receipt, submission, ...extra] = process.argv.slice(2);
    if (source === '--verify-ingestion') {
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
