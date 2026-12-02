import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier } from './release-state.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function verifyGraphSourceRecovery(sourceId, { baseline, expired, restored }, scope, now = Date.now()) {
  assert.match(sourceId, identifier);
  function inspect(document) {
    const verified = verifyTrustExport(document, 'trust-graph-impact', scope, new Map(), now);
    const { payload: { graph, input } } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
    assert.ok(!graph.truncated && !verified.truncated, 'Supply complete graph exports for all three checkpoints');
    const source = graph.evidenceSources.find(item => item.id === sourceId);
    assert.ok(source, 'The graph is missing the enrolled source');
    const edges = graph.edges.filter(edge => edge.sources.some(item =>
      item.name === sourceId && item.kind === source.kind && item.reference === source.completeReceipt));
    return { graph, input, source, edges, evidenceSha256: hash(document) };
  }

  const [before, during, after] = [baseline, expired, restored].map(inspect);
  for (const checkpoint of [during, after]) {
    for (const field of ['workflow', 'version', 'policy', 'root']) {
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

  const expiredIds = new Set(during.edges.map(edge => edge.id));
  const restoredIds = new Set(after.edges.map(edge => edge.id));
  const retained = before.edges.filter(edge => expiredIds.has(edge.id) && restoredIds.has(edge.id));
  assert.ok(retained.length, 'The source must retain a relationship through expiry and refresh');
  const baselineNodes = new Map(before.graph.nodes.map(node => [node.id, node]));
  return {
    targetSha256: scope.selected.targetSha256, environment: scope.selected.environment,
    workflow: before.graph.workflow, workflowRevision: before.graph.version, source: sourceId,
    enrollment: before.source.enrollment, freshnessSeconds: before.source.maxAgeSeconds,
    relationships: retained.map(edge => ({ from: baselineNodes.get(edge.from).ref, to: baselineNodes.get(edge.to).ref, relation: edge.relation })),
    checkpoints: [before, during, after].map(({ graph, source, evidenceSha256 }) =>
      ({ at: graph.at, status: source.status, completeAt: source.completeAt, evidenceSha256 })),
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [source, verification, baseline, expired, restored, ...extra] = process.argv.slice(2);
    assert.ok(source && verification && baseline && expired && restored && !extra.length,
      'Usage: node src/trust-graph-source-review.mjs SOURCE verification.json baseline.json expired.json restored.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const review = verifyGraphSourceRecovery(source, {
      baseline: read(baseline), expired: read(expired), restored: read(restored),
    }, verificationScope(read(verification)));
    console.log(JSON.stringify(review));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
