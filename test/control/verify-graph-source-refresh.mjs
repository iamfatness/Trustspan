import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { verifyGraphSourceIngestion, verifyGraphSourceRecovery } from '../../src/trust-graph-source-review.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...flags] = process.argv.slice(2);
assert.ok(file && flags.every(flag => ['--require-ingestion-receipts', '--require-alternative-expiry', '--require-recovery-submission',
  '--require-ingestion-bundles'].includes(flag)),
  'Usage: node test/control/verify-graph-source-refresh.mjs evidence.json source-commit [--require-ingestion-receipts] [--require-alternative-expiry] [--require-recovery-submission] [--require-ingestion-bundles]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const fixture = signed(evidence, 'graph-source-refresh');
assert.equal(fixture.schemaVersion, 1);
assert.equal(fixture.evidenceClass, 'fixture');
assert.equal(fixture.sourceRevision, sourceRevision);

const checkpoints = ['study', 'afterRefresh', 'partial', 'stale', 'restored'].map(name => {
  const document = fixture[name];
  const verified = verifyTrustExport(document, 'trust-graph-impact', scope);
  assert.equal(verified.rootAffected, true);
  assert.equal(verified.queryMeasurement.scannedWorkflows, 1);
  const record = signed(document, 'trust-graph-impact');
  assert.equal(record.graph.workflow, 'checkout');
  assert.equal(record.graph.owner.id, 'ops');
  assert.equal(record.input.action, 'revoke');
  assert.equal(record.input.direction, 'consumers');
  assert.equal(record.result.subject.kind, 'credential');
  assert.equal(record.graph.truncated, false);
  assert.equal(record.result.truncated, false);
  return record;
});
const [baseline, refreshed, partial, stale, restored] = checkpoints;
if (flags.includes('--require-recovery-submission')) assert.ok(fixture.submittedRecovery, 'Current package requires a signed adapter recovery submission');
if (flags.includes('--require-ingestion-bundles')) assert.ok(fixture.ingestionBundles, 'Current package requires bundled submissions and receipts');
if (fixture.ingestionBundles) {
  const verified = fixture.ingestionBundles.map(bundle => verifyGraphSourceIngestion(bundle, scope));
  assert.deepEqual(verified.map(item => item.disposition), ['applied', 'duplicate', 'older']);
  assert.deepEqual(verified.map(item => item.receiptSha256), fixture.ingestionReceipts.map(hash));
}
if (fixture.beforeExpiry) {
  const drill = { baseline: fixture.beforeExpiry, expired: fixture.stale, restored: fixture.restored,
    ...(fixture.submittedRecovery && {
      ingestion: fixture.ingestionBundles?.[0] ?? { receipt: fixture.ingestionReceipts?.[0], submission: fixture.submittedRecovery },
    }) };
  const review = verifyGraphSourceRecovery('mesh-east', drill, scope);
  if (fixture.submittedRecovery) assert.equal(review.ingestion.snapshotSha256, hash(fixture.submittedRecovery));
  assert.ok(review.relationships.some(item => item.from === 'checkout-gateway' &&
    item.to === 'settlement-jobs' && item.relation === 'publishes-to'));
  const checkout = review.query.matches.find(match => match.ref === 'entry:checkout');
  assert.deepEqual(checkout.checkpoints.map(item => item.confidence), ['confirmed', 'unknown', 'confirmed']);
  assert.ok(checkout.sourceEdges.some(id => review.relationships.find(edge => edge.id === id)?.relation === 'publishes-to'));
  assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...drill, baseline: fixture.study }, scope),
    /expired snapshot differs from the baseline receipt/);
  assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...drill, baseline: fixture.study, expired: fixture.partial }, scope),
    /Expected a current source, its expiry/);
  assert.throws(() => verifyGraphSourceRecovery('mesh-east', { ...drill, restored: fixture.afterRefresh }, scope),
    /Capture baseline, expiry, and refresh in order/);
}
if (fixture.submittedRecovery) assert.ok(fixture.beforeExpiry, 'The recovery submission requires a signed baseline before expiry');
const meshSource = record => record.graph.evidenceSources.find(source => source.id === 'mesh-east');
if (flags.includes('--require-ingestion-receipts')) assert.ok(fixture.ingestionReceipts, 'Current package requires signed graph ingestion receipts');
if (fixture.ingestionReceipts) {
  const current = meshSource(restored);
  const receipts = fixture.ingestionReceipts.map(document => verifyTrustExport(document, 'trust-graph-source-receipt', scope));
  assert.deepEqual(receipts.map(receipt => receipt.disposition), ['applied', 'duplicate', 'older']);
  assert.ok(receipts[0].at < receipts[1].at && receipts[1].at < receipts[2].at && receipts[2].at < restored.at);
  for (const receipt of receipts) {
    assert.equal(receipt.workflow, restored.graph.workflow);
    assert.equal(receipt.version, restored.graph.version);
    assert.equal(receipt.source, current.id);
    assert.equal(receipt.enrollment, current.enrollment);
    assert.equal(receipt.signer, current.signer);
    assert.equal(receipt.currentSnapshotSha256, current.receipt);
    assert.equal(receipt.currentObservedAt, current.observedAt);
  }
  assert.equal(receipts[2].coverage, 'unavailable');
  assert.equal(current.status, 'current');
}
const federationSource = record => record.graph.evidenceSources.find(source => source.id === 'verifier-east');
const inventorySource = record => record.graph.evidenceSources.find(source => source.id === 'deploy-manifest');
const matches = (record, ref) => record.result.matches.find(match => match.node.ref === ref);
const baselineSummary = verifyTrustExport(fixture.study, 'trust-graph-impact', scope);
const [alternative] = baselineSummary.observedAlternatives;
const federation = federationSource(baseline);
assert.equal(baselineSummary.observedAlternatives.length, 1);
assert.equal(alternative.consumer.ref, 'partner-federation');
assert.equal(alternative.alternative.ref, hash('replacement signing key'));
assert.equal(alternative.owner.id, 'ops');
assert.deepEqual(alternative.observations, [{ source: federation.id, sourceKind: 'runtime', observedAt: federation.observedAt,
  evidenceSha256: federation.receipt }]);
if (flags.includes('--require-alternative-expiry')) assert.ok(fixture.afterAlternativeExpiry, 'Current package requires signed alternative expiry evidence');
if (fixture.afterAlternativeExpiry) {
  const expired = signed(fixture.afterAlternativeExpiry, 'trust-graph-impact');
  const summary = verifyTrustExport(fixture.afterAlternativeExpiry, 'trust-graph-impact', scope);
  assert.equal(expired.graph.version, baseline.graph.version);
  assert.equal(expired.input.subject, baseline.input.subject);
  assert.equal(Date.parse(expired.at), Date.parse(federation.observedAt) + federation.maxAgeSeconds * 1000);
  assert.equal(federationSource(expired).receipt, federation.receipt);
  assert.equal(federationSource(expired).status, 'stale');
  assert.deepEqual(summary.observedAlternatives, []);
  assert.ok(expired.result.gaps.some(gap => gap.source === federation.id && gap.reason === 'Graph source stale'));
}
const meshPath = record => record.graph.edges.find(edge => edge.relation === 'publishes-to' &&
  edge.from === record.graph.nodes.find(node => node.ref === 'checkout-gateway').id &&
  edge.to === record.graph.nodes.find(node => node.ref === 'settlement-jobs').id);

const phases = [
  ['current', 'observed', 'confirmed'], ['current', 'observed', 'confirmed'],
  ['partial', 'unknown', 'unknown'], ['stale', 'unknown', 'unknown'], ['current', 'observed', 'confirmed'],
];
for (const [index, record] of checkpoints.entries()) {
  const [coverage, edgeStatus, confidence] = phases[index];
  const mesh = meshSource(record);
  const partner = matches(record, 'partner-settlement');
  assert.equal(record.graph.version, baseline.graph.version);
  assert.equal(record.graph.policy, baseline.graph.policy);
  assert.equal(record.graph.root, baseline.graph.root);
  assert.equal(record.input.subject, baseline.input.subject);
  if (index) assert.ok(checkpoints[index - 1].at < record.at);
  assert.equal(mesh.status, coverage);
  assert.equal(mesh.enrollment, meshSource(baseline).enrollment);
  assert.equal(federationSource(record).status, 'current');
  assert.equal(federationSource(record).receipt, federationSource(baseline).receipt);
  assert.equal(meshPath(record).sources.find(source => source.name === mesh.id).status, edgeStatus);
  assert.equal(matches(record, 'entry:checkout').confidence, confidence);
  assert.equal(matches(record, 'payment-settlement').confidence, 'confirmed');
  assert.equal(partner.confidence, 'unknown');
  assert.ok(record.result.gaps.some(gap => gap.node === partner.node.id && gap.reason === 'External dependencies are unverified'));
}

assert.equal(matches(baseline, 'entry:checkout').route.length, 6);
assert.ok(baseline.graph.edges.find(edge => edge.relation === 'reads-from'), 'The fixture must retain the queue cycle');
assert.ok(baseline.graph.nodes.some(node => node.kind === 'artifact'));
assert.ok(!refreshed.graph.nodes.some(node => node.kind === 'artifact'));
assert.deepEqual(meshPath(baseline).sources.map(source => source.name).sort(), ['deploy-manifest', 'mesh-east']);
assert.deepEqual(meshPath(refreshed).sources.map(source => source.name), ['mesh-east']);
assert.notEqual(inventorySource(baseline).receipt, inventorySource(refreshed).receipt);
assert.equal(meshSource(baseline).receipt, meshSource(refreshed).receipt);
assert.equal(meshSource(partial).completeReceipt, meshSource(refreshed).receipt);
assert.notEqual(meshSource(partial).receipt, meshSource(partial).completeReceipt);
assert.ok(Date.parse(stale.at) >= Date.parse(meshSource(stale).completeAt) + meshSource(stale).maxAgeSeconds * 1000);
assert.ok(meshSource(stale).observedAt < meshSource(restored).observedAt);
assert.ok(restored.result.gaps.some(gap => gap.source === 'dynatrace-traces'));

const forward = signed(fixture.forward, 'trust-graph-impact');
const forwardSummary = verifyTrustExport(fixture.forward, 'trust-graph-impact', scope);
assert.equal(forwardSummary.queryMeasurement.includedWorkflows, 1);
assert.equal(forward.at, baseline.at);
assert.equal(hash(forward.graph), hash(baseline.graph));
assert.equal(forward.input.direction, 'dependencies');
assert.equal(forward.input.subject, baseline.graph.root);
const credential = matches(forward, baseline.result.subject.ref);
assert.equal(credential.confidence, 'confirmed');
assert.equal(credential.route.length, 6);

const across = signed(fixture.acrossWorkflows, 'trust-target-graph-impact');
const acrossSummary = verifyTrustExport(fixture.acrossWorkflows, 'trust-target-graph-impact', scope);
assert.equal(acrossSummary.affectedWorkflows, 2);
assert.deepEqual(acrossSummary.observedAlternatives, [{ workflow: 'checkout', revision: baselineSummary.revision, ...alternative }]);
assert.equal(acrossSummary.queryMeasurement.includedWorkflows, 2);
assert.equal(across.at, baseline.at);
assert.equal(hash(across.records[0].graph), hash(baseline.graph));
assert.equal(across.input.subject, baseline.input.subject);
assert.deepEqual(across.records.map(record => [record.graph.workflow,
  matches(record, 'entry:' + record.graph.workflow).confidence]), [['checkout', 'confirmed'], ['returns', 'potential']]);

console.log(JSON.stringify({ evidenceClass: fixture.evidenceClass, sourceRevision, workflow: baseline.graph.workflow,
  workflowRevision: baseline.graph.version, affectedWorkflows: 2, sourceFreshnessSeconds: meshSource(baseline).maxAgeSeconds,
  independentSourceRefreshVerified: true, confidenceRestored: true, partnerUnknown: true,
  ...(fixture.submittedRecovery && { recoverySubmissionVerified: true }),
  ...(fixture.ingestionBundles && { ingestionBundlesVerified: fixture.ingestionBundles.length }),
  observedAlternativeVerified: true, ...(fixture.afterAlternativeExpiry && { expiredAlternativeExcluded: true }),
  ...(fixture.ingestionReceipts && { ingestionReceiptsVerified: fixture.ingestionReceipts.length }),
  forwardQuery: forwardSummary.queryMeasurement, targetQuery: acrossSummary.queryMeasurement }));
