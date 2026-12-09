import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { verifyFederatedCache } from '../../src/trust-federated-cache.mjs';
import { verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...flags] = process.argv.slice(2);
const supportedFlags = ['--require-cache-evidence', '--require-signature-impact', '--require-signature-cbom', '--require-signature-transition',
  '--require-target-signature-coverage'];
assert.ok(file && flags.every(flag => supportedFlags.includes(flag)),
  'Usage: node test/control/verify-federated-refresh.mjs evidence.json source-commit ' + supportedFlags.map(flag => '[' + flag + ']').join(' '));
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const fixture = signed(evidence, 'federated-verifier-refresh');
assert.equal(fixture.schemaVersion, 1);
assert.equal(fixture.evidenceClass, 'fixture');
assert.equal(fixture.sourceRevision, sourceRevision);
const { affected, control, staleCache, refreshedCache, retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256 } = fixture;
const credentials = [retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256];
for (const digest of [affected, control, ...credentials]) assert.match(digest, sha256);
assert.notEqual(affected, control);
assert.equal(new Set(credentials).size, 3);
assert.deepEqual(staleCache.credentials, [retiredCredentialSha256]);
assert.deepEqual(refreshedCache.credentials, [retiredCredentialSha256, successorCredentialSha256]);
const includesCacheEvidence = Boolean(fixture.staleCacheEvidence || fixture.refreshedCacheEvidence);
if (flags.includes('--require-cache-evidence')) assert.ok(includesCacheEvidence, 'Missing signed verifier cache observations');
if (includesCacheEvidence) {
  for (const [document, health, expected] of [
    [fixture.staleCacheEvidence, fixture.stale, staleCache],
    [fixture.refreshedCacheEvidence, fixture.awaitingOutcome, refreshedCache],
  ]) {
    const verified = verifyFederatedCache(document, health, scope);
    assert.equal(verified.path, affected);
    assert.equal(verified.observedAt, expected.at);
    assert.deepEqual(verified.credentials, [...expected.credentials].sort());
  }
}

function paths(snapshot) {
  assert.equal(snapshot.version, fixture.version);
  assert.equal(snapshot.policy, fixture.policy);
  assert.deepEqual(snapshot.paths.map(item => item.path.id).sort(), [affected, control].sort());
  assert.equal(snapshot.requiredDecisions[affected].retiredCredentialSha256, retiredCredentialSha256);
  assert.equal(snapshot.requiredDecisions[control].retiredCredentialSha256, null);
  return [snapshot.paths.find(item => item.path.id === affected), snapshot.paths.find(item => item.path.id === control)];
}

function checkControl(item) {
  assert.equal(item.status, 'healthy');
  assert.equal(item.outcome.status, 'passed');
  assert.equal(item.decisions[0].status, 'accepted');
  assert.equal(item.decisions[0].decision.credentialSha256, controlCredentialSha256);
}

const [baseline, stale, awaitingOutcome, awaitingRetirement] = [
  fixture.baseline, fixture.stale, fixture.awaitingOutcome, fixture.awaitingRetirement,
].map(document => {
  verifyTrustExport(document, 'workflow-health', scope);
  const snapshot = signed(document, 'workflow-health');
  assert.equal(snapshot.workflow, fixture.workflow);
  checkControl(paths(snapshot)[1]);
  return snapshot;
});
const [before] = paths(baseline);
assert.equal(before.status, 'healthy');
assert.ok(!baseline.incident?.open);
assert.equal(before.outcome.status, 'passed');
assert.equal(before.decisions[0].status, 'accepted');
assert.equal(before.decisions[0].decision.credentialSha256, successorCredentialSha256);
const [failed, during] = paths(stale);
assert.equal(failed.trust, 'accepted');
assert.equal(failed.outcome.status, 'failed');
assert.equal(failed.decisions[0].status, 'unverified');
assert.equal(failed.decisions[0].decision.reason, 'source-unavailable');
assert.equal(failed.status, 'broken');
assert.ok(baseline.at <= staleCache.at && staleCache.at < failed.observedAt && failed.observedAt <= stale.at);
assert.ok(staleCache.at < during.observedAt && during.observedAt <= stale.at);
assert.ok(stale.at < refreshedCache.at && refreshedCache.at < awaitingOutcome.at && awaitingOutcome.at <= awaitingRetirement.at);

const [waiting] = paths(awaitingOutcome);
assert.ok(refreshedCache.at < waiting.observedAt && waiting.observedAt <= awaitingOutcome.at);
assert.equal(waiting.trust, 'accepted');
assert.equal(waiting.decisions[0].status, 'accepted');
assert.equal(waiting.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(waiting.outcome.status, 'missing');
const [acknowledged] = paths(awaitingRetirement);
assert.equal(acknowledged.operationSha256, waiting.operationSha256);
assert.equal(acknowledged.outcome.status, 'passed');
assert.equal(acknowledged.decisions[1].status, 'missing');

assert.equal(verifyTrustExport(fixture.recovered, 'trust-incident', scope).recoveryVerified, true);
const incident = signed(fixture.recovered, 'trust-incident');
assert.equal(incident.workflow, fixture.workflow);
for (const state of [stale, awaitingOutcome, awaitingRetirement]) {
  assert.deepEqual(state.incident, { id: incident.id, open: true });
}
assert.ok(incident.events[0].findings.some(item => item.path === affected && item.status === 'broken'));
assert.ok(incident.events.every(event => event.findings.every(item => item.path !== control)));
assert.ok(awaitingRetirement.at <= incident.events.at(-1).at);
const [recovered, healthy] = paths(incident.checks.at(-1));
checkControl(healthy);
assert.equal(recovered.operationSha256, waiting.operationSha256);
assert.equal(recovered.outcome.status, 'passed');
assert.equal(recovered.status, 'healthy');
assert.equal(recovered.decisions[0].status, 'accepted');
assert.equal(recovered.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(recovered.decisions[1].status, 'rejected');
assert.equal(recovered.decisions[1].decision.reason, 'retired-credential');
assert.equal(recovered.decisions[1].decision.credentialSha256, retiredCredentialSha256);
const includesSignatureImpact = Boolean(fixture.staleSignatureImpact || fixture.recoveredSignatureImpact);
if (flags.includes('--require-signature-impact')) assert.ok(includesSignatureImpact, 'Missing signed token signature impact');
if (includesSignatureImpact) {
  const affectedVerifier = baseline.requiredDecisions[affected].source;
  const controlVerifier = baseline.requiredDecisions[control].source;
  for (const checkpoint of [
    { document: fixture.staleSignatureImpact, at: stale.at, sources: [controlVerifier], gap: true },
    { document: fixture.recoveredSignatureImpact, at: incident.at, sources: [affectedVerifier, controlVerifier], gap: false },
  ]) {
    const result = verifyTrustExport(checkpoint.document, 'trust-graph-impact', scope);
    const { graph, input } = signed(checkpoint.document, 'trust-graph-impact');
    assert.equal(graph.at, checkpoint.at);
    assert.equal(graph.workflow, fixture.workflow);
    assert.equal(graph.version, fixture.version);
    assert.equal(graph.policy, fixture.policy);
    assert.ok(result.rootAffected && result.workflowDependency.owner?.id === 'payments');
    const signature = graph.nodes.find(node => node.id === input.subject);
    assert.equal(signature?.kind, 'algorithm');
    assert.equal(signature.ref, 'token-signature:ES256');
    const references = graph.edges.filter(edge => edge.to === signature.id && edge.relation === 'uses-algorithm');
    assert.deepEqual(references.flatMap(edge => edge.sources.filter(source => source.kind === 'verifier' && source.status === 'observed')
      .map(source => source.name)).sort(), [...checkpoint.sources].sort());
    assert.equal(graph.gaps.some(gap => gap.source === affectedVerifier && gap.reason === 'Token signing algorithm is unverified'), checkpoint.gap);
  }
}
const includesSignatureCbom = Boolean(fixture.staleCbom || fixture.recoveredCbom || fixture.recoveredHealth);
if (flags.includes('--require-signature-cbom')) assert.ok(includesSignatureCbom, 'Missing signed token signature inventory');
if (includesSignatureCbom) {
  const restoredHealth = signed(fixture.recoveredHealth, 'workflow-health');
  assert.equal(restoredHealth.at, incident.at);
  for (const [index, path] of paths(restoredHealth).entries()) {
    const closed = [recovered, healthy][index];
    assert.equal(hash(path.decisions[0].evidence), hash(closed.decisions[0].evidence), 'CBOM recovery checkpoint uses a different verifier receipt');
  }
  for (const [inventory, health, affectedCoverage] of [
    [fixture.staleCbom, fixture.stale, 'unknown'],
    [fixture.recoveredCbom, fixture.recoveredHealth, 'observed'],
  ]) {
    const review = verifyCbomCoverage(inventory, health, scope);
    assert.equal(review.workflow, fixture.workflow);
    assert.equal(review.workflowRevision, fixture.version);
    assert.equal(review.policy, fixture.policy);
    for (const [path, expected] of [[affected, affectedCoverage], [control, 'observed']]) {
      const decision = review.pairs.find(pair => pair.path === path).verifiers.find(item => item.purpose === 'operation');
      assert.equal(decision.tokenSignatureCoverage, expected);
      assert.equal(decision.tokenSignatureAlgorithm, expected === 'observed' ? 'ES256' : undefined);
      if (expected === 'observed') assert.match(decision.verifierReceiptSha256, sha256);
    }
  }
}
const targetSignature = fixture.targetSignatureImpact;
if (flags.includes('--require-target-signature-coverage')) assert.ok(targetSignature, 'Missing target-wide token signature coverage');
if (targetSignature) {
  const initial = verifyTrustExport(targetSignature.stale, 'trust-target-graph-impact', scope);
  const resolved = verifyTrustExport(targetSignature.resolved, 'trust-target-graph-impact', scope);
  const alternate = verifyTrustExport(targetSignature.alternate, 'trust-graph-impact', scope);
  for (const review of [initial, resolved]) {
    assert.equal(review.coverageProtocol, 'token-signature');
    assert.equal(review.scanned, 2);
    assert.equal(review.matched, 1);
    assert.equal(review.truncated, false);
    assert.equal(review.workflowDependencies[0].workflow, fixture.workflow);
  }
  assert.equal(initial.at, stale.at);
  assert.equal(initial.coverageWorkflows.length, 2);
  const checkoutGap = initial.coverageWorkflows.find(item => item.workflow === fixture.workflow).gaps[0];
  assert.equal(checkoutGap.path, affected);
  assert.equal(checkoutGap.evidenceSha256, hash(failed.decisions[0].evidence));
  const returns = initial.coverageWorkflows.find(item => item.workflow === 'returns');
  assert.equal(returns.gaps.length, 1);
  const [gap] = returns.gaps;
  assert.equal(gap.path, targetSignature.alternatePath);
  assert.equal(gap.vantage, targetSignature.alternateObserver);
  assert.equal(gap.owner.id, 'returns-operations');
  assert.equal(gap.evidenceSha256, null);
  assert.deepEqual(resolved.coverageWorkflows, []);
  assert.ok(alternate.rootAffected && alternate.workflow === returns.workflow && alternate.at === resolved.at);
  const { graph, input } = signed(targetSignature.alternate, 'trust-graph-impact');
  assert.equal(graph.nodes.find(node => node.id === input.subject)?.ref, 'token-signature:RS256');
  assert.ok(graph.edges.some(edge => edge.to === input.subject && edge.sources.some(source =>
    source.status === 'observed' && source.path === gap.path && source.vantage === gap.vantage)));
  const original = signed(targetSignature.stale, 'trust-target-graph-impact').coverageRecords[0].graph;
  assert.equal(graph.version, original.version);
  assert.deepEqual(graph.tokenSignatureEnrollments, original.tokenSignatureEnrollments);
}
const includesSignatureTransition = Boolean(fixture.signatureTransition || fixture.signatureTransitionApproval || fixture.signatureTransitionHealth);
if (flags.includes('--require-signature-transition')) assert.ok(includesSignatureTransition, 'Missing signed token signature transition');
if (includesSignatureTransition) {
  const review = verifyApprovedTransitionCoverage(fixture.signatureTransition, fixture.signatureTransitionHealth, fixture.signatureTransitionApproval, scope);
  assert.equal(review.workflow, fixture.workflow);
  assert.equal(review.workflowRevision, fixture.version);
  assert.equal(review.policy, fixture.policy);
  assert.equal(review.purpose, 'federation-token-signature');
  assert.equal(review.approval.evidenceClass, fixture.evidenceClass);
  assert.deepEqual(review.selections, { legacy: ['rs256'], successor: ['es256'], hybrid: [] });
  assert.deepEqual(review.totals, { attempts: 8, legacy: 2, successor: 5, hybrid: 0, other: 0, unknown: 1,
    succeeded: 7, failed: 0, inconclusive: 1 });
  assert.equal(review.verifierReceiptsVerified, 7);
  assert.equal(review.readiness.aggregate.meetsTarget, true);
  assert.equal(review.readiness.status, 'hold');
  assert.deepEqual(review.readiness.cohorts.find(cohort => cohort.path === control).reasons, ['below-adoption-target']);
}
console.log(JSON.stringify({ workflow: fixture.workflow, evidenceClass: fixture.evidenceClass, staleVerifierVerified: true,
  healthyControlVerified: true, businessRecoveryVerified: true, predecessorRejectionVerified: true,
  ...(includesCacheEvidence && { verifierCacheReceiptsVerified: 2 }),
  ...(includesSignatureImpact && { tokenSignatureImpactVerified: true }),
  ...(targetSignature && { targetSignatureCoverageVerified: true }),
  ...(includesSignatureCbom && { tokenSignatureCbomVerified: true }),
  ...(includesSignatureTransition && { tokenSignatureTransitionVerified: true }) }));
